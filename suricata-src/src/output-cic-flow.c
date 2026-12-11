/* Copyright (C) 2026 Open Information Security Foundation
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 */

/**
 * \file
 *
 * Native CICFlowMeter-style core flow feature output.
 *
 * CIC flowmeter mode splits one Suricata flow into segments using:
 * - start-time flow timeout (default 120s)
 * - immediate RST close (TCP)
 * - bidirectional FIN close (TCP): both forward and backward directions
 *   must have sent at least one FIN before the segment is emitted
 *
 * This intentionally does not replicate Java FlowGenerator's FIN bug
 * (getBwdFINFlags() + getBwdFINFlags()).
 */

 #include "suricata-common.h"
 #include "conf.h"
 #include "decode.h"
 #include "decode-tcp.h"
 #include "decode-udp.h"
 #include "cic_tflab_const.h"
 #include "flow.h"
 #include "flow-storage.h"
 #include "app-layer-parser.h"
 #include "app-layer-ssl.h"
 #include "ja4-raw-output.h"
 #include "output.h"
 #include "output-cic-flow.h"
 #include "output-json.h"
 #include "util-ja3.h"
 #include "util-logopenfile.h"
 #include "util-print.h"
 #include "util-time.h"

 #include <ctype.h>
 #include <strings.h>

 #define MODULE_NAME "CicFlowLog"
 #define DEFAULT_LOG_FILENAME "cic_aligned_features.csv"
 #define ACTIVE_IDLE_THRESHOLD_US 5000000ULL
 #define FLOW_TIMEOUT_US 120000000ULL
 #define PAYLOAD_SAMPLE_DEFAULT_BYTES 256
 #define PAYLOAD_SAMPLE_MAX_BYTES CIC_TFLAB_CLIENT_HEAD_BYTES
 #define CIC_MAX_COMPLETED_PER_FLOW 16
 #define CIC_JA4_BUFSIZE 37

typedef enum CicFlowMode_ {
    CIC_MODE_SURICATA_FLOW = 0,
    CIC_MODE_CIC_FLOWMETER,
} CicFlowMode;

typedef enum CicAppProtoHint_ {
    CIC_APP_PROTO_HINT_NONE = 0,
    CIC_APP_PROTO_HINT_TLS,
    CIC_APP_PROTO_HINT_HTTP,
    CIC_APP_PROTO_HINT_SSH,
    CIC_APP_PROTO_HINT_DNS,
} CicAppProtoHint;

 typedef struct CicStats_ {
     uint64_t count;
     double sum;
     double mean;
     double m2;
     double min;
     double max;
 } CicStats;

 typedef struct CicCompletedFlow_ CicCompletedFlow;

/**
 * 按需分配的两块 TFLab 缓冲。原先它们内联在 CicFlowState 里，**每条流**（含 UDP/短流）都要吃：
 *   rings 5,120B（behavior/token-seq 的 5 个 timestamp ring）
 *   tls   4,608B（ClientHello 4KB + ServerHello 512B，只有 TLS 流用得到）
 * 加上完成段节点再拷贝一份整状态，实测每流 ~22KB、并发 5 万流就把 7.9GB 采集机打满并触发 OOM，
 * 而这笔内存完全不计入 Suricata 的 flow.memcap。
 *
 * 现在：rings 只给"真会记录 behavior 数据"的流分配；tls 只给真出现 TLS 握手的流分配；
 * 完成段节点不再持有任何 ring —— 它只带下面 5 个预计算 median + ja3 + sni。
 */
typedef struct CicTflabRings_ {
    double small_ts_c[CIC_TFLAB_SMALL_RING];
    double small_ts_s[CIC_TFLAB_SMALL_RING];
    double raw_ts_c[CIC_TFLAB_SMALL_RING];
    double raw_ts_s[CIC_TFLAB_SMALL_RING];
    double exch_gaps[CIC_TFLAB_SMALL_RING];
} CicTflabRings;

typedef struct CicTlsBufs_ {
    uint8_t ch_buf[CIC_TFLAB_CLIENT_HELLO_MAX];
    uint8_t sh_buf[512];
} CicTlsBufs;

/** 按需分配缓冲（rings / tls / payload_sample）的总量上限（默认 1GiB，可用 cic-flow 的
 *  tflab-memcap 覆盖，0 = 不限）。到顶后新流仍保留全部基础 CIC + 标量 behavior 特征，
 *  仅精准跳过依赖堆缓冲的派生项（*_interval 中位数 / 未完成的 TLS 原始缓冲 / 额外载荷扩容）。 */
#define CIC_TFLAB_LOG_INTERVAL_SEC 60ULL
#define CIC_TFLAB_RECOVER_NUM 4ULL
#define CIC_TFLAB_RECOVER_DEN 5ULL

static uint64_t g_cic_tflab_memcap = 1024ULL * 1024 * 1024;
static SC_ATOMIC_DECLARE(uint64_t, g_cic_tflab_bytes);
static SC_ATOMIC_DECLARE(uint64_t, g_cic_tflab_alloc_fails);
static SC_ATOMIC_DECLARE(uint64_t, g_cic_tflab_last_log_ts);
static SC_ATOMIC_DECLARE(unsigned int, g_cic_tflab_capped_logged);
static SC_ATOMIC_DECLARE(unsigned int, g_cic_completed_cap_logged);

static bool CicTflabLogRateAllow(void)
{
    const uint64_t now = (uint64_t)time(NULL);
    uint64_t last = SC_ATOMIC_GET(g_cic_tflab_last_log_ts);
    if (last != 0 && now < last + CIC_TFLAB_LOG_INTERVAL_SEC)
        return false;
    return SC_ATOMIC_CAS(&g_cic_tflab_last_log_ts, last, now);
}

static bool CicTflabBudgetTake(size_t size)
{
    if (size == 0)
        return true;
    const uint64_t prev = SC_ATOMIC_ADD(g_cic_tflab_bytes, (uint64_t)size);
    if (g_cic_tflab_memcap != 0 &&
            (size > g_cic_tflab_memcap || prev > g_cic_tflab_memcap - (uint64_t)size)) {
        SC_ATOMIC_SUB(g_cic_tflab_bytes, (uint64_t)size);
        const uint64_t fails = SC_ATOMIC_ADD(g_cic_tflab_alloc_fails, 1) + 1;
        if (SC_ATOMIC_OR(g_cic_tflab_capped_logged, 1) == 0 && CicTflabLogRateAllow()) {
            SCLogWarning("cic-flow: tflab buffers reached memcap %" PRIu64
                         " bytes (alloc_fails=%" PRIu64
                         "); keeping base CIC + scalar behavior features",
                    g_cic_tflab_memcap, fails);
        }
        return false;
    }
    return true;
}

static void CicTflabBudgetRelease(size_t size)
{
    if (size == 0)
        return;
    const uint64_t prev = SC_ATOMIC_SUB(g_cic_tflab_bytes, (uint64_t)size);
    if (unlikely(prev < (uint64_t)size)) {
        SCLogError("cic-flow: tflab budget underflow detected (prev=%" PRIu64
                   ", release=%zu); clamping to 0",
                prev, size);
        uint64_t cur = SC_ATOMIC_GET(g_cic_tflab_bytes);
        while (cur > (UINT64_MAX >> 1)) {
            if (SC_ATOMIC_CAS(&g_cic_tflab_bytes, cur, 0))
                break;
            cur = SC_ATOMIC_GET(g_cic_tflab_bytes);
        }
        return;
    }
    const uint64_t now_bytes = prev - (uint64_t)size;
    if (g_cic_tflab_memcap != 0 && SC_ATOMIC_GET(g_cic_tflab_capped_logged) != 0 &&
            now_bytes <= (g_cic_tflab_memcap / CIC_TFLAB_RECOVER_DEN) * CIC_TFLAB_RECOVER_NUM) {
        if (SC_ATOMIC_AND(g_cic_tflab_capped_logged, 0) != 0 && CicTflabLogRateAllow()) {
            SCLogNotice("cic-flow: tflab buffers recovered below 80%% memcap (used=%" PRIu64
                        "/%" PRIu64 " bytes, alloc_fails=%" PRIu64 ")",
                    now_bytes, g_cic_tflab_memcap, SC_ATOMIC_GET(g_cic_tflab_alloc_fails));
        }
    }
}

static CicTflabRings *CicTflabRingsAlloc(void)
{
    if (!CicTflabBudgetTake(sizeof(CicTflabRings)))
        return NULL;
    CicTflabRings *p = SCCalloc(1, sizeof(*p));
    if (p == NULL) {
        CicTflabBudgetRelease(sizeof(CicTflabRings));
        return NULL;
    }
    return p;
}

static CicTlsBufs *CicTlsBufsAlloc(void)
{
    if (!CicTflabBudgetTake(sizeof(CicTlsBufs)))
        return NULL;
    CicTlsBufs *p = SCCalloc(1, sizeof(*p));
    if (p == NULL) {
        CicTflabBudgetRelease(sizeof(CicTlsBufs));
        return NULL;
    }
    return p;
}

static void CicTflabRingsFree(CicTflabRings *p)
{
    if (p == NULL)
        return;
    CicTflabBudgetRelease(sizeof(CicTflabRings));
    SCFree(p);
}

static void CicTlsBufsFree(CicTlsBufs *p)
{
    if (p == NULL)
        return;
    CicTflabBudgetRelease(sizeof(CicTlsBufs));
    SCFree(p);
}

static uint8_t *CicPayloadSampleAlloc(uint32_t cap)
{
    if (cap == 0)
        return NULL;
    if (!CicTflabBudgetTake(cap))
        return NULL;
    uint8_t *p = SCMalloc(cap);
    if (p == NULL) {
        CicTflabBudgetRelease(cap);
        return NULL;
    }
    return p;
}

static void CicPayloadSampleFree(uint8_t **buf, uint32_t *cap)
{
    if (*buf != NULL) {
        CicTflabBudgetRelease(*cap);
        SCFree(*buf);
        *buf = NULL;
    }
    *cap = 0;
}

struct CicFlowState_;
static bool CicTflabExtractSni(const uint8_t *buf, uint32_t len, char *out, size_t outlen);
void CicTflabComputeJa3(const struct CicFlowState_ *snapshot, char *out, size_t outlen);
static void CicTflabFillDerived(struct CicFlowState_ *state);
static void CicFlowFlushCompletedOnThread(ThreadVars *tv, Flow *f, struct CicFlowState_ *state);

typedef struct CicFlowState_ {
    CicCompletedFlow *completed_head;
    CicCompletedFlow *completed_tail;
    uint32_t completed_count;
    uint64_t json_output_seq;

    bool initialized;
     bool closed;
     Address src_addr;
     Address dst_addr;
     bool addr_is_ipv6;
     char srcip[46];
     char dstip[46];
     uint16_t src_port;
     uint16_t dst_port;
     uint8_t proto;
     AppProto app_proto;
     CicAppProtoHint app_proto_hint;
     SCTime_t first_ts;
     SCTime_t last_ts;
     SCTime_t last_any_ts;
     SCTime_t last_fwd_ts;
     SCTime_t last_bwd_ts;
     SCTime_t active_start_ts;
     SCTime_t last_activity_ts;

     uint64_t fwd_pkts;
     uint64_t bwd_pkts;
     uint64_t fwd_bytes;
     uint64_t bwd_bytes;
     uint8_t *payload_sample;
     uint32_t payload_sample_cap;
     uint32_t payload_sample_len;
     uint64_t payload_original_bytes;

     CicStats fwd_len;
     CicStats bwd_len;
     CicStats all_len;
     CicStats flow_iat;
     CicStats fwd_iat;
     CicStats bwd_iat;
     CicStats active;
     CicStats idle;

     uint64_t fwd_header_len;
     uint64_t bwd_header_len;
     uint16_t fwd_seg_size_min;
     bool fwd_seg_size_min_seen;
     uint64_t fwd_act_data_pkts;

     uint32_t fwd_psh_flags;
     uint32_t bwd_psh_flags;
     uint32_t fwd_urg_flags;
     uint32_t bwd_urg_flags;
     uint32_t fin_flag_cnt;
     uint32_t syn_flag_cnt;
     uint32_t rst_flag_cnt;
     uint32_t psh_flag_cnt;
     uint32_t ack_flag_cnt;
     uint32_t urg_flag_cnt;
     uint32_t ece_flag_cnt;
     uint32_t cwe_flag_count;

     int init_fwd_win_byts;
     int init_bwd_win_byts;
     bool init_fwd_win_seen;
     bool init_bwd_win_seen;

     uint8_t fwd_fin_cnt;
     uint8_t bwd_fin_cnt;

     uint64_t out_of_order_pkts;

     /* --- TFLab behavior features (behavior-enabled), snapshot-copied --- */
     double first_ts_secs;      /* flow first packet ts in seconds (0 = unset) */
     uint32_t tfl_records;
     uint32_t tfl_big_req;
     uint32_t tfl_chunks_8225;
     uint32_t tfl_small_c;
     uint32_t tfl_small_s;
     uint32_t tfl_raw_small_c;
     uint32_t tfl_raw_small_s;
     uint64_t tfl_req_bytes;
     uint64_t tfl_resp_bytes;
     uint64_t tfl_raw_c_bytes;
     uint64_t tfl_raw_s_bytes;
     int32_t tfl_first_c;   /* -1 = not seen */
     int32_t tfl_first_s;
     bool tfl_tls13;
     bool tfl_tls_detected;
     bool tfl_is_udp;
     /* small-record timestamp ring buffers (median of gaps > 0.5s) */
     uint32_t tfl_small_ts_c_len;
     uint32_t tfl_small_ts_s_len;
     uint32_t tfl_raw_ts_c_len;
     uint32_t tfl_raw_ts_s_len;
     /* per-direction TLS record walker (raw packet payload, TFLab parity) */
     uint8_t tfl_rec_state[2]; /* 0 = need header, 1 = inside body, per direction */
     uint8_t tfl_rec_type[2];
     uint32_t tfl_rec_left[2];
     uint32_t tfl_rec_len[2];
     uint8_t tfl_hdr_buf[2][5];
     uint8_t tfl_hdr_len[2];
     /* appdata run segmentation (exchanges / exch_interval, exchangeGap=1.0s) */
     double tfl_run_start[2];
     double tfl_run_end[2];
     uint64_t tfl_run_bytes[2];
     uint32_t tfl_run_records[2];
     uint32_t tfl_run_big[2];
     uint32_t tfl_run_chunks[2];
     /* completed-run pairing (TFLab: c-run immediately followed by s-run,
      * skips only when both sides are < 1000B) */
     bool tfl_run_done_valid[2];    /* a closed run is latched */
     uint64_t tfl_run_done_bytes[2];
     double tfl_run_done_start[2];
     uint32_t tfl_run_done_big[2];
     uint32_t tfl_run_done_chunks[2];
     uint32_t tfl_exchanges;
     double tfl_exch_prev_start;   /* <= 0 = none yet */
     uint32_t tfl_exch_gaps_len;
     double tfl_exch_interval;     /* median, computed on output */
     bool tfl_exch_interval_valid;

     /* --- token sequence (token-seq-enabled), snapshot-copied --- */
     uint8_t tfl_token_ring[CIC_TFLAB_TOKEN_SEQ_MAX * CIC_TFLAB_TOKEN_BYTES_PER_EVENT];
     uint16_t tfl_token_len;      /* events stored (<= g max) */
     uint32_t tfl_token_dropped;  /* events dropped after ring full */
     bool tfl_token_seen_any;     /* any payload event seen (placeholder logic) */
     double tfl_token_last_ts;    /* seconds; <= 0 = none */

     /* --- ja3 / ClientHello buffer (ja3-enabled) --- */
     uint32_t tfl_ch_len;
     bool tfl_ch_done;
     /* ServerHello capture (tls13 cipher 0x1301 detection) */
    /** 按需分配的两块缓冲（NULL = 这条流没有对应数据）。 */
    CicTflabRings *rings;
    CicTlsBufs *tls;
    /** 完成段节点用的预计算派生值：节点不再持有 ring，只带这几个数。 */
    bool tfl_derived;
    double d_interval_c;
    double d_interval_s;
    double d_raw_interval_c;
    double d_raw_interval_s;
    double d_exch_interval;
    char d_ja3[CIC_JA4_BUFSIZE];
    char d_sni[CIC_TFLAB_SNI_MAX_BYTES];
     uint32_t tfl_sh_len;
     bool tfl_sh_done;
 } CicFlowState;

 struct CicCompletedFlow_ {
     CicFlowState snapshot;
     bool csv_logged;
     bool json_logged;
     CicCompletedFlow *next;
 };

 typedef struct CicFlowFileCtx_ {
     LogFileCtx *file_ctx;
 } CicFlowFileCtx;

 typedef struct CicFlowThread_ {
     CicFlowFileCtx *ctx;
 } CicFlowThread;

 #define CIC_FILTER_MAX_RANGES 256

 typedef struct CicIpRange_ {
     uint32_t start;
     uint32_t end;
 } CicIpRange;

 typedef struct CicFlowFilter_ {
     bool enabled;
     CicIpRange src_ranges[CIC_FILTER_MAX_RANGES];
     size_t src_range_count;
     CicIpRange dst_ranges[CIC_FILTER_MAX_RANGES];
     size_t dst_range_count;
     bool protocol_enabled;
     bool proto_tcp;
     bool proto_udp;
     bool proto_icmp;
     bool app_http;
     bool app_dns;
     bool app_tls;
     bool app_ssh;
     bool app_smb;
     bool app_rdp;
     bool app_ftp;
     bool app_other;
 } CicFlowFilter;

 static FlowStorageId g_cic_flow_storage_id = { .id = -1 };
 static bool g_cic_flow_enabled = false;
 static bool g_cic_csv_enabled = false;
 static bool g_cic_eve_enabled = false;
 static CicFlowMode g_cic_flow_mode = CIC_MODE_SURICATA_FLOW;
 static uint64_t g_cic_flow_timeout_us = FLOW_TIMEOUT_US;
 static uint64_t g_cic_active_idle_threshold_us = ACTIVE_IDLE_THRESHOLD_US;
static bool g_cic_payload_sample_enabled = false;
static uint32_t g_cic_payload_sample_max_bytes = PAYLOAD_SAMPLE_DEFAULT_BYTES;
static bool g_cic_app_proto_hints_enabled = true;
static bool g_cic_ja4_raw_enabled = false;
static bool g_cic_behavior_enabled = false;
static bool g_cic_token_seq_enabled = false;
static uint32_t g_cic_token_seq_max_events = CIC_TFLAB_TOKEN_SEQ_MAX;
static bool g_cic_ja3_enabled = false;
static CicFlowFilter g_cic_filter;

#define CIC_TLS_MAX_HANDLES 8

/* Per-thread logger handles populated during OutputFlowLogThreadInit on each
 * FlowWorker/FlowRecycler thread so 120s completed segments can be flushed
 * immediately on the packet path without invoking upstream JsonFlowLog.
 * FlowWorkerThreadInit invokes OutputFlowLogThreadInit twice per thread
 * (DecodeThreadVarsAlloc + FlowWorkerThreadInit), so we track handles in an
 * array and deduplicate by underlying output context (thread->ctx). */
static thread_local CicFlowThread *t_cic_csv_handles[CIC_TLS_MAX_HANDLES];
static thread_local uint32_t t_cic_csv_handle_count = 0;
static thread_local OutputJsonThreadCtx *t_cic_json_handles[CIC_TLS_MAX_HANDLES];
static thread_local uint32_t t_cic_json_handle_count = 0;

 static bool CicParseIpv4(const char *value, uint32_t *out)
 {
     struct in_addr addr;
     if (value == NULL || inet_pton(AF_INET, value, &addr) != 1)
         return false;
     *out = ntohl(addr.s_addr);
     return true;
 }

 static char *CicTrim(char *value)
 {
     if (value == NULL)
         return NULL;
     while (isspace((unsigned char)*value))
         value++;
     char *end = value + strlen(value);
     while (end > value && isspace((unsigned char)*(end - 1))) {
         end--;
         *end = '\0';
     }
     return value;
 }

 static bool CicParseIpRange(const char *value, CicIpRange *range)
 {
     if (value == NULL || range == NULL)
         return false;

     char buffer[128] = { 0 };
     strlcpy(buffer, value, sizeof(buffer));
     char *text = CicTrim(buffer);
     if (text == NULL || text[0] == '\0')
         return false;

     char *slash = strchr(text, '/');
     if (slash != NULL) {
         *slash = '\0';
         char *prefix_text = CicTrim(slash + 1);
         char *endptr = NULL;
         unsigned long prefix = strtoul(prefix_text, &endptr, 10);
         if (endptr == prefix_text || *CicTrim(endptr) != '\0' || prefix > 32)
             return false;
         uint32_t ip = 0;
         if (!CicParseIpv4(CicTrim(text), &ip))
             return false;
         uint32_t mask = prefix == 0 ? 0 : (0xffffffffU << (32U - prefix));
         range->start = ip & mask;
         range->end = range->start | ~mask;
         return true;
     }

     char *dash = strchr(text, '-');
     if (dash != NULL) {
         *dash = '\0';
         uint32_t start = 0;
         uint32_t end = 0;
         if (!CicParseIpv4(CicTrim(text), &start) || !CicParseIpv4(CicTrim(dash + 1), &end))
             return false;
         if (start > end)
             return false;
         range->start = start;
         range->end = end;
         return true;
     }

     uint32_t ip = 0;
     if (!CicParseIpv4(text, &ip))
         return false;
     range->start = ip;
     range->end = ip;
     return true;
 }

 static bool CicIpMatchesRanges(const char *ip, const CicIpRange *ranges, size_t count)
 {
     if (count == 0)
         return true;
     uint32_t value = 0;
     if (!CicParseIpv4(ip, &value))
         return false;
     for (size_t i = 0; i < count; i++) {
         if (value >= ranges[i].start && value <= ranges[i].end)
             return true;
     }
     return false;
 }

 static void CicFlowFilterAddRange(SCConfNode *filter, const char *name, CicIpRange *ranges, size_t *count)
 {
     SCConfNode *node = SCConfNodeLookupChild(filter, name);
     if (node == NULL)
         return;
     SCConfNode *child = NULL;
     TAILQ_FOREACH(child, &node->head, next) {
         if (*count >= CIC_FILTER_MAX_RANGES)
             break;
         CicIpRange range;
         if (CicParseIpRange(child->val, &range)) {
             ranges[*count] = range;
             (*count)++;
         } else {
             SCLogWarning("Ignoring invalid cic-flow %s value: %s", name, child->val ? child->val : "");
         }
     }
 }

 static void CicFlowFilterAddProtocol(const char *value)
 {
     if (value == NULL)
         return;
     if (strcasecmp(value, "tcp") == 0) {
         g_cic_filter.proto_tcp = true;
     } else if (strcasecmp(value, "udp") == 0) {
         g_cic_filter.proto_udp = true;
     } else if (strcasecmp(value, "icmp") == 0 || strcasecmp(value, "icmpv6") == 0) {
         g_cic_filter.proto_icmp = true;
     } else if (strcasecmp(value, "http") == 0 || strcasecmp(value, "http2") == 0) {
         g_cic_filter.app_http = true;
     } else if (strcasecmp(value, "dns") == 0) {
         g_cic_filter.app_dns = true;
     } else if (strcasecmp(value, "tls") == 0 || strcasecmp(value, "https") == 0) {
         g_cic_filter.app_tls = true;
     } else if (strcasecmp(value, "ssh") == 0) {
         g_cic_filter.app_ssh = true;
     } else if (strcasecmp(value, "smb") == 0 || strcasecmp(value, "smb2") == 0) {
         g_cic_filter.app_smb = true;
     } else if (strcasecmp(value, "rdp") == 0) {
         g_cic_filter.app_rdp = true;
     } else if (strcasecmp(value, "ftp") == 0) {
         g_cic_filter.app_ftp = true;
     } else if (strcasecmp(value, "other") == 0 || strcasecmp(value, "unknown") == 0) {
         g_cic_filter.app_other = true;
     } else {
         SCLogWarning("Ignoring unsupported cic-flow protocol filter: %s", value);
         return;
     }
     g_cic_filter.protocol_enabled = true;
 }

 static void CicFlowFilterParse(SCConfNode *conf)
 {
     if (conf == NULL)
         return;
     SCConfNode *filter = SCConfNodeLookupChild(conf, "filter");
     if (filter == NULL)
         return;
     memset(&g_cic_filter, 0, sizeof(g_cic_filter));

     CicFlowFilterAddRange(filter, "source-ip-ranges", g_cic_filter.src_ranges,
             &g_cic_filter.src_range_count);
     CicFlowFilterAddRange(filter, "dest-ip-ranges", g_cic_filter.dst_ranges,
             &g_cic_filter.dst_range_count);

     SCConfNode *protocols = SCConfNodeLookupChild(filter, "protocols");
     if (protocols != NULL) {
         SCConfNode *child = NULL;
         TAILQ_FOREACH(child, &protocols->head, next) {
             CicFlowFilterAddProtocol(child->val);
         }
     }

     g_cic_filter.enabled = g_cic_filter.src_range_count > 0 || g_cic_filter.dst_range_count > 0 ||
                            g_cic_filter.protocol_enabled;
     if (g_cic_filter.enabled) {
         SCLogInfo("cic-flow filter enabled: source_ranges=%zu dest_ranges=%zu protocols=%s",
                 g_cic_filter.src_range_count, g_cic_filter.dst_range_count,
                 g_cic_filter.protocol_enabled ? "yes" : "no");
     }
 }

 static bool CicFlowFilterMatchProtocol(const CicFlowState *snapshot, const Flow *f)
 {
     if (!g_cic_filter.protocol_enabled)
         return true;

     if (snapshot->proto == IPPROTO_TCP && g_cic_filter.proto_tcp)
         return true;
     if (snapshot->proto == IPPROTO_UDP && g_cic_filter.proto_udp)
         return true;
     if ((snapshot->proto == IPPROTO_ICMP || snapshot->proto == IPPROTO_ICMPV6) &&
             g_cic_filter.proto_icmp)
         return true;

     const char *app = "unknown";
     if (snapshot->app_proto != ALPROTO_UNKNOWN)
         app = AppProtoToString(snapshot->app_proto);
     else if (f != NULL && f->alproto != ALPROTO_UNKNOWN)
         app = AppProtoToString(f->alproto);

     if ((strcasecmp(app, "http") == 0 || strcasecmp(app, "http2") == 0) && g_cic_filter.app_http)
         return true;
     if (strcasecmp(app, "dns") == 0 && g_cic_filter.app_dns)
         return true;
     if (strcasecmp(app, "tls") == 0 && g_cic_filter.app_tls)
         return true;
     if (strcasecmp(app, "ssh") == 0 && g_cic_filter.app_ssh)
         return true;
     if ((strcasecmp(app, "smb") == 0 || strcasecmp(app, "smb2") == 0) && g_cic_filter.app_smb)
         return true;
     if (strcasecmp(app, "rdp") == 0 && g_cic_filter.app_rdp)
         return true;
     if (strcasecmp(app, "ftp") == 0 && g_cic_filter.app_ftp)
         return true;
     if (g_cic_filter.app_other && (strcasecmp(app, "unknown") == 0 || strcasecmp(app, "failed") == 0))
         return true;

     return false;
 }

 static bool CicFlowFilterAllows(const CicFlowState *snapshot, const Flow *f)
 {
     if (!g_cic_filter.enabled)
         return true;
     if (!CicIpMatchesRanges(snapshot->srcip, g_cic_filter.src_ranges, g_cic_filter.src_range_count))
         return false;
     if (!CicIpMatchesRanges(snapshot->dstip, g_cic_filter.dst_ranges, g_cic_filter.dst_range_count))
         return false;
     return CicFlowFilterMatchProtocol(snapshot, f);
 }

 static void *CicFlowStorageAlloc(unsigned int size)
 {
     CicFlowState *state = SCCalloc(1, size);
     if (state != NULL) {
         state->tfl_first_c = -1;
         state->tfl_first_s = -1;
     }
     return state;
 }

 static void CicCompletedFlowFree(CicCompletedFlow *node)
 {
     if (node == NULL)
         return;
     CicPayloadSampleFree(&node->snapshot.payload_sample, &node->snapshot.payload_sample_cap);
     CicTflabRingsFree(node->snapshot.rings);
     CicTlsBufsFree(node->snapshot.tls);
     SCFree(node);
 }

 static void CicFlowStorageFree(void *ptr)
 {
     if (ptr != NULL) {
         CicFlowState *state = ptr;
         CicCompletedFlow *node = state->completed_head;
         while (node != NULL) {
             CicCompletedFlow *next = node->next;
             CicCompletedFlowFree(node);
             node = next;
         }
         CicPayloadSampleFree(&state->payload_sample, &state->payload_sample_cap);
         CicTflabRingsFree(state->rings);
         CicTlsBufsFree(state->tls);
         SCFree(ptr);
     }
 }

 static inline uint64_t CicTimeUsec(const SCTime_t ts)
 {
     return SCTIME_SECS(ts) * 1000000ULL + SCTIME_USECS(ts);
 }

 static inline double CicTimeDeltaUsec(const SCTime_t end, const SCTime_t start)
 {
     const uint64_t end_us = CicTimeUsec(end);
     const uint64_t start_us = CicTimeUsec(start);
     return end_us >= start_us ? (double)(end_us - start_us) : 0.0;
 }

 static void CicStatsUpdate(CicStats *s, double v)
 {
     s->count++;
     s->sum += v;
     const double delta = v - s->mean;
     s->mean += delta / (double)s->count;
     const double delta2 = v - s->mean;
     s->m2 += delta * delta2;
     if (s->count == 1 || v < s->min)
         s->min = v;
     if (s->count == 1 || v > s->max)
         s->max = v;
 }

 static double CicStatsMean(const CicStats *s)
 {
     return s->count > 0 ? s->mean : 0.0;
 }

 static double CicStatsVar(const CicStats *s)
 {
     if (s->count <= 1)
         return 0.0;
     double v = s->m2 / (double)(s->count - 1);
     return v > 0.0 ? v : 0.0;
 }

 static double CicStatsStd(const CicStats *s)
 {
     return sqrt(CicStatsVar(s));
 }

 static double CicStatsMin(const CicStats *s)
 {
     return s->count > 0 ? s->min : 0.0;
 }

 static double CicStatsMax(const CicStats *s)
 {
     return s->count > 0 ? s->max : 0.0;
 }

 static CicFlowState *CicFlowGetState(Flow *f)
 {
     if (g_cic_flow_storage_id.id < 0)
         return NULL;
     CicFlowState *state = FlowGetStorageById(f, g_cic_flow_storage_id);
     if (state == NULL) {
         state = FlowAllocStorageById(f, g_cic_flow_storage_id);
     }
     return state;
 }

 static uint32_t CicPayloadLen(const Packet *p)
 {
     return p->payload_len;
 }

static uint32_t CicPayloadSampleTargetCap(uint32_t needed, uint32_t limit)
{
    uint32_t cap = PAYLOAD_SAMPLE_DEFAULT_BYTES;
    while (cap < needed && cap < limit) {
        if (cap > limit / 2) {
            cap = limit;
            break;
        }
        cap *= 2;
    }
    return MIN(cap, limit);
}

static bool CicPayloadSampleEnsureCap(CicFlowState *state, uint32_t needed, uint32_t limit)
{
    if (needed == 0 || limit == 0)
        return false;
    const uint32_t target = CicPayloadSampleTargetCap(needed, limit);
    if (state->payload_sample == NULL) {
        state->payload_sample = CicPayloadSampleAlloc(target);
        if (state->payload_sample == NULL)
            return false;
        state->payload_sample_cap = target;
        return true;
    }
    if (state->payload_sample_cap >= target)
        return true;
    const uint32_t delta = target - state->payload_sample_cap;
    if (!CicTflabBudgetTake(delta))
        return false;
    uint8_t *grown = SCRealloc(state->payload_sample, target);
    if (grown == NULL) {
        CicTflabBudgetRelease(delta);
        return false;
    }
    state->payload_sample = grown;
    state->payload_sample_cap = target;
    return true;
}

static void CicPayloadSampleUpdate(CicFlowState *state, const Packet *p, bool is_fwd)
{
    if (!g_cic_payload_sample_enabled || !is_fwd || p->payload == NULL || p->payload_len == 0)
        return;

    state->payload_original_bytes += p->payload_len;
    const uint32_t limit = MIN(g_cic_payload_sample_max_bytes, (uint32_t)PAYLOAD_SAMPLE_MAX_BYTES);
    if (limit == 0 || state->payload_sample_len >= limit)
        return;

    const uint32_t needed = (uint32_t)MIN(
            (uint64_t)state->payload_sample_len + (uint64_t)p->payload_len, (uint64_t)limit);
    (void)CicPayloadSampleEnsureCap(state, needed, limit);
    if (state->payload_sample == NULL)
        return;

    const uint32_t effective_limit = MIN(limit, state->payload_sample_cap);
    if (state->payload_sample_len >= effective_limit)
        return;

    const uint32_t room = effective_limit - state->payload_sample_len;
    const uint32_t copy_len = MIN((uint32_t)p->payload_len, room);
    memcpy(state->payload_sample + state->payload_sample_len, p->payload, copy_len);
    state->payload_sample_len += copy_len;
}

static bool CicPayloadStartsWith(const uint8_t *payload, uint32_t payload_len,
        const char *prefix)
{
    const size_t prefix_len = strlen(prefix);
    return payload != NULL && payload_len >= prefix_len &&
           memcmp(payload, prefix, prefix_len) == 0;
}

/* ===== TFLab behavior / token-seq / ja3 accumulation (design §5) ===== */

static double CicTflabPktTs(const Packet *p)
{
    return (double)SCTIME_SECS(p->ts) + (double)SCTIME_USECS(p->ts) / 1000000.0;
}

static double CicTflabMedianGaps(const double *ts, uint32_t n)
{
    if (ts == NULL || n < 2)
        return 0.0;
    /* ts ring is append-ordered; collect gaps > 0.5s (TFLab parity), then
     * selection-median over a bounded copy to avoid qsort on shared state */
    double gaps[CIC_TFLAB_SMALL_RING];
    uint32_t count = 0;
    for (uint32_t i = 1; i < n && count < CIC_TFLAB_SMALL_RING; i++) {
        const double g = ts[i] - ts[i - 1];
        if (g > CIC_TFLAB_GAP_FILTER_SEC)
            gaps[count++] = g;
    }
    if (count == 0)
        return 0.0;
    /* insertion sort, count <= 128 */
    for (uint32_t i = 1; i < count; i++) {
        const double v = gaps[i];
        uint32_t j = i;
        while (j > 0 && gaps[j - 1] > v) {
            gaps[j] = gaps[j - 1];
            j--;
        }
        gaps[j] = v;
    }
    return gaps[count / 2];
}

static double CicTflabMedianValues(const double *vals, uint32_t n)
{
    if (vals == NULL || n == 0)
        return 0.0;
    double sorted[CIC_TFLAB_SMALL_RING];
    const uint32_t count = MIN(n, (uint32_t)CIC_TFLAB_SMALL_RING);
    memcpy(sorted, vals, count * sizeof(sorted[0]));
    /* insertion sort, count <= 128 */
    for (uint32_t i = 1; i < count; i++) {
        const double v = sorted[i];
        uint32_t j = i;
        while (j > 0 && sorted[j - 1] > v) {
            sorted[j] = sorted[j - 1];
            j--;
        }
        sorted[j] = v;
    }
    return sorted[count / 2];
}

static CicTflabRings *CicTflabEnsureRings(CicFlowState *state)
{
    if (state->rings == NULL)
        state->rings = CicTflabRingsAlloc();
    return state->rings;
}

static void CicTflabRingPush(double *ring, uint32_t *len, double v)
{
    if (*len < CIC_TFLAB_SMALL_RING) {
        ring[(*len)++] = v;
    } else {
        /* keep newest: drop oldest (shift by one is fine for 128 entries) */
        memmove(ring, ring + 1, (CIC_TFLAB_SMALL_RING - 1) * sizeof(ring[0]));
        ring[CIC_TFLAB_SMALL_RING - 1] = v;
    }
}

/* TLS record walker over raw per-direction payload stream.
 * Mirrors TFLab tracker parsers[dir]: 5-byte record headers
 * (type, ver_major=0x03, ver_minor<=0x04, be16 length), no reassembly
 * semantics beyond byte counting — parity with TFLab, not RFC strictness. */
static void CicTflabRecordComplete(CicFlowState *state, uint8_t dir, uint8_t type,
        uint32_t rlen, double ts, double flow_first_ts)
{
    if (type != CIC_TFLAB_TLS_REC_APPDATA)
        return;

    /* Run segmentation mirroring TFLab scoreFlow.
     *
     * TFLab first builds runs from timestamp-sorted appdata records: a run is a
     * consecutive same-direction sequence whose adjacent gap <= exchangeGap.
     * This online equivalent closes an open run when a new record arrives in
     * the other direction or after a gap, then latches it for C/S pairing.
     */
    if (state->tfl_run_end[dir] > 0.0 &&
            ts - state->tfl_run_end[dir] <= CIC_TFLAB_EXCHANGE_GAP_SEC) {
        /* Extend the current same-direction run. */
        state->tfl_run_end[dir] = ts;
        state->tfl_run_bytes[dir] += rlen;
        state->tfl_run_records[dir]++;
        if (dir == 0) {
            if (rlen >= CIC_TFLAB_BIG_RECORD_MIN) {
                state->tfl_run_big[dir]++;
                if (rlen <= CIC_TFLAB_BIG_RECORD_MAX)
                    state->tfl_run_chunks[dir]++;
            }
        }
    } else {
        /* New run in this direction: close the current one in this direction. */
        if (state->tfl_run_end[dir] > 0.0) {
            state->tfl_run_done_valid[dir] = true;
            state->tfl_run_done_bytes[dir] = state->tfl_run_bytes[dir];
            state->tfl_run_done_start[dir] = state->tfl_run_start[dir];
            state->tfl_run_done_big[dir] = state->tfl_run_big[dir];
            state->tfl_run_done_chunks[dir] = state->tfl_run_chunks[dir];
            state->tfl_run_bytes[dir] = 0;
            state->tfl_run_records[dir] = 0;
            state->tfl_run_big[dir] = 0;
            state->tfl_run_chunks[dir] = 0;
            state->tfl_run_start[dir] = 0.0;
            state->tfl_run_end[dir] = 0.0;
        }
        /* Also close the opposite direction's open run if any: a direction
         * switch means the previous C/S run is complete. */
        const uint8_t odir = 1 - dir;
        if (state->tfl_run_end[odir] > 0.0) {
            state->tfl_run_done_valid[odir] = true;
            state->tfl_run_done_bytes[odir] = state->tfl_run_bytes[odir];
            state->tfl_run_done_start[odir] = state->tfl_run_start[odir];
            state->tfl_run_done_big[odir] = state->tfl_run_big[odir];
            state->tfl_run_done_chunks[odir] = state->tfl_run_chunks[odir];
            state->tfl_run_bytes[odir] = 0;
            state->tfl_run_records[odir] = 0;
            state->tfl_run_big[odir] = 0;
            state->tfl_run_chunks[odir] = 0;
            state->tfl_run_start[odir] = 0.0;
            state->tfl_run_end[odir] = 0.0;
        }
        /* Start the new run. */
        state->tfl_run_start[dir] = ts;
        state->tfl_run_end[dir] = ts;
        state->tfl_run_bytes[dir] = rlen;
        state->tfl_run_records[dir] = 1;
        state->tfl_run_big[dir] = 0;
        state->tfl_run_chunks[dir] = 0;
        if (dir == 0) {
            if (rlen >= CIC_TFLAB_BIG_RECORD_MIN) {
                state->tfl_run_big[dir]++;
                if (rlen <= CIC_TFLAB_BIG_RECORD_MAX)
                    state->tfl_run_chunks[dir]++;
            }
        }
    }

    /* Pair latched runs when both directions have a completed run and they are
     * in TFLab's expected order: client run starts before server run. */
    if (state->tfl_run_done_valid[0] && state->tfl_run_done_valid[1] &&
            state->tfl_run_done_start[0] < state->tfl_run_done_start[1]) {
        const uint64_t cb = state->tfl_run_done_bytes[0];
        const uint64_t sb = state->tfl_run_done_bytes[1];
        /* TFLab scoreFlow skips only when BOTH sides are < 1000B. */
        if (cb >= CIC_TFLAB_EXCHANGE_MIN_BYTES || sb >= CIC_TFLAB_EXCHANGE_MIN_BYTES) {
            state->tfl_exchanges++;
            state->tfl_req_bytes += cb;
            state->tfl_resp_bytes += sb;
            state->tfl_big_req += state->tfl_run_done_big[0];
            state->tfl_chunks_8225 += state->tfl_run_done_chunks[0];
            /* exch_interval: gap between exchange starts (> 0.5s only) */
            if (state->tfl_exch_prev_start > 0.0) {
                const double g = state->tfl_run_done_start[0] - state->tfl_exch_prev_start;
                if (g > CIC_TFLAB_GAP_FILTER_SEC && CicTflabEnsureRings(state) != NULL)
                    CicTflabRingPush(state->rings->exch_gaps, &state->tfl_exch_gaps_len, g);
            }
            state->tfl_exch_prev_start = state->tfl_run_done_start[0];
        }
        state->tfl_run_done_valid[0] = false;
        state->tfl_run_done_valid[1] = false;
    }

    /* TFLab small-record heartbeat counters are independent of exchanges:
     * count every appdata record in the small-size window after 3.0s. */
    if (dir == 0) {
        if (rlen >= CIC_TFLAB_SMALL_REC_MIN && rlen <= CIC_TFLAB_SMALL_REC_MAX &&
                flow_first_ts > 0.0 && ts - flow_first_ts > CIC_TFLAB_SMALL_REC_SKIP_HEAD_SEC) {
            state->tfl_small_c++;
            if (CicTflabEnsureRings(state) != NULL)
                CicTflabRingPush(state->rings->small_ts_c, &state->tfl_small_ts_c_len, ts);
        }
    } else {
        if (rlen >= CIC_TFLAB_SMALL_REC_MIN && rlen <= CIC_TFLAB_SMALL_REC_MAX &&
                flow_first_ts > 0.0 && ts - flow_first_ts > CIC_TFLAB_SMALL_REC_SKIP_HEAD_SEC) {
            state->tfl_small_s++;
            if (CicTflabEnsureRings(state) != NULL)
                CicTflabRingPush(state->rings->small_ts_s, &state->tfl_small_ts_s_len, ts);
        }
    }
}

/* Close any open runs at flow-output time so the last exchange is counted.
 * NEVER allocates heap buffers (called on stack snapshot copies). When
 * state->rings == NULL, a single trailing exchange gap is returned via
 * *single_exch_gap so the caller can set d_exch_interval without allocation. */
static void CicTflabFinalizeRuns(CicFlowState *state, double *single_exch_gap)
{
    for (uint8_t dir = 0; dir < 2; dir++) {
        if (state->tfl_run_end[dir] > 0.0) {
            state->tfl_run_done_valid[dir] = true;
            state->tfl_run_done_bytes[dir] = state->tfl_run_bytes[dir];
            state->tfl_run_done_start[dir] = state->tfl_run_start[dir];
            state->tfl_run_done_big[dir] = state->tfl_run_big[dir];
            state->tfl_run_done_chunks[dir] = state->tfl_run_chunks[dir];
            state->tfl_run_bytes[dir] = 0;
            state->tfl_run_records[dir] = 0;
            state->tfl_run_big[dir] = 0;
            state->tfl_run_chunks[dir] = 0;
            state->tfl_run_start[dir] = 0.0;
            state->tfl_run_end[dir] = 0.0;
        }
    }
    if (state->tfl_run_done_valid[0] && state->tfl_run_done_valid[1] &&
            state->tfl_run_done_start[0] < state->tfl_run_done_start[1]) {
        const uint64_t cb = state->tfl_run_done_bytes[0];
        const uint64_t sb = state->tfl_run_done_bytes[1];
        /* TFLab scoreFlow skips only when BOTH sides are < 1000B. */
        if (cb >= CIC_TFLAB_EXCHANGE_MIN_BYTES || sb >= CIC_TFLAB_EXCHANGE_MIN_BYTES) {
            state->tfl_exchanges++;
            state->tfl_req_bytes += cb;
            state->tfl_resp_bytes += sb;
            state->tfl_big_req += state->tfl_run_done_big[0];
            state->tfl_chunks_8225 += state->tfl_run_done_chunks[0];
            if (state->tfl_exch_prev_start > 0.0) {
                const double g = state->tfl_run_done_start[0] - state->tfl_exch_prev_start;
                if (g > CIC_TFLAB_GAP_FILTER_SEC) {
                    if (state->rings != NULL) {
                        CicTflabRingPush(state->rings->exch_gaps, &state->tfl_exch_gaps_len, g);
                    } else if (single_exch_gap != NULL) {
                        *single_exch_gap = g;
                    }
                }
            }
            state->tfl_exch_prev_start = state->tfl_run_done_start[0];
        }
        state->tfl_run_done_valid[0] = false;
        state->tfl_run_done_valid[1] = false;
    }
}


static void CicTflabRecordWalk(CicFlowState *state, const Packet *p, bool is_fwd,
        uint32_t payload_len)
{
    const uint8_t *data = p->payload;
    uint32_t off = 0;
    const double ts = CicTflabPktTs(p);
    const uint8_t dir = is_fwd ? 0 : 1;
    const double flow_first_ts = state->first_ts_secs > 0.0 ? state->first_ts_secs : 0.0;

    while (off < payload_len) {
        if (state->tfl_rec_state[dir] == 0) {
            /* Assemble the 5-byte TLS record header, tolerating header splits. */
            while (state->tfl_hdr_len[dir] < 5 && off < payload_len) {
                state->tfl_hdr_buf[dir][state->tfl_hdr_len[dir]++] = data[off++];
            }
            if (state->tfl_hdr_len[dir] < 5)
                break;
            const uint8_t *hdr = state->tfl_hdr_buf[dir];
            const uint8_t type = hdr[0];
            const uint8_t vmaj = hdr[1];
            const uint8_t vmin = hdr[2];
            const uint16_t rlen = (uint16_t)((hdr[3] << 8) | hdr[4]);
            state->tfl_hdr_len[dir] = 0;
            if (type < 0x14 || type > 0x18 || vmaj != 0x03 || vmin > 0x04 || rlen == 0)
                return; /* not TLS-aligned: stop (TFLab parser resyncs later) */
            state->tfl_rec_type[dir] = type;
            state->tfl_rec_len[dir] = rlen;
            state->tfl_rec_left[dir] = rlen;
            state->tfl_rec_state[dir] = 1;
            if (type == 22) /* TLS handshake record: ClientHello/ServerHello */
                state->tfl_tls_detected = true;
            continue;
        } else {
            const uint32_t take = MIN(payload_len - off, state->tfl_rec_left[dir]);
            state->tfl_rec_left[dir] -= take;
            off += take;
            if (state->tfl_rec_left[dir] == 0) {
                state->tfl_rec_state[dir] = 0;
                state->tfl_records++;
                if (state->tfl_rec_type[dir] == CIC_TFLAB_TLS_REC_APPDATA) {
                    CicTflabRecordComplete(state, dir, CIC_TFLAB_TLS_REC_APPDATA,
                            state->tfl_rec_len[dir], ts, flow_first_ts);
                }
            }
            continue;
        }
    }
}

static void CicTflabTokenPush(CicFlowState *state, bool is_fwd, uint32_t payload_len, double ts)
{
    const uint32_t max_events = g_cic_token_seq_max_events;
    if (state->tfl_token_len >= max_events) {
        state->tfl_token_dropped++;
        return;
    }
    double dt = 0.0;
    if (state->tfl_token_seen_any && state->tfl_token_last_ts > 0.0)
        dt = ts - state->tfl_token_last_ts;
    if (dt < 0.0)
        dt = 0.0;
    const int size_b = cic_tflab_size_bucket((long)payload_len);
    const int dt_b = cic_tflab_dt_bucket(dt);
    /* TFLab events_of(): dir 0 = client->server, dir 1 = server->client.
     * is_fwd here means client->server, so it maps to bit 0. */
    const uint8_t token_hi =
            (uint8_t)(((is_fwd ? 0 : 1) << 7) | ((size_b & 0x1F) << 2) | ((dt_b >> 2) & 0x03));
    const uint8_t token_lo = (uint8_t)(((dt_b & 0x03) << 6) & 0xC0); /* low 6 bits reserved 0 */
    state->tfl_token_ring[state->tfl_token_len * 2] = token_hi;
    state->tfl_token_ring[state->tfl_token_len * 2 + 1] = token_lo;
    state->tfl_token_len++;
    state->tfl_token_seen_any = true;
    state->tfl_token_last_ts = ts;
}

static void CicTflabMaybeReleaseTls(CicFlowState *state)
{
    if (state->tls == NULL)
        return;
    if (state->tfl_ch_done && state->tfl_ch_len > 0) {
        if (g_cic_ja3_enabled && state->d_ja3[0] == '\0')
            CicTflabComputeJa3(state, state->d_ja3, sizeof(state->d_ja3));
        if (state->d_sni[0] == '\0')
            (void)CicTflabExtractSni(
                    state->tls->ch_buf, state->tfl_ch_len, state->d_sni, sizeof(state->d_sni));
    }
    if (state->tfl_ch_done && (!g_cic_behavior_enabled || state->tfl_sh_done)) {
        CicTlsBufsFree(state->tls);
        state->tls = NULL;
        state->tfl_ch_len = 0;
        state->tfl_sh_len = 0;
    }
}

static void CicTflabClientHelloFeed(CicFlowState *state, bool is_fwd,
        const uint8_t *payload, uint32_t payload_len)
{
    if ((!g_cic_ja3_enabled && !g_cic_behavior_enabled) || state->tfl_ch_done || !is_fwd ||
            state->tfl_ch_len >= CIC_TFLAB_CLIENT_HELLO_MAX || payload_len == 0)
        return;
    /* only feed leading toserver payloads (handshake window) */
    if (state->tfl_ch_len == 0 && (payload[0] != 0x16 || payload_len < 6))
        return;
    if (state->tls == NULL) {
        state->tls = CicTlsBufsAlloc();
        if (state->tls == NULL)
            return;
    }
    const uint32_t room = CIC_TFLAB_CLIENT_HELLO_MAX - state->tfl_ch_len;
    const uint32_t take = MIN(payload_len, room);
    memcpy(state->tls->ch_buf + state->tfl_ch_len, payload, take);
    state->tfl_ch_len += take;
    if (state->tfl_ch_len >= CIC_TFLAB_CLIENT_HELLO_MAX) {
        /* ClientHello buffer full (e.g., >4KB PQ-TLS CH): finalize now so tls
         * buffer is not pinned for the entire flow lifetime. */
        state->tfl_ch_done = true;
    } else if (take >= payload_len && state->tfl_ch_len >= 6) {
        /* enough once total ClientHello record payload captured:
         * record header(5) + CH; mark done when record length satisfied */
        const uint16_t rlen = (uint16_t)((state->tls->ch_buf[3] << 8) | state->tls->ch_buf[4]);
        if (state->tfl_ch_len >= (uint32_t)5 + rlen)
            state->tfl_ch_done = true;
    }
    if (state->tfl_ch_done)
        CicTflabMaybeReleaseTls(state);
}

static void CicTflabServerHelloFeed(CicFlowState *state, bool is_fwd,
        const uint8_t *payload, uint32_t payload_len)
{
    if (is_fwd || state->tfl_sh_done || state->tfl_sh_len >= sizeof(state->tls->sh_buf) ||
            payload_len == 0)
        return;
    /* ServerHello: handshake record (0x16) starting with 0x02.
     * If ClientHello is already complete and the server replies with a non-0x16
     * record (e.g., Alert 0x15 or asymmetric AppData 0x17), mark sh_done so
     * state->tls can be released immediately. */
    if (state->tfl_sh_len == 0 && payload[0] != 0x16) {
        if (state->tfl_ch_done) {
            state->tfl_sh_done = true;
            CicTflabMaybeReleaseTls(state);
        }
        return;
    }
    if (state->tfl_sh_len == 0 && payload_len < 6)
        return;
    if (state->tls == NULL) {
        state->tls = CicTlsBufsAlloc();
        if (state->tls == NULL)
            return;
    }
    const uint32_t room = (uint32_t)sizeof(state->tls->sh_buf) - state->tfl_sh_len;
    const uint32_t take = MIN(payload_len, room);
    memcpy(state->tls->sh_buf + state->tfl_sh_len, payload, take);
    state->tfl_sh_len += take;
    if (state->tfl_sh_len >= 44) {
        if (state->tls->sh_buf[5] == 0x02) {
            /* ServerHello layout:
             * record hdr(5) + handshake hdr(4) + version(2) + random(32) +
             * session_id_len(1) + session_id(sid_len) + cipher_suite(2)
             * The cipher offset is therefore 44 + sid_len, not fixed 44. */
            const uint32_t sid_len = state->tls->sh_buf[43];
            const uint32_t need = 44 + sid_len + 2;
            if (state->tfl_sh_len >= need) {
                const uint16_t cipher =
                        (uint16_t)((state->tls->sh_buf[44 + sid_len] << 8) |
                                   state->tls->sh_buf[45 + sid_len]);
                if (cipher == CIC_TFLAB_TLS13_CIPHER)
                    state->tfl_tls13 = true;
                state->tfl_sh_done = true;
            } else if (state->tfl_sh_len >= sizeof(state->tls->sh_buf)) {
                state->tfl_sh_done = true;
            }
        } else {
            state->tfl_sh_done = true;
        }
    }
    if (state->tfl_sh_done)
        CicTflabMaybeReleaseTls(state);
}

static void CicTflabUpdate(CicFlowState *state, const Packet *p, bool is_fwd, uint32_t payload_len)
{
    if (!g_cic_behavior_enabled && !g_cic_token_seq_enabled && !g_cic_ja3_enabled)
        return;
    if (payload_len == 0 || p->payload == NULL)
        return;

    const double ts = CicTflabPktTs(p);
    const uint8_t dir = is_fwd ? 0 : 1;

    if (g_cic_token_seq_enabled)
        CicTflabTokenPush(state, is_fwd, payload_len, ts);

    if (g_cic_ja3_enabled || g_cic_behavior_enabled)
        CicTflabClientHelloFeed(state, is_fwd, p->payload, payload_len);

    if (g_cic_behavior_enabled)
        CicTflabServerHelloFeed(state, is_fwd, p->payload, payload_len);

    if (!g_cic_behavior_enabled)
        return;

    /* rings 改为真按需惰性分配：仅在实际写入时间戳时才分配 5.1KB 缓冲，
     * 即使触发 tflab-memcap 也 100% 保留下方全部标量 behavior 特征。 */
    state->tfl_is_udp = (p->proto == IPPROTO_UDP);

    /* raw payload features: first payload size per direction; the first
     * payload per direction is excluded from raw-small counting (TFLab
     * skips handshake/upgrade payload, tracker.go:421 "i > 0"). */
    bool is_first_dir_payload;
    if (dir == 0) {
        is_first_dir_payload = (state->tfl_first_c < 0);
        if (is_first_dir_payload)
            state->tfl_first_c = (int32_t)payload_len;
    } else {
        is_first_dir_payload = (state->tfl_first_s < 0);
        if (is_first_dir_payload)
            state->tfl_first_s = (int32_t)payload_len;
    }

    /* raw byte totals */
    if (dir == 0)
        state->tfl_raw_c_bytes += payload_len;
    else
        state->tfl_raw_s_bytes += payload_len;

    /* raw small payload: skip first per direction, size in [1,400] */
    if (!is_first_dir_payload && payload_len >= CIC_TFLAB_RAW_SMALL_MIN &&
            payload_len <= CIC_TFLAB_RAW_SMALL_MAX) {
        if (dir == 0) {
            state->tfl_raw_small_c++;
            if (CicTflabEnsureRings(state) != NULL)
                CicTflabRingPush(state->rings->raw_ts_c, &state->tfl_raw_ts_c_len, ts);
        } else {
            state->tfl_raw_small_s++;
            if (CicTflabEnsureRings(state) != NULL)
                CicTflabRingPush(state->rings->raw_ts_s, &state->tfl_raw_ts_s_len, ts);
        }
    }

    /* TLS record walker (TCP only) */
    if (p->proto == IPPROTO_TCP)
        CicTflabRecordWalk(state, p, is_fwd, payload_len);
}


static bool CicPayloadContains(const uint8_t *payload, uint32_t payload_len,
        const char *token)
{
    const size_t token_len = strlen(token);
    if (payload == NULL || token_len == 0 || payload_len < token_len)
        return false;
    for (uint32_t i = 0; i <= payload_len - token_len; i++) {
        if (memcmp(payload + i, token, token_len) == 0)
            return true;
    }
    return false;
}

static bool CicPayloadLooksLikeTls(uint8_t proto, const uint8_t *payload, uint32_t payload_len)
{
    if (proto != IPPROTO_TCP || payload == NULL || payload_len < 5)
        return false;

    const uint16_t record_len = ((uint16_t)payload[3] << 8) | payload[4];
    return payload[0] >= 0x14 && payload[0] <= 0x18 && payload[1] == 0x03 &&
           payload[2] <= 0x04 &&
           record_len > 0 && record_len <= 18432;
}

static bool CicPayloadLooksLikeHttp(uint8_t proto, const uint8_t *payload, uint32_t payload_len)
{
    if (proto != IPPROTO_TCP || payload == NULL || payload_len < 8)
        return false;

    if (CicPayloadStartsWith(payload, payload_len, "HTTP/1.0 ") ||
            CicPayloadStartsWith(payload, payload_len, "HTTP/1.1 ") ||
            CicPayloadStartsWith(payload, payload_len, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
        return true;

    static const char *methods[] = {
        "GET ", "HEAD ", "POST ", "PUT ", "DELETE ", "CONNECT ",
        "OPTIONS ", "TRACE ", "PATCH ",
    };
    for (size_t i = 0; i < sizeof(methods) / sizeof(methods[0]); i++) {
        if (CicPayloadStartsWith(payload, payload_len, methods[i]) &&
                CicPayloadContains(payload, payload_len, " HTTP/1."))
            return true;
    }
    return false;
}

static uint16_t CicReadBe16(const uint8_t *data)
{
    return ((uint16_t)data[0] << 8) | data[1];
}

static bool CicDnsNameIsComplete(const uint8_t *payload, uint32_t payload_len, uint32_t *offset)
{
    uint32_t pos = *offset;
    uint32_t labels = 0;
    while (pos < payload_len) {
        const uint8_t label_len = payload[pos++];
        if (label_len == 0) {
            *offset = pos;
            return true;
        }
        if ((label_len & 0xc0) == 0xc0) {
            if (pos >= payload_len)
                return false;
            *offset = pos + 1;
            return true;
        }
        if ((label_len & 0xc0) != 0 || label_len > 63 || pos + label_len > payload_len ||
                ++labels > 127)
            return false;
        pos += label_len;
    }
    return false;
}

static bool CicPayloadLooksLikeDns(uint8_t proto, const uint8_t *payload, uint32_t payload_len)
{
    if ((proto != IPPROTO_TCP && proto != IPPROTO_UDP) || payload == NULL)
        return false;

    uint32_t offset = 0;
    if (proto == IPPROTO_TCP) {
        if (payload_len < 14 || CicReadBe16(payload) < 12)
            return false;
        offset = 2;
    } else if (payload_len < 12) {
        return false;
    }

    const uint16_t flags = CicReadBe16(payload + offset + 2);
    const uint16_t questions = CicReadBe16(payload + offset + 4);
    const uint16_t answers = CicReadBe16(payload + offset + 6);
    const uint16_t authority = CicReadBe16(payload + offset + 8);
    const uint16_t additional = CicReadBe16(payload + offset + 10);
    if ((flags & 0x0040) != 0 || (flags & 0x7800) > 0x2800 || questions == 0 || questions > 10 ||
            answers > 4096 || authority > 4096 || additional > 4096)
        return false;

    offset += 12;
    if (!CicDnsNameIsComplete(payload, payload_len, &offset) || offset + 4 > payload_len)
        return false;
    return CicReadBe16(payload + offset + 2) != 0;
}

static void CicAppProtoHintUpdate(CicFlowState *state, const Packet *p)
{
    if (!g_cic_app_proto_hints_enabled || state->app_proto_hint != CIC_APP_PROTO_HINT_NONE ||
            p == NULL || p->payload == NULL || p->payload_len == 0)
        return;

    if (CicPayloadLooksLikeTls(p->proto, p->payload, p->payload_len))
        state->app_proto_hint = CIC_APP_PROTO_HINT_TLS;
    else if (CicPayloadLooksLikeHttp(p->proto, p->payload, p->payload_len))
        state->app_proto_hint = CIC_APP_PROTO_HINT_HTTP;
    else if (p->proto == IPPROTO_TCP &&
             CicPayloadStartsWith(p->payload, p->payload_len, "SSH-"))
        state->app_proto_hint = CIC_APP_PROTO_HINT_SSH;
    else if (CicPayloadLooksLikeDns(p->proto, p->payload, p->payload_len))
        state->app_proto_hint = CIC_APP_PROTO_HINT_DNS;

    if (state->app_proto_hint != CIC_APP_PROTO_HINT_NONE) {
        CicCompletedFlow *node = state->completed_head;
        while (node != NULL) {
            if (node->snapshot.app_proto_hint == CIC_APP_PROTO_HINT_NONE)
                node->snapshot.app_proto_hint = state->app_proto_hint;
            node = node->next;
        }
    }
}

static const char *CicAppProtoHintToString(CicAppProtoHint hint)
{
    switch (hint) {
        case CIC_APP_PROTO_HINT_TLS:
            return "like-tls";
        case CIC_APP_PROTO_HINT_HTTP:
            return "like-http";
        case CIC_APP_PROTO_HINT_SSH:
            return "like-ssh";
        case CIC_APP_PROTO_HINT_DNS:
            return "like-dns";
        case CIC_APP_PROTO_HINT_NONE:
        default:
            return NULL;
    }
}

static const char *CicOutputAppProto(const CicFlowState *snapshot, const Flow *f){
    if (snapshot->app_proto > ALPROTO_FAILED)
        return AppProtoToString(snapshot->app_proto);
    if (f != NULL && f->alproto > ALPROTO_FAILED)
        return AppProtoToString(f->alproto);

    const char *hint = g_cic_app_proto_hints_enabled ?
                               CicAppProtoHintToString(snapshot->app_proto_hint) :
                               NULL;
    if (hint != NULL)
        return hint;
    if (snapshot->app_proto == ALPROTO_FAILED ||
            (f != NULL && f->alproto == ALPROTO_FAILED))
        return "failed";
    return "unknown";
}

 static uint16_t CicHeaderLen(const Packet *p)
 {
     if (PacketIsTCP(p))
         return TCP_GET_HLEN(p);
     if (p->proto == IPPROTO_UDP)
         return UDP_HEADER_LEN;
     return 0;
 }

 static uint8_t CicTcpFlags(const Packet *p)
 {
     return PacketIsTCP(p) ? TCP_GET_FLAGS(p) : 0;
 }

static int CicTcpWindow(const Packet *p)
{
    return PacketIsTCP(p) ? (int)TCP_GET_WINDOW(p) : 0;
}

static void CicFlowPrintAddr(const Flow *f, bool src, char *buf, size_t buflen);
static Port CicFlowPort(const Flow *f, bool src);

 static void CicPacketPrintAddr(const Packet *p, bool src, char *buf, size_t buflen)
 {
     const Address *addr = src ? &p->src : &p->dst;
     if (PacketIsIPv4(p))
         PrintInet(AF_INET, (const void *)&addr->addr_data32[0], buf, buflen);
     else if (PacketIsIPv6(p))
         PrintInet(AF_INET6, (const void *)&addr->address, buf, buflen);
     else
         buf[0] = '\0';
 }

static void CicFlowResetCurrent(CicFlowState *state)
{
    CicCompletedFlow *head = state->completed_head;
    CicCompletedFlow *tail = state->completed_tail;
    uint32_t completed_count = state->completed_count;
    uint64_t json_output_seq = state->json_output_seq;
    AppProto app_proto = state->app_proto;
    CicAppProtoHint app_proto_hint = state->app_proto_hint;
    bool tls_detected_keep = state->tfl_tls_detected;
    bool tls13_keep = state->tfl_tls13;
    bool ch_done_keep = state->tfl_ch_done;
    bool sh_done_keep = state->tfl_sh_done;
    char ja3_keep[CIC_JA4_BUFSIZE] = { 0 };
    char sni_keep[CIC_TFLAB_SNI_MAX_BYTES] = { 0 };

    /* Materialize TLS identity from raw handshake buffers before clearing the
     * segment so Segment 2+ preserves ja3/sni/tls_detected/tls13 cleanly. */
    if (state->d_ja3[0] != '\0') {
        strlcpy(ja3_keep, state->d_ja3, sizeof(ja3_keep));
    } else if (g_cic_ja3_enabled && state->tls != NULL && state->tfl_ch_len > 0) {
        CicTflabComputeJa3(state, ja3_keep, sizeof(ja3_keep));
    }
    if (state->d_sni[0] != '\0') {
        strlcpy(sni_keep, state->d_sni, sizeof(sni_keep));
    } else if (state->tls != NULL && state->tfl_ch_len > 0) {
        (void)CicTflabExtractSni(
                state->tls->ch_buf, state->tfl_ch_len, sni_keep, sizeof(sni_keep));
    }

    CicPayloadSampleFree(&state->payload_sample, &state->payload_sample_cap);
    CicTflabRings *rings_keep = state->rings;
    if (rings_keep != NULL)
        memset(rings_keep, 0, sizeof(*rings_keep));
    /* Free raw TLS handshake buffer now that derived identity is saved (or
     * if handshake never completed, Segment 2 can re-allocate on demand). */
    CicTlsBufsFree(state->tls);
    state->tls = NULL;

    memset(state, 0, sizeof(*state));
    state->completed_head = head;
    state->completed_tail = tail;
    state->completed_count = completed_count;
    state->json_output_seq = json_output_seq;
    state->app_proto = app_proto;
    state->app_proto_hint = app_proto_hint;
    state->rings = rings_keep;
    state->tls = NULL;
    state->tfl_first_c = -1;
    state->tfl_first_s = -1;
    state->tfl_tls_detected = tls_detected_keep;
    state->tfl_tls13 = tls13_keep;
    strlcpy(state->d_ja3, ja3_keep, sizeof(state->d_ja3));
    strlcpy(state->d_sni, sni_keep, sizeof(state->d_sni));
    state->tfl_ch_done = (ja3_keep[0] != '\0' || sni_keep[0] != '\0' || ch_done_keep);
    state->tfl_sh_done = (tls13_keep || sh_done_keep);
}

 static void CicFlowRefreshAppProto(CicFlowState *state, const Flow *f)
 {
     if (state == NULL || f == NULL)
         return;
     if (state->app_proto == ALPROTO_UNKNOWN && f->alproto != ALPROTO_UNKNOWN)
         state->app_proto = f->alproto;
 }

 static const char *CicProtocolCodeFromProto(uint8_t proto)
 {
     switch (proto) {
         case IPPROTO_TCP:
             return "6";
         case IPPROTO_UDP:
             return "17";
         case IPPROTO_ICMP:
             return "1";
         case IPPROTO_ICMPV6:
             return "58";
         default:
             return "0";
     }
 }

static bool CicFlowBuildSnapshot(const CicFlowState *state, CicFlowState *snapshot)
{
     const uint64_t total_pkts = state->fwd_pkts + state->bwd_pkts;
     if (!state->initialized || total_pkts <= 1)
         return false;

     *snapshot = *state;
     snapshot->completed_head = NULL;
     snapshot->completed_tail = NULL;

     const double active_value =
             CicTimeDeltaUsec(snapshot->last_activity_ts, snapshot->active_start_ts);
     if (active_value > 0.0)
         CicStatsUpdate(&snapshot->active, active_value);

     return true;
 }

static void CicTflabFinalizeAndDerive(
        CicFlowState *dst, const CicTflabRings *src_rings, CicTlsBufs *src_tls)
{
    dst->tls = src_tls; /* read-only during derive; never stack-copied */
    dst->tfl_derived = false;
    if (src_rings != NULL) {
        CicTflabRings rings_tmp;
        memcpy(&rings_tmp, src_rings, sizeof(rings_tmp));
        dst->rings = &rings_tmp;
        CicTflabFinalizeRuns(dst, NULL);
        CicTflabFillDerived(dst);
        dst->rings = NULL;
    } else {
        double single_exch_gap = 0.0;
        dst->rings = NULL;
        CicTflabFinalizeRuns(dst, &single_exch_gap);
        CicTflabFillDerived(dst);
        if (single_exch_gap > 0.0)
            dst->d_exch_interval = single_exch_gap;
    }
    dst->tls = NULL;
}

static void CicFlowAppendCompletedSnapshot(CicFlowState *state, const CicFlowState *snapshot)
{
    CicCompletedFlow *node = SCCalloc(1, sizeof(*node));
    if (node == NULL)
        return;

    /* Enforce per-flow completed segment cap so long-lived flows cannot OOM
     * if segments are not drained immediately. */
    while (state->completed_count >= CIC_MAX_COMPLETED_PER_FLOW && state->completed_head != NULL) {
        CicCompletedFlow *old = state->completed_head;
        state->completed_head = old->next;
        if (state->completed_head == NULL)
            state->completed_tail = NULL;
        state->completed_count--;
        CicCompletedFlowFree(old);
        if (SC_ATOMIC_OR(g_cic_completed_cap_logged, 1) == 0) {
            SCLogWarning("cic-flow: per-flow completed segment queue reached cap %u; "
                         "dropping oldest unlogged segment(s)",
                    (unsigned int)CIC_MAX_COMPLETED_PER_FLOW);
        }
    }

    node->snapshot = *snapshot;
    node->snapshot.completed_head = NULL;
    node->snapshot.completed_tail = NULL;
    node->snapshot.completed_count = 0;
    node->snapshot.payload_sample = NULL;
    node->snapshot.payload_sample_cap = 0;

    if (snapshot->payload_sample != NULL && snapshot->payload_sample_len > 0) {
        const uint32_t copy_len = snapshot->payload_sample_len;
        uint8_t *copy_buf = CicPayloadSampleAlloc(copy_len);
        if (copy_buf != NULL) {
            memcpy(copy_buf, snapshot->payload_sample, copy_len);
            node->snapshot.payload_sample = copy_buf;
            node->snapshot.payload_sample_cap = copy_len;
        } else {
            node->snapshot.payload_sample_len = 0;
        }
    } else {
        node->snapshot.payload_sample_len = 0;
    }

    /* 节点只保留预计算派生值：不再深拷贝 5 个 ring，也不拷贝 4.6KB TLS 缓冲 */
    CicTflabFinalizeAndDerive(&node->snapshot, snapshot->rings, snapshot->tls);

    if (state->completed_tail != NULL)
        state->completed_tail->next = node;
    else
        state->completed_head = node;
    state->completed_tail = node;
    state->completed_count++;
}

 static void CicFlowRefreshCompletedAppProto(CicFlowState *state, const Flow *f)
 {
     if (state == NULL || f == NULL || f->alproto == ALPROTO_UNKNOWN)
         return;
     CicCompletedFlow *node = state->completed_head;
     while (node != NULL) {
         if (node->snapshot.app_proto == ALPROTO_UNKNOWN)
             node->snapshot.app_proto = f->alproto;
         node = node->next;
     }
 }

 static bool CicCompletedFlowCanFree(const CicCompletedFlow *node)
 {
     return (!g_cic_csv_enabled || node->csv_logged) && (!g_cic_eve_enabled || node->json_logged);
 }

#ifdef HAVE_JA4
static bool CicFlowQuicJa4Visitor(void *tx_ptr, void *user_data)
{
    char *ja4 = (char *)user_data;
    const uint8_t *buffer = NULL;
    uint32_t buffer_len = 0;
    if (SCQuicTxGetJa4(tx_ptr, &buffer, &buffer_len) == 1 && buffer != NULL && buffer_len > 0) {
        const size_t copy_len = MIN((size_t)buffer_len, (size_t)CIC_JA4_BUFSIZE - 1);
        memcpy(ja4, buffer, copy_len);
        ja4[copy_len] = '\0';
        return true;
    }
    return false;
}
#endif

 static bool CicFlowGetJa4(const Flow *f, char ja4[CIC_JA4_BUFSIZE])
 {
     ja4[0] = '\0';
 #ifdef HAVE_JA4
     if (f == NULL || f->alstate == NULL)
         return false;

     if (f->alproto == ALPROTO_TLS) {
         const SSLState *ssl_state = (const SSLState *)f->alstate;
         if (ssl_state->client_connp.hs == NULL)
             return false;

         uint8_t buffer[JA4_HEX_LEN];
         SCJA4GetHash(ssl_state->client_connp.hs, (uint8_t(*)[JA4_HEX_LEN])buffer);
         memcpy(ja4, buffer, JA4_HEX_LEN);
         ja4[JA4_HEX_LEN] = '\0';
         return true;
     }

     if (f->alproto == ALPROTO_QUIC) {
         return Ja4RawOutputVisitQuicTxs(f, CicFlowQuicJa4Visitor, ja4);
     }
 #else
     (void)f;
 #endif
     return false;
 }

static char *CicFlowBuildCsvLine(const CicFlowState *snapshot, const char *srcip, const char *dstip,
        uint16_t src_port, uint16_t dst_port, const char *proto, const char *ja4,
        const char *ja4_b_raw, const char *ja4_c_raw)
 {
     char timebuf[64] = { 0 };
     CreateIsoTimeString(snapshot->first_ts, timebuf, sizeof(timebuf));

     const uint64_t total_pkts = snapshot->fwd_pkts + snapshot->bwd_pkts;
     const double duration_us = CicTimeDeltaUsec(snapshot->last_ts, snapshot->first_ts);
     const double duration_s = duration_us / 1000000.0;
     const uint64_t total_bytes = snapshot->fwd_bytes + snapshot->bwd_bytes;

     char fixed[4096];
     const int len = snprintf(fixed, sizeof(fixed),
             "%s,%s,%" PRIu16 ",%" PRIu16 ",%s,%s,%s,%.0f,"
             "%.9f,%.9f,%.9f,%.9f,"
             "%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ","
             "%.0f,%.0f,%.9f,%.9f,%.0f,%.0f,%.9f,%.9f,%.0f,%.0f,%.9f,%.9f,%.9f,"
             "%" PRIu64 ",%" PRIu64 ",%" PRIu16 ",%" PRIu64 ","
             "%.9f,%.0f,%.0f,%.9f,%.0f,%.0f,%.0f,%.9f,%.9f,%.0f,%.0f,%.0f,%.9f,%.9f,"
             "%" PRIu32 ",%" PRIu32 ",%" PRIu32 ",%" PRIu32 ",%" PRIu32 ",%" PRIu32 ",%" PRIu32 ",%" PRIu32 ",%" PRIu32 ",%" PRIu32 ",%" PRIu32 ","
             "%.9f,%.9f,%d,%d,%.0f,%.0f,%.9f,%.9f,%.0f,%.0f,%.9f,%.9f,%.9f,%.9f,%" PRIu32 ",%" PRIu64,
             srcip, dstip, src_port, dst_port, proto, ja4 != NULL ? ja4 : "", timebuf, duration_us,
             duration_s > 0.0 ? (double)total_bytes / duration_s : 0.0,
             duration_s > 0.0 ? (double)total_pkts / duration_s : 0.0,
             duration_s > 0.0 ? (double)snapshot->fwd_pkts / duration_s : 0.0,
             duration_s > 0.0 ? (double)snapshot->bwd_pkts / duration_s : 0.0,
             snapshot->fwd_pkts, snapshot->bwd_pkts, snapshot->fwd_bytes, snapshot->bwd_bytes,
             CicStatsMax(&snapshot->fwd_len), CicStatsMin(&snapshot->fwd_len),
             CicStatsMean(&snapshot->fwd_len), CicStatsStd(&snapshot->fwd_len),
             CicStatsMax(&snapshot->bwd_len), CicStatsMin(&snapshot->bwd_len),
             CicStatsMean(&snapshot->bwd_len), CicStatsStd(&snapshot->bwd_len),
             CicStatsMax(&snapshot->all_len), CicStatsMin(&snapshot->all_len),
             CicStatsMean(&snapshot->all_len), CicStatsStd(&snapshot->all_len),
             CicStatsVar(&snapshot->all_len), snapshot->fwd_header_len, snapshot->bwd_header_len,
             snapshot->fwd_seg_size_min_seen ? snapshot->fwd_seg_size_min : 0,
             snapshot->fwd_act_data_pkts, CicStatsMean(&snapshot->flow_iat),
             CicStatsMax(&snapshot->flow_iat), CicStatsMin(&snapshot->flow_iat),
             CicStatsStd(&snapshot->flow_iat), snapshot->fwd_iat.sum, CicStatsMax(&snapshot->fwd_iat),
             CicStatsMin(&snapshot->fwd_iat), CicStatsMean(&snapshot->fwd_iat),
             CicStatsStd(&snapshot->fwd_iat), snapshot->bwd_iat.sum,
             CicStatsMax(&snapshot->bwd_iat), CicStatsMin(&snapshot->bwd_iat),
             CicStatsMean(&snapshot->bwd_iat), CicStatsStd(&snapshot->bwd_iat),
             snapshot->fwd_psh_flags, snapshot->bwd_psh_flags, snapshot->fwd_urg_flags,
             snapshot->bwd_urg_flags, snapshot->fin_flag_cnt, snapshot->syn_flag_cnt,
             snapshot->rst_flag_cnt, snapshot->psh_flag_cnt, snapshot->ack_flag_cnt,
             snapshot->urg_flag_cnt, snapshot->ece_flag_cnt,
             snapshot->fwd_pkts > 0 ? (double)snapshot->bwd_pkts / (double)snapshot->fwd_pkts : 0.0,
             total_pkts > 0 ? (double)total_bytes / (double)total_pkts : 0.0,
             snapshot->init_fwd_win_seen ? snapshot->init_fwd_win_byts : 0,
             snapshot->init_bwd_win_seen ? snapshot->init_bwd_win_byts : 0,
             CicStatsMax(&snapshot->active), CicStatsMin(&snapshot->active),
             CicStatsMean(&snapshot->active), CicStatsStd(&snapshot->active),
             CicStatsMax(&snapshot->idle), CicStatsMin(&snapshot->idle), CicStatsMean(&snapshot->idle),
             CicStatsStd(&snapshot->idle),
             snapshot->fwd_pkts > 0 ? (double)snapshot->fwd_bytes / (double)snapshot->fwd_pkts : 0.0,
             snapshot->bwd_pkts > 0 ? (double)snapshot->bwd_bytes / (double)snapshot->bwd_pkts : 0.0,
             snapshot->cwe_flag_count, snapshot->out_of_order_pkts);

     if (len <= 0 || (size_t)len >= sizeof(fixed))
         return NULL;
     const char *b = ja4_b_raw != NULL ? ja4_b_raw : "";
     const char *c = ja4_c_raw != NULL ? ja4_c_raw : "";
     const size_t raw_len = g_cic_ja4_raw_enabled ? strlen(b) + strlen(c) + 7 : 0;
     char *line = SCMalloc((size_t)len + raw_len + 2);
     if (line == NULL)
         return NULL;
     memcpy(line, fixed, (size_t)len);
     if (g_cic_ja4_raw_enabled)
         snprintf(line + len, raw_len + 1, ",\"%s\",\"%s\"", b, c);
     line[len + raw_len] = '\n';
     line[len + raw_len + 1] = '\0';
     return line;
 }

static void CicFlowCompleteCurrent(CicFlowState *state)
{
     CicFlowState snapshot;
     if (CicFlowBuildSnapshot(state, &snapshot))
         CicFlowAppendCompletedSnapshot(state, &snapshot);
     CicFlowResetCurrent(state);
}

static void CicFlowCloseCurrent(CicFlowState *state)
{
     CicFlowCompleteCurrent(state);
     CicTflabRingsFree(state->rings);
     state->rings = NULL;
     state->closed = true;
}

 static bool CicFlowBidirectionalFinClosed(const CicFlowState *state)
 {
     return state->fwd_fin_cnt > 0 && state->bwd_fin_cnt > 0;
 }

 static bool CicFlowShouldCloseSegment(const CicFlowState *state, const Packet *p, uint8_t flags)
 {
     if (p->proto != IPPROTO_TCP)
         return false;
     if (flags & TH_RST)
         return true;
     return CicFlowBidirectionalFinClosed(state);
 }

static void CicFlowStateAddPacket(CicFlowState *state, const Flow *f, const Packet *p, bool is_fwd)
 {
     const uint32_t payload_len = CicPayloadLen(p);
     const uint16_t header_len = CicHeaderLen(p);
     const uint8_t flags = CicTcpFlags(p);

     if (!state->initialized) {
         state->initialized = true;
         if (f != NULL) {
             state->addr_is_ipv6 = FLOW_IS_IPV6(f);
             CicFlowPrintAddr(f, true, state->srcip, sizeof(state->srcip));
             CicFlowPrintAddr(f, false, state->dstip, sizeof(state->dstip));
             state->src_port = (uint16_t)CicFlowPort(f, true);
             state->dst_port = (uint16_t)CicFlowPort(f, false);
             state->proto = f->proto;
         } else {
             state->src_addr = p->src;
             state->dst_addr = p->dst;
             state->addr_is_ipv6 = PacketIsIPv6(p);
             CicPacketPrintAddr(p, true, state->srcip, sizeof(state->srcip));
             CicPacketPrintAddr(p, false, state->dstip, sizeof(state->dstip));
             state->src_port = p->sp;
             state->dst_port = p->dp;
             state->proto = p->proto;
         }
         state->first_ts = p->ts;
         state->active_start_ts = p->ts;
         state->last_activity_ts = p->ts;
         state->first_ts_secs = CicTflabPktTs(p);
         state->tfl_first_c = -1;
         state->tfl_first_s = -1;
         state->tfl_hdr_len[0] = 0;
         state->tfl_hdr_len[1] = 0;
     } else if (SCTIME_CMP_LT(p->ts, state->last_ts)) {
         state->out_of_order_pkts++;
     }
     state->last_ts = p->ts;

     CicAppProtoHintUpdate(state, p);
     CicPayloadSampleUpdate(state, p, is_fwd);
     CicTflabUpdate(state, p, is_fwd, payload_len);

     CicStatsUpdate(&state->all_len, (double)payload_len);

     if (CicTimeUsec(state->last_any_ts) > 0)
         CicStatsUpdate(&state->flow_iat, CicTimeDeltaUsec(p->ts, state->last_any_ts));
     state->last_any_ts = p->ts;

     const double idle_gap = CicTimeDeltaUsec(p->ts, state->last_activity_ts);
     if (idle_gap > (double)g_cic_active_idle_threshold_us) {
         CicStatsUpdate(&state->active, CicTimeDeltaUsec(state->last_activity_ts, state->active_start_ts));
         CicStatsUpdate(&state->idle, idle_gap);
         state->active_start_ts = p->ts;
     }
     state->last_activity_ts = p->ts;

     if (flags & TH_FIN)
         state->fin_flag_cnt++;
     if (flags & TH_SYN)
         state->syn_flag_cnt++;
     if (flags & TH_RST)
         state->rst_flag_cnt++;
     if (flags & TH_PUSH)
         state->psh_flag_cnt++;
     if (flags & TH_ACK)
         state->ack_flag_cnt++;
     if (flags & TH_URG)
         state->urg_flag_cnt++;
     if (flags & TH_ECN)
         state->ece_flag_cnt++;
     if (flags & TH_CWR)
         state->cwe_flag_count++;

     if (is_fwd) {
         const bool had_fwd_packet = state->fwd_pkts > 0;
         state->fwd_pkts++;
         state->fwd_bytes += payload_len;
         CicStatsUpdate(&state->fwd_len, (double)payload_len);
         if (had_fwd_packet && payload_len > 0)
             state->fwd_act_data_pkts++;
         if (CicTimeUsec(state->last_fwd_ts) > 0)
             CicStatsUpdate(&state->fwd_iat, CicTimeDeltaUsec(p->ts, state->last_fwd_ts));
         state->last_fwd_ts = p->ts;
         state->fwd_header_len += header_len;
         if (header_len > 0 && (!state->fwd_seg_size_min_seen || header_len < state->fwd_seg_size_min)) {
             state->fwd_seg_size_min = header_len;
             state->fwd_seg_size_min_seen = true;
         }
         if (PacketIsTCP(p) && !state->init_fwd_win_seen) {
             state->init_fwd_win_byts = CicTcpWindow(p);
             state->init_fwd_win_seen = true;
         }
         if (flags & TH_PUSH)
             state->fwd_psh_flags++;
         if (flags & TH_URG)
             state->fwd_urg_flags++;
         if (flags & TH_FIN && state->fwd_fin_cnt < UINT8_MAX)
             state->fwd_fin_cnt++;
     } else {
         state->bwd_pkts++;
         state->bwd_bytes += payload_len;
         CicStatsUpdate(&state->bwd_len, (double)payload_len);
         if (CicTimeUsec(state->last_bwd_ts) > 0)
             CicStatsUpdate(&state->bwd_iat, CicTimeDeltaUsec(p->ts, state->last_bwd_ts));
         state->last_bwd_ts = p->ts;
         state->bwd_header_len += header_len;
         if (PacketIsTCP(p) && !state->init_bwd_win_seen) {
             state->init_bwd_win_byts = CicTcpWindow(p);
             state->init_bwd_win_seen = true;
         }
         if (flags & TH_PUSH)
             state->bwd_psh_flags++;
         if (flags & TH_URG)
             state->bwd_urg_flags++;
         if (flags & TH_FIN && state->bwd_fin_cnt < UINT8_MAX)
             state->bwd_fin_cnt++;
     }
 }

 bool CicFlowOutputEnabled(void)
 {
     return g_cic_flow_enabled;
 }

void CicFlowUpdatePacket(ThreadVars *tv, Flow *f, const Packet *p)
{
     if (!g_cic_flow_enabled || f == NULL || p == NULL || PKT_IS_PSEUDOPKT(p))
         return;
     if (p->proto != IPPROTO_TCP && p->proto != IPPROTO_UDP && p->proto != IPPROTO_ICMP &&
             p->proto != IPPROTO_ICMPV6)
         return;

     CicFlowState *state = CicFlowGetState(f);
     if (state == NULL)
         return;
     CicFlowRefreshAppProto(state, f);
     if (state->closed)
         return;

     const uint8_t flags = CicTcpFlags(p);

     if (g_cic_flow_mode == CIC_MODE_SURICATA_FLOW) {
         CicFlowStateAddPacket(state, f, p, PKT_IS_TOSERVER(p));
         return;
     }

     if (state->initialized && CicTimeDeltaUsec(p->ts, state->first_ts) > (double)g_cic_flow_timeout_us) {
         CicFlowCompleteCurrent(state);
         CicFlowFlushCompletedOnThread(tv, f, state);
     }

     const bool is_fwd = PKT_IS_TOSERVER(p);
     CicFlowStateAddPacket(state, f, p, is_fwd);
     CicFlowRefreshAppProto(state, f);

     if (CicFlowShouldCloseSegment(state, p, flags)) {
         CicFlowCloseCurrent(state);
         CicFlowFlushCompletedOnThread(tv, f, state);
     }
}

 static void CicFlowPrintAddr(const Flow *f, bool src, char *buf, size_t buflen)
 {
     const bool reversed = (f->flags & FLOW_DIR_REVERSED) != 0;
     const FlowAddress *addr = NULL;
     if ((!reversed && src) || (reversed && !src))
         addr = &f->src;
     else
         addr = &f->dst;

     if (FLOW_IS_IPV4(f))
         PrintInet(AF_INET, (const void *)&addr->addr_data32[0], buf, buflen);
     else if (FLOW_IS_IPV6(f))
         PrintInet(AF_INET6, (const void *)&addr->address, buf, buflen);
     else
         buf[0] = '\0';
 }

 static Port CicFlowPort(const Flow *f, bool src)
 {
     const bool reversed = (f->flags & FLOW_DIR_REVERSED) != 0;
     if ((!reversed && src) || (reversed && !src))
         return f->sp;
     return f->dp;
 }

 static const char *CicProtocolCode(const Flow *f)
 {
     switch (f->proto) {
         case IPPROTO_TCP:
             return "6";
         case IPPROTO_UDP:
             return "17";
         case IPPROTO_ICMP:
             return "1";
         case IPPROTO_ICMPV6:
             return "58";
         default:
             return "0";
     }
 }

 static const char *CicEveProtoName(uint8_t proto)
 {
     switch (proto) {
         case IPPROTO_TCP:
             return "TCP";
         case IPPROTO_UDP:
             return "UDP";
         case IPPROTO_ICMP:
             return "ICMP";
         case IPPROTO_ICMPV6:
             return "ICMPV6";
         default:
             return CicProtocolCodeFromProto(proto);
     }
 }

 static void CicFlowJsonAddFloat(SCJsonBuilder *jb, const char *key, double value)
 {
     SCJbSetFloat(jb, key, value);
 }

/* --- TFLab JSON output helpers (design §3) --- */

/* Parse SNI from captured ClientHello buffer (extension 0), TFLab-style. */
static bool CicTflabExtractSni(const uint8_t *buf, uint32_t len, char *out, size_t outlen)
{
    if (out == NULL || outlen == 0)
        return false;
    out[0] = '\0';
    if (buf == NULL || len < 5 + 38 || buf[0] != 0x16)
        return false;
    const uint8_t *p = buf + 5; /* handshake body */
    if (p[0] != 0x01)           /* ClientHello */
        return false;
    const uint32_t msg_len = ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
    const uint8_t *body = p + 4;
    const uint32_t body_len = MIN((uint32_t)(len - 9), msg_len);
    if (body_len < 38)
        return false;
    uint32_t pos = 2 + 32; /* version + random */
    const uint8_t sid_len = body[pos];
    pos += 1 + sid_len;
    if (pos + 2 > body_len)
        return false;
    const uint32_t cs_len = ((uint32_t)body[pos] << 8) | body[pos + 1];
    pos += 2 + cs_len;
    if (pos >= body_len)
        return false;
    const uint8_t comp_len = body[pos];
    pos += 1 + comp_len;
    if (pos + 2 > body_len)
        return false;
    const uint32_t ext_total = ((uint32_t)body[pos] << 8) | body[pos + 1];
    pos += 2;
    uint32_t end = MIN(pos + ext_total, body_len);
    while (pos + 4 <= end) {
        const uint16_t ext_type = (uint16_t)((body[pos] << 8) | body[pos + 1]);
        const uint16_t ext_len = (uint16_t)((body[pos + 2] << 8) | body[pos + 3]);
        pos += 4;
        if (pos + ext_len > end)
            break;
        if (ext_type == 0 && ext_len >= 5) {
            /* server_name_list: total(2) + type(1) + len(2) + name */
            const uint8_t name_type = body[pos + 2];
            const uint16_t name_len = (uint16_t)((body[pos + 3] << 8) | body[pos + 4]);
            if (name_type == 0 && name_len > 0 && (uint32_t)5 + (uint32_t)name_len <= (uint32_t)ext_len) {
                const uint8_t *name = body + pos + 5;
                for (uint16_t i = 0; i < name_len; i++) {
                    if (name[i] < 0x20 || name[i] >= 0x7f)
                        return false;
                }
                const size_t copy = MIN((size_t)name_len, outlen - 1);
                memcpy(out, name, copy);
                out[copy] = '\0';
                return true;
            }
            return false;
        }
        pos += ext_len;
    }
    return false;
}

/* JA3 from captured ClientHello: md5("ver,ciphers,exts,curves,ecformats")
 * TFLab parity: GREASE values are NOT stripped (cic_tflab_const.h §6).
 * Uses util-ja3 JA3Buffer/Ja3GenerateHash (respects HAVE_JA3/MD5 config). */
void CicTflabComputeJa3(const CicFlowState *snapshot, char *out, size_t outlen)
{
    if (out == NULL || outlen == 0)
        return;
    out[0] = '\0';
#ifdef HAVE_JA3
    if (snapshot == NULL || snapshot->tls == NULL)
        return;
    const uint8_t *buf = snapshot->tls->ch_buf;
    const uint32_t len = snapshot->tfl_ch_len;
    if (len < 5 + 38 || buf[0] != 0x16)
        return;
    const uint8_t *p = buf + 5;
    if (p[0] != 0x01)
        return;
    const uint32_t msg_len = ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
    const uint8_t *body = p + 4;
    const uint32_t body_len = MIN((uint32_t)(len - 9), msg_len);
    if (body_len < 38)
        return;

    uint32_t pos = 2 + 32;
    const uint16_t ver = ((uint16_t)body[0] << 8) | body[1];
    const uint8_t sid_len = body[pos];
    pos += 1 + sid_len;
    if (pos + 2 > body_len)
        return;
    const uint32_t cs_len = ((uint32_t)body[pos] << 8) | body[pos + 1];
    pos += 2;

    JA3Buffer *jb_ver = Ja3BufferInit();
    JA3Buffer *jb_cs = Ja3BufferInit();
    JA3Buffer *jb_ext = Ja3BufferInit();
    JA3Buffer *jb_curves = Ja3BufferInit();
    JA3Buffer *jb_formats = Ja3BufferInit();
    if (jb_ver == NULL || jb_cs == NULL || jb_ext == NULL || jb_curves == NULL ||
            jb_formats == NULL)
        goto done;

    if (Ja3BufferAddValue(&jb_ver, ver) != 0)
        goto done;
    for (uint32_t i = 0; i + 1 < cs_len && pos + 1 < body_len; i += 2, pos += 2) {
        if (Ja3BufferAddValue(&jb_cs,
                    (uint32_t)(((uint16_t)body[pos] << 8) | body[pos + 1])) != 0)
            goto done;
    }
    pos += (cs_len % 2);
    if (pos >= body_len)
        goto done;
    const uint8_t comp_len = body[pos];
    pos += 1 + comp_len;
    if (pos + 2 > body_len)
        goto done;
    const uint32_t ext_total = ((uint32_t)body[pos] << 8) | body[pos + 1];
    pos += 2;
    const uint32_t end = MIN(pos + ext_total, body_len);

    while (pos + 4 <= end) {
        const uint16_t et = (uint16_t)((body[pos] << 8) | body[pos + 1]);
        const uint16_t el = (uint16_t)((body[pos + 2] << 8) | body[pos + 3]);
        if (pos + 4 + el > end)
            break;
        if (Ja3BufferAddValue(&jb_ext, et) != 0)
            goto done;
        if (et == 10 && el >= 2) {
            const uint8_t *ep = body + pos + 4;
            const uint16_t list_len = (uint16_t)((ep[0] << 8) | ep[1]);
            for (uint32_t i = 0; i + 1 < (uint32_t)list_len && 2 + i + 1 < (uint32_t)el;
                    i += 2) {
                if (Ja3BufferAddValue(&jb_curves,
                            (uint32_t)(((uint16_t)ep[2 + i] << 8) | ep[2 + i + 1])) != 0)
                    goto done;
            }
        } else if (et == 11 && el >= 1) {
            const uint8_t *ep = body + pos + 4;
            const uint8_t list_len = ep[0];
            for (uint32_t i = 0; i < (uint32_t)list_len && 1 + i < (uint32_t)el; i++) {
                if (Ja3BufferAddValue(&jb_formats, ep[1 + i]) != 0)
                    goto done;
            }
        }
        pos += 4 + el;
    }

    {
        /* Ja3BufferAppendBuffer requires an initialized buffer1 and
         * consumes buffer2 (frees it; steal path leaves it dangling),
         * so NULL each source after success and guard the cleanup. */
        JA3Buffer *ja3_str = Ja3BufferInit();
        if (ja3_str == NULL)
            goto done;
#define TFLAB_APPEND(buf)                                             \
    do {                                                              \
        if (Ja3BufferAppendBuffer(&ja3_str, &(buf)) != 0)             \
            goto done;                                                \
        (buf) = NULL;                                                 \
    } while (0)
        TFLAB_APPEND(jb_ver);
        TFLAB_APPEND(jb_cs);
        TFLAB_APPEND(jb_ext);
        TFLAB_APPEND(jb_curves);
        TFLAB_APPEND(jb_formats);
#undef TFLAB_APPEND
        char *hash = Ja3GenerateHash(ja3_str);
        if (hash != NULL) {
            strlcpy(out, hash, outlen);
            SCFree(hash);
        }
        Ja3BufferFree(&ja3_str);
        ja3_str = NULL;
    }

done:
    if (jb_ver != NULL)
        Ja3BufferFree(&jb_ver);
    if (jb_cs != NULL)
        Ja3BufferFree(&jb_cs);
    if (jb_ext != NULL)
        Ja3BufferFree(&jb_ext);
    if (jb_curves != NULL)
        Ja3BufferFree(&jb_curves);
    if (jb_formats != NULL)
        Ja3BufferFree(&jb_formats);
#endif /* HAVE_JA3 */
}

/** 把输出侧要用的派生值预算好（5 个 median + ja3 + sni），之后节点就不需要 ring 了。 */
static void CicTflabFillDerived(CicFlowState *state)
{
    if (state->rings != NULL) {
        state->d_interval_c =
                CicTflabMedianGaps(state->rings->small_ts_c, state->tfl_small_ts_c_len);
        state->d_interval_s =
                CicTflabMedianGaps(state->rings->small_ts_s, state->tfl_small_ts_s_len);
        state->d_raw_interval_c =
                CicTflabMedianGaps(state->rings->raw_ts_c, state->tfl_raw_ts_c_len);
        state->d_raw_interval_s =
                CicTflabMedianGaps(state->rings->raw_ts_s, state->tfl_raw_ts_s_len);
        state->d_exch_interval =
                CicTflabMedianValues(state->rings->exch_gaps, state->tfl_exch_gaps_len);
    } else {
        state->d_interval_c = 0.0;
        state->d_interval_s = 0.0;
        state->d_raw_interval_c = 0.0;
        state->d_raw_interval_s = 0.0;
        state->d_exch_interval = 0.0;
    }
    /* Compute JA3/SNI from captured ClientHello if present, while preserving
     * already-derived TLS identity carried across 120s segments. */
    if (state->tls != NULL && state->tfl_ch_len > 0) {
        if (g_cic_ja3_enabled && state->d_ja3[0] == '\0')
            CicTflabComputeJa3(state, state->d_ja3, sizeof(state->d_ja3));
        if (state->d_sni[0] == '\0')
            (void)CicTflabExtractSni(
                    state->tls->ch_buf, state->tfl_ch_len, state->d_sni, sizeof(state->d_sni));
    }
    state->tfl_derived = true;
}

static void CicFlowJsonAddTflabObject(SCJsonBuilder *jb, const CicFlowState *snapshot)
{
    if (!g_cic_behavior_enabled && !g_cic_token_seq_enabled && !g_cic_ja3_enabled)
        return;

    /* The live state keeps currently-open runs in progress. At output time we
     * must close them so the last request/response is counted, without
     * mutating the live flow state (important for multi-snapshot flows). */
    CicFlowState finalized = *snapshot;
    if (!finalized.tfl_derived) {
        /* 活流视图：仅当 rings != NULL 时才拷贝 rings，tls 只读不拷贝 */
        CicTflabFinalizeAndDerive(&finalized, snapshot->rings, snapshot->tls);
    }
    snapshot = &finalized;

    if (g_cic_behavior_enabled) {
        SCJbOpenObject(jb, "behavior");
        SCJbSetString(jb, "schema", CIC_TFLAB_FEATURES_SCHEMA);
        SCJbSetUint(jb, "exchanges", snapshot->tfl_exchanges);
        SCJbSetUint(jb, "records", snapshot->tfl_records);
        SCJbSetUint(jb, "req_bytes", snapshot->tfl_req_bytes);
        SCJbSetUint(jb, "resp_bytes", snapshot->tfl_resp_bytes);
        SCJbSetUint(jb, "big_req", snapshot->tfl_big_req);
        SCJbSetUint(jb, "chunks_8225", snapshot->tfl_chunks_8225);
        SCJbSetUint(jb, "small_c", snapshot->tfl_small_c);
        SCJbSetUint(jb, "small_s", snapshot->tfl_small_s);
        SCJbSetFloat(jb, "interval_c", snapshot->d_interval_c);
        SCJbSetFloat(jb, "interval_s", snapshot->d_interval_s);
        SCJbSetUint(jb, "raw_small_c", snapshot->tfl_raw_small_c);
        SCJbSetUint(jb, "raw_small_s", snapshot->tfl_raw_small_s);
        SCJbSetFloat(jb, "raw_interval_c", snapshot->d_raw_interval_c);
        SCJbSetFloat(jb, "raw_interval_s", snapshot->d_raw_interval_s);
        SCJbSetInt(jb, "first_c", snapshot->tfl_first_c < 0 ? 0 : snapshot->tfl_first_c);
        SCJbSetInt(jb, "first_s", snapshot->tfl_first_s < 0 ? 0 : snapshot->tfl_first_s);
        SCJbSetFloat(jb, "exch_interval", snapshot->d_exch_interval);
        SCJbSetUint(jb, "raw_c_bytes", snapshot->tfl_raw_c_bytes);
        SCJbSetUint(jb, "raw_s_bytes", snapshot->tfl_raw_s_bytes);
        SCJbSetBool(jb, "tls13", snapshot->tfl_tls13);
        SCJbSetBool(jb, "tls_detected", snapshot->tfl_tls_detected);
        SCJbSetString(jb, "sni", snapshot->d_sni[0] != '\0' ? snapshot->d_sni : "");
        SCJbSetBool(jb, "is_udp", snapshot->tfl_is_udp);
        SCJbClose(jb);
    }

    if (g_cic_token_seq_enabled) {
        if (snapshot->tfl_token_len > 0) {
            SCJbSetBase64(jb, "token_seq_b64", snapshot->tfl_token_ring,
                    snapshot->tfl_token_len * CIC_TFLAB_TOKEN_BYTES_PER_EVENT);
        } else {
            SCJbSetString(jb, "token_seq_b64", "");
        }
        SCJbSetUint(jb, "token_seq_events", snapshot->tfl_token_len);
        SCJbSetBool(jb, "token_seq_truncated", snapshot->tfl_token_dropped > 0);
        SCJbSetString(jb, "token_seq_schema", CIC_TFLAB_TOKENS_SCHEMA);
    }

    if (g_cic_ja3_enabled) {
        if (snapshot->d_ja3[0] != '\0')
            SCJbSetString(jb, "ja3", snapshot->d_ja3);
    }
}

 static void CicFlowJsonAddCicObject(SCJsonBuilder *jb, const CicFlowState *snapshot)
 {
     const uint64_t total_pkts = snapshot->fwd_pkts + snapshot->bwd_pkts;
     const uint64_t total_bytes = snapshot->fwd_bytes + snapshot->bwd_bytes;
     const double duration_us = CicTimeDeltaUsec(snapshot->last_ts, snapshot->first_ts);
     const double duration_s = duration_us / 1000000.0;

     SCJbOpenObject(jb, "cic");
     CicFlowJsonAddFloat(jb, "flow_duration", duration_us);
     CicFlowJsonAddFloat(jb, "flow_byts_s",
             duration_s > 0.0 ? (double)total_bytes / duration_s : 0.0);
     CicFlowJsonAddFloat(jb, "flow_pkts_s",
             duration_s > 0.0 ? (double)total_pkts / duration_s : 0.0);
     CicFlowJsonAddFloat(jb, "fwd_pkts_s",
             duration_s > 0.0 ? (double)snapshot->fwd_pkts / duration_s : 0.0);
     CicFlowJsonAddFloat(jb, "bwd_pkts_s",
             duration_s > 0.0 ? (double)snapshot->bwd_pkts / duration_s : 0.0);
     SCJbSetUint(jb, "tot_fwd_pkts", snapshot->fwd_pkts);
     SCJbSetUint(jb, "tot_bwd_pkts", snapshot->bwd_pkts);
     SCJbSetUint(jb, "totlen_fwd_pkts", snapshot->fwd_bytes);
     SCJbSetUint(jb, "totlen_bwd_pkts", snapshot->bwd_bytes);
     CicFlowJsonAddFloat(jb, "fwd_pkt_len_max", CicStatsMax(&snapshot->fwd_len));
     CicFlowJsonAddFloat(jb, "fwd_pkt_len_min", CicStatsMin(&snapshot->fwd_len));
     CicFlowJsonAddFloat(jb, "fwd_pkt_len_mean", CicStatsMean(&snapshot->fwd_len));
     CicFlowJsonAddFloat(jb, "fwd_pkt_len_std", CicStatsStd(&snapshot->fwd_len));
     CicFlowJsonAddFloat(jb, "bwd_pkt_len_max", CicStatsMax(&snapshot->bwd_len));
     CicFlowJsonAddFloat(jb, "bwd_pkt_len_min", CicStatsMin(&snapshot->bwd_len));
     CicFlowJsonAddFloat(jb, "bwd_pkt_len_mean", CicStatsMean(&snapshot->bwd_len));
     CicFlowJsonAddFloat(jb, "bwd_pkt_len_std", CicStatsStd(&snapshot->bwd_len));
     CicFlowJsonAddFloat(jb, "pkt_len_max", CicStatsMax(&snapshot->all_len));
     CicFlowJsonAddFloat(jb, "pkt_len_min", CicStatsMin(&snapshot->all_len));
     CicFlowJsonAddFloat(jb, "pkt_len_mean", CicStatsMean(&snapshot->all_len));
     CicFlowJsonAddFloat(jb, "pkt_len_std", CicStatsStd(&snapshot->all_len));
     CicFlowJsonAddFloat(jb, "pkt_len_var", CicStatsVar(&snapshot->all_len));
     SCJbSetUint(jb, "fwd_header_len", snapshot->fwd_header_len);
     SCJbSetUint(jb, "bwd_header_len", snapshot->bwd_header_len);
     SCJbSetUint(jb, "fwd_seg_size_min",
             snapshot->fwd_seg_size_min_seen ? snapshot->fwd_seg_size_min : 0);
     SCJbSetUint(jb, "fwd_act_data_pkts", snapshot->fwd_act_data_pkts);
     CicFlowJsonAddFloat(jb, "flow_iat_mean", CicStatsMean(&snapshot->flow_iat));
     CicFlowJsonAddFloat(jb, "flow_iat_max", CicStatsMax(&snapshot->flow_iat));
     CicFlowJsonAddFloat(jb, "flow_iat_min", CicStatsMin(&snapshot->flow_iat));
     CicFlowJsonAddFloat(jb, "flow_iat_std", CicStatsStd(&snapshot->flow_iat));
     CicFlowJsonAddFloat(jb, "fwd_iat_tot", snapshot->fwd_iat.sum);
     CicFlowJsonAddFloat(jb, "fwd_iat_max", CicStatsMax(&snapshot->fwd_iat));
     CicFlowJsonAddFloat(jb, "fwd_iat_min", CicStatsMin(&snapshot->fwd_iat));
     CicFlowJsonAddFloat(jb, "fwd_iat_mean", CicStatsMean(&snapshot->fwd_iat));
     CicFlowJsonAddFloat(jb, "fwd_iat_std", CicStatsStd(&snapshot->fwd_iat));
     CicFlowJsonAddFloat(jb, "bwd_iat_tot", snapshot->bwd_iat.sum);
     CicFlowJsonAddFloat(jb, "bwd_iat_max", CicStatsMax(&snapshot->bwd_iat));
     CicFlowJsonAddFloat(jb, "bwd_iat_min", CicStatsMin(&snapshot->bwd_iat));
     CicFlowJsonAddFloat(jb, "bwd_iat_mean", CicStatsMean(&snapshot->bwd_iat));
     CicFlowJsonAddFloat(jb, "bwd_iat_std", CicStatsStd(&snapshot->bwd_iat));
     SCJbSetUint(jb, "fwd_psh_flags", snapshot->fwd_psh_flags);
     SCJbSetUint(jb, "bwd_psh_flags", snapshot->bwd_psh_flags);
     SCJbSetUint(jb, "fwd_urg_flags", snapshot->fwd_urg_flags);
     SCJbSetUint(jb, "bwd_urg_flags", snapshot->bwd_urg_flags);
     SCJbSetUint(jb, "fin_flag_cnt", snapshot->fin_flag_cnt);
     SCJbSetUint(jb, "syn_flag_cnt", snapshot->syn_flag_cnt);
     SCJbSetUint(jb, "rst_flag_cnt", snapshot->rst_flag_cnt);
     SCJbSetUint(jb, "psh_flag_cnt", snapshot->psh_flag_cnt);
     SCJbSetUint(jb, "ack_flag_cnt", snapshot->ack_flag_cnt);
     SCJbSetUint(jb, "urg_flag_cnt", snapshot->urg_flag_cnt);
     SCJbSetUint(jb, "ece_flag_cnt", snapshot->ece_flag_cnt);
     CicFlowJsonAddFloat(jb, "down_up_ratio",
             snapshot->fwd_pkts > 0 ? (double)snapshot->bwd_pkts / (double)snapshot->fwd_pkts : 0.0);
     CicFlowJsonAddFloat(jb, "pkt_size_avg",
             total_pkts > 0 ? (double)total_bytes / (double)total_pkts : 0.0);
     SCJbSetUint(jb, "init_fwd_win_byts",
             snapshot->init_fwd_win_seen ? (uint64_t)snapshot->init_fwd_win_byts : 0);
     SCJbSetUint(jb, "init_bwd_win_byts",
             snapshot->init_bwd_win_seen ? (uint64_t)snapshot->init_bwd_win_byts : 0);
     CicFlowJsonAddFloat(jb, "active_max", CicStatsMax(&snapshot->active));
     CicFlowJsonAddFloat(jb, "active_min", CicStatsMin(&snapshot->active));
     CicFlowJsonAddFloat(jb, "active_mean", CicStatsMean(&snapshot->active));
     CicFlowJsonAddFloat(jb, "active_std", CicStatsStd(&snapshot->active));
     CicFlowJsonAddFloat(jb, "idle_max", CicStatsMax(&snapshot->idle));
     CicFlowJsonAddFloat(jb, "idle_min", CicStatsMin(&snapshot->idle));
     CicFlowJsonAddFloat(jb, "idle_mean", CicStatsMean(&snapshot->idle));
     CicFlowJsonAddFloat(jb, "idle_std", CicStatsStd(&snapshot->idle));
     CicFlowJsonAddFloat(jb, "fwd_seg_size_avg",
             snapshot->fwd_pkts > 0 ? (double)snapshot->fwd_bytes / (double)snapshot->fwd_pkts : 0.0);
     CicFlowJsonAddFloat(jb, "bwd_seg_size_avg",
             snapshot->bwd_pkts > 0 ? (double)snapshot->bwd_bytes / (double)snapshot->bwd_pkts : 0.0);
     SCJbSetUint(jb, "cwe_flag_count", snapshot->cwe_flag_count);
     SCJbSetUint(jb, "out_of_order_pkts", snapshot->out_of_order_pkts);
     SCJbClose(jb);
 }

static SCJsonBuilder *CicFlowBuildJson(
        const CicFlowState *snapshot, const Flow *f, const char *snapshot_source,
        uint64_t snapshot_seq, bool completed_pending)
 {
     char timebuf[64] = { 0 };
     SCJsonBuilder *jb = SCJbNewObject();
     if (jb == NULL)
         return NULL;

     CreateIsoTimeString(snapshot->first_ts, timebuf, sizeof(timebuf));
     SCJbSetString(jb, "timestamp", timebuf);
     if (f != NULL)
         CreateEveFlowId(jb, f);
    SCJbSetString(jb, "event_type", "cic_flow");
     SCJbSetString(jb, "src_ip", snapshot->srcip);
     if (snapshot->proto == IPPROTO_TCP || snapshot->proto == IPPROTO_UDP) {
         SCJbSetUint(jb, "src_port", snapshot->src_port);
     }
     SCJbSetString(jb, "dest_ip", snapshot->dstip);
     if (snapshot->proto == IPPROTO_TCP || snapshot->proto == IPPROTO_UDP) {
         SCJbSetUint(jb, "dest_port", snapshot->dst_port);
     }
     SCJbSetString(jb, "proto", CicEveProtoName(snapshot->proto));
     SCJbSetString(jb, "app_proto", CicOutputAppProto(snapshot, f));
    char ja4[CIC_JA4_BUFSIZE] = { 0 };
    char *ja4_b_raw = NULL;
    char *ja4_c_raw = NULL;
    if (CicFlowGetJa4(f, ja4)) {
        SCJbSetString(jb, "ja4", ja4);
    }
    if (g_cic_ja4_raw_enabled &&
            Ja4RawOutputGetComponents(f, &ja4_b_raw, &ja4_c_raw)) {
        SCJbSetString(jb, "ja4_b_raw", ja4_b_raw);
        SCJbSetString(jb, "ja4_c_raw", ja4_c_raw);
    }
    Ja4RawOutputFreeComponent(ja4_b_raw);
    Ja4RawOutputFreeComponent(ja4_c_raw);
     SCJbSetUint(jb, "total_bytes", snapshot->fwd_bytes + snapshot->bwd_bytes);
     if (g_cic_payload_sample_enabled) {
         if (snapshot->payload_sample != NULL && snapshot->payload_sample_len > 0) {
             SCJbSetBase64(jb, "payload_sample_b64", snapshot->payload_sample,
                     snapshot->payload_sample_len);
         } else {
             SCJbSetString(jb, "payload_sample_b64", "");
         }
         SCJbSetUint(jb, "payload_sample_bytes", snapshot->payload_sample_len);
         SCJbSetUint(jb, "payload_original_bytes", snapshot->payload_original_bytes);
         SCJbSetBool(jb, "payload_truncated",
                 snapshot->payload_original_bytes > snapshot->payload_sample_len);
         SCJbSetString(jb, "payload_direction", "toserver");
     }

     CicFlowJsonAddTflabObject(jb, snapshot);
     CicFlowJsonAddCicObject(jb, snapshot);

    SCJbOpenObject(jb, "cic_meta");
    SCJbSetString(jb, "mode",
            g_cic_flow_mode == CIC_MODE_CIC_FLOWMETER ? "cic-flowmeter" : "suricata-flow");
    SCJbSetUint(jb, "flow_timeout_us", g_cic_flow_timeout_us);
    SCJbSetUint(jb, "active_idle_threshold_us", g_cic_active_idle_threshold_us);
    SCJbSetString(jb, "snapshot_source", snapshot_source != NULL ? snapshot_source : "unknown");
    SCJbSetUint(jb, "snapshot_seq", snapshot_seq);
    SCJbSetBool(jb, "completed_pending", completed_pending);
    if (f != NULL && f->vlan_idx > 0) {
        SCJbSetUint(jb, "vlan_layers", f->vlan_idx);
        SCJbOpenArray(jb, "vlan");
        SCJbAppendUint(jb, f->vlan_id[0]);
        if (f->vlan_idx > 1) {
            SCJbAppendUint(jb, f->vlan_id[1]);
        }
        if (f->vlan_idx > 2) {
            SCJbAppendUint(jb, f->vlan_id[2]);
        }
        SCJbClose(jb);
    } else {
        SCJbSetUint(jb, "vlan_layers", 0);
    }
    SCJbClose(jb);

     return jb;
 }

 static void CicFlowFreeLoggedCompleted(CicFlowState *state)
 {
     CicCompletedFlow **cur = &state->completed_head;
     state->completed_tail = NULL;
     while (*cur != NULL) {
         CicCompletedFlow *node = *cur;
         if (CicCompletedFlowCanFree(node)) {
             *cur = node->next;
             if (state->completed_count > 0)
                 state->completed_count--;
             CicCompletedFlowFree(node);
         } else {
             state->completed_tail = node;
             cur = &node->next;
         }
     }
 }

 static void CicFlowFlushCompletedCsv(CicFlowThread *thread, Flow *f, CicFlowState *state,
         const char *ja4, const char *ja4_b_raw, const char *ja4_c_raw)
 {
     CicCompletedFlow *node = state->completed_head;
     CicFlowRefreshCompletedAppProto(state, f);
     while (node != NULL) {
         if (!node->csv_logged) {
             if (CicFlowFilterAllows(&node->snapshot, f)) {
                 char *line = CicFlowBuildCsvLine(&node->snapshot, node->snapshot.srcip,
                         node->snapshot.dstip, node->snapshot.src_port, node->snapshot.dst_port,
                         CicProtocolCodeFromProto(node->snapshot.proto), ja4, ja4_b_raw, ja4_c_raw);
                 if (line != NULL) {
                     thread->ctx->file_ctx->Write(line, strlen(line), thread->ctx->file_ctx);
                     SCFree(line);
                 }
             }
             node->csv_logged = true;
         }
         node = node->next;
     }
 }

 static void CicFlowFlushCompletedJson(
         ThreadVars *tv, OutputJsonThreadCtx *thread, Flow *f, CicFlowState *state)
 {
     CicFlowRefreshCompletedAppProto(state, f);
     CicCompletedFlow *node = state->completed_head;
     while (node != NULL) {
         if (!node->json_logged) {
             if (CicFlowFilterAllows(&node->snapshot, f)) {
                 SCJsonBuilder *jb = CicFlowBuildJson(&node->snapshot, f, "completed",
                         ++state->json_output_seq, state->completed_head != NULL);
                 if (jb != NULL) {
                     OutputJsonBuilderBuffer(tv, NULL, f, jb, thread);
                     SCJbFree(jb);
                 }
             }
             node->json_logged = true;
         }
         node = node->next;
     }
 }

 static CicFlowThread *CicFlowGetUniqueCsvThreadHandle(void)
 {
     CicFlowThread *chosen = NULL;
     for (uint32_t i = 0; i < t_cic_csv_handle_count; i++) {
         CicFlowThread *h = t_cic_csv_handles[i];
         if (h == NULL || h->ctx == NULL || h->ctx->file_ctx == NULL)
             continue;
         if (chosen == NULL)
             chosen = h;
         else if (h->ctx != chosen->ctx)
             return NULL; /* multiple distinct CSV outputs configured */
     }
     return chosen;
 }

 static OutputJsonThreadCtx *CicFlowGetUniqueJsonThreadHandle(void)
 {
     OutputJsonThreadCtx *chosen = NULL;
     for (uint32_t i = 0; i < t_cic_json_handle_count; i++) {
         OutputJsonThreadCtx *h = t_cic_json_handles[i];
         if (h == NULL || h->ctx == NULL)
             continue;
         if (chosen == NULL)
             chosen = h;
         else if (h->ctx != chosen->ctx)
             return NULL; /* multiple distinct eve-log outputs configured */
     }
     return chosen;
 }

 static void CicFlowFlushCompletedOnThread(ThreadVars *tv, Flow *f, CicFlowState *state)
 {
     if (tv == NULL || f == NULL || state == NULL || state->completed_head == NULL)
         return;

     bool flushed_any = false;
     CicFlowThread *csv_thread = g_cic_csv_enabled ? CicFlowGetUniqueCsvThreadHandle() : NULL;
     if (csv_thread != NULL) {
         char ja4[CIC_JA4_BUFSIZE] = { 0 };
         CicFlowGetJa4(f, ja4);
         char *ja4_b_raw = NULL;
         char *ja4_c_raw = NULL;
         if (g_cic_ja4_raw_enabled)
             Ja4RawOutputGetComponents(f, &ja4_b_raw, &ja4_c_raw);
         CicFlowFlushCompletedCsv(csv_thread, f, state, ja4, ja4_b_raw, ja4_c_raw);
         Ja4RawOutputFreeComponent(ja4_b_raw);
         Ja4RawOutputFreeComponent(ja4_c_raw);
         flushed_any = true;
     }
     OutputJsonThreadCtx *json_thread =
             g_cic_eve_enabled ? CicFlowGetUniqueJsonThreadHandle() : NULL;
     if (json_thread != NULL) {
         CicFlowFlushCompletedJson(tv, json_thread, f, state);
         flushed_any = true;
     }
     if (flushed_any)
         CicFlowFreeLoggedCompleted(state);
 }

 static int CicFlowLogger(ThreadVars *tv, void *thread_data, Flow *f)
 {
     (void)tv;
     CicFlowThread *thread = thread_data;
     if (g_cic_flow_storage_id.id < 0)
         return TM_ECODE_OK;
     CicFlowState *state = FlowGetStorageById(f, g_cic_flow_storage_id);
     if (thread == NULL || thread->ctx == NULL || state == NULL)
         return TM_ECODE_OK;

     char ja4[CIC_JA4_BUFSIZE] = { 0 };
     CicFlowGetJa4(f, ja4);
     char *ja4_b_raw = NULL;
     char *ja4_c_raw = NULL;
     if (g_cic_ja4_raw_enabled)
         Ja4RawOutputGetComponents(f, &ja4_b_raw, &ja4_c_raw);

     CicFlowFlushCompletedCsv(thread, f, state, ja4, ja4_b_raw, ja4_c_raw);
     CicFlowFreeLoggedCompleted(state);

     char srcip[46] = { 0 };
     char dstip[46] = { 0 };
     const char *proto = NULL;
     uint16_t src_port = 0;
     uint16_t dst_port = 0;

     if (g_cic_flow_mode == CIC_MODE_SURICATA_FLOW) {
         CicFlowPrintAddr(f, true, srcip, sizeof(srcip));
         CicFlowPrintAddr(f, false, dstip, sizeof(dstip));
         src_port = CicFlowPort(f, true);
         dst_port = CicFlowPort(f, false);
         proto = CicProtocolCode(f);
     } else {
         strlcpy(srcip, state->srcip, sizeof(srcip));
         strlcpy(dstip, state->dstip, sizeof(dstip));
         src_port = state->src_port;
         dst_port = state->dst_port;
         proto = CicProtocolCodeFromProto(state->proto);
     }

     if (state->initialized) {
         CicFlowState snapshot;
         char *line = NULL;
         if (CicFlowBuildSnapshot(state, &snapshot) && CicFlowFilterAllows(&snapshot, f))
             line = CicFlowBuildCsvLine(
                     &snapshot, srcip, dstip, src_port, dst_port, proto, ja4, ja4_b_raw, ja4_c_raw);
         if (line != NULL) {
             thread->ctx->file_ctx->Write(line, strlen(line), thread->ctx->file_ctx);
             SCFree(line);
         }
     }
     Ja4RawOutputFreeComponent(ja4_b_raw);
     Ja4RawOutputFreeComponent(ja4_c_raw);
     return TM_ECODE_OK;
 }

 static int CicFlowJsonLogger(ThreadVars *tv, void *thread_data, Flow *f)
 {
     OutputJsonThreadCtx *thread = thread_data;
     if (g_cic_flow_storage_id.id < 0)
         return TM_ECODE_OK;
     CicFlowState *state = FlowGetStorageById(f, g_cic_flow_storage_id);
     if (thread == NULL || state == NULL)
         return TM_ECODE_OK;

     CicFlowFlushCompletedJson(tv, thread, f, state);
     CicFlowFreeLoggedCompleted(state);

     if (state->initialized) {
         CicFlowState snapshot;
         CicFlowRefreshAppProto(state, f);
         if (CicFlowBuildSnapshot(state, &snapshot) && CicFlowFilterAllows(&snapshot, f)) {
             SCJsonBuilder *jb = CicFlowBuildJson(&snapshot, f, "active",
                     ++state->json_output_seq, state->completed_head != NULL);
             if (jb != NULL) {
                 OutputJsonBuilderBuffer(tv, NULL, f, jb, thread);
                 SCJbFree(jb);
             }
         }
     }
     return TM_ECODE_OK;
 }

 static TmEcode CicFlowThreadInit(ThreadVars *tv, const void *initdata, void **data)
 {
     (void)tv;
     if (initdata == NULL)
         return TM_ECODE_FAILED;
     CicFlowThread *thread = SCCalloc(1, sizeof(*thread));
     if (thread == NULL)
         return TM_ECODE_FAILED;
     thread->ctx = ((OutputCtx *)initdata)->data;
     *data = thread;
     if (t_cic_csv_handle_count < CIC_TLS_MAX_HANDLES)
         t_cic_csv_handles[t_cic_csv_handle_count++] = thread;
     return TM_ECODE_OK;
 }

 static TmEcode CicFlowThreadDeinit(ThreadVars *tv, void *data)
 {
     (void)tv;
     for (uint32_t i = 0; i < t_cic_csv_handle_count; i++) {
         if (t_cic_csv_handles[i] == data) {
             for (uint32_t j = i + 1; j < t_cic_csv_handle_count; j++)
                 t_cic_csv_handles[j - 1] = t_cic_csv_handles[j];
             t_cic_csv_handles[--t_cic_csv_handle_count] = NULL;
             break;
         }
     }
     SCFree(data);
     return TM_ECODE_OK;
 }

 static TmEcode CicFlowJsonThreadInit(ThreadVars *tv, const void *initdata, void **data)
 {
     TmEcode rc = JsonLogThreadInit(tv, initdata, data);
     if (rc == TM_ECODE_OK && data != NULL && *data != NULL) {
         if (t_cic_json_handle_count < CIC_TLS_MAX_HANDLES)
             t_cic_json_handles[t_cic_json_handle_count++] = (OutputJsonThreadCtx *)*data;
     }
     return rc;
 }

 static TmEcode CicFlowJsonThreadDeinit(ThreadVars *tv, void *data)
 {
     for (uint32_t i = 0; i < t_cic_json_handle_count; i++) {
         if (t_cic_json_handles[i] == data) {
             for (uint32_t j = i + 1; j < t_cic_json_handle_count; j++)
                 t_cic_json_handles[j - 1] = t_cic_json_handles[j];
             t_cic_json_handles[--t_cic_json_handle_count] = NULL;
             break;
         }
     }
     return JsonLogThreadDeinit(tv, data);
 }

 static void CicFlowDeInitCtx(OutputCtx *output_ctx)
 {
     if (output_ctx == NULL)
         return;
     CicFlowFileCtx *ctx = output_ctx->data;
     if (ctx != NULL) {
         if (ctx->file_ctx != NULL)
             LogFileFreeCtx(ctx->file_ctx);
         SCFree(ctx);
     }
     SCFree(output_ctx);
 }

 static void CicFlowParseCommonConf(SCConfNode *conf)
 {
     if (conf == NULL)
         return;

     const char *mode = SCConfNodeLookupChildValue(conf, "mode");
     if (mode != NULL) {
         if (strcmp(mode, "cic-flowmeter") == 0 || strcmp(mode, "cic") == 0)
             g_cic_flow_mode = CIC_MODE_CIC_FLOWMETER;
         else
             g_cic_flow_mode = CIC_MODE_SURICATA_FLOW;
     }

     const char *flow_timeout = SCConfNodeLookupChildValue(conf, "flow-timeout-us");
     if (flow_timeout != NULL) {
         uint64_t value = strtoull(flow_timeout, NULL, 10);
         if (value > 0)
             g_cic_flow_timeout_us = value;
     }

    const char *tflab_memcap = SCConfNodeLookupChildValue(conf, "tflab-memcap");
    if (tflab_memcap != NULL)
        g_cic_tflab_memcap = strtoull(tflab_memcap, NULL, 10); /* 0 = 不限 */

     const char *active_timeout = SCConfNodeLookupChildValue(conf, "active-idle-threshold-us");
     if (active_timeout != NULL) {
         uint64_t value = strtoull(active_timeout, NULL, 10);
         if (value > 0)
             g_cic_active_idle_threshold_us = value;
     }

     const char *payload_enabled = SCConfNodeLookupChildValue(conf, "payload-sample-enabled");
     if (payload_enabled != NULL)
         g_cic_payload_sample_enabled = SCConfValIsTrue(payload_enabled);

     const char *payload_max = SCConfNodeLookupChildValue(conf, "payload-sample-max-bytes");
     if (payload_max != NULL) {
         uint64_t value = strtoull(payload_max, NULL, 10);
         if (value > 0) {
             if (value > (uint64_t)PAYLOAD_SAMPLE_MAX_BYTES) {
                 SCLogWarning("cic-flow: payload-sample-max-bytes %" PRIu64
                              " exceeds hard cap %u; clamping to %u",
                         value, (unsigned int)PAYLOAD_SAMPLE_MAX_BYTES,
                         (unsigned int)PAYLOAD_SAMPLE_MAX_BYTES);
                 g_cic_payload_sample_max_bytes = PAYLOAD_SAMPLE_MAX_BYTES;
             } else {
                 g_cic_payload_sample_max_bytes = (uint32_t)value;
             }
         }
     }

     const char *app_proto_hints =
             SCConfNodeLookupChildValue(conf, "app-proto-hints-enabled");
     if (app_proto_hints != NULL)
         g_cic_app_proto_hints_enabled = SCConfValIsTrue(app_proto_hints);

    const char *ja4_raw_enabled = SCConfNodeLookupChildValue(conf, "ja4-raw-enabled");
    if (ja4_raw_enabled != NULL) {
        g_cic_ja4_raw_enabled = SCConfValIsTrue(ja4_raw_enabled);
        if (g_cic_ja4_raw_enabled)
            Ja4RawOutputEnable();
    }

    const char *behavior_enabled = SCConfNodeLookupChildValue(conf, "behavior-enabled");
    if (behavior_enabled != NULL)
        g_cic_behavior_enabled = SCConfValIsTrue(behavior_enabled);

    const char *token_seq_enabled = SCConfNodeLookupChildValue(conf, "token-seq-enabled");
    if (token_seq_enabled != NULL)
        g_cic_token_seq_enabled = SCConfValIsTrue(token_seq_enabled);

    const char *token_seq_max = SCConfNodeLookupChildValue(conf, "token-seq-max-events");
    if (token_seq_max != NULL) {
        uint64_t value = strtoull(token_seq_max, NULL, 10);
        if (value > 0 && value <= CIC_TFLAB_TOKEN_SEQ_MAX)
            g_cic_token_seq_max_events = (uint32_t)value;
    }

    const char *ja3_enabled = SCConfNodeLookupChildValue(conf, "ja3-enabled");
    if (ja3_enabled != NULL)
        g_cic_ja3_enabled = SCConfValIsTrue(ja3_enabled);

    CicFlowFilterParse(conf);
}

 static OutputInitResult CicFlowLogInitCtx(SCConfNode *conf)
 {
     OutputInitResult result = { NULL, false };
     LogFileCtx *file_ctx = LogFileNewCtx();
     if (file_ctx == NULL)
         return result;

     if (SCConfLogOpenGeneric(conf, file_ctx, DEFAULT_LOG_FILENAME, 1) < 0) {
         LogFileFreeCtx(file_ctx);
         return result;
     }

     CicFlowParseCommonConf(conf);

     static const char header[] =
             "src_ip,dst_ip,src_port,dst_port,protocol,ja4,timestamp,flow_duration,"
             "flow_byts_s,flow_pkts_s,fwd_pkts_s,bwd_pkts_s,"
             "tot_fwd_pkts,tot_bwd_pkts,totlen_fwd_pkts,totlen_bwd_pkts,"
             "fwd_pkt_len_max,fwd_pkt_len_min,fwd_pkt_len_mean,fwd_pkt_len_std,"
             "bwd_pkt_len_max,bwd_pkt_len_min,bwd_pkt_len_mean,bwd_pkt_len_std,"
             "pkt_len_max,pkt_len_min,pkt_len_mean,pkt_len_std,pkt_len_var,"
             "fwd_header_len,bwd_header_len,fwd_seg_size_min,fwd_act_data_pkts,"
             "flow_iat_mean,flow_iat_max,flow_iat_min,flow_iat_std,"
             "fwd_iat_tot,fwd_iat_max,fwd_iat_min,fwd_iat_mean,fwd_iat_std,"
             "bwd_iat_tot,bwd_iat_max,bwd_iat_min,bwd_iat_mean,bwd_iat_std,"
             "fwd_psh_flags,bwd_psh_flags,fwd_urg_flags,bwd_urg_flags,"
             "fin_flag_cnt,syn_flag_cnt,rst_flag_cnt,psh_flag_cnt,ack_flag_cnt,urg_flag_cnt,ece_flag_cnt,"
             "down_up_ratio,pkt_size_avg,init_fwd_win_byts,init_bwd_win_byts,"
             "active_max,active_min,active_mean,active_std,idle_max,idle_min,idle_mean,idle_std,"
             "fwd_seg_size_avg,bwd_seg_size_avg,cwe_flag_count,out_of_order_pkts\n";
     if (g_cic_ja4_raw_enabled) {
         char *raw_header = SCStrdup(header);
         if (raw_header == NULL) {
             LogFileFreeCtx(file_ctx);
             return result;
         }
         char *newline = strrchr(raw_header, '\n');
         *newline = '\0';
         file_ctx->Write(raw_header, strlen(raw_header), file_ctx);
         file_ctx->Write(",ja4_b_raw,ja4_c_raw\n", strlen(",ja4_b_raw,ja4_c_raw\n"), file_ctx);
         SCFree(raw_header);
     } else {
         file_ctx->Write(header, sizeof(header) - 1, file_ctx);
     }

     CicFlowFileCtx *ctx = SCCalloc(1, sizeof(*ctx));
     if (ctx == NULL) {
         LogFileFreeCtx(file_ctx);
         return result;
     }
     ctx->file_ctx = file_ctx;

     OutputCtx *output_ctx = SCCalloc(1, sizeof(*output_ctx));
     if (output_ctx == NULL) {
         LogFileFreeCtx(file_ctx);
         SCFree(ctx);
         return result;
     }
     output_ctx->data = ctx;
     output_ctx->DeInit = CicFlowDeInitCtx;
     TAILQ_INIT(&output_ctx->submodules);

     g_cic_flow_enabled = true;
     g_cic_csv_enabled = true;
     result.ctx = output_ctx;
     result.ok = true;
     return result;
 }

 static OutputInitResult CicFlowJsonLogInitSub(SCConfNode *conf, OutputCtx *parent_ctx)
 {
     OutputInitResult result = OutputJsonLogInitSub(conf, parent_ctx);
     if (result.ok) {
         CicFlowParseCommonConf(conf);
         g_cic_flow_enabled = true;
         g_cic_eve_enabled = true;
     }
     return result;
 }

 void CicFlowLogRegister(void)
 {
     SC_ATOMIC_INIT(g_cic_tflab_bytes);
     SC_ATOMIC_INIT(g_cic_tflab_alloc_fails);
     SC_ATOMIC_INIT(g_cic_tflab_last_log_ts);
     SC_ATOMIC_INIT(g_cic_tflab_capped_logged);
     SC_ATOMIC_INIT(g_cic_completed_cap_logged);
     if (g_cic_flow_storage_id.id < 0)
         g_cic_flow_storage_id = FlowStorageRegister(
                 "cic-flow", sizeof(CicFlowState), CicFlowStorageAlloc, CicFlowStorageFree);
     OutputRegisterFlowModule(LOGGER_CIC_FLOW, MODULE_NAME, "cic-flow", CicFlowLogInitCtx,
             CicFlowLogger, CicFlowThreadInit, CicFlowThreadDeinit);
     OutputRegisterFlowSubModule(LOGGER_JSON_CIC_FLOW, "eve-log", "JsonCicFlowLog",
             "eve-log.cic-flow", CicFlowJsonLogInitSub, CicFlowJsonLogger, CicFlowJsonThreadInit,
             CicFlowJsonThreadDeinit);
 }
