/* cic_tflab_const.h — TFLab 测量常量登记（fork 侧实现用）
 *
 * 用途：suricata-cic fork 的 behavior 特征块 / token 序列 / ja3 输出所依赖的
 *       全部测量魔数，集中登记并标注 TFLab 源码出处。任何数值调整必须同步
 *       升级 schema 版本串（tflab-features-v1 / tflab-tokens-v1）。
 * 出处仓库：TFLab（VM /home/sr/tflab，2026-08 快照）
 * 配套设计：streamtrident docs/suricata-cic-feature-capture-design.md §5.3、附录 A
 *
 * 放置：fork 仓库 src/ 下，include 于 cic-flow 输出与 flow 统计模块。
 * 本文件为草稿：数值已逐条对照 TFLab 源码核实，类型/宏形态按 suricata 代码
 * 风格落地时可调整，数值与语义不可擅改。
 */

#ifndef SURICATA_CIC_TFLAB_CONST_H
#define SURICATA_CIC_TFLAB_CONST_H

/* ======================================================================
 * 1. schema 版本（输出契约，见设计文档 §3）
 * ==================================================================== */
#define CIC_TFLAB_FEATURES_SCHEMA "tflab-features-v1"  /* behavior.schema */
#define CIC_TFLAB_TOKENS_SCHEMA   "tflab-tokens-v1"    /* token_seq_schema */

/* ======================================================================
 * 2. TLS 记录级测量（behavior 块）
 *    出处：framework/probe/tracker.go:14-17（const 块）、:364-366、:378
 * ==================================================================== */

/* 请求-响应切段：同方向相邻 appdata 记录间隔 <= 该值视为同一 run。
 * tracker.go:15  exchangeGap = 1.0 (seconds) */
#define CIC_TFLAB_EXCHANGE_GAP_SEC      1.0

/* 大请求记录判定下限：请求方向 TLS 记录 >= 该值计入 big_req。
 * tracker.go:16  bigRecordMin = 8000 (bytes) */
#define CIC_TFLAB_BIG_RECORD_MIN        8000

/* 大请求记录上限：[MIN,MAX] 闭区间计入 chunks_8225
 * （okio 8192B 分块 + TLS 开销的恒定指纹）。
 * tracker.go:17  bigRecordMax = 8500 (bytes) */
#define CIC_TFLAB_BIG_RECORD_MAX        8500

/* 心跳类小记录：TLS appdata(type 23) 记录长度闭区间。
 * yamux ping 帧 = 12B frame + 1B type + 16B tag，含 TLS 开销后落在此窗口。
 * tracker.go:365  r.length >= 25 && r.length <= 33 */
#define CIC_TFLAB_SMALL_REC_MIN         25
#define CIC_TFLAB_SMALL_REC_MAX         33

/* 小记录只统计流开始 3.0s 之后的（跳过握手阶段）。
 * tracker.go:366  r.ts - f.first > 3.0 */
#define CIC_TFLAB_SMALL_REC_SKIP_HEAD_SEC 3.0

/* 间隔中位数过滤：相邻事件 gap > 0.5s 才计入中位数样本
 * （小记录间隔 tracker.go:378、raw 小载荷间隔 :425、HTTP 交换间隔 :467 共用）。
 * 注意：> 判定为严格大于，0.5 本身不计入。 */
#define CIC_TFLAB_GAP_FILTER_SEC        0.5

/* TLS 记录 content type：appdata（数据记录）。records 统计全部类型，
 * req_bytes/resp_bytes/small_c 等仅统计 type 23。
 * tracker.go:330  if r.typ == 23 */
#define CIC_TFLAB_TLS_REC_APPDATA       23
#define CIC_TFLAB_TLS_REC_HANDSHAKE     22  /* 0x16，ClientHello/ServerHello */

/* TLS1.3 判定：ServerHello 选定 cipher == TLS_AES_128_GCM_SHA256。
 * 注意：TFLab 以单一 cipher 近似判定，非完整 TLS1.3 协商语义。
 * tracker.go:394  serverCipher(f.serverHello) == 0x1301 */
#define CIC_TFLAB_TLS13_CIPHER          0x1301

/* HTTP 交换（exchanges）计数前件：c->s run 与 s->c run 双向字节均 >= 1000
 * 才算一次交换（过滤 JSSE encrypted-Finished 伪迹）。
 * tracker.go:444  runs[i].bytes < 1000 && runs[i+1].bytes < 1000 -> skip */
#define CIC_TFLAB_EXCHANGE_MIN_BYTES    1000

/* ======================================================================
 * 3. 裸 TCP 载荷测量（behavior 块 raw_* 字段）
 *    出处：tracker.go:400-432（raw payload 循环）
 * ==================================================================== */

/* raw 小载荷窗口：每方向跳过首个载荷（握手/upgrade），其后长度在
 * [1,400] 闭区间的载荷段计入 raw_small_c/raw_small_s。
 * tracker.go:421  i > 0 && c.size >= 1 && c.size <= 400 */
#define CIC_TFLAB_RAW_SMALL_MIN         1
#define CIC_TFLAB_RAW_SMALL_MAX         400

/* ======================================================================
 * 4. 载荷标记阈值（规则引擎扫 payload_sample 用，fork 侧不实现，
 *    此处仅登记保持单一事实源；样本需覆盖流前 2KB ->
 *    CIC_PAYLOAD_SAMPLE_MAX_BYTES >= 2048）
 *    出处：tracker.go:490-530（marker 提取）
 * ==================================================================== */

/* 长 Cookie 判定：Cookie 头（去空白后）>= 300B。
 * tracker.go:506  len(bytes.TrimSpace(rest)) >= 300 */
#define CIC_TFLAB_LONG_COOKIE_MIN       300

/* clientHead 扫描窗口：客户端方向前 2KB 载荷。
 * tracker.go Features.RawClient 注释 "first ~2KB" */
#define CIC_TFLAB_CLIENT_HEAD_BYTES     2048

/* 标记子串（rule engine 侧直接扫样本）：
 *   has_profile_post  : "&data="  AND "ASPSESSIONID"     tracker.go:492-494
 *   has_c2_query_param: "/index?q=" OR "POST /data"      tracker.go:497-499
 *   has_chopper_param : "z0=" OR "z1="                   tracker.go:502-504
 */

/* ======================================================================
 * 5. token 序列（ML 线输入，tflab-tokens-v1）
 *    出处：ml/build_dataset.py（token 化）、ml/README（≤96 事件）
 * ==================================================================== */

/* 序列上限（设计文档 CIC_TOKEN_SEQ_MAX_EVENTS 默认即此值）。
 * build_dataset.py:44  MAX_LEN = 96 */
#define CIC_TFLAB_TOKEN_SEQ_MAX         96

/* 每事件定长 2 字节打包（本设计定义，TFLab 无此层）：
 *   bit15     dir（0=client->server, 1=server->client）
 *   bit14-10  size 桶（5 bit, 32 桶）
 *   bit9-6    dt 桶（4 bit, 12+1 桶）
 *   bit5-0    保留，恒 0
 * build_dataset.py:848 将 (d, size_bucket, dt_bucket) 三元组分别存整数；
 * 打包为本 fork 的传输编码，解包后三值必须与 TFLab 逐 token 一致。 */
#define CIC_TFLAB_TOKEN_BYTES_PER_EVENT 2

/* size 桶：size<=0 -> 0；否则 min(31, bit_length(size)-1)。
 * 即 1B->桶1, 2-3B->桶2, 4-7B->桶3, ... >=2^31 -> 桶31（饱和）。
 * build_dataset.py:213-214  size_bucket() */
static inline int cic_tflab_size_bucket(long sz)
{
    if (sz <= 0)
        return 0;
    int b = 0;
    while ((sz >> b) != 0 && b < 32)
        b++;
    return (b - 1 > 31) ? 31 : b - 1;
}

/* dt 桶边界（秒）：dt <= edges[i] -> 桶 i；dt > 全部边界 -> 桶 12。
 * 注意：边界判定为 <=（build_dataset.py:221 dt_bucket 的 dt <= e），
 * 与 GAP_FILTER 的严格 > 不同，勿混用。
 * build_dataset.py:217  DT_EDGES */
#define CIC_TFLAB_DT_EDGES_COUNT 11
static const double CIC_TFLAB_DT_EDGES[CIC_TFLAB_DT_EDGES_COUNT] = {
    0.001, 0.005, 0.02, 0.1, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0, 60.0
};

static inline int cic_tflab_dt_bucket(double dt)
{
    int i;
    for (i = 0; i < CIC_TFLAB_DT_EDGES_COUNT; i++) {
        if (dt <= CIC_TFLAB_DT_EDGES[i])
            return i;
    }
    return CIC_TFLAB_DT_EDGES_COUNT;  /* 桶 12：dt > 60s */
}

/* 无载荷流（SYN 探测）占位事件：TFLab events_of() 返回 [(0, 0, 0.0)]。
 * 对应 token = (dir=0, size 桶 0, dt 桶 0)。
 * build_dataset.py:543-545 */
#define CIC_TFLAB_TOKEN_EMPTY_DIR   0
#define CIC_TFLAB_TOKEN_EMPTY_SIZE  0
#define CIC_TFLAB_TOKEN_EMPTY_DT    0

/* 事件定义：payload 非空的 TCP/UDP 数据段（非包、非纯 ACK）；
 * dt 为距上一事件的时间差（首事件 dt=0）。
 * build_dataset.py:536-550  events_of() */

/* ======================================================================
 * 6. SNI / JA3
 * ==================================================================== */

/* SNI 输出截断上限（本设计定，TFLab 无截断）。
 * 提取语义：ClientHello extension 0 的 server_name。
 * tracker.go sniFromClientHello / analyze.py:141 同型实现 */
#define CIC_TFLAB_SNI_MAX_BYTES         256

/* 小记录/raw 小载荷/交换间隔的时间戳环形缓冲深度（每方向独立）。
 * TFLab 保留全量后排序取中位数；fork 用有界环形近似（61 场景心跳流
 * 事件数远小于该值，parity 影响面记为已接受偏差）。 */
#define CIC_TFLAB_SMALL_RING            128

/* ClientHello 收集缓冲：客户端方向前 4KB 载荷（跨包 CH 拼接兜底）。 */
#define CIC_TFLAB_CLIENT_HELLO_MAX      4096

/* JA3：MD5(SSLVersion,Cipher,SSLExtension,EllipticCurve,EllipticCurvePointFormat)
 * 拼接串以 "," 分隔（标准 JA3），TLS 1.2/1.3 ClientHello。
 * 注意 TFLab 对 GREASE 值未做剔除（与部分实现不同，parity 时以 TFLab 为准）。
 * ml/tls_fp.py:8 / framework/analyze.py:141  ja3_from_clienthello() */
/* ja3 输出为 32 字符小写 hex md5 —— 由 fork 侧标准 MD5 例程产生 */

/* ======================================================================
 * 7. 跨流聚合（fork 侧不实现，登记备查——规则引擎/聚合器用）
 *    出处：framework/probe/rules.go:57-59、tracker.go emitter
 * ==================================================================== */

/* 暴破检测窗口与阈值（同 dst:port 连接 burst / 多端口 sweep）。
 * rules.go:57-59  bfWindowSec=10.0  bfMinSamePort=40  bfMinPorts=60 */
#define CIC_TFLAB_BF_WINDOW_SEC         10.0
#define CIC_TFLAB_BF_MIN_SAME_PORT      40
#define CIC_TFLAB_BF_MIN_PORTS          60

/* 内存马 src 聚合：滚动窗口内短单交换大请求流 >= minMemFlows 条触发。
 * 默认 window=60s（probe flag -window）、minMemFlows=3（flag -min-mem-flows）。
 * rules.go:23-24 / main.go:43-44 */
#define CIC_TFLAB_MEMSHELL_WINDOW_SEC   60.0
#define CIC_TFLAB_MEMSHELL_MIN_FLOWS    3

/* ======================================================================
 * 8. parity 验证要求（设计文档 §7.3）
 * ==================================================================== */
/* 同一批 pcap（TFLab 61 场景）上，fork 输出必须与 TFLab 产物一致：
 *  - token 序列：ml/build_dataset.py 逐 token 一致（含分桶边界行为）
 *  - behavior 特征：framework/analyze.py 等价值在浮点容差内一致
 * 任何不一致 = 常量抄错或语义偏差，禁止上线。
 * 已知易错点：
 *  - dt 桶边界是 <=，gap 过滤是 >（§5 注）
 *  - raw 小载荷跳过每方向首个载荷（§3）
 *  - exchanges 要求双向 run 均 >= 1000B（§2）
 *  - 小记录需晚于流首 3.0s（严格 >）（§2）
 */

#endif /* SURICATA_CIC_TFLAB_CONST_H */
