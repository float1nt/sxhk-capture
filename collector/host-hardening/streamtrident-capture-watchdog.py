#!/usr/bin/env python3
"""
SXHK Capture-Host Read-Only Telemetry & Watchdog (v2 Unified Contract).

Collects 4-layer NDR capture observability metrics (stdlib-only, zero Suricata hot-path overhead):
  - L1 Golden KPIs: NIC rxMbps/rxKpps, combined incremental drop rate, flowActive/maxThreadPct/memcap, Redis queue/mem
  - L2 Extraction Quality: wrongThreadPct, gapPerSsn, tlsParseRatio, decoderInvalidDelta, truncPktDelta
  - L2 Engine Health: FM/FR stall detector, per-thread CPU spin (>90% x2), flowEmergDelta, memcap/flow/TCP reassembly mem
  - L2 Host & Ops: host CPU/Mem/Disk/PCAP Disk, suricata.log & stats.log sizes, filter policy version/hash

Publishes a single unified multi-sensor Redis Hash over direct TCP RESP (<2ms, zero docker exec overhead):
  HSET sxhk:capture:telemetry <agentId> <json>
"""
import hashlib
import json
import os
import re
import socket
import subprocess
import time
from datetime import datetime, timezone

TELEMETRY_SCHEMA_VERSION = 2
TELEMETRY_HASH_KEY = os.environ.get("ST_WD_TELEMETRY_KEY", "sxhk:capture:telemetry")

STATS_LOG = os.environ.get(
    "ST_WD_STATS_LOG",
    "/home/capture/streamtrident_cpu_capture_bundle/runtime/capture/suricata/logs/stats.log",
)
SURICATA_LOG = os.environ.get(
    "ST_WD_SURICATA_LOG",
    os.path.join(os.path.dirname(STATS_LOG), "suricata.log"),
)
FILTER_CONFIG_PATH = os.environ.get(
    "ST_WD_FILTER_CONFIG",
    "/home/capture/streamtrident_cpu_capture_bundle/runtime/capture/suricata/config/filter.json",
)
PCAP_ROOT = os.environ.get(
    "ST_WD_PCAP_ROOT",
    "/home/capture/streamtrident_cpu_capture_bundle/runtime/capture/pcap",
)
IFACE = os.environ.get("ST_WD_IFACE", "ens35")
AGENT_ID = os.environ.get("ST_WD_AGENT_ID", socket.gethostname())
REDIS_HOST = os.environ.get("ST_WD_REDIS_HOST", "127.0.0.1")
REDIS_PORT = int(os.environ.get("ST_WD_REDIS_PORT", "16379"))
REDIS_PASSWORD = os.environ.get("ST_WD_REDIS_PASSWORD", "")
SURI_CONTAINER = os.environ.get("ST_WD_SURI_CONTAINER", "streamtrident-suricata-cic")
REDIS_QUEUE_KEY = os.environ.get("ST_WD_REDIS_KEY", "suricata:cic_flow")
REDIS_QUEUE_MAXLEN = int(os.environ.get("ST_WD_REDIS_MAXLEN", "200000"))
STATE_FILE = os.environ.get("ST_WD_STATE_FILE", "/run/streamtrident-watchdog-state.json")
LOG_FILE = os.environ.get("ST_WD_LOG_FILE", "/var/log/streamtrident-watchdog.log")
SYS_NET_ROOT = os.environ.get("ST_WD_SYS_NET_ROOT", "/sys/class/net")
PROC_STAT_PATH = os.environ.get("ST_WD_PROC_STAT", "/proc/stat")
PROC_MEMINFO_PATH = os.environ.get("ST_WD_PROC_MEMINFO", "/proc/meminfo")
DISK_CHECK_PATH = os.environ.get("ST_WD_DISK_PATH", "/")

_UPTIME_RE = re.compile(r"\(uptime:\s+(\d+)d,\s+(\d+)h\s+(\d+)m\s+(\d+)s\)")


class RespClient:
    """Minimal stdlib-only TCP RESP2 client to talk directly to local Capture Redis (<2ms)."""

    def __init__(self, host=REDIS_HOST, port=REDIS_PORT, password=REDIS_PASSWORD, timeout=1.5):
        self._sock = socket.create_connection((host, port), timeout=timeout)
        self._sock.settimeout(timeout)
        self._rfile = self._sock.makefile("rb")
        if password:
            self.command("AUTH", password)

    def close(self):
        try:
            self._rfile.close()
        except Exception:
            pass
        try:
            self._sock.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, _exc_type, _exc, _tb):
        self.close()

    def command(self, *args):
        chunks = [f"*{len(args)}\r\n".encode("utf-8")]
        for arg in args:
            b = str(arg).encode("utf-8")
            chunks.append(f"${len(b)}\r\n".encode("utf-8"))
            chunks.append(b + b"\r\n")
        self._sock.sendall(b"".join(chunks))
        return self._read_reply()

    def _read_reply(self):
        line = self._rfile.readline()
        if not line:
            raise ConnectionError("redis connection closed")
        prefix = line[:1]
        body = line[1:].rstrip(b"\r\n")
        if prefix == b"+":
            return body.decode("utf-8", errors="replace")
        if prefix == b"-":
            raise RuntimeError(body.decode("utf-8", errors="replace"))
        if prefix == b":":
            return int(body)
        if prefix == b"$":
            length = int(body)
            if length < 0:
                return None
            data = self._rfile.read(length + 2)
            return data[:length].decode("utf-8", errors="replace")
        if prefix == b"*":
            count = int(body)
            if count < 0:
                return None
            return [self._read_reply() for _ in range(count)]
        raise ValueError(f"unexpected RESP prefix: {prefix!r}")


def run_cmd(args, timeout=3.0):
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout)
        return p.returncode, p.stdout
    except Exception as e:
        return -1, str(e)


def _delta_nonneg(curr, prev):
    if curr is None or prev is None:
        return None
    if curr < prev:
        return curr
    return curr - prev


def parse_latest_stats(path):
    res = {}
    uptime_sec = None
    if not os.path.exists(path):
        return res, 0, uptime_sec
    sz = os.path.getsize(path)
    with open(path, "rb") as f:
        f.seek(max(0, sz - 131072))
        tail = f.read().decode("utf-8", errors="replace")
    blocks = tail.split("Date: ")
    if len(blocks) < 2:
        return res, sz, uptime_sec
    lines = blocks[-1].splitlines()
    if lines:
        m = _UPTIME_RE.search(lines[0])
        if m:
            d, h, mn, sc = (int(g) for g in m.groups())
            uptime_sec = d * 86400 + h * 3600 + mn * 60 + sc
    wanted = {
        "capture.kernel_packets",
        "capture.kernel_drops",
        "decoder.tcp",
        "decoder.invalid",
        "decoder.event.afpacket.trunc_pkt",
        "tcp.sessions",
        "tcp.pkt_on_wrong_thread",
        "tcp.reassembly_gap",
        "tcp.reassembly_memuse",
        "flow.active",
        "flow.tcp",
        "flow.udp",
        "flow.emerg_mode_entered",
        "flow.memuse",
        "flow.mgr.full_hash_pass",
        "flow.recycler.recycled",
        "memcap.pressure",
        "memcap.pressure_max",
    }
    for line in lines[1:]:
        parts = [x.strip() for x in line.split("|")]
        if len(parts) >= 3 and parts[0] in wanted:
            try:
                res[parts[0]] = int(parts[2])
            except ValueError:
                pass
    return res, sz, uptime_sec


def read_nic_counters(iface, sys_net_root=SYS_NET_ROOT):
    stats_dir = os.path.join(sys_net_root, iface, "statistics")
    if not os.path.isdir(stats_dir):
        return None
    out = {}
    for name in ("rx_bytes", "rx_packets", "rx_dropped", "rx_errors", "rx_missed_errors"):
        p = os.path.join(stats_dir, name)
        try:
            with open(p, encoding="utf-8") as fh:
                out[name] = int(fh.read().strip())
        except Exception:
            pass
    return out if out else None


def read_proc_cpu_totals(path=PROC_STAT_PATH):
    try:
        with open(path, encoding="utf-8") as fh:
            parts = fh.readline().strip().split()
        if not parts or parts[0] != "cpu":
            return None
        nums = [int(x) for x in parts[1:]]
        idle = nums[3] + (nums[4] if len(nums) > 4 else 0)
        return sum(nums), idle
    except Exception:
        return None


def read_proc_meminfo(path=PROC_MEMINFO_PATH):
    try:
        vals = {}
        with open(path, encoding="utf-8") as fh:
            for ln in fh:
                parts = ln.split()
                if len(parts) >= 2 and parts[0].endswith(":"):
                    vals[parts[0][:-1]] = int(parts[1]) * 1024
        total = vals.get("MemTotal")
        avail = vals.get("MemAvailable", vals.get("MemFree"))
        if not total or avail is None:
            return None
        used = max(0, total - avail)
        return {
            "total_bytes": total,
            "used_bytes": used,
            "used_pct": round((used / float(total)) * 100.0, 2),
        }
    except Exception:
        return None


def read_disk_usage(path=DISK_CHECK_PATH):
    try:
        st = os.statvfs(path)
        total = st.f_blocks * st.f_frsize
        free = st.f_bavail * st.f_frsize
        if total <= 0:
            return None
        return {
            "total_bytes": total,
            "free_bytes": free,
            "free_pct": round((free / float(total)) * 100.0, 2),
        }
    except Exception:
        return None


def read_filter_meta(path=FILTER_CONFIG_PATH):
    try:
        if not os.path.exists(path):
            return {"version": None, "policyHash": None, "updatedAt": None}
        with open(path, encoding="utf-8") as fh:
            raw = fh.read()
        obj = json.loads(raw)
        if not isinstance(obj, dict):
            return {"version": None, "policyHash": None, "updatedAt": None}
        canonical = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return {
            "version": obj.get("version"),
            "policyHash": hashlib.sha256(canonical).hexdigest()[:12],
            "updatedAt": obj.get("updatedAt"),
        }
    except Exception:
        return {"version": None, "policyHash": None, "updatedAt": None}


def read_suricata_threads():
    rc, out = run_cmd(["pgrep", "-f", "/opt/suricata-cic/bin/suricata"], timeout=2.0)
    if rc != 0 or not out.strip():
        return None, 0.0, {}
    pid = out.strip().splitlines()[0]
    rss_kb = 0
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8") as fh:
            for ln in fh:
                if ln.startswith("VmRSS:"):
                    rss_kb = int(ln.split()[1])
                    break
    except Exception:
        pass
    clk_tck = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
    t_ticks = {}
    try:
        for tid in os.listdir(f"/proc/{pid}/task"):
            with open(f"/proc/{pid}/task/{tid}/stat", encoding="utf-8") as fh:
                st = fh.read()
            rp = st.rfind(")")
            comm = st[st.find("(") + 1 : rp]
            fields = st[rp + 2 :].split()
            t_ticks[f"{tid}:{comm}"] = (int(fields[11]) + int(fields[12])) / float(clk_tck)
    except Exception:
        pass
    return pid, rss_kb / 1024.0, t_ticks


def read_redis_metrics(client):
    """Collect Redis metrics over a single persistent TCP RESP connection (<2ms)."""
    m = {"ok": False}
    try:
        info_mem = client.command("INFO", "memory") or ""
        m["ok"] = True
        for ln in str(info_mem).splitlines():
            if ln.startswith("used_memory:"):
                m["used_memory_bytes"] = int(ln.split(":")[1].strip())
            elif ln.startswith("maxmemory:"):
                m["maxmemory_bytes"] = int(ln.split(":")[1].strip())
        if m.get("used_memory_bytes") is not None and m.get("maxmemory_bytes", 0) > 0:
            m["used_memory_pct"] = round((m["used_memory_bytes"] / float(m["maxmemory_bytes"])) * 100.0, 2)

        info_stats = client.command("INFO", "stats") or ""
        for ln in str(info_stats).splitlines():
            if ln.startswith("evicted_keys:"):
                try:
                    m["evicted_keys"] = int(ln.split(":")[1].strip())
                except ValueError:
                    pass

        clients_out = client.command("CLIENT", "LIST") or ""
        m["connected_clients"] = len([ln for ln in str(clients_out).splitlines() if ln.strip()])

        llen = client.command("LLEN", REDIS_QUEUE_KEY)
        if isinstance(llen, int):
            m["llen"] = llen
        proc_llen = client.command("LLEN", f"{REDIS_QUEUE_KEY}:processing")
        if isinstance(proc_llen, int):
            m["processing_llen"] = proc_llen

        # 100-flow sample for TLS extraction quality ratio
        sample = client.command("LRANGE", REDIS_QUEUE_KEY, 0, 99) or []
        if isinstance(sample, list):
            tls_n = like_tls_n = 0
            for ln in sample:
                if not ln:
                    continue
                try:
                    ap = json.loads(ln).get("app_proto")
                    if ap == "tls":
                        tls_n += 1
                    elif ap == "like-tls":
                        like_tls_n += 1
                except Exception:
                    pass
            if tls_n + like_tls_n > 0:
                m["tls_parse_ratio"] = round(tls_n / float(tls_n + like_tls_n), 4)
    except Exception:
        pass
    return m


def compute_combined_drop_rate(nic_pkts_d, nic_drops_d, kpkts_d, kdrops_d):
    """Combined cycle drop rate across NIC + Suricata AF_PACKET kernel ring."""
    drops = (nic_drops_d or 0) + (kdrops_d or 0)
    base_pkts = nic_pkts_d if nic_pkts_d is not None else kpkts_d
    if base_pkts is None:
        return None
    denom = base_pkts + drops
    if denom <= 0:
        return 0.0
    return round(min(1.0, drops / float(denom)), 6)


def load_prev():
    try:
        with open(STATE_FILE, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return {}


def save_state(st):
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f)
    os.replace(tmp, STATE_FILE)


def main():
    now = time.time()
    prev = load_prev()
    has_prev = isinstance(prev, dict) and "ts" in prev
    dt = max(1.0, now - prev.get("ts", now - 60.0))

    stats, stats_sz, uptime_sec = parse_latest_stats(STATS_LOG)
    suri_log_sz = os.path.getsize(SURICATA_LOG) if os.path.exists(SURICATA_LOG) else None
    nic_raw = read_nic_counters(IFACE)
    cpu_raw = read_proc_cpu_totals()
    mem_info = read_proc_meminfo()
    disk_info = read_disk_usage(DISK_CHECK_PATH)
    pcap_disk = read_disk_usage(PCAP_ROOT) if os.path.exists(PCAP_ROOT) else None
    filter_meta = read_filter_meta()
    pid, rss_mb_proc, t_ticks = read_suricata_threads()
    suri_mem_mb = round(rss_mb_proc, 1) if pid is not None else None

    redis_client = None
    rm = {"ok": False}
    try:
        redis_client = RespClient()
        rm = read_redis_metrics(redis_client)
    except Exception:
        rm = {"ok": False}

    # 1) NIC deltas & zero-traffic streak
    prev_nic = prev.get("nic") if isinstance(prev.get("nic"), dict) else {}
    rx_bytes_d = _delta_nonneg(nic_raw.get("rx_bytes") if nic_raw else None, prev_nic.get("rx_bytes"))
    rx_pkts_d = _delta_nonneg(nic_raw.get("rx_packets") if nic_raw else None, prev_nic.get("rx_packets"))
    rx_drops_d = _delta_nonneg(nic_raw.get("rx_dropped") if nic_raw else None, prev_nic.get("rx_dropped"))
    rx_errors_d = _delta_nonneg(nic_raw.get("rx_errors") if nic_raw else None, prev_nic.get("rx_errors"))
    rx_missed_d = _delta_nonneg(nic_raw.get("rx_missed_errors") if nic_raw else None, prev_nic.get("rx_missed_errors"))

    rx_mbps = round((rx_bytes_d * 8.0) / (dt * 1_000_000.0), 3) if (has_prev and rx_bytes_d is not None) else None
    rx_kpps = round(rx_pkts_d / (dt * 1_000.0), 3) if (has_prev and rx_pkts_d is not None) else None
    zero_traffic_streak = (prev.get("zero_traffic_streak", 0) + 1) if (has_prev and dt >= 30.0 and rx_pkts_d == 0) else 0

    # 2) Suricata engine deltas, deadlock & per-thread spin detection
    fm_pass = stats.get("flow.mgr.full_hash_pass", 0)
    recycled = stats.get("flow.recycler.recycled", 0)
    fm_stall_streak = prev.get("fm_stall_streak", 0)
    if pid is not None and prev.get("pid") == pid and dt >= 30.0:
        fm_stall_streak = (fm_stall_streak + 1) if (fm_pass == prev.get("fm_pass") and recycled == prev.get("recycled")) else 0
    else:
        fm_stall_streak = 0

    prev_ticks = prev.get("t_ticks", {})
    prev_spin = prev.get("spin_streak", {})
    spin_streak_map = {}
    max_thread_pct = 0.0
    max_thread_name = ""
    max_spin_streak = 0
    if prev.get("pid") == pid and dt >= 10.0:
        for k, cur_sec in t_ticks.items():
            if k in prev_ticks:
                pct = ((cur_sec - prev_ticks[k]) / dt) * 100.0
                if pct > max_thread_pct:
                    max_thread_pct = pct
                    max_thread_name = k
                if pct > 90.0:
                    st_cnt = prev_spin.get(k, 0) + 1
                    spin_streak_map[k] = st_cnt
                    if st_cnt > max_spin_streak:
                        max_spin_streak = st_cnt

    kpkts = stats.get("capture.kernel_packets")
    kdrops = stats.get("capture.kernel_drops", 0)
    kpkts_d = kdrops_d = flow_tcp_ps = flow_udp_ps = flow_emerg_d = None
    dec_invalid_d = trunc_pkt_d = wrong_thread_pct = gap_per_ssn = None

    if prev.get("pid") == pid and has_prev:
        kpkts_d = _delta_nonneg(kpkts, prev.get("kpkts"))
        kdrops_d = _delta_nonneg(kdrops, prev.get("kdrops"))
        ft_d = _delta_nonneg(stats.get("flow.tcp"), prev.get("flow_tcp"))
        fu_d = _delta_nonneg(stats.get("flow.udp"), prev.get("flow_udp"))
        if ft_d is not None:
            flow_tcp_ps = round(ft_d / dt, 2)
        if fu_d is not None:
            flow_udp_ps = round(fu_d / dt, 2)
        flow_emerg_d = _delta_nonneg(stats.get("flow.emerg_mode_entered", 0), prev.get("flow_emerg", 0))
        dec_invalid_d = _delta_nonneg(stats.get("decoder.invalid", 0), prev.get("decoder_invalid", 0))
        trunc_pkt_d = _delta_nonneg(stats.get("decoder.event.afpacket.trunc_pkt", 0), prev.get("afpacket_trunc", 0))

        d_tcp = _delta_nonneg(stats.get("decoder.tcp", 0), prev.get("decoder_tcp", 0))
        d_wt = _delta_nonneg(stats.get("tcp.pkt_on_wrong_thread", 0), prev.get("wrong_thread", 0))
        if d_tcp and d_wt is not None:
            wrong_thread_pct = round((d_wt / float(d_tcp)) * 100.0, 2)
        d_ssn = _delta_nonneg(stats.get("tcp.sessions", 0), prev.get("tcp_sessions", 0))
        d_gap = _delta_nonneg(stats.get("tcp.reassembly_gap", 0), prev.get("reasm_gap", 0))
        if d_ssn and d_gap is not None:
            gap_per_ssn = round(d_gap / float(d_ssn), 3)

    capture_kpps = round(kpkts_d / (dt * 1_000.0), 3) if kpkts_d is not None else None
    combined_drop_rate = compute_combined_drop_rate(rx_pkts_d, rx_drops_d, kpkts_d, kdrops_d) if has_prev else None

    # 3) Host CPU
    host_cpu_pct = None
    prev_cpu = prev.get("cpu")
    if cpu_raw is not None and isinstance(prev_cpu, list) and len(prev_cpu) == 2:
        d_tot = cpu_raw[0] - prev_cpu[0]
        d_idle = cpu_raw[1] - prev_cpu[1]
        if d_tot > 0:
            host_cpu_pct = round(max(0.0, min(100.0, (1.0 - d_idle / float(d_tot)) * 100.0)), 2)

    sampled_iso = datetime.fromtimestamp(now, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    payload = {
        "schemaVersion": TELEMETRY_SCHEMA_VERSION,
        "agentId": AGENT_ID,
        "hostname": socket.gethostname(),
        "sampledAt": sampled_iso,
        "sampledAtMs": int(now * 1000),
        "intervalSec": round(dt, 2),
        "nic": {
            "iface": IFACE,
            "available": nic_raw is not None,
            "rxMbps": rx_mbps,
            "rxKpps": rx_kpps,
            "rxPacketsDelta": rx_pkts_d,
            "rxDroppedDelta": rx_drops_d,
            "rxErrorsDelta": rx_errors_d,
            "rxMissedDelta": rx_missed_d,
            "zeroTrafficStreak": zero_traffic_streak,
        },
        "suricata": {
            "running": pid is not None,
            "pid": pid,
            "uptimeSec": uptime_sec,
            "memMb": suri_mem_mb,
            "captureKpps": capture_kpps,
            "kernelPacketsDelta": kpkts_d,
            "kernelDropsDelta": kdrops_d,
            "combinedDropRate": combined_drop_rate,
            "flowActive": stats.get("flow.active"),
            "flowTcpPerSec": flow_tcp_ps,
            "flowUdpPerSec": flow_udp_ps,
            "flowEmergDelta": flow_emerg_d,
            "memcapPressure": stats.get("memcap.pressure"),
            "memcapPressureMax": stats.get("memcap.pressure_max"),
            "flowMemuseBytes": stats.get("flow.memuse"),
            "tcpReassemblyMemuseBytes": stats.get("tcp.reassembly_memuse"),
            "maxThreadPct": round(max_thread_pct, 1),
            "maxThreadName": max_thread_name,
            "spinStreak": max_spin_streak,
            "fmStalled": fm_stall_streak >= 2,
            "fmStallStreak": fm_stall_streak,
        },
        "quality": {
            "wrongThreadPct": wrong_thread_pct,
            "gapPerSsn": gap_per_ssn,
            "tlsParseRatio": rm.get("tls_parse_ratio"),
            "decoderInvalidDelta": dec_invalid_d,
            "truncPktDelta": trunc_pkt_d,
        },
        "redis": {
            "ok": bool(rm.get("ok")),
            "key": REDIS_QUEUE_KEY,
            "queueLen": rm.get("llen"),
            "processingLen": rm.get("processing_llen"),
            "queueMaxLen": REDIS_QUEUE_MAXLEN,
            "usedMemoryBytes": rm.get("used_memory_bytes"),
            "maxMemoryBytes": rm.get("maxmemory_bytes"),
            "usedMemoryPct": rm.get("used_memory_pct"),
            "evictedKeys": rm.get("evicted_keys"),
            "connectedClients": rm.get("connected_clients"),
        },
        "host": {
            "cpuUsagePct": host_cpu_pct,
            "memTotalBytes": mem_info["total_bytes"] if mem_info else None,
            "memUsedBytes": mem_info["used_bytes"] if mem_info else None,
            "memUsedPct": mem_info["used_pct"] if mem_info else None,
            "diskFreePct": disk_info["free_pct"] if disk_info else None,
            "diskFreeBytes": disk_info["free_bytes"] if disk_info else None,
            "diskTotalBytes": disk_info["total_bytes"] if disk_info else None,
            "pcapDiskFreePct": pcap_disk["free_pct"] if pcap_disk else None,
            "suricataLogBytes": suri_log_sz,
            "statsLogBytes": stats_sz,
        },
        "filter": filter_meta,
    }

    line = json.dumps(payload, ensure_ascii=False)
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as lf:
            lf.write(line + "\n")
    except Exception:
        pass

    if redis_client is not None:
        try:
            if rm.get("ok"):
                redis_client.command("HSET", TELEMETRY_HASH_KEY, AGENT_ID, line)
        except Exception:
            pass
        finally:
            redis_client.close()

    save_state({
        "ts": now,
        "pid": pid,
        "fm_pass": fm_pass,
        "recycled": recycled,
        "fm_stall_streak": fm_stall_streak,
        "t_ticks": t_ticks,
        "spin_streak": spin_streak_map,
        "zero_traffic_streak": zero_traffic_streak,
        "nic": nic_raw,
        "kpkts": kpkts,
        "kdrops": kdrops,
        "flow_tcp": stats.get("flow.tcp"),
        "flow_udp": stats.get("flow.udp"),
        "flow_emerg": stats.get("flow.emerg_mode_entered", 0),
        "decoder_invalid": stats.get("decoder.invalid", 0),
        "afpacket_trunc": stats.get("decoder.event.afpacket.trunc_pkt", 0),
        "decoder_tcp": stats.get("decoder.tcp", 0),
        "wrong_thread": stats.get("tcp.pkt_on_wrong_thread", 0),
        "tcp_sessions": stats.get("tcp.sessions", 0),
        "reasm_gap": stats.get("tcp.reassembly_gap", 0),
        "cpu": list(cpu_raw) if cpu_raw is not None else None,
    })
    print(line)


if __name__ == "__main__":
    main()
