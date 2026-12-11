#!/usr/bin/env python3
"""
StreamTrident capture-host read-only watchdog (v3).
Checks 6 red-line health invariants every minute:
  1) FM#01 / FR#01 progression (stall detection)
  2) Per-thread Suricata CPU spin (>90% sustained for >=2 cycles)
  3) Suricata RSS (>2 GiB) & Redis used_memory (>512 MiB)
  4) Redis flags=O (MONITOR), aof_enabled!=0, LLEN backlog (>50k / processing >10k)
  5) NIC RX dropped delta & capture.kernel_drops delta
  6) stats.log size (>250 MiB) + wrong_thread_pct / tcp_gap_per_session / tls_parse_ratio

Strictly read-only with respect to business processes (never kills/restarts containers).
Exports best-effort heartbeat JSON to Redis key `streamtrident:capture:health` (TTL 180s)
and optional deduplicated webhook alerts (5-min cooldown).
"""
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.request

STATS_LOG = os.environ.get(
    "ST_WD_STATS_LOG",
    "/home/capture/streamtrident_cpu_capture_bundle/runtime/capture/suricata/logs/stats.log",
)
IFACE = os.environ.get("ST_WD_IFACE", "ens35")
REDIS_CONTAINER = os.environ.get("ST_WD_REDIS_CONTAINER", "streamtrident-redis")
SURI_CONTAINER = os.environ.get("ST_WD_SURI_CONTAINER", "streamtrident-suricata-cic")
STATE_FILE = os.environ.get("ST_WD_STATE_FILE", "/run/streamtrident-watchdog-state.json")
LOG_FILE = os.environ.get("ST_WD_LOG_FILE", "/var/log/streamtrident-watchdog.log")
WEBHOOK_URL = os.environ.get("WATCHDOG_WEBHOOK_URL", "").strip()
WEBHOOK_COOLDOWN_SEC = int(os.environ.get("WATCHDOG_WEBHOOK_COOLDOWN_SEC", "300"))
HEALTH_KEY = os.environ.get("ST_WD_HEALTH_KEY", "streamtrident:capture:health")
HEALTH_TTL = int(os.environ.get("ST_WD_HEALTH_TTL", "180"))


def run_cmd(args, timeout=3.0):
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout)
        return p.returncode, p.stdout
    except Exception as e:
        return -1, str(e)


def parse_latest_stats(path):
    res = {}
    if not os.path.exists(path):
        return res, 0
    sz = os.path.getsize(path)
    with open(path, "rb") as f:
        f.seek(max(0, sz - 65536))
        tail = f.read().decode("utf-8", errors="replace")
    blocks = tail.split("Date: ")
    if len(blocks) < 2:
        return res, sz
    wanted = {
        "capture.kernel_packets", "capture.kernel_drops",
        "decoder.tcp", "tcp.sessions", "tcp.pkt_on_wrong_thread", "tcp.reassembly_gap",
        "flow.active", "flow.memuse", "flow.mgr.full_hash_pass",
        "flow.mgr.flows_evicted", "flow.recycler.recycled",
        "app_layer.flow.tls", "app_layer.error.tls.gap",
    }
    for line in blocks[-1].splitlines()[1:]:
        parts = [x.strip() for x in line.split("|")]
        if len(parts) >= 3 and parts[0] in wanted:
            try:
                res[parts[0]] = int(parts[2])
            except ValueError:
                pass
    return res, sz


def read_nic_rx_dropped(iface):
    p = f"/sys/class/net/{iface}/statistics/rx_dropped"
    try:
        return int(open(p).read().strip())
    except Exception:
        return None


def read_suricata_threads():
    rc, out = run_cmd(["pgrep", "-f", "/opt/suricata-cic/bin/suricata"], timeout=2.0)
    if rc != 0 or not out.strip():
        return None, 0.0, {}
    pid = out.strip().splitlines()[0]
    rss_kb = 0
    try:
        for ln in open(f"/proc/{pid}/status"):
            if ln.startswith("VmRSS:"):
                rss_kb = int(ln.split()[1])
                break
    except Exception:
        pass
    # Read per-thread utime+stime (ticks)
    clk_tck = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
    t_ticks = {}
    try:
        for tid in os.listdir(f"/proc/{pid}/task"):
            st = open(f"/proc/{pid}/task/{tid}/stat").read()
            rp = st.rfind(")")
            comm = st[st.find("(") + 1 : rp]
            fields = st[rp + 2 :].split()
            utime = int(fields[11])
            stime = int(fields[12])
            t_ticks[f"{tid}:{comm}"] = (utime + stime) / float(clk_tck)
    except Exception:
        pass
    return pid, rss_kb / 1024.0, t_ticks


def read_container_mem_mb(name):
    rc, out = run_cmd(["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", name], timeout=4.0)
    if rc != 0 or not out.strip():
        return None
    tok = out.strip().split("/")[0].strip()
    try:
        if tok.endswith("GiB"):
            return float(tok[:-3]) * 1024.0
        if tok.endswith("MiB"):
            return float(tok[:-3])
        if tok.endswith("KiB"):
            return float(tok[:-3]) / 1024.0
    except ValueError:
        pass
    return None


def read_redis_metrics():
    m = {"ok": False}
    rc, out = run_cmd(["docker", "exec", REDIS_CONTAINER, "redis-cli", "INFO", "memory"], timeout=2.0)
    if rc != 0:
        return m
    m["ok"] = True
    for ln in out.splitlines():
        if ln.startswith("used_memory:"):
            m["used_memory_mb"] = round(int(ln.split(":")[1]) / (1024.0 * 1024.0), 2)
    rc, out = run_cmd(["docker", "exec", REDIS_CONTAINER, "redis-cli", "INFO", "persistence"], timeout=2.0)
    if rc == 0:
        for ln in out.splitlines():
            if ln.startswith("aof_enabled:"):
                m["aof_enabled"] = int(ln.split(":")[1])
    rc, out = run_cmd(["docker", "exec", REDIS_CONTAINER, "redis-cli", "CLIENT", "LIST"], timeout=2.0)
    if rc == 0:
        m["has_monitor"] = any("flags=O" in ln or "cmd=monitor" in ln for ln in out.splitlines())
    rc, out = run_cmd(["docker", "exec", REDIS_CONTAINER, "redis-cli", "LLEN", "suricata:cic_flow"], timeout=2.0)
    if rc == 0 and out.strip().isdigit():
        m["llen"] = int(out.strip())
    rc, out = run_cmd(["docker", "exec", REDIS_CONTAINER, "redis-cli", "LLEN", "suricata:cic_flow:processing"], timeout=2.0)
    if rc == 0 and out.strip().isdigit():
        m["processing_llen"] = int(out.strip())

    # Quick 100-flow sample for tls_parse_ratio
    rc, out = run_cmd(["docker", "exec", REDIS_CONTAINER, "redis-cli", "LRANGE", "suricata:cic_flow", "0", "99"], timeout=2.0)
    if rc == 0:
        tls_n = like_tls_n = 0
        for ln in out.splitlines():
            if not ln.strip():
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
    return m


def load_prev():
    try:
        return json.load(open(STATE_FILE))
    except Exception:
        return {}


def save_state(st):
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(st, f)
    os.replace(tmp, STATE_FILE)


def main():
    now = time.time()
    prev = load_prev()
    dt = max(1.0, now - prev.get("ts", now - 60.0))

    stats, stats_sz = parse_latest_stats(STATS_LOG)
    rx_dropped = read_nic_rx_dropped(IFACE)
    pid, rss_mb_proc, t_ticks = read_suricata_threads()
    suri_mem_mb = read_container_mem_mb(SURI_CONTAINER)
    if suri_mem_mb is None:
        suri_mem_mb = round(rss_mb_proc, 1)
    rm = read_redis_metrics()

    alerts = []
    severity = "OK"

    def add_alert(level, msg):
        nonlocal severity
        alerts.append(f"{level}: {msg}")
        if level == "CRITICAL":
            severity = "CRITICAL"
        elif level == "WARN" and severity == "OK":
            severity = "WARN"

    # 1) Suricata process & FM#01/FR#01 stall check
    fm_pass = stats.get("flow.mgr.full_hash_pass", 0)
    recycled = stats.get("flow.recycler.recycled", 0)
    fm_stall_streak = prev.get("fm_stall_streak", 0)
    if pid is None:
        add_alert("CRITICAL", "suricata process not found")
    elif prev.get("pid") == pid and dt >= 30.0:
        if fm_pass == prev.get("fm_pass") and recycled == prev.get("recycled"):
            fm_stall_streak += 1
        else:
            fm_stall_streak = 0
        if fm_stall_streak >= 2:
            add_alert("CRITICAL", f"FM#01/FR#01 stalled for {fm_stall_streak} cycles (pass={fm_pass}, recycled={recycled})")
    else:
        fm_stall_streak = 0

    # 2) Per-thread CPU spin (>90% sustained >=2 cycles)
    prev_ticks = prev.get("t_ticks", {})
    prev_spin = prev.get("spin_streak", {})
    spin_streak = {}
    max_thread_pct = 0.0
    max_thread_name = ""
    if prev.get("pid") == pid and dt >= 10.0:
        for k, cur_sec in t_ticks.items():
            if k in prev_ticks:
                pct = ((cur_sec - prev_ticks[k]) / dt) * 100.0
                if pct > max_thread_pct:
                    max_thread_pct = pct
                    max_thread_name = k
                if pct > 90.0:
                    spin_streak[k] = prev_spin.get(k, 0) + 1
                    if spin_streak[k] >= 2:
                        add_alert("CRITICAL", f"thread {k} spinning at {pct:.1f}% CPU for {spin_streak[k]} cycles")

    # 3) Memory thresholds
    if suri_mem_mb is not None and suri_mem_mb > 2048.0:
        add_alert("CRITICAL", f"suricata container mem {suri_mem_mb:.1f} MiB > 2048 MiB")
    elif suri_mem_mb is not None and suri_mem_mb > 1536.0:
        add_alert("WARN", f"suricata container mem {suri_mem_mb:.1f} MiB > 1536 MiB")

    # 4) Redis health
    if not rm.get("ok"):
        add_alert("CRITICAL", "streamtrident-redis unreachable")
    else:
        if rm.get("used_memory_mb", 0) > 512.0:
            add_alert("WARN", f"redis used_memory {rm['used_memory_mb']} MiB > 512 MiB")
        if rm.get("has_monitor"):
            add_alert("CRITICAL", "redis-cli MONITOR client detected (flags=O)")
        if rm.get("aof_enabled", 0) != 0:
            add_alert("WARN", "redis aof_enabled != 0")
        if rm.get("llen", 0) > 50000:
            add_alert("WARN", f"suricata:cic_flow LLEN={rm['llen']} > 50000")
        if rm.get("processing_llen", 0) > 10000:
            add_alert("WARN", f"suricata:cic_flow:processing LLEN={rm['processing_llen']} > 10000")

    # 5) NIC & kernel drops delta
    rx_drops_delta = 0
    if rx_dropped is not None and prev.get("rx_dropped") is not None:
        rx_drops_delta = max(0, rx_dropped - prev["rx_dropped"])
        if rx_drops_delta > 0:
            add_alert("WARN", f"{IFACE} rx_dropped +{rx_drops_delta}")
    kdrops = stats.get("capture.kernel_drops", 0)
    kdrops_delta = 0
    if prev.get("pid") == pid and prev.get("kdrops") is not None:
        kdrops_delta = max(0, kdrops - prev["kdrops"])
        if kdrops_delta > 0:
            add_alert("WARN", f"capture.kernel_drops +{kdrops_delta}")

    # 6) stats.log size & parsing quality ratios
    stats_mb = round(stats_sz / (1024.0 * 1024.0), 2)
    if stats_mb > 250.0:
        add_alert("WARN", f"stats.log size {stats_mb} MiB > 250 MiB")

    wrong_thread_pct = None
    gap_per_ssn = None
    if prev.get("pid") == pid:
        d_tcp = stats.get("decoder.tcp", 0) - prev.get("decoder_tcp", 0)
        d_wt = stats.get("tcp.pkt_on_wrong_thread", 0) - prev.get("wrong_thread", 0)
        if d_tcp > 0 and d_wt >= 0:
            wrong_thread_pct = round((d_wt / float(d_tcp)) * 100.0, 2)
        d_ssn = stats.get("tcp.sessions", 0) - prev.get("tcp_sessions", 0)
        d_gap = stats.get("tcp.reassembly_gap", 0) - prev.get("reasm_gap", 0)
        if d_ssn > 0 and d_gap >= 0:
            gap_per_ssn = round(d_gap / float(d_ssn), 3)

    payload = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "status": severity,
        "alerts": alerts,
        "suricata_pid": pid,
        "suri_mem_mb": round(suri_mem_mb, 1) if suri_mem_mb is not None else None,
        "flow_active": stats.get("flow.active"),
        "fm_pass": fm_pass,
        "recycled": recycled,
        "max_thread_pct": round(max_thread_pct, 1),
        "max_thread": max_thread_name,
        "redis_mem_mb": rm.get("used_memory_mb"),
        "llen": rm.get("llen"),
        "processing_llen": rm.get("processing_llen"),
        "rx_drops_delta": rx_drops_delta,
        "kernel_drops_delta": kdrops_delta,
        "wrong_thread_pct": wrong_thread_pct,
        "gap_per_ssn": gap_per_ssn,
        "tls_parse_ratio": rm.get("tls_parse_ratio"),
        "stats_log_mb": stats_mb,
    }

    line = json.dumps(payload, ensure_ascii=False)
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as lf:
            lf.write(line + "\n")
    except Exception:
        pass

    # Write journald on non-OK or every 5 min
    last_journal = prev.get("last_journal", 0)
    if severity != "OK" or (now - last_journal >= 300):
        run_cmd(["logger", "-t", "streamtrident-watchdog", f"{severity} {line}"], timeout=2.0)
        last_journal = now

    # Best-effort downstream-visible Redis heartbeat (1s timeout)
    if rm.get("ok"):
        run_cmd(
            ["docker", "exec", REDIS_CONTAINER, "redis-cli", "SETEX", HEALTH_KEY, str(HEALTH_TTL), line],
            timeout=1.5,
        )

    # Optional webhook push with 5-min dedup per alert fingerprint
    last_wh_ts = prev.get("last_wh_ts", 0)
    last_wh_fp = prev.get("last_wh_fp", "")
    if WEBHOOK_URL and alerts:
        fp = hashlib.sha256("\n".join(sorted(alerts)).encode()).hexdigest()[:16]
        if fp != last_wh_fp or (now - last_wh_ts >= WEBHOOK_COOLDOWN_SEC):
            try:
                req = urllib.request.Request(
                    WEBHOOK_URL,
                    data=line.encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                urllib.request.urlopen(req, timeout=2.0).close()
                last_wh_ts = now
                last_wh_fp = fp
            except Exception:
                pass

    save_state({
        "ts": now,
        "pid": pid,
        "fm_pass": fm_pass,
        "recycled": recycled,
        "fm_stall_streak": fm_stall_streak,
        "t_ticks": t_ticks,
        "spin_streak": spin_streak,
        "rx_dropped": rx_dropped,
        "kdrops": kdrops,
        "decoder_tcp": stats.get("decoder.tcp", 0),
        "wrong_thread": stats.get("tcp.pkt_on_wrong_thread", 0),
        "tcp_sessions": stats.get("tcp.sessions", 0),
        "reasm_gap": stats.get("tcp.reassembly_gap", 0),
        "last_journal": last_journal,
        "last_wh_ts": last_wh_ts,
        "last_wh_fp": last_wh_fp,
    })
    print(line)


if __name__ == "__main__":
    main()
