# StreamTrident Capture-Host Hardening Assets

Production-verified host-level hardening scripts and systemd units for StreamTrident capture nodes (validated on `172.16.88.12`).

## Components

1. **Dynamic Port Guard (`streamtrident-capture-fw.sh` + `streamtrident-capture-fw.service`)**
   - Restricts Redis (`16379` -> DNAT `6379`) and `suricata-agent` (`19100`) to `lo`, `127.0.0.0/8`, dynamically discovered Docker Redis bridge/subnet, and `ST_FW_ALLOWED_CLIENTS` (default `172.16.88.180/32`).
   - Covers IPv4 `INPUT` (`ST_INPUT_GUARD`), IPv4 `DOCKER-USER` (`ST_DOCKER_GUARD`), and IPv6 `INPUT` (`ST_INPUT6_GUARD`).
   - Zero hardcoded container IPs; never touches SSH (`22`) or capture NIC IP/routes/MTU.
   - Rollback: `/usr/local/sbin/streamtrident-capture-fw.sh stop`.

2. **NIC Ring & Offload Tuning (`streamtrident-nic-tune.sh` + `streamtrident-nic-tune.service`)**
   - Expands capture NIC RX ring (`ST_CAPTURE_RX_RING`, default `4096`) idempotently and ensures `gro/lro/tso/gso` stay `off`.
   - Never modifies interface IP, routes, MTU, or `rxhash`.

3. **Read-Only Health Watchdog & Telemetry Collector (`streamtrident-capture-watchdog.py` + `.service` + `.timer`)**
   - Runs every 1 minute (`OnUnitActiveSec=60s`, stdlib-only); never auto-restarts containers.
   - Monitors 4-layer capture health: NIC throughput/zero-traffic/drops, `streamtrident-suricata-cic` RSS, per-thread CPU (`>= 90%` sustained spin detector), `flow.active` / `flow.emerg_mode_entered` / `memcap.pressure`, `flow.mgr.full_hash_pass` stall, `capture.kernel_drops` & incremental drop rate, `tcp.pkt_on_wrong_thread`, `tcp.reassembly_gap`, `tls_parse_ratio`, Redis memory / `LLEN` / `processing`, and host CPU / Mem / Disk / `suricata.log` size.
   - Publishes unified v2 multi-sensor JSON to Redis Hash `sxhk:capture:telemetry` (`HSET <agentId>`) and appends to `/var/log/streamtrident-watchdog.log`.

4. **Host Sysctl & Logrotate**
   - `/etc/sysctl.d/99-streamtrident-capture.conf`: `vm.swappiness = 1`
   - `/etc/logrotate.d/streamtrident-suricata-stats`: rotates both `stats.log` and `suricata.log` (`maxsize 200M`, `copytruncate`, `su sr sr`).
