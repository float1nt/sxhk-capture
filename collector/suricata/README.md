# Suricata CIC Service

This service runs the modified Suricata binary and captures packets from a host
network interface. It emits CICFlowMeter-style `cic-flow` events directly to
Redis list `suricata:cic_flow` by default.

## Runtime

The image packages prebuilt runtime files from this repository:

- `runtime/bin/suricata`
- `runtime/etc/suricata/suricata.yaml`
- `runtime/etc/suricata/classification.config`
- `runtime/etc/suricata/reference.config`
- `runtime/rules/empty.rules`

The entrypoint generates a live Suricata config that enables Redis EVE output:

```text
network interface -> modified Suricata -> Redis list -> Trident worker
```

## Start

Set the capture interface and start the compose stack:

```bash
cd deploy
SURICATA_IFACE=eth0 make capture-start
```

Restart capture:

```bash
make capture-stop
SURICATA_IFACE=eth0 make capture-start
```

## Configuration

Environment variables:

- `SURICATA_IFACE`: host NIC to capture, default `eth0`
- `SURICATA_REDIS_HOST`: Redis host from host network, default `127.0.0.1`
- `REDIS_HOST_PORT`: Redis host port, default `16379`
- `SURICATA_REDIS_STREAM`: Redis queue key, default `suricata:cic_flow`
- `SURICATA_REDIS_OUTPUT_MODE`: Redis output mode, default `list`; set `stream` only for stream compatibility
- `SURICATA_REDIS_LIST_MAXLEN`: Redis list max length in `list` mode, default `100000`; set `0` to disable trimming
- `SURICATA_REDIS_STREAM_MAXLEN`: Redis stream maxlen when stream mode is enabled, default `1000000`
- `CIC_MODE`: CIC output mode, default `cic-flowmeter`
- `CIC_FLOW_TIMEOUT_US`: flow timeout, default `120000000`
- `CIC_ACTIVE_IDLE_THRESHOLD_US`: active/idle threshold, default `5000000`
- `CIC_PAYLOAD_SAMPLE_ENABLED`: 是否在 CIC 事件中输出 payload 样本，默认 `true`
- `CIC_PAYLOAD_SAMPLE_MAX_BYTES`: 每条 CIC 事件最多输出的 payload 样本字节数，默认 `256`
- `CIC_APP_PROTO_HINTS_ENABLED`: 对未确认但具备严格载荷特征的流输出 `like-tls/http/ssh`，默认 `true`
- `CIC_JA4_RAW_ENABLED`: 在 CIC Redis 事件中输出未哈希的 JA4 B/C 段，默认 `yes`
- `CIC_BEHAVIOR_ENABLED`: 是否在 CIC 事件中输出 `behavior` 行为特征块
  （TFLab Features 等价的 31 项单流测量，schema `tflab-features-v1`），默认 `no`。
  需要携带 behavior/token-seq 能力的新版 suricata 二进制；旧二进制下开启可能导致
  配置校验失败（见下「发布顺序」）。
- `CIC_TOKEN_SEQ_ENABLED`: 是否输出 `token_seq_b64/_events/_truncated/_schema`
  压缩事件 token 序列（ML 分类器输入，schema `tflab-tokens-v1`），默认 `no`
- `CIC_TOKEN_SEQ_MAX_EVENTS`: token 序列最大事件数，超出截断保留最老事件，默认 `96`
- `CIC_JA3_ENABLED`: 是否输出 `ja3` 指纹（低置信信号用，与 `ja4` 并列），默认 `no`

发布顺序：`CIC_BEHAVIOR_ENABLED` / `CIC_TOKEN_SEQ_ENABLED` / `CIC_JA3_ENABLED`
生成的 yaml 子键（`behavior-enabled` 等）需要新版二进制识别。先上线携带新能力的
二进制（开关保持 `no`），再开启开关；如果旧二进制对未知子键校验失败
（`suricata -T` 阶段退出），把对应开关改回 `no` 重启容器即可恢复。

开启 `CIC_BEHAVIOR_ENABLED` 时建议同步把 `CIC_PAYLOAD_SAMPLE_MAX_BYTES` 调到
`2048`：behavior 规则引擎的载荷标记（长 Cookie、C2 profile POST 等）需要扫描
流的前 2KB 载荷样本，256 字节不够。
- `SURICATA_CAPTURE_FILTER_CONFIG`: local capture-side BPF filter config, default `/etc/suricata-cic/capture-filter.json`
- `SURICATA_TCP_NEW_TIMEOUT`: TCP half-open flow timeout in seconds, default `30`
- `SURICATA_TCP_EMERGENCY_NEW_TIMEOUT`: emergency TCP half-open timeout in seconds, default `5`
- `SURICATA_RUNMODE`: Suricata runmode, default `workers`
- `SURICATA_EXTRA_ARGS`: extra Suricata CLI args

建议保留的压力相关默认值：

- `flow.memcap: 256 MiB`：采集侧遇到大量短失败连接时，可以减少不必要的
  flow eviction。
- `flow.hash-size: 262144` 和 `flow.prealloc: 50000`：让 flow 表在镜像突发流量
  下保持可用，避免频繁扩容和哈希冲突。
- `stream.memcap: 128 MiB`：给 TCP 会话跟踪更多空间，避免应用层识别过早掉队。
- `stream.reassembly.memcap: 512 MiB`：这是这个服务里最重要的应用层调优项，
  用来避免旧的 256 MiB 重组上限过早打满。

部署环境中建议保留的 CLI 覆盖参数：

半开 TCP timeout 建议保留：

```bash
SURICATA_TCP_NEW_TIMEOUT=30
SURICATA_TCP_EMERGENCY_NEW_TIMEOUT=5
```

这个值用于平衡两件事：避免大量半开连接长期占用 flow 状态，同时避免过早回收导致
应用层协议还没识别出来就输出 `unknown`。

```bash
SURICATA_EXTRA_ARGS="--set stream.reassembly.memcap=512MiB --set af-packet.0.snaplen=65561 --set af-packet.0.buffer-size=134217728 --set af-packet.0.ring-size=65536 --set af-packet.0.use-emergency-flush=yes"
```

不要用采集层 `snaplen` 来限制最终保存的 payload 样本大小。当前配置把
`af-packet.0.snaplen` 设为 `65561`，这是 Suricata 源码里的 `MAX_PACKET_SIZE`，
用于减少 AF_PACKET 输入截断；最终输出样本大小由 `CIC_PAYLOAD_SAMPLE_MAX_BYTES=256`
单独限制。采集层截断会让 Suricata 看到 `ipv4.trunc_pkt`，从而影响 payload 计数、
TCP 重组和应用层协议识别。

Optional local capture filter file example:

```json
{
  "enabled": true,
  "sourceIpRanges": [{"startIp": "172.16.0.0", "endIp": "172.16.255.255"}],
  "destIpRanges": [{"startIp": "0.0.0.0", "endIp": "255.255.255.255"}],
  "protocols": ["tcp", "udp", "icmp"],
  "extraBpf": "not arp and not broadcast and not multicast"
}
```

This file controls packet capture before Suricata creates flow state. It is
independent from `filter.json`, which only filters emitted `cic-flow` records.

Because the container uses `network_mode: host`, Redis is reached through the
host port (`127.0.0.1:${REDIS_HOST_PORT}`), not through the compose service name.

## Verify

```bash
cd deploy
make capture-logs
make capture-check
```

Or manually:

```bash
redis-cli -h 127.0.0.1 -p 16379 LLEN suricata:cic_flow
redis-cli -h 127.0.0.1 -p 16379 LRANGE suricata:cic_flow -1 -1
```
