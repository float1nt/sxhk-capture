#!/usr/bin/env bash
set -euo pipefail

# TFLab 特征采集集成测试：behavior 特征块 + token 序列 + ja3。
# 流程：临时 Redis(list) -> 生成含新开关的 live yaml -> suricata -T 校验
#       -> -r 重放 pcap -> 断言 cic_flow 事件含新字段。
# SWITCHES=off 时只验证开关关闭的 yaml 能过 -T（字段缺席语义在旧二进制上
# 天然成立，新二进制上由本脚本 off 模式复核）。
# 依赖：新版 suricata 二进制（携带 behavior/token-seq/ja3 能力）。

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
SURICATA_BIN="${SURICATA_BIN:-$ROOT_DIR/collector/suricata/runtime/bin/suricata}"
BASE_CONF="${BASE_CONF:-$ROOT_DIR/collector/suricata/runtime/etc/suricata/suricata.yaml}"
CLASSIFICATION_CONF="${CLASSIFICATION_CONF:-$ROOT_DIR/collector/suricata/runtime/etc/suricata/classification.config}"
REFERENCE_CONF="${REFERENCE_CONF:-$ROOT_DIR/collector/suricata/runtime/etc/suricata/reference.config}"
RULES_FILE="${RULES_FILE:-$ROOT_DIR/collector/suricata/runtime/rules/empty.rules}"
PCAP="${PCAP:-$ROOT_DIR/suricata/qa/docker/pcaps/tls.pcap}"

REDIS_HOST="${REDIS_HOST:-127.0.0.1}"
REDIS_PORT="${REDIS_PORT:-16380}"
REDIS_KEY="${REDIS_KEY:-trident:test:cic_flow:feature_capture}"
REDIS_MODE="${REDIS_MODE:-list}"
SWITCHES="${SWITCHES:-on}"
KEEP_REDIS="${KEEP_REDIS:-0}"

WORK_DIR="${WORK_DIR:-$(mktemp -d /tmp/trident-cic-feat.XXXXXX)}"
LOG_DIR="$WORK_DIR/logs"
LIVE_CONF="$WORK_DIR/suricata-cic-feature.yaml"
REDIS_CONTAINER="trident-cic-feature-test-$$"
STARTED_REDIS=0

cleanup() {
  if [[ "$STARTED_REDIS" == "1" && "$KEEP_REDIS" != "1" ]]; then
    docker rm -f "$REDIS_CONTAINER" >/dev/null 2>&1 || true
  fi
  if [[ "${KEEP_WORK_DIR:-0}" != "1" ]]; then
    rm -rf "$WORK_DIR"
  else
    echo "kept work dir: $WORK_DIR"
  fi
}
trap cleanup EXIT

require_file() {
  local path="$1"
  if [[ ! -r "$path" ]]; then
    echo "missing readable file: $path" >&2
    exit 2
  fi
}

require_file "$SURICATA_BIN"
require_file "$BASE_CONF"
require_file "$CLASSIFICATION_CONF"
require_file "$REFERENCE_CONF"
require_file "$RULES_FILE"
require_file "$PCAP"
mkdir -p "$LOG_DIR"

if [[ "$SWITCHES" != "on" && "$SWITCHES" != "off" ]]; then
  echo "SWITCHES must be 'on' or 'off', got: $SWITCHES" >&2
  exit 2
fi

python_redis() {
  python3 - "$REDIS_HOST" "$REDIS_PORT" "$@" <<'PY'
import socket
import sys

host, port = sys.argv[1], int(sys.argv[2])
args = sys.argv[3:]

def encode(parts):
    out = [f"*{len(parts)}\r\n".encode()]
    for part in parts:
        data = str(part).encode()
        out.append(f"${len(data)}\r\n".encode())
        out.append(data + b"\r\n")
    return b"".join(out)

def read_line(sock):
    data = b""
    while not data.endswith(b"\r\n"):
        chunk = sock.recv(1)
        if not chunk:
            raise EOFError("redis closed connection")
        data += chunk
    return data[:-2]

def read_resp(sock):
    prefix = sock.recv(1)
    if not prefix:
        raise EOFError("redis closed connection")
    if prefix == b"+":
        return read_line(sock).decode()
    if prefix == b"-":
        raise RuntimeError(read_line(sock).decode())
    if prefix == b":":
        return int(read_line(sock))
    if prefix == b"$":
        size = int(read_line(sock))
        if size < 0:
            return None
        data = b""
        while len(data) < size:
            data += sock.recv(size - len(data))
        sock.recv(2)
        return data.decode(errors="replace")
    if prefix == b"*":
        return [read_resp(sock) for _ in range(int(read_line(sock)))]
    raise RuntimeError(f"unsupported redis prefix: {prefix!r}")

with socket.create_connection((host, port), timeout=3) as sock:
    sock.sendall(encode(args))
    result = read_resp(sock)

if isinstance(result, list):
    for item in result:
        print("" if item is None else item)
else:
    print("" if result is None else result)
PY
}

if ! python_redis PING >/dev/null 2>&1; then
  if ! command -v docker >/dev/null 2>&1; then
    echo "Redis is not reachable at $REDIS_HOST:$REDIS_PORT and docker is unavailable." >&2
    exit 2
  fi
  docker run --rm -d \
    --name "$REDIS_CONTAINER" \
    -p "$REDIS_HOST:$REDIS_PORT:6379" \
    redis:7-alpine >/dev/null
  STARTED_REDIS=1
  for _ in $(seq 1 30); do
    if python_redis PING >/dev/null 2>&1; then
      break
    fi
    sleep 0.2
  done
fi

python_redis DEL "$REDIS_KEY" >/dev/null

python3 - "$BASE_CONF" "$LIVE_CONF" "$REDIS_HOST" "$REDIS_PORT" "$REDIS_KEY" "$REDIS_MODE" "$SWITCHES" <<'PY'
import sys
from pathlib import Path

base, out, redis_host, redis_port, redis_key, redis_mode, switches = sys.argv[1:]
redis_mode = redis_mode.strip().lower()
if redis_mode not in {"list", "lpush", "stream", "xadd"}:
    raise SystemExit(f"unsupported REDIS_MODE: {redis_mode}")

feature_lines = []
if switches == "on":
    feature_lines = [
        "            behavior-enabled: yes",
        "            token-seq-enabled: yes",
        "            token-seq-max-events: 96",
        "            ja3-enabled: yes",
    ]

lines = Path(base).read_text(encoding="utf-8", errors="replace").splitlines()
result = []
skip = False
for line in lines:
    if line == "outputs:" and not skip:
        result.extend([
            "outputs:",
            "  - eve-log:",
            "      enabled: yes",
            "      filetype: redis",
            "      redis:",
            f"        server: {redis_host}",
            f"        port: {redis_port}",
            "        async: false",
            f"        mode: {redis_mode}",
            f"        key: {redis_key}",
            "      types:",
            "        - cic-flow:",
            "            enabled: yes",
            "            mode: cic-flowmeter",
            "            flow-timeout-us: 1000000",
            "            active-idle-threshold-us: 500000",
            "            payload-sample-enabled: true",
            "            payload-sample-max-bytes: 2048",
            "            app-proto-hints-enabled: true",
            "            ja4-raw-enabled: yes",
            *feature_lines,
            "  - stats:",
            "      enabled: yes",
            "      filename: stats.log",
            "      append: no",
            "      totals: yes",
            "      threads: no",
        ])
        skip = True
        continue
    if skip and line.startswith("# Logging configuration."):
        skip = False
    if not skip:
        result.append(line)

Path(out).write_text("\n".join(result) + "\n", encoding="utf-8")
PY

echo "suricata: $SURICATA_BIN"
sha256sum "$SURICATA_BIN"
echo "pcap: $PCAP"
echo "redis: $REDIS_HOST:$REDIS_PORT key=$REDIS_KEY mode=$REDIS_MODE switches=$SWITCHES"

# -T 校验是发布顺序风险（设计文档 §4.3）的第一道观察点：
# 旧二进制 + SWITCHES=on 在这里失败即说明未知子键 fatal，禁止错开发布。
"$SURICATA_BIN" -T -c "$LIVE_CONF" -l "$LOG_DIR" \
  -S "$RULES_FILE" \
  --set "classification-file=$CLASSIFICATION_CONF" \
  --set "reference-config-file=$REFERENCE_CONF" >/dev/null

if [[ "$SWITCHES" == "off" ]]; then
  echo "PASS: feature switches off config passes suricata -T"
  exit 0
fi

"$SURICATA_BIN" -r "$PCAP" -c "$LIVE_CONF" -l "$LOG_DIR" -k none \
  -S "$RULES_FILE" \
  --set "classification-file=$CLASSIFICATION_CONF" \
  --set "reference-config-file=$REFERENCE_CONF" >/dev/null

python3 - "$REDIS_HOST" "$REDIS_PORT" "$REDIS_KEY" "$REDIS_MODE" <<'PY'
import base64
import json
import socket
import sys

host, port, key, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4].lower()

def encode(parts):
    out = [f"*{len(parts)}\r\n".encode()]
    for part in parts:
        data = str(part).encode()
        out.append(f"${len(data)}\r\n".encode())
        out.append(data + b"\r\n")
    return b"".join(out)

def read_line(sock):
    data = b""
    while not data.endswith(b"\r\n"):
        chunk = sock.recv(1)
        if not chunk:
            raise EOFError("redis closed connection")
        data += chunk
    return data[:-2]

def read_resp(sock):
    prefix = sock.recv(1)
    if not prefix:
        raise EOFError("redis closed connection")
    if prefix == b"+":
        return read_line(sock).decode()
    if prefix == b"-":
        raise RuntimeError(read_line(sock).decode())
    if prefix == b":":
        return int(read_line(sock))
    if prefix == b"$":
        size = int(read_line(sock))
        if size < 0:
            return None
        data = b""
        while len(data) < size:
            data += sock.recv(size - len(data))
        sock.recv(2)
        return data.decode(errors="replace")
    if prefix == b"*":
        return [read_resp(sock) for _ in range(int(read_line(sock)))]
    raise RuntimeError(f"unsupported redis prefix: {prefix!r}")

def redis(*parts):
    with socket.create_connection((host, port), timeout=3) as sock:
        sock.sendall(encode(parts))
        return read_resp(sock)

kind = redis("TYPE", key)
if kind == "none":
    print("FAIL: no Redis events were written")
    sys.exit(1)

if kind == "list":
    rows = redis("LRANGE", key, "0", "-1")
elif kind == "stream":
    entries = redis("XRANGE", key, "-", "+")
    rows = []
    for entry in entries:
        fields = entry[1]
        pairs = dict(zip(fields[0::2], fields[1::2]))
        rows.append(pairs.get("message") or pairs.get("data") or json.dumps(pairs))
else:
    print(f"FAIL: unexpected Redis key type: {kind}")
    sys.exit(1)

events = []
parse_failed = 0
for row in rows:
    try:
        payload = json.loads(row)
    except Exception:
        parse_failed += 1
        continue
    if payload.get("event_type") == "cic_flow":
        events.append(payload)

print(f"raw_rows={len(rows)} cic_flow_events={len(events)} parse_failed={parse_failed}")
if not events:
    print("FAIL: Redis has rows, but no cic_flow events")
    sys.exit(1)

BEHAVIOR_KEYS = {
    "schema", "exchanges", "records", "req_bytes", "resp_bytes",
    "big_req", "chunks_8225", "small_c", "small_s", "interval_c", "interval_s",
    "raw_small_c", "raw_small_s", "raw_interval_c", "raw_interval_s",
    "first_c", "first_s", "exch_interval", "raw_c_bytes", "raw_s_bytes",
    "tls13", "tls_detected", "sni", "is_udp",
}

errors = []
with_behavior = 0
with_token_seq = 0
with_ja3 = 0

for event in events:
    behavior = event.get("behavior")
    if behavior is None:
        errors.append(f"flow {event.get('flow_id')}: missing behavior block")
    else:
        with_behavior += 1
        if not isinstance(behavior, dict):
            errors.append(f"flow {event.get('flow_id')}: behavior is not an object")
        else:
            if behavior.get("schema") != "tflab-features-v1":
                errors.append(f"flow {event.get('flow_id')}: behavior.schema={behavior.get('schema')!r}")
            missing = BEHAVIOR_KEYS - set(behavior.keys())
            if missing:
                errors.append(f"flow {event.get('flow_id')}: behavior missing keys: {sorted(missing)}")

    token_b64 = event.get("token_seq_b64")
    if token_b64 is None:
        errors.append(f"flow {event.get('flow_id')}: missing token_seq_b64")
    else:
        with_token_seq += 1
        n = event.get("token_seq_events")
        if not isinstance(n, int) or n < 1 or n > 96:
            errors.append(f"flow {event.get('flow_id')}: bad token_seq_events={n!r}")
        try:
            raw = base64.b64decode(token_b64, validate=True)
        except Exception as exc:
            errors.append(f"flow {event.get('flow_id')}: token_seq_b64 not valid base64: {exc}")
            raw = b""
        if raw and len(raw) != n * 2:
            errors.append(
                f"flow {event.get('flow_id')}: token bytes={len(raw)} != events*2={n * 2}"
            )
        if raw:
            reserved_bits_bad = [b for b in raw if b & 0x3F]
            if reserved_bits_bad:
                errors.append(f"flow {event.get('flow_id')}: token reserved bits not zero")
        if event.get("token_seq_schema") != "tflab-tokens-v1":
            errors.append(f"flow {event.get('flow_id')}: token_seq_schema={event.get('token_seq_schema')!r}")
        if not isinstance(event.get("token_seq_truncated"), bool):
            errors.append(f"flow {event.get('flow_id')}: token_seq_truncated not bool")

    ja3 = event.get("ja3")
    if ja3 is None:
        errors.append(f"flow {event.get('flow_id')}: missing ja3")
    else:
        with_ja3 += 1
        if not isinstance(ja3, str) or len(ja3) != 32 or any(c not in "0123456789abcdef" for c in ja3.lower()):
            errors.append(f"flow {event.get('flow_id')}: ja3 not a 32-hex md5: {ja3!r}")

print(f"with_behavior={with_behavior} with_token_seq={with_token_seq} with_ja3={with_ja3}")

sample = events[0]
print("sample_behavior=" + json.dumps(sample.get("behavior", {}), ensure_ascii=False, sort_keys=True))
print("sample_token_seq=" + json.dumps({
    "token_seq_events": sample.get("token_seq_events"),
    "token_seq_truncated": sample.get("token_seq_truncated"),
    "token_seq_schema": sample.get("token_seq_schema"),
    "token_seq_b64_prefix": str(sample.get("token_seq_b64"))[:32],
}, ensure_ascii=False, sort_keys=True))

if errors:
    print(f"FAIL: {len(errors)} field errors")
    for line in errors[:10]:
        print("  " + line)
    sys.exit(1)
print("PASS: cic_flow events include behavior/token_seq/ja3 with valid shapes")
PY
