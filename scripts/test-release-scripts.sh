#!/usr/bin/env bash
# 采集侧发版脚本与升级防呆自动化测试（无需 Docker / root，可在任意 CI Runner 运行）。
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sxhk-capture-test-XXXXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

pass() { printf '  PASS: %s\n' "$*"; }
fail() { printf '  FAIL: %s\n' "$*" >&2; exit 1; }

echo "=== [1/3] 运行 release-preflight.sh"
bash "$ROOT_DIR/scripts/release-preflight.sh"
pass "release-preflight.sh 默认模式通过"

echo "=== [2/3] 测试 upgrade-capture.sh 增量合并 deploy.env 并保留客户配置"
BUNDLE="$TMP_DIR/bundle"
TARGET="$TMP_DIR/customer-capture"
mkdir -p "$BUNDLE/scripts" "$TARGET/runtime/capture/suricata/config"
cp "$ROOT_DIR/deploy/cpu_bundle/scripts/upgrade-capture.sh" "$BUNDLE/scripts/upgrade-capture.sh"
cp "$ROOT_DIR/collector/config/capture.env" "$BUNDLE/deploy.env"

cat > "$TARGET/deploy.env" <<'EOF'
SURICATA_IFACE=eth9
CAPTURE_HOST=10.1.2.3
TRIDENT_SURICATA_AGENT_TOKEN=customer-secret-token-xyz
EOF
printf '{"enabled":true,"protocols":["tcp"]}\n' > "$TARGET/runtime/capture/suricata/config/capture-filter.json"

TARGET_DIR="$TARGET" bash "$BUNDLE/scripts/upgrade-capture.sh" --merge-only

grep -qx 'SURICATA_IFACE=eth9' "$TARGET/deploy.env" || fail "客户 SURICATA_IFACE 被覆盖"
grep -qx 'CAPTURE_HOST=10.1.2.3' "$TARGET/deploy.env" || fail "客户 CAPTURE_HOST 被覆盖"
grep -qx 'TRIDENT_SURICATA_AGENT_TOKEN=customer-secret-token-xyz' "$TARGET/deploy.env" || fail "客户 Token 被覆盖"
grep -qx 'REDIS_MAXMEMORY=1gb' "$TARGET/deploy.env" || fail "新版新增键 REDIS_MAXMEMORY 未补齐"
grep -qx 'CIC_JA4_RAW_ENABLED=yes' "$TARGET/deploy.env" || fail "新版新增键 CIC_JA4_RAW_ENABLED 未补齐"
[ "$(find "$TARGET/backups" -name deploy.env | wc -l | tr -d ' ')" -ge 1 ] || fail "未生成 deploy.env 备份"
[ "$(find "$TARGET/backups" -name capture-filter.json | wc -l | tr -d ' ')" -ge 1 ] || fail "未生成 capture-filter.json 备份"
pass "upgrade-capture.sh 保留客户配置、补齐新键并完成备份"

echo "=== [3/3] 测试 upgrade-capture.sh 在缺失原安装时阻断"
EMPTY_TARGET="$TMP_DIR/empty"
mkdir -p "$EMPTY_TARGET"
if TARGET_DIR="$EMPTY_TARGET" bash "$BUNDLE/scripts/upgrade-capture.sh" --merge-only >/dev/null 2>&1; then
  fail "缺失原 deploy.env 时未阻断升级"
fi
pass "upgrade-capture.sh 缺失原安装时正确阻断"

echo "=== ALL CAPTURE RELEASE TESTS PASSED ==="
