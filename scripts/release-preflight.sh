#!/usr/bin/env bash
# 采集侧发版前置检查（G0 门禁）：
#   1. VERSION 存在且符合 SemVer；
#   2. 必需编排/配置/部署脚本存在；
#   3. 全部 Shell 脚本通过 bash -n 语法检查；
#   4. Python 控制面 Agent 与 Watchdog 通过 py_compile 语法检查；
#   5. 可选 --require-clean：校验 Git tracked 工作树干净；
#   6. 可选 --require-binary：校验 suricata 二进制已编译且为 ELF x86_64。
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REQUIRE_CLEAN=0
REQUIRE_BINARY=0

for arg in "$@"; do
  case "$arg" in
    --require-clean) REQUIRE_CLEAN=1 ;;
    --require-binary) REQUIRE_BINARY=1 ;;
    *) echo "Unknown argument: $arg" >&2; exit 2 ;;
  esac
done

FAILURES=0
fail() { printf '  FAIL: %s\n' "$*" >&2; FAILURES=$((FAILURES + 1)); }

VERSION_FILE="$ROOT_DIR/VERSION"
VERSION=""
if [ ! -f "$VERSION_FILE" ]; then
  fail "缺少 VERSION 文件"
else
  VERSION="$(tr -d '[:space:]' < "$VERSION_FILE")"
  if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
    fail "VERSION 不是合法 SemVer：${VERSION}"
  fi
fi

REQUIRED_FILES=(
  "collector/compose.yaml"
  "collector/config/capture.env"
  "collector/suricata/runtime/etc/suricata/suricata.yaml"
  "infra/redis/config/redis.yaml"
  "deploy/cpu_bundle/scripts/common.sh"
  "deploy/cpu_bundle/scripts/install.sh"
  "deploy/cpu_bundle/scripts/start-capture.sh"
  "deploy/cpu_bundle/scripts/stop-capture.sh"
  "deploy/cpu_bundle/scripts/check-capture.sh"
  "deploy/cpu_bundle/scripts/update-capture.sh"
  "deploy/cpu_bundle/scripts/upgrade-capture.sh"
  "scripts/build-suricata.sh"
)
for rel in "${REQUIRED_FILES[@]}"; do
  [ -f "$ROOT_DIR/$rel" ] || fail "缺少必需文件：$rel"
done

# Shell 语法检查
SH_COUNT=0
while IFS= read -r sh_file; do
  SH_COUNT=$((SH_COUNT + 1))
  bash -n "$sh_file" || fail "Shell 语法错误：${sh_file#$ROOT_DIR/}"
done < <(find "$ROOT_DIR/scripts" "$ROOT_DIR/deploy" "$ROOT_DIR/collector" -maxdepth 3 -type f -name '*.sh' | sort)

# Python 语法检查（Agent 与 Watchdog）
PY_COUNT=0
if command -v python3 >/dev/null 2>&1; then
  while IFS= read -r py_file; do
    PY_COUNT=$((PY_COUNT + 1))
    python3 -B -m py_compile "$py_file" || fail "Python 语法错误：${py_file#$ROOT_DIR/}"
  done < <(find "$ROOT_DIR/collector" -maxdepth 3 -type f -name '*.py' | sort)
fi

if [ "$REQUIRE_CLEAN" = "1" ]; then
  if [ -n "$(git -C "$ROOT_DIR" status --porcelain --untracked-files=no)" ]; then
    fail "Git 工作树存在未提交改动，请先提交后再发版"
  fi
fi

if [ "$REQUIRE_BINARY" = "1" ]; then
  SURICATA_BIN="$ROOT_DIR/collector/suricata/runtime/bin/suricata"
  if [ ! -x "$SURICATA_BIN" ]; then
    fail "缺少已编译的 Suricata 二进制：collector/suricata/runtime/bin/suricata（请先执行 scripts/build-suricata.sh）"
  elif command -v file >/dev/null 2>&1; then
    if ! file "$SURICATA_BIN" | grep -qiE 'ELF 64-bit.*x86-64'; then
      fail "Suricata 二进制不是 Linux x86_64 ELF：$(file "$SURICATA_BIN")"
    fi
  fi
fi

printf '[capture-preflight] version=%s sh_checked=%d py_checked=%d\n' "${VERSION:-unknown}" "$SH_COUNT" "$PY_COUNT"
if [ "$FAILURES" -gt 0 ]; then
  printf '[capture-preflight] FAILED (%d errors)\n' "$FAILURES" >&2
  exit 1
fi
printf '[capture-preflight] PASS\n'
