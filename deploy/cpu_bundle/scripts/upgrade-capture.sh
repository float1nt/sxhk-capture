#!/usr/bin/env bash
# 采集侧幂等原地升级脚本：
#   1. 校验原安装目录存在（防止误装到新目录）；
#   2. 备份原 deploy.env 与 capture-filter.json 到 $TARGET_DIR/backups/；
#   3. 增量合并原 deploy.env 与新版默认模板（保留客户网卡/IP/Token/自定义参数，仅补齐新版新增键）；
#   4. 校验 SHA256SUMS、导入新镜像、同步 scripts/defaults/host-hardening，并执行 update-capture.sh。
#
# 用法：
#   TARGET_DIR=/opt/sxhk-capture bash scripts/upgrade-capture.sh [--merge-only]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUNDLE_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TARGET_DIR="${TARGET_DIR:-}"
MERGE_ONLY=0

for arg in "$@"; do
  case "$arg" in
    --merge-only) MERGE_ONLY=1 ;;
    *) ;;
  esac
done

die() { printf '!! [upgrade-capture] %s\n' "$*" >&2; exit 1; }
log() { printf '=== [upgrade-capture] %s\n' "$*"; }

# 增量合并 deploy.env：以旧文件为基底，追加新模板中缺失的 KEY=VALUE，绝不覆盖客户已有配置。
merge_env_file() {
  local old_env="$1"
  local new_tpl="$2"
  local out_env="$3"
  cp -a "$old_env" "$out_env"
  local added=0
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      ''|'#'*) continue ;;
    esac
    if [[ "$line" == *=* ]]; then
      local key="${line%%=*}"
      if ! grep -qE "^[[:space:]]*${key}=" "$old_env"; then
        if [ "$added" -eq 0 ]; then
          printf '\n# --- Added by upgrade-capture.sh (%s) ---\n' "$(date +%Y-%m-%d)" >> "$out_env"
        fi
        printf '%s\n' "$line" >> "$out_env"
        added=$((added + 1))
      fi
    fi
  done < "$new_tpl"
  printf '%s' "$added"
}

[ -n "$TARGET_DIR" ] || die "请指定原采集端安装目录：TARGET_DIR=/opt/sxhk-capture bash scripts/upgrade-capture.sh"
[ -f "$TARGET_DIR/deploy.env" ] || die "未找到原配置：$TARGET_DIR/deploy.env，请确认 TARGET_DIR 正确"
[ -f "$BUNDLE_ROOT/deploy.env" ] || die "新版包缺少默认配置模板：$BUNDLE_ROOT/deploy.env"

TS="$(date +%Y%m%d-%H%M%S)"
BACKUP_DIR="$TARGET_DIR/backups/pre-upgrade-$TS"
mkdir -p "$BACKUP_DIR"
chmod 700 "$TARGET_DIR/backups"
cp -a "$TARGET_DIR/deploy.env" "$BACKUP_DIR/deploy.env"
if [ -f "$TARGET_DIR/runtime/capture/suricata/config/capture-filter.json" ]; then
  cp -a "$TARGET_DIR/runtime/capture/suricata/config/capture-filter.json" "$BACKUP_DIR/capture-filter.json"
fi
log "1/4 已备份原配置至：$BACKUP_DIR"

MERGED_TMP="$(mktemp "${TMPDIR:-/tmp}/capture-env-merged-XXXXXXXX")"
trap 'rm -f "$MERGED_TMP"' EXIT
ADDED_KEYS="$(merge_env_file "$TARGET_DIR/deploy.env" "$BUNDLE_ROOT/deploy.env" "$MERGED_TMP")"
mv "$MERGED_TMP" "$TARGET_DIR/deploy.env"
log "2/4 已保留原有 deploy.env（补齐新版新增配置项：${ADDED_KEYS} 项）"

if [ "$MERGE_ONLY" = "1" ]; then
  log "已启用 --merge-only，跳过镜像加载与重启"
  exit 0
fi

log "3/4 导入新版镜像并更新脚本/模板"
bash "$BUNDLE_ROOT/scripts/install.sh"

mkdir -p "$TARGET_DIR/scripts" "$TARGET_DIR/defaults"
cp -a "$BUNDLE_ROOT/scripts/." "$TARGET_DIR/scripts/"
cp -a "$BUNDLE_ROOT/defaults/." "$TARGET_DIR/defaults/"
if [ -d "$BUNDLE_ROOT/host-hardening" ]; then
  mkdir -p "$TARGET_DIR/host-hardening"
  cp -a "$BUNDLE_ROOT/host-hardening/." "$TARGET_DIR/host-hardening/"
fi
chmod +x "$TARGET_DIR/scripts/"*.sh

log "4/4 重建运行配置并重启采集栈"
(cd "$TARGET_DIR" && bash ./scripts/update-capture.sh)
if [ -x "$TARGET_DIR/scripts/check-capture.sh" ]; then
  (cd "$TARGET_DIR" && bash ./scripts/check-capture.sh) || log "warn: 自检未通过，请查看容器日志确认网卡流量状态"
fi
log "采集侧升级完成"
