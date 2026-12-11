#!/usr/bin/env bash
# 采集侧离线镜像导入脚本（由 install / upgrade 调用，无需外网）。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUNDLE_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
IMAGE_TAR="${IMAGE_TAR:-${BUNDLE_ROOT}/images/streamtrident-cpu-images.tar}"

die() { printf '!! [capture-install] %s\n' "$*" >&2; exit 1; }
log() { printf '=== [capture-install] %s\n' "$*"; }

command -v docker >/dev/null 2>&1 || die "缺少 docker 命令"
docker compose version >/dev/null 2>&1 || die "缺少 docker compose v2"

if [ -f "${BUNDLE_ROOT}/SHA256SUMS" ] && command -v sha256sum >/dev/null 2>&1; then
  log "校验 SHA256SUMS"
  (cd "${BUNDLE_ROOT}" && sha256sum -c SHA256SUMS) || die "SHA256SUMS 校验失败"
fi

if [ ! -f "${IMAGE_TAR}" ]; then
  shopt -s nullglob
  candidates=("${BUNDLE_ROOT}"/images/*.tar "${BUNDLE_ROOT}"/images/*.tar.zst)
  shopt -u nullglob
  [ "${#candidates[@]}" -eq 1 ] || die "images/ 下未找到唯一的镜像归档文件"
  IMAGE_TAR="${candidates[0]}"
fi

log "导入采集侧离线镜像：$(basename "${IMAGE_TAR}")"
case "${IMAGE_TAR}" in
  *.tar.zst)
    if command -v unzstd >/dev/null 2>&1; then
      unzstd -c "${IMAGE_TAR}" | docker load
    elif command -v zstd >/dev/null 2>&1; then
      zstd -dc "${IMAGE_TAR}" | docker load
    else
      die "缺少 zstd / unzstd，无法解压 ${IMAGE_TAR}"
    fi
    ;;
  *.tar)
    docker load -i "${IMAGE_TAR}"
    ;;
  *)
    die "不支持的镜像归档格式：${IMAGE_TAR}"
    ;;
esac

log "镜像导入完成"
