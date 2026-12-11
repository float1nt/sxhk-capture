#!/usr/bin/env bash
# 采集侧标准化离线打包脚本（与分析侧 safety-agent-os release-lock.json 对齐）：
#   产物：
#     release/sxhk-capture-bundle-<ver>-x86_64.tar.zst
#     release/sxhk-capture-bundle-<ver>-x86_64.manifest.json
#     release/SHA256SUMS
#
#   若设置 RELEASE_ARTIFACT_ROOT=/srv/sxhk-artifacts，则自动复制到
#   $RELEASE_ARTIFACT_ROOT/capture/，供分析侧 CI 按 release-lock.json 直拉。
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(tr -d '[:space:]' < "$ROOT_DIR/VERSION")"
ARCH="${CAPTURE_ARCH:-x86_64}"
OUT_DIR="${1:-$ROOT_DIR/release}"
BUNDLE_DIR_NAME="sxhk-capture-bundle-${VERSION}"
BUNDLE_NAME="sxhk-capture-bundle-${VERSION}-${ARCH}.tar.zst"
BUNDLE_FILE="${OUT_DIR}/${BUNDLE_NAME}"
IMAGE_TAR="sxhk-capture-images-${VERSION}.tar"

export DOCKER_DEFAULT_PLATFORM="${DOCKER_DEFAULT_PLATFORM:-linux/amd64}"

die() { printf '!! [pack-capture] %s\n' "$*" >&2; exit 1; }
log() { printf '=== [pack-capture] %s\n' "$*"; }

hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

assert_image_amd64() {
  local image="$1"
  docker image inspect "$image" >/dev/null 2>&1 || die "缺少镜像：$image"
  local arch
  arch="$(docker image inspect "$image" --format '{{.Architecture}}')"
  [ "$arch" = "amd64" ] || die "镜像 $image 架构为 $arch，要求 amd64（请使用 DOCKER_DEFAULT_PLATFORM=linux/amd64）"
}

command -v docker >/dev/null 2>&1 || die "缺少 docker"
docker compose version >/dev/null 2>&1 || die "缺少 docker compose v2"
command -v zstd >/dev/null 2>&1 || die "缺少 zstd"

PREFLIGHT_ARGS=(--require-binary)
if [ "${ALLOW_DIRTY:-0}" != "1" ]; then
  PREFLIGHT_ARGS+=(--require-clean)
fi
bash "$ROOT_DIR/scripts/release-preflight.sh" "${PREFLIGHT_ARGS[@]}"

REVISION="$(git -C "$ROOT_DIR" rev-parse HEAD)"
TAG="v${VERSION}-${REVISION:0:12}"
REDIS_ADMIN_IMAGE="streamtrident/redis-admin:${TAG}"
SURICATA_CIC_IMAGE="streamtrident/suricata-cic:${TAG}"
SURICATA_AGENT_IMAGE="streamtrident/suricata-agent:${TAG}"

log "1/5 构建采集侧镜像（linux/amd64）"
docker compose -f "$ROOT_DIR/collector/compose.yaml" build redis-admin suricata-cic suricata-agent
assert_image_amd64 streamtrident/redis-admin:local
assert_image_amd64 streamtrident/suricata-cic:local
assert_image_amd64 streamtrident/suricata-agent:local

docker tag streamtrident/redis-admin:local "$REDIS_ADMIN_IMAGE"
docker tag streamtrident/suricata-cic:local "$SURICATA_CIC_IMAGE"
docker tag streamtrident/suricata-agent:local "$SURICATA_AGENT_IMAGE"

log "2/5 组装离线包目录"
STAGE="$(mktemp -d "${TMPDIR:-/tmp}/sxhk-capture-pack-XXXXXXXX")"
trap 'rm -rf "$STAGE"' EXIT
INNER="${STAGE}/${BUNDLE_DIR_NAME}"
mkdir -p "${INNER}/images" "${INNER}/scripts" "${INNER}/defaults" "${INNER}/host-hardening"

log "3/5 导出采集侧镜像归档 → ${IMAGE_TAR}"
docker save \
  "$REDIS_ADMIN_IMAGE" \
  "$SURICATA_CIC_IMAGE" \
  "$SURICATA_AGENT_IMAGE" \
  streamtrident/redis-admin:local \
  streamtrident/suricata-cic:local \
  streamtrident/suricata-agent:local \
  redis:7-alpine \
  -o "${INNER}/images/${IMAGE_TAR}"

# 以 collector/config/capture.env 为单一配置真相源
cp "$ROOT_DIR/collector/config/capture.env" "${INNER}/deploy.env"
cp -a "$ROOT_DIR/deploy/cpu_bundle/scripts/." "${INNER}/scripts/"
cp "$ROOT_DIR/collector/suricata/runtime/etc/suricata/suricata.yaml" "${INNER}/defaults/suricata.yaml"
cp "$ROOT_DIR/infra/redis/config/redis.yaml" "${INNER}/defaults/redis.yaml"
if [ -d "$ROOT_DIR/collector/host-hardening" ]; then
  cp -a "$ROOT_DIR/collector/host-hardening/." "${INNER}/host-hardening/"
fi

# 替换包内脚本引用的镜像标签与归档名（兼容 GNU/BSD sed）
sed -i.bak \
  -e "s#streamtrident/redis-admin:local#${REDIS_ADMIN_IMAGE}#g" \
  -e "s#streamtrident/suricata-cic:local#${SURICATA_CIC_IMAGE}#g" \
  -e "s#streamtrident/suricata-agent:local#${SURICATA_AGENT_IMAGE}#g" \
  "${INNER}/scripts/common.sh"
sed -i.bak "s#streamtrident-cpu-images.tar#${IMAGE_TAR}#g" "${INNER}/scripts/install.sh"
rm -f "${INNER}/scripts/common.sh.bak" "${INNER}/scripts/install.sh.bak"
chmod +x "${INNER}/scripts/"*.sh

cat > "${INNER}/release-manifest.json" <<EOF
{
  "schemaVersion": 1,
  "component": "sxhk-capture",
  "version": "${VERSION}",
  "revision": "${REVISION}",
  "arch": "${ARCH}",
  "builtAt": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "contracts": {
    "eventSchema": "tflab-features-v1",
    "tokenSeqSchema": "tflab-tokens-v1",
    "agentApiVersion": "v2",
    "telemetryKey": "streamtrident:capture:health"
  },
  "images": {
    "redisAdmin": "${REDIS_ADMIN_IMAGE}",
    "suricataCic": "${SURICATA_CIC_IMAGE}",
    "suricataAgent": "${SURICATA_AGENT_IMAGE}",
    "redis": "redis:7-alpine"
  }
}
EOF

# 生成包内 SHA256SUMS（供 install.sh / upgrade-capture.sh 校验）
(
  cd "${INNER}"
  : > SHA256SUMS
  for rel in "images/${IMAGE_TAR}" "deploy.env" "release-manifest.json" \
             "scripts/install.sh" "scripts/upgrade-capture.sh" "scripts/common.sh" \
             "scripts/start-capture.sh" "scripts/stop-capture.sh" "scripts/check-capture.sh" "scripts/update-capture.sh"; do
    printf '%s  %s\n' "$(hash_file "$rel")" "$rel" >> SHA256SUMS
  done
)

log "4/5 压缩生成 ${BUNDLE_NAME}"
mkdir -p "$OUT_DIR"
tar -C "$STAGE" -c "$BUNDLE_DIR_NAME" | zstd -3 -T0 -o "$BUNDLE_FILE" -f
BUNDLE_SHA="$(hash_file "$BUNDLE_FILE")"
cp "${INNER}/release-manifest.json" "${OUT_DIR}/sxhk-capture-bundle-${VERSION}-${ARCH}.manifest.json"
printf '%s  %s\n' "$BUNDLE_SHA" "$BUNDLE_NAME" > "${OUT_DIR}/SHA256SUMS"

log "5/5 打包完成：${BUNDLE_FILE} (sha256=${BUNDLE_SHA})"

if [ -n "${RELEASE_ARTIFACT_ROOT:-}" ]; then
  DEST_DIR="${RELEASE_ARTIFACT_ROOT}/capture"
  mkdir -p "$DEST_DIR"
  cp -f "$BUNDLE_FILE" "${DEST_DIR}/${BUNDLE_NAME}"
  cp -f "${OUT_DIR}/sxhk-capture-bundle-${VERSION}-${ARCH}.manifest.json" "${DEST_DIR}/"
  log "已发布至共享制品目录：${DEST_DIR}/${BUNDLE_NAME}"
fi

cat <<EOF

可同步至分析侧 safety-agent-os/scripts/release-payload/release-lock.json 的 capture 字段：
  "capture": {
    "version": "${VERSION}",
    "artifact": "capture/${BUNDLE_NAME}",
    "sha256": "${BUNDLE_SHA}",
    "upgradeRequired": true,
    "breakingProtocolChange": false,
    "eventSchema": "tflab-features-v1",
    "tokenSeqSchema": "tflab-tokens-v1",
    "agentApiVersion": "v2"
  }
EOF
