set -euo pipefail

# 仅打包采集侧 CPU bundle：suricata-cic + suricata-agent + redis-admin + redis。
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUTPUT_DIR="${1:-${ROOT_DIR}/dist}"
BUNDLE_NAME="${BUNDLE_NAME:-streamtrident_cpu_capture_bundle}"
RELEASE_TS="${RELEASE_TS:-$(date +%Y%m%d%H%M%S)}"
IMAGE_TAR="${BUNDLE_NAME}-images-${RELEASE_TS}.tar"
BUNDLE_OUTPUT="${OUTPUT_DIR}/${BUNDLE_NAME}-${RELEASE_TS}.tar.gz"
WORK_DIR="${OUTPUT_DIR}/capture_bundle_work"
BUNDLE_SOURCE_DIR="${ROOT_DIR}/deploy/cpu_bundle"
REDIS_ADMIN_IMAGE="streamtrident/redis-admin:local-${RELEASE_TS}"
SURICATA_CIC_IMAGE="streamtrident/suricata-cic:local-${RELEASE_TS}"
SURICATA_AGENT_IMAGE="streamtrident/suricata-agent:local-${RELEASE_TS}"
SURICATA_BIN="${ROOT_DIR}/collector/suricata/runtime/bin/suricata"

# 采集包面向 x86_64 采集机，强制 linux/amd64，避免本机 arm64 基础镜像缓存产出 arm64 包。
export DOCKER_DEFAULT_PLATFORM="${DOCKER_DEFAULT_PLATFORM:-linux/amd64}"

require_file() {
  local path="$1"
  if [ ! -f "${path}" ]; then
    echo "Missing required file: ${path}" >&2
    exit 2
  fi
}

# suricata-cic 镜像依赖自定义改版 suricata 二进制（被 .gitignore 排除，不随 git 同步）。
# 打包前必须已从编译机同步到 collector/suricata/runtime/bin/suricata。
require_file "${SURICATA_BIN}"

assert_image_amd64() {
  local image="$1"
  local arch=""
  if ! docker image inspect "${image}" >/dev/null 2>&1; then
    echo "Missing required image: ${image}" >&2
    exit 1
  fi
  arch="$(docker image inspect "${image}" --format '{{.Architecture}}')"
  if [[ "${arch}" != "amd64" ]]; then
    echo "${image} 架构是 ${arch}，安装包需要 linux/amd64（请用 DOCKER_DEFAULT_PLATFORM=linux/amd64 重编）。" >&2
    exit 1
  fi
}

require_file "${BUNDLE_SOURCE_DIR}/scripts/common.sh"
require_file "${BUNDLE_SOURCE_DIR}/scripts/install.sh"

mkdir -p "${OUTPUT_DIR}"
rm -rf "${WORK_DIR}"
mkdir -p "${WORK_DIR}/${BUNDLE_NAME}/images"

echo "[1/4] Building capture images"
# 使用 BuildKit 构建（不用 legacy builder），确保 DOCKER_DEFAULT_PLATFORM=linux/amd64 生效。
docker compose \
  -f "${ROOT_DIR}/collector/compose.yaml" \
  build redis-admin suricata-cic suricata-agent

# 构建后立即校验架构，防止 arm64 基础镜像缓存产出不可用包
assert_image_amd64 streamtrident/redis-admin:local
assert_image_amd64 streamtrident/suricata-cic:local
assert_image_amd64 streamtrident/suricata-agent:local

echo "[2/4] Tagging release images"
docker tag streamtrident/redis-admin:local "${REDIS_ADMIN_IMAGE}"
docker tag streamtrident/suricata-cic:local "${SURICATA_CIC_IMAGE}"
docker tag streamtrident/suricata-agent:local "${SURICATA_AGENT_IMAGE}"

assert_image_amd64 "${REDIS_ADMIN_IMAGE}"
assert_image_amd64 "${SURICATA_CIC_IMAGE}"
assert_image_amd64 "${SURICATA_AGENT_IMAGE}"

echo "[3/4] Saving capture image archive"
docker save \
  "${REDIS_ADMIN_IMAGE}" \
  "${SURICATA_CIC_IMAGE}" \
  "${SURICATA_AGENT_IMAGE}" \
  streamtrident/redis-admin:local \
  streamtrident/suricata-cic:local \
  streamtrident/suricata-agent:local \
  redis:7-alpine \
  -o "${WORK_DIR}/${BUNDLE_NAME}/images/${IMAGE_TAR}"

echo "[4/4] Assembling install bundle"
cp "${BUNDLE_SOURCE_DIR}/deploy.env" "${WORK_DIR}/${BUNDLE_NAME}/deploy.env"
mkdir -p "${WORK_DIR}/${BUNDLE_NAME}/scripts"
for script in common.sh install.sh start-capture.sh stop-capture.sh check-capture.sh update-capture.sh; do
  cp "${BUNDLE_SOURCE_DIR}/scripts/${script}" "${WORK_DIR}/${BUNDLE_NAME}/scripts/${script}"
done
mkdir -p "${WORK_DIR}/${BUNDLE_NAME}/defaults"
cp "${ROOT_DIR}/collector/suricata/runtime/etc/suricata/suricata.yaml" "${WORK_DIR}/${BUNDLE_NAME}/defaults/suricata.yaml"
cp "${ROOT_DIR}/infra/redis/config/redis.yaml" "${WORK_DIR}/${BUNDLE_NAME}/defaults/redis.yaml"

# 替换镜像 tag
sed -i \
  -e "s#streamtrident/redis-admin:local#${REDIS_ADMIN_IMAGE}#g" \
  -e "s#streamtrident/suricata-cic:local#${SURICATA_CIC_IMAGE}#g" \
  -e "s#streamtrident/suricata-agent:local#${SURICATA_AGENT_IMAGE}#g" \
  "${WORK_DIR}/${BUNDLE_NAME}/scripts/common.sh"
sed -i "s#streamtrident-cpu-images.tar#${IMAGE_TAR}#g" "${WORK_DIR}/${BUNDLE_NAME}/scripts/install.sh"

(
  cd "${WORK_DIR}/${BUNDLE_NAME}"
  FORCE_REGENERATE_RUNTIME=1 \
    RUNTIME_DIR="${WORK_DIR}/${BUNDLE_NAME}/runtime" \
    DEPLOY_ENV="${WORK_DIR}/${BUNDLE_NAME}/deploy.env" \
    bash -c '. scripts/common.sh; prepare_capture_runtime'
)

chmod +x "${WORK_DIR}/${BUNDLE_NAME}/scripts/"*.sh

# 开箱即用：runtime 由目标机 start-capture.sh 按目标机 deploy.env 现场生成，
# 不把打包机预生成的 runtime 打进包（否则目标机改 deploy.env 不生效）。
rm -rf "${WORK_DIR}/${BUNDLE_NAME}/runtime"/*

tar -czf "${BUNDLE_OUTPUT}" -C "${WORK_DIR}" "${BUNDLE_NAME}"
echo "Done: ${BUNDLE_OUTPUT}"
du -h "${BUNDLE_OUTPUT}" | awk '{print "Package size: " $1}'
