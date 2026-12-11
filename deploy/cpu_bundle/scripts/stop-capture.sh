#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
. "${SCRIPT_DIR}/common.sh"

if [ -f "${RUNTIME_DIR}/capture/compose.yaml" ]; then
  docker compose -f "${RUNTIME_DIR}/capture/compose.yaml" down
fi
echo "Capture stopped."
