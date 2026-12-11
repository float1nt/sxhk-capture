#!/usr/bin/env bash
set -euo pipefail

# Build Suricata 8.0.4 (CIC + TFLab + JA4 + Redis hiredis) from ./suricata-src
# and install the stripped binary to ./collector/suricata/runtime/bin/suricata.
# Run on target Linux x86_64 host (or Ubuntu 22.04 build container).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_DIR="${ROOT_DIR}/suricata-src"
OUT_BIN="${ROOT_DIR}/collector/suricata/runtime/bin/suricata"
JOBS="${BUILD_JOBS:-$(nproc 2>/dev/null || echo 4)}"

cd "$SRC_DIR"
if [ ! -f configure ]; then
  ./autogen.sh
fi

./configure \
  --prefix=/opt/suricata-cic \
  --sysconfdir=/etc \
  --localstatedir=/var \
  --enable-hiredis \
  --disable-gccmarch-native

make -j"$JOBS"

install -d "$(dirname "$OUT_BIN")"
cp -f "${SRC_DIR}/src/suricata" "$OUT_BIN"
strip "$OUT_BIN"
chmod 0755 "$OUT_BIN"

echo "Built Suricata binary: $OUT_BIN"
sha256sum "$OUT_BIN" || shasum -a 256 "$OUT_BIN"
