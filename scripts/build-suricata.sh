#!/usr/bin/env bash
set -euo pipefail

# Build Suricata 8.0.4 (CIC + TFLab + JA4 + Redis hiredis) from ./suricata-src
# and install the stripped binary to ./collector/suricata/runtime/bin/suricata.
# Run on target Linux x86_64 host (or Ubuntu 22.04 build container).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_DIR="${ROOT_DIR}/suricata-src"
OUT_BIN="${ROOT_DIR}/collector/suricata/runtime/bin/suricata"
OUT_BPF="${ROOT_DIR}/collector/suricata/runtime/ebpf/sxhk_sym_lb.bpf"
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
  --enable-ebpf \
  --disable-gccmarch-native

make -j"$JOBS"

install -d "$(dirname "$OUT_BIN")" "$(dirname "$OUT_BPF")"
cp -f "${SRC_DIR}/src/suricata" "$OUT_BIN"
strip "$OUT_BIN"
chmod 0755 "$OUT_BIN"

# Compile symmetric 5-tuple eBPF socket filter load balancer (hardware/VLAN agnostic)
if command -v clang >/dev/null 2>&1; then
  clang -O2 -Wall -target bpf \
    -I"${SRC_DIR}/ebpf" \
    -I/usr/include/x86_64-linux-gnu \
    -c "${SRC_DIR}/ebpf/sxhk_sym_lb.c" \
    -o "$OUT_BPF"
  chmod 0644 "$OUT_BPF"
  echo "Built eBPF load balancer: $OUT_BPF"
else
  echo "WARNING: clang not found; skipped compiling $OUT_BPF" >&2
fi

echo "Built Suricata binary: $OUT_BIN"
sha256sum "$OUT_BIN" "$OUT_BPF" 2>/dev/null || shasum -a 256 "$OUT_BIN"
