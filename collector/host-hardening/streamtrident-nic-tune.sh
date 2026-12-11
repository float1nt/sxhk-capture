#!/usr/bin/env bash
set -euo pipefail

# StreamTrident capture NIC ring & offload tuning (safe: never touches IP, routes, or MTU)
IFACE="${ST_CAPTURE_IFACE:-ens35}"
TARGET_RX_RING="${ST_CAPTURE_RX_RING:-4096}"

if ! ip link show "$IFACE" >/dev/null 2>&1; then
  echo "streamtrident-nic-tune: interface $IFACE not found" >&2
  exit 1
fi

# Ensure capture offloads that distort packet inspection remain off (ignore unsupported flags)
ethtool -K "$IFACE" gro off lro off tso off gso off 2>/dev/null || true

# Expand RX ring buffer up to min(TARGET_RX_RING, hw_max) idempotently (works across 1024/2048/4096 NICs)
hw_max_rx="$(ethtool -g "$IFACE" 2>/dev/null | awk '/Pre-set maximums:/{f=1;next} /Current hardware settings:/{f=0} f && /^RX:/{print $2; exit}' || true)"
cur_rx="$(ethtool -g "$IFACE" 2>/dev/null | awk '/Current hardware settings:/{f=1;next} f && /^RX:/{print $2; exit}' || true)"
eff_rx="$TARGET_RX_RING"
if [ -n "$hw_max_rx" ] && [ "$hw_max_rx" -lt "$eff_rx" ] 2>/dev/null; then
  eff_rx="$hw_max_rx"
fi
if [ -n "$cur_rx" ] && [ "$cur_rx" != "$eff_rx" ]; then
  ethtool -G "$IFACE" rx "$eff_rx"
  echo "streamtrident-nic-tune: $IFACE RX ring $cur_rx -> $eff_rx (hw_max=${hw_max_rx:-unknown})"
else
  echo "streamtrident-nic-tune: $IFACE RX ring already ${cur_rx:-unknown} (hw_max=${hw_max_rx:-unknown})"
fi

# Verify interface stays UP
if ! ip link show "$IFACE" | grep -q "UP"; then
  ip link set "$IFACE" up
fi
