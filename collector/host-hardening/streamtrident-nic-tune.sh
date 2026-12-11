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

# Expand RX ring buffer to TARGET_RX_RING if not already set (idempotent: avoid unnecessary NIC reset)
cur_rx="$(ethtool -g "$IFACE" 2>/dev/null | awk '/Current hardware settings:/{f=1;next} f && /^RX:/{print $2; exit}' || true)"
if [ -n "$cur_rx" ] && [ "$cur_rx" != "$TARGET_RX_RING" ]; then
  ethtool -G "$IFACE" rx "$TARGET_RX_RING"
  echo "streamtrident-nic-tune: $IFACE RX ring $cur_rx -> $TARGET_RX_RING"
else
  echo "streamtrident-nic-tune: $IFACE RX ring already ${cur_rx:-unknown}"
fi

# Verify interface stays UP
if ! ip link show "$IFACE" | grep -q "UP"; then
  ip link set "$IFACE" up
fi
