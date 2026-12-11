#!/usr/bin/env bash
set -euo pipefail

# StreamTrident capture-host port guard (IPv4 INPUT + DOCKER-USER + IPv6 INPUT)
# Protects Redis (16379 -> DNAT 6379) and suricata-agent (19100) without hardcoding
# container IPs or touching SSH (22) / ens35 IP / MTU.

ALLOWED_CLIENTS="${ST_FW_ALLOWED_CLIENTS:-172.16.88.180/32}"
REDIS_CONTAINER="${ST_FW_REDIS_CONTAINER:-streamtrident-redis}"

resolve_docker_net() {
  local net_id=""
  local subnet=""
  if command -v docker >/dev/null 2>&1; then
    net_id="$(docker inspect "$REDIS_CONTAINER" --format '{{range .NetworkSettings.Networks}}{{.NetworkID}}{{end}}' 2>/dev/null | head -n1 || true)"
    if [ -n "$net_id" ]; then
      subnet="$(docker network inspect "$net_id" --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}' 2>/dev/null | head -n1 || true)"
    fi
  fi
  REDIS_BRIDGE=""
  if [ -n "$net_id" ]; then
    local candidate="br-${net_id:0:12}"
    if ip link show "$candidate" >/dev/null 2>&1; then
      REDIS_BRIDGE="$candidate"
    fi
  fi
  DOCKER_SUBNET="${subnet:-172.18.0.0/16}"
}

ensure_chain_v4() {
  local parent="$1"
  local chain="$2"
  iptables -N "$chain" 2>/dev/null || true
  iptables -F "$chain"
  if ! iptables -C "$parent" -j "$chain" 2>/dev/null; then
    iptables -I "$parent" 1 -j "$chain"
  fi
}

ensure_chain_v6() {
  local parent="$1"
  local chain="$2"
  ip6tables -N "$chain" 2>/dev/null || true
  ip6tables -F "$chain"
  if ! ip6tables -C "$parent" -j "$chain" 2>/dev/null; then
    ip6tables -I "$parent" 1 -j "$chain"
  fi
}

start_fw() {
  resolve_docker_net

  # 1) IPv4 INPUT guard (docker-proxy 16379 + host-mode suricata-agent 19100)
  ensure_chain_v4 INPUT ST_INPUT_GUARD
  iptables -A ST_INPUT_GUARD ! -p tcp -j RETURN
  iptables -A ST_INPUT_GUARD -p tcp -m multiport ! --dports 16379,19100 -j RETURN
  iptables -A ST_INPUT_GUARD -i lo -j ACCEPT
  iptables -A ST_INPUT_GUARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  iptables -A ST_INPUT_GUARD -s 127.0.0.0/8 -j ACCEPT
  iptables -A ST_INPUT_GUARD -s "$DOCKER_SUBNET" -j ACCEPT
  for cidr in $ALLOWED_CLIENTS; do
    iptables -A ST_INPUT_GUARD -s "$cidr" -j ACCEPT
  done
  iptables -A ST_INPUT_GUARD -p tcp -m multiport --dports 16379,19100 -j DROP
  iptables -A ST_INPUT_GUARD -j RETURN

  # 2) IPv4 DOCKER-USER guard (external DNAT 16379 -> container 6379, IP-agnostic)
  if iptables -L DOCKER-USER -n >/dev/null 2>&1; then
    ensure_chain_v4 DOCKER-USER ST_DOCKER_GUARD
    iptables -A ST_DOCKER_GUARD -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    if [ -n "$REDIS_BRIDGE" ]; then
      iptables -A ST_DOCKER_GUARD -i "$REDIS_BRIDGE" -j RETURN
    fi
    iptables -A ST_DOCKER_GUARD -s "$DOCKER_SUBNET" -j RETURN
    for cidr in $ALLOWED_CLIENTS; do
      iptables -A ST_DOCKER_GUARD -s "$cidr" -j RETURN
    done
    iptables -A ST_DOCKER_GUARD -p tcp -m conntrack --ctorigdstport 16379 -j DROP
    if [ -n "$REDIS_BRIDGE" ]; then
      iptables -A ST_DOCKER_GUARD -o "$REDIS_BRIDGE" -p tcp --dport 6379 -j DROP
    fi
    iptables -A ST_DOCKER_GUARD -j RETURN
  fi

  # 3) IPv6 INPUT guard (blocks [::]:16379 and [::]:19100 from non-loopback)
  if command -v ip6tables >/dev/null 2>&1; then
    ensure_chain_v6 INPUT ST_INPUT6_GUARD
    ip6tables -A ST_INPUT6_GUARD ! -p tcp -j RETURN
    ip6tables -A ST_INPUT6_GUARD -p tcp -m multiport ! --dports 16379,19100 -j RETURN
    ip6tables -A ST_INPUT6_GUARD -i lo -j ACCEPT
    ip6tables -A ST_INPUT6_GUARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    ip6tables -A ST_INPUT6_GUARD -s ::1/128 -j ACCEPT
    ip6tables -A ST_INPUT6_GUARD -p tcp -m multiport --dports 16379,19100 -j DROP
    ip6tables -A ST_INPUT6_GUARD -j RETURN
  fi

  echo "streamtrident-capture-fw started (bridge=${REDIS_BRIDGE:-<none>} subnet=${DOCKER_SUBNET} allowed=${ALLOWED_CLIENTS})"
}

stop_fw() {
  while iptables -D INPUT -j ST_INPUT_GUARD 2>/dev/null; do :; done
  iptables -F ST_INPUT_GUARD 2>/dev/null || true
  iptables -X ST_INPUT_GUARD 2>/dev/null || true

  while iptables -D DOCKER-USER -j ST_DOCKER_GUARD 2>/dev/null; do :; done
  iptables -F ST_DOCKER_GUARD 2>/dev/null || true
  iptables -X ST_DOCKER_GUARD 2>/dev/null || true

  if command -v ip6tables >/dev/null 2>&1; then
    while ip6tables -D INPUT -j ST_INPUT6_GUARD 2>/dev/null; do :; done
    ip6tables -F ST_INPUT6_GUARD 2>/dev/null || true
    ip6tables -X ST_INPUT6_GUARD 2>/dev/null || true
  fi
  echo "streamtrident-capture-fw stopped"
}

status_fw() {
  echo "=== ST_INPUT_GUARD ==="
  iptables -L ST_INPUT_GUARD -n -v 2>&1 || true
  echo "=== ST_DOCKER_GUARD ==="
  iptables -L ST_DOCKER_GUARD -n -v 2>&1 || true
  echo "=== ST_INPUT6_GUARD ==="
  ip6tables -L ST_INPUT6_GUARD -n -v 2>&1 || true
}

case "${1:-start}" in
  start) start_fw ;;
  stop) stop_fw ;;
  restart) stop_fw; start_fw ;;
  status) status_fw ;;
  *) echo "Usage: $0 {start|stop|restart|status}" >&2; exit 2 ;;
esac
