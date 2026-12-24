#!/usr/bin/env bash
# NAT-lab connectivity matrix for LP-20 (P1.NET.3): two love-net peers, each
# behind its own NAT, and a relay on the "internet". Every run builds the
# topology fresh (new NAT state), starts the relay and the listener, and lets
# the dialer connect knowing only the listener's pins and relay. The dialer
# prints one JSON line with path classes, never addresses (LP-20-R9);
# ladder_summary.py checks that every run connected and logs the direct rate.
# Linux, root, iproute2, nftables; the peer from sim/natlab/peer.
#
#   sudo sim/natlab/ladder.sh run <nat-a> <nat-b> [runs] [timeout-s]
#   sudo sim/natlab/ladder.sh matrix [runs] [timeout-s]     every ordered pair
#   sudo sim/natlab/ladder.sh down
#     env: PEER=<path to love-natlab-peer>, NO_PORTMAP=1 turns port mapping off
#   NAT types: public full-cone restricted-cone port-restricted symmetric
#
# Addresses: the internet is 198.51.100.0/24 (TEST-NET-2) with the relay on
# .10 and NAT a and b on .1 and .2. NATed clients sit on 192.168.<1|2>.2; a
# public client gets 203.0.113.<18|34> (TEST-NET-3), routed without NAT.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PEER="${PEER:-$HERE/peer/target/release/love-natlab-peer}"
TYPES=(public full-cone restricted-cone port-restricted symmetric)
NS=(ll-inet ll-relay ll-nata ll-natb ll-a ll-b)
# Per run, a fresh private directory from mktemp (build): the relay writes
# the certificate both peers trust there.
WORK=
RELAY=198.51.100.10

nsx() { local ns=$1; shift; ip netns exec "$ns" "$@"; }
link() {
  ip link add "$2" netns "$1" type veth peer name "$4" netns "$3"
  nsx "$1" ip link set "$2" up
  nsx "$3" ip link set "$4" up
}
down() {
  pkill -f "$PEER" 2>/dev/null || true
  for ns in "${NS[@]}"; do ip netns del "$ns" 2>/dev/null || true; done
  [[ -n $WORK ]] && rm -rf "$WORK"
  WORK=
}

# lan <idx> <type>: "<client> <router> <prefix>" of side idx.
lan() {
  if [[ $2 == public ]]; then
    local base=$(($1 * 16))
    echo "203.0.113.$((base + 2)) 203.0.113.$((base + 1)) 203.0.113.$base/28"
  else
    echo "192.168.$1.2 192.168.$1.1 192.168.$1.0/24"
  fi
}

# side <a|b> <idx> <type>: client ll-<a|b> behind router ll-nat<a|b>, whose
# WAN address is 198.51.100.<idx>.
side() {
  local s=$1 i=$2 type=$3 nat=ll-nat$1 cli=ll-$1 wan=198.51.100.$2 c gw prefix
  read -r c gw prefix < <(lan "$i" "$type")
  link ll-inet "p$s" "$nat" wan
  nsx ll-inet ip link set "p$s" master br0
  nsx "$nat" ip addr add "$wan/24" dev wan
  link "$cli" eth0 "$nat" lan
  nsx "$cli" ip addr add "$c/${prefix#*/}" dev eth0
  nsx "$cli" ip route add default via "$gw"
  nsx "$nat" ip addr add "$gw/${prefix#*/}" dev lan
  nsx "$nat" sysctl -qw net.ipv4.ip_forward=1
  # 10 ms one way on each uplink: 20 ms round trip to the relay, 40 ms peer to peer.
  nsx "$nat" tc qdisc add dev wan root netem delay "${DELAY:-10ms}"
  # Translating NATs drop unsolicited inbound silently, as home routers do: a
  # rejected packet leaves a conntrack entry that can steal the port a later
  # outbound flow needs, which turns an endpoint-independent NAT symmetric.
  case $type in
    public) ;; # no translation; routes() makes the LAN reachable
    full-cone)
      nsx "$nat" nft -f - <<EON
table ip lab {
  chain post {
    type nat hook postrouting priority srcnat;
    oifname "wan" snat to $wan
  }
  chain pre {
    type nat hook prerouting priority dstnat;
    iifname "wan" udp dport 1024-65535 dnat to $c
  }
}
EON
      ;;
    restricted-cone)
      nsx "$nat" nft -f - <<EON
table ip lab {
  set sent {
    type ipv4_addr . inet_service
    flags timeout
    timeout 2m
  }
  chain track {
    type filter hook forward priority filter; policy accept;
    iifname "lan" meta l4proto udp update @sent { ip daddr . udp sport }
  }
  chain post {
    type nat hook postrouting priority srcnat;
    oifname "wan" snat to $wan
  }
  chain pre {
    type nat hook prerouting priority dstnat;
    iifname "wan" ip saddr . udp dport @sent dnat to $c
  }
  chain input {
    type filter hook input priority filter;
    iifname "wan" ct state new drop
  }
}
EON
      ;;
    port-restricted)
      nsx "$nat" nft -f - <<EON
table ip lab {
  chain post {
    type nat hook postrouting priority srcnat;
    oifname "wan" snat to $wan
  }
  chain input {
    type filter hook input priority filter;
    iifname "wan" ct state new drop
  }
}
EON
      ;;
    symmetric)
      nsx "$nat" nft -f - <<EON
table ip lab {
  chain post {
    type nat hook postrouting priority srcnat;
    oifname "wan" masquerade fully-random
  }
  chain input {
    type filter hook input priority filter;
    iifname "wan" ct state new drop
  }
}
EON
      ;;
    *) echo "unknown NAT type: $type" >&2; exit 2 ;;
  esac
}

build() {
  down
  WORK=$(mktemp -d /tmp/natlab-ladder.XXXXXX)
  for ns in "${NS[@]}"; do ip netns add "$ns"; nsx "$ns" ip link set lo up; done
  nsx ll-inet ip link add br0 type bridge
  nsx ll-inet ip link set br0 up
  link ll-inet pr ll-relay eth0
  nsx ll-inet ip link set pr master br0
  nsx ll-relay ip addr add "$RELAY/24" dev eth0
  side a 1 "$1"
  side b 2 "$2"
  [[ $1 == public ]] && routes a 1
  [[ $2 == public ]] && routes b 2
  return 0
}

# routes <a|b> <idx>: every host on the internet routes to a public side's LAN.
routes() {
  local prefix
  read -r _ _ prefix < <(lan "$2" public)
  for ns in ll-relay ll-nata ll-natb; do
    [[ $ns == "ll-nat$1" ]] || nsx "$ns" ip route add "$prefix" via "198.51.100.$2"
  done
}

run() {
  local a=$1 b=$2 n=${3:-2} t=${4:-10} flag=()
  [[ ${NO_PORTMAP:-0} == 1 ]] && flag=(no-portmap)
  for ((k = 0; k < n; k++)); do
    build "$a" "$b"
    nsx ll-relay "$PEER" relay "$RELAY" "$WORK" >"$WORK/relay.log" 2>&1 &
    nsx ll-b "$PEER" listen "$WORK" "${flag[@]}" >"$WORK/listen.log" 2>&1 &
    out=$(nsx ll-a timeout $((t + 90)) "$PEER" dial "$WORK" "$a>$b" "$t" "${flag[@]}") || \
      out="{\"pair\":\"$a>$b\",\"connected\":false,\"error\":\"dialer crashed\"}"
    echo "$out"
    # A failed run keeps the relay's and the listener's last lines, on stderr.
    if [[ $out != *'"connected":true'* ]]; then
      for log in relay listen; do echo "--- $a>$b $log.log" >&2; tail -n 20 "$WORK/$log.log" >&2 || true; done
    fi
    down
  done
}

matrix() {
  local n=${1:-2} t=${2:-10}
  for a in "${TYPES[@]}"; do
    for b in "${TYPES[@]}"; do run "$a" "$b" "$n" "$t"; done
  done
}

[[ $(id -u) == 0 ]] || { echo "ladder: needs root (network namespaces)" >&2; exit 2; }
case ${1:-} in
  run) shift; run "$@" ;;
  matrix) shift; matrix "$@" ;;
  down) down ;;
  *) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
