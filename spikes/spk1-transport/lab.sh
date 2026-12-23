#!/usr/bin/env bash
# P0.SPK.1 lab: two peers, each behind its own NAT, plus a relay on the
# "internet". Each run builds the topology fresh (new NAT state, new keys),
# starts the stack's relay and listener, runs one dial and prints its JSON line.
# Linux, root, iproute2, nftables. Throwaway spike code (IMPLEMENTATION_PLAN §1).
#
#   lab.sh run <stack> <nat-a> <nat-b> [runs] [timeout-s]   stack: p2p | iroh
#   lab.sh matrix [runs] [timeout-s]                         every pair, both stacks
#   lab.sh idle <stack> <nat> <seconds>                      idle traffic of a reachable peer
#     env: NAT_UDP_S=<s> sets the NAT's UDP mapping timeout (Linux default 120 s
#     for confirmed flows), NAT_TCP_S its TCP one; SPK1_KA_S / SPK1_PING_S tune
#     p2p keep-alives, SPK1_IROH_PING_S / SPK1_IROH_RESTUN_S the patched iroh.
#     After the window a public peer dials the listener once ("reachable").
#   lab.sh probe <nat> [max-s]                               natprobe against a known NAT,
#     with NAT_UDP_S / NAT_TCP_S as above, to check that it finds those timeouts.
#   lab.sh samenet <stack>                                   listener inside the relay's own
#     network: the setup check must warn and record "same-network".
#   NAT types: public full-cone restricted-cone port-restricted symmetric
set -euo pipefail
# The lab's public peers sit on routed private addresses, which the real-network
# setup check would flag; the lab topology is known, so skip that check.
export SPK1_SETUP_CHECK=${SPK1_SETUP_CHECK:-0}

BIN="${BIN:-/spk/target/release}"
TYPES=(public full-cone restricted-cone port-restricted symmetric)
NS=(s1-inet s1-relay s1-nata s1-natb s1-a s1-b)
WORK=/tmp/spk1
RELAY=198.51.100.10

nsx() { local ns=$1; shift; ip netns exec "$ns" "$@"; }
link() {
  ip link add "$2" netns "$1" type veth peer name "$4" netns "$3"
  nsx "$1" ip link set "$2" up
  nsx "$3" ip link set "$4" up
}
down() {
  pkill -f "$BIN/p2p" 2>/dev/null || true
  pkill -f "$BIN/iroh" 2>/dev/null || true
  pkill -f "$BIN/natprobe" 2>/dev/null || true
  for ns in "${NS[@]}"; do ip netns del "$ns" 2>/dev/null || true; done
  rm -rf "$WORK"
}

# side <a|b> <idx> <type>: client s1-<a|b> on 192.168.<idx>.2 behind s1-nat<a|b>,
# whose WAN address is 198.51.100.<idx>.
side() {
  local s=$1 i=$2 type=$3 nat=s1-nat$1 cli=s1-$1 wan=198.51.100.$2 c=192.168.$2.2
  link s1-inet "p$s" "$nat" wan
  nsx s1-inet ip link set "p$s" master br0
  nsx "$nat" ip addr add "$wan/24" dev wan
  link "$cli" eth0 "$nat" lan
  nsx "$cli" ip addr add "$c/24" dev eth0
  nsx "$cli" ip route add default via "192.168.$i.1"
  nsx "$nat" ip addr add "192.168.$i.1/24" dev lan
  nsx "$nat" sysctl -qw net.ipv4.ip_forward=1
  # 10 ms one way on each uplink: 20 ms round trip to the relay, 40 ms peer to peer.
  nsx "$nat" tc qdisc add dev wan root netem delay "${DELAY:-10ms}"
  # Translating NATs drop unsolicited inbound silently, as home routers do: a
  # rejected packet leaves a conntrack entry that can steal the port a later
  # outbound flow needs, which turns an endpoint-independent NAT symmetric.
  case $type in
    public) ;; # no translation; routes() makes the client's LAN reachable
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
  mkdir -p "$WORK"
  for ns in "${NS[@]}"; do ip netns add "$ns"; nsx "$ns" ip link set lo up; done
  nsx s1-inet ip link add br0 type bridge
  nsx s1-inet ip link set br0 up
  link s1-inet pr s1-relay eth0
  nsx s1-inet ip link set pr master br0
  nsx s1-relay ip addr add "$RELAY/24" dev eth0
  side a 1 "$1"
  side b 2 "$2"
  [[ $1 == public ]] && routes 1
  [[ $2 == public ]] && routes 2
  return 0
}

# routes <idx>: a public client's LAN is routed from every host on the internet.
routes() {
  for ns in s1-relay s1-nata s1-natb; do
    [[ $ns == s1-nat$([[ $1 == 1 ]] && echo a || echo b) ]] || nsx "$ns" ip route add "192.168.$1.0/24" via "198.51.100.$1"
  done
}

start_relay() {
  case $1 in
    p2p) nsx s1-relay "$BIN/p2p" relay "$RELAY" 4001 "$WORK/relay" >/dev/null 2>&1 & ;;
    iroh) nsx s1-relay "$BIN/iroh" relay "$RELAY" "$WORK/relay" >/dev/null 2>&1 & ;;
  esac
}

run() {
  local stack=$1 a=$2 b=$3 n=${4:-5} t=${5:-20}
  for ((k = 0; k < n; k++)); do
    build "$a" "$b"
    start_relay "$stack"
    nsx s1-b "$BIN/$stack" listen "$WORK/relay" "$WORK/id" >/dev/null 2>"${LOGDIR:-$WORK}/listen.err" &
    nsx s1-a timeout $((t + 90)) "$BIN/$stack" dial "$WORK/relay" "$WORK/id" "$a>$b" "$t" || \
      echo "{\"stack\":\"$stack\",\"pair\":\"$a>$b\",\"connected\":false,\"error\":\"dialer crashed\"}"
    down
  done
}

matrix() {
  local n=${1:-5} t=${2:-20}
  for stack in p2p iroh; do
    for a in "${TYPES[@]}"; do
      for b in "${TYPES[@]}"; do run "$stack" "$a" "$b" "$n" "$t"; done
    done
  done
}

# A listener that has joined its relay and waits: bytes and packets on its
# link over the window, after a 20 s settling period.
idle() {
  local stack=$1 nat=$2 secs=$3 st=/sys/class/net/eth0/statistics
  build "$nat" public
  nat_timeouts
  start_relay "$stack"
  nsx s1-a "$BIN/$stack" listen "$WORK/relay" "$WORK/id" >/dev/null 2>&1 &
  sleep 20
  local tx0 rx0 tp0 rp0 tx1 rx1 tp1 rp1
  read -r tx0 rx0 tp0 rp0 < <(nsx s1-a cat $st/tx_bytes $st/rx_bytes $st/tx_packets $st/rx_packets | xargs)
  sleep "$secs"
  read -r tx1 rx1 tp1 rp1 < <(nsx s1-a cat $st/tx_bytes $st/rx_bytes $st/tx_packets $st/rx_packets | xargs)
  local reach=false
  nsx s1-b timeout 60 "$BIN/$stack" dial "$WORK/relay" "$WORK/id" "idle" 20 2>/dev/null | grep -q '"connected":true' && reach=true
  echo "{\"stack\":\"$stack\",\"idle_s\":$secs,\"nat\":\"$nat\",\"nat_udp_s\":\"${NAT_UDP_S:-default}\",\"nat_tcp_s\":\"${NAT_TCP_S:-default}\",\"iroh_ping_s\":\"${SPK1_IROH_PING_S:-default}\",\"iroh_restun_s\":\"${SPK1_IROH_RESTUN_S:-default}\",\"ka_s\":\"${SPK1_KA_S:-default}\",\"ping_s\":\"${SPK1_PING_S:-default}\",\"reachable\":$reach,\"tx_bytes\":$((tx1 - tx0)),\"rx_bytes\":$((rx1 - rx0)),\"tx_packets\":$((tp1 - tp0)),\"rx_packets\":$((rp1 - rp0))}"
  down
}

# NAT_UDP_S / NAT_TCP_S on NAT a.
nat_timeouts() {
  if [[ -n ${NAT_UDP_S:-} ]]; then
    nsx s1-nata sysctl -qw net.netfilter.nf_conntrack_udp_timeout="$NAT_UDP_S" \
      net.netfilter.nf_conntrack_udp_timeout_stream="$NAT_UDP_S"
  fi
  if [[ -n ${NAT_TCP_S:-} ]]; then
    nsx s1-nata sysctl -qw net.netfilter.nf_conntrack_tcp_timeout_established="$NAT_TCP_S"
  fi
  return 0
}

probe() {
  local nat=$1 max=${2:-65}
  build "$nat" public
  nat_timeouts
  nsx s1-relay "$BIN/natprobe" serve 3478 3479 >/dev/null 2>&1 &
  sleep 1
  nsx s1-a "$BIN/natprobe" probe "$RELAY" 3478 3479 "lab-$nat-udp${NAT_UDP_S:-default}-tcp${NAT_TCP_S:-default}" "$max" 2>/dev/null
  down
}

# The fault of the first real-network pair: the listener on the relay's own
# network. Prints the listener's setup line; the warning goes to stderr.
samenet() {
  local stack=$1
  build public public
  start_relay "$stack"
  SPK1_SETUP_CHECK=1 nsx s1-relay timeout 25 "$BIN/$stack" listen "$WORK/relay" "$WORK/id" | head -1 || true
  down
}

case ${1:-} in
  run) shift; run "$@" ;;
  matrix) shift; matrix "$@" ;;
  idle) shift; idle "$@" ;;
  probe) shift; probe "$@" ;;
  samenet) shift; samenet "$@" ;;
  down) down ;;
  *) sed -n '2,16p' "$0"; exit 2 ;;
esac
