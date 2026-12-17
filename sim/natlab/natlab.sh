#!/usr/bin/env bash
# NAT lab (P0.QA.2): NAT behaviours built from Linux network namespaces and
# nftables, each checked with natprobe.py. Linux only; needs root, iproute2,
# nftables and python3, plus tayga for the nat64 topology.
#
#   sudo sim/natlab/natlab.sh list           topologies and their expected behaviour
#   sudo sim/natlab/natlab.sh up <topo>      build one; then run commands in it with
#   sudo ip netns exec nl-cli <cmd>          the client, behind the NAT
#   sudo ip netns exec nl-srv <cmd>          the public servers, 198.51.100.10 and .11
#   sudo sim/natlab/natlab.sh down           remove every lab namespace
#   sudo sim/natlab/natlab.sh check <topo>   build, probe, compare, remove
#   sudo sim/natlab/natlab.sh check-all      every topology; exit 1 on any mismatch
#
# Addresses: the "internet" is 198.51.100.0/24 (TEST-NET-2). The NAT's public
# address is 198.51.100.1; servers are .10 and .11. Home LANs use
# 192.168.1.0/24, the carrier network 100.64.0.0/24 (RFC 6598), IPv6 the
# documentation prefix 2001:db8::/32, and NAT64 the network-specific
# prefix 2001:db8:64::/96 (RFC 6052 forbids the well-known 64:ff9b::/96 for
# non-global IPv4 such as TEST-NET-2, and tayga enforces that).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROBE="$HERE/natprobe.py"
NS=(nl-cli nl-home nl-nat nl-srv)
WAN=198.51.100.1
SRV1=198.51.100.10
SRV2=198.51.100.11

# topology -> expected behaviour (RFC 4787 terms; see README.md).
declare -A EXPECT=(
  [full-cone]="EIM/EIF port=preserved hairpin=yes"
  [restricted-cone]="EIM/ADF port=preserved hairpin=yes"
  [port-restricted-cone]="EIM/APDF port=preserved hairpin=yes"
  [parity-preserving]="EIM/APDF port=parity hairpin=no"
  [symmetric]="APDM/APDF port=random hairpin=no"
  [cgnat]="EIM/APDF port=preserved hairpin=yes"
  [nat64]="EIM/APDF port=preserved hairpin=no"
)
ORDER=(full-cone restricted-cone port-restricted-cone parity-preserving symmetric cgnat nat64)

# Hairpinning (REQ-9): a datagram from the LAN to the NAT's own public address
# is sent back into the LAN, from the sender's public endpoint. The lab's NATs
# keep source ports, so public port N leads back to private port N; the
# nftables rules below rely on that and are used only where it holds.

nsx() { local ns=$1; shift; ip netns exec "$ns" "$@"; }

# link <nsA> <ifA> <nsB> <ifB>: a veth pair between two namespaces, both up.
link() {
  ip link add "$2" netns "$1" type veth peer name "$4" netns "$3"
  nsx "$1" ip link set "$2" up
  nsx "$3" ip link set "$4" up
}

down() {
  pkill -f "natprobe.py server" 2>/dev/null || true
  pkill -f "tayga --config $HERE" 2>/dev/null || true
  for ns in "${NS[@]}"; do ip netns del "$ns" 2>/dev/null || true; done
}

# Router namespace with a LAN side and the public WAN side to the servers.
base() {
  down
  for ns in nl-cli nl-nat nl-srv; do
    ip netns add "$ns"
    nsx "$ns" ip link set lo up
  done
  link nl-nat wan nl-srv eth0
  nsx nl-srv ip addr add "$SRV1/24" dev eth0
  nsx nl-srv ip addr add "$SRV2/24" dev eth0
  nsx nl-nat ip addr add "$WAN/24" dev wan
  nsx nl-nat sysctl -qw net.ipv4.ip_forward=1
  nsx nl-nat sysctl -qw net.ipv4.conf.all.send_redirects=0
}

# Client on 192.168.1.0/24 directly behind nl-nat.
lan_v4() {
  link nl-cli eth0 nl-nat lan
  nsx nl-cli ip addr add 192.168.1.2/24 dev eth0
  nsx nl-cli ip route add default via 192.168.1.1
  nsx nl-nat ip addr add 192.168.1.1/24 dev lan
}

nft_nat() { nsx "$1" nft -f -; }

up() {
  local topo=$1
  [[ -n "${EXPECT[$topo]:-}" ]] || { echo "unknown topology: $topo (see: $0 list)" >&2; exit 2; }
  base
  case $topo in
    full-cone)
      # Endpoint-independent mapping and filtering: every inbound datagram to
      # the public address goes to the client, on the same port.
      lan_v4
      nft_nat nl-nat <<'EOF'
table ip natlab {
  chain post {
    type nat hook postrouting priority srcnat;
    oifname "wan" snat to 198.51.100.1
    iifname "lan" oifname "lan" snat to 198.51.100.1
  }
  chain pre {
    type nat hook prerouting priority dstnat;
    iifname "wan" udp dport 1024-65535 dnat to 192.168.1.2
    iifname "lan" ip daddr 198.51.100.1 udp dport 1024-65535 dnat to 192.168.1.2
  }
}
EOF
      ;;
    restricted-cone)
      # Inbound is let in only from addresses this client port has sent to.
      lan_v4
      nft_nat nl-nat <<'EOF'
table ip natlab {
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
    oifname "wan" snat to 198.51.100.1
    iifname "lan" oifname "lan" snat to 198.51.100.1
  }
  chain pre {
    type nat hook prerouting priority dstnat;
    iifname "wan" ip saddr . udp dport @sent dnat to 192.168.1.2
    iifname "lan" ip daddr 198.51.100.1 udp dport 1024-65535 dnat to 192.168.1.2
  }
}
EOF
      ;;
    port-restricted-cone)
      # Plain source NAT: conntrack admits replies from the exact endpoint only.
      lan_v4
      nft_nat nl-nat <<'EOF'
table ip natlab {
  chain post {
    type nat hook postrouting priority srcnat;
    oifname "wan" snat to 198.51.100.1
    iifname "lan" oifname "lan" snat to 198.51.100.1
  }
  chain pre {
    type nat hook prerouting priority dstnat;
    iifname "lan" ip daddr 198.51.100.1 udp dport 1024-65535 dnat to 192.168.1.2
  }
}
EOF
      ;;
    parity-preserving)
      # Endpoint-independent, but the public port is the private port with
      # bit 13 flipped: changed, with its parity kept (REQ-4). No hairpinning.
      lan_v4
      nft_nat nl-nat <<'EOF'
table ip natlab {
  chain post {
    type nat hook postrouting priority srcnat;
    oifname "wan" meta l4proto udp snat to 198.51.100.1 : udp sport ^ 0x2000
  }
}
EOF
      ;;
    symmetric)
      # A fresh random public port for every destination.
      lan_v4
      nft_nat nl-nat <<'EOF'
table ip natlab {
  chain post {
    type nat hook postrouting priority srcnat;
    oifname "wan" masquerade fully-random
  }
}
EOF
      ;;
    cgnat)
      # Home router (port-restricted) behind a carrier NAT on 100.64.0.0/24.
      # The home router does not hairpin; the carrier NAT does.
      ip netns add nl-home
      nsx nl-home ip link set lo up
      link nl-cli eth0 nl-home lan
      link nl-home wan nl-nat lan
      nsx nl-cli ip addr add 192.168.1.2/24 dev eth0
      nsx nl-cli ip route add default via 192.168.1.1
      nsx nl-home ip addr add 192.168.1.1/24 dev lan
      nsx nl-home ip addr add 100.64.0.2/24 dev wan
      nsx nl-home ip route add default via 100.64.0.1
      nsx nl-home sysctl -qw net.ipv4.ip_forward=1
      nsx nl-nat ip addr add 100.64.0.1/24 dev lan
      nft_nat nl-home <<'EOF'
table ip natlab {
  chain post {
    type nat hook postrouting priority srcnat;
    oifname "wan" snat to 100.64.0.2
  }
  # Like a home router's firewall: drop unsolicited inbound silently. A
  # rejected packet would leave a conntrack entry that can steal the port a
  # later outbound flow needs, which breaks port preservation.
  chain input {
    type filter hook input priority filter;
    iifname "wan" ct state new drop
  }
}
EOF
      # The carrier NAT hairpins, as RFC 6888 requires of CGNs.
      nft_nat nl-nat <<'EOF'
table ip natlab {
  chain post {
    type nat hook postrouting priority srcnat;
    oifname "wan" snat to 198.51.100.1
    iifname "lan" oifname "lan" snat to 198.51.100.1
  }
  chain pre {
    type nat hook prerouting priority dstnat;
    iifname "lan" ip daddr 198.51.100.1 udp dport 1024-65535 dnat to 100.64.0.2
  }
}
EOF
      ;;
    nat64)
      # IPv6-only client; tayga translates 2001:db8:64::/96 to IPv4 from a private
      # pool, which is then source-NATed to the public address.
      link nl-cli eth0 nl-nat lan
      nsx nl-cli ip -6 addr add 2001:db8:1::2/64 dev eth0 nodad
      nsx nl-cli ip -6 route add default via 2001:db8:1::1
      nsx nl-nat ip -6 addr add 2001:db8:1::1/64 dev lan nodad
      nsx nl-nat sysctl -qw net.ipv6.conf.all.forwarding=1
      local conf
      conf=/tmp/natlab-tayga/tayga.conf; mkdir -p /tmp/natlab-tayga
      cat >"$conf" <<'EOF'
tun-device nat64
ipv4-addr 192.168.255.1
ipv6-addr 2001:db8:ff::1
prefix 2001:db8:64::/96
dynamic-pool 192.168.255.0/24
data-dir /tmp/natlab-tayga
EOF
      mkdir -p /tmp/natlab-tayga
      nsx nl-nat tayga --config "$conf" --mktun
      nsx nl-nat ip link set nat64 up
      nsx nl-nat ip route add 192.168.255.0/24 dev nat64
      nsx nl-nat ip -6 route add 2001:db8:64::/96 dev nat64
      nsx nl-nat bash -c "exec -a 'tayga --config $HERE' tayga --config '$conf'"
      nft_nat nl-nat <<'EOF'
table ip natlab {
  chain post {
    type nat hook postrouting priority srcnat;
    oifname "wan" snat to 198.51.100.1
  }
}
EOF
      ;;
  esac
}

# Servers' addresses as the client must name them.
targets() {
  if [[ $1 == nat64 ]]; then echo "2001:db8:64::$SRV1 2001:db8:64::$SRV2"; else echo "$SRV1 $SRV2"; fi
}

check() {
  local topo=$1 want=${EXPECT[$1]:-}
  up "$topo"
  nsx nl-srv python3 "$PROBE" server "$SRV1" "$SRV2" >/dev/null &
  sleep 0.5
  local rc=0
  # shellcheck disable=SC2046 # two addresses, split on purpose
  printf '%-22s ' "$topo"
  nsx nl-cli python3 "$PROBE" client $(targets "$topo") --expect "$want" || rc=$?
  down
  return $rc
}

if [[ ${1:-} == list ]]; then
  for t in "${ORDER[@]}"; do printf '%-22s %s\n' "$t" "${EXPECT[$t]}"; done
  exit 0
fi
[[ $(id -u) == 0 ]] || { echo "natlab: needs root (network namespaces)" >&2; exit 2; }

case ${1:-} in
  up) up "${2:?topology}" ;;
  down) down ;;
  check) check "${2:?topology}" ;;
  check-all)
    failed=0
    for t in "${ORDER[@]}"; do check "$t" || failed=1; done
    exit $failed ;;
  *) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
