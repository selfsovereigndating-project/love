#!/usr/bin/env bash
# P0.SPK.1 on real networks, for volunteers. Three machines: a relay host with
# a public address on a network of its own (a small VPS; never a machine behind
# either test network's router), a listener on network B and a dialer on
# network A. Throwaway spike code (IMPLEMENTATION_PLAN §1).
#
#   field.sh relay <public-ip>              relay host: both relays and the NAT probe server
#   field.sh listen <network-b>             network B: NAT probe, then three listeners
#   field.sh dial <network-a> <network-b>   network A: NAT probe, then the dials
#
# The relay prints SPK1_* settings: export them on both test machines. The
# listener prints two more for the dialer. Labels are kinds of network, never
# addresses or places: eduroam, mobile-carrier1, home-fiber, hotel-wifi-2.
# Results are appended to results/real.jsonl (dials), results/real-nat.jsonl
# (NAT probes) and results/real-listener.jsonl (listener setup and events).
# They contain address classes only; still read them before you share them.
#
#   env: BIN (default ./target/release), SPK1_RUNS (10 per stack), SPK1_PROBE_MAX_S (300),
#        SPK1_NO_PROBE=1 (skip the NAT probe on a network already probed),
#        SPK1_SEED=<words> (listener ids from a shared seed: the dialer then needs no ids),
#        SPK1_WAIT_FOR_CHANGE=1 (start, then wait until you switch this machine's network),
#        SPK1_WAIT_FOR_LISTENER=1 (dial: wait until the listener answers),
#        SPK1_NO_FILE=1 (skip the 8 MiB transfer, which on mobile measures only the uplink)
set -euo pipefail
cd "$(dirname "$0")"

BIN=${BIN:-./target/release}
RES=results
HTTP_PORT=${SPK1_HTTP_PORT:-8480}
HTTPS_PORT=${SPK1_HTTPS_PORT:-8443}
P2P_PORT=4001
PROBE_UDP=3478 # and 3479
PROBE_TCP=3480

label() {
  [[ $1 =~ ^[a-z0-9-]+$ ]] || { echo "label '$1': use lower-case letters, digits and dashes, e.g. home-fiber" >&2; exit 2; }
}
need() {
  for v in "$@"; do
    [[ -n ${!v:-} ]] || { echo "$v is not set: export the settings the relay (and listener) printed" >&2; exit 2; }
  done
}
# Tag each JSON line with the network and the time, so runs made while a
# machine had switched networks can be found and discarded.
# natprobe names the network itself: tag its lines with "" (time only).
tag() {
  local net=${1:+\"network\":\"$1\",}
  while IFS= read -r l; do [[ $l == '{'* ]] && printf '{%s"at":"%s",%s\n' "$net" "$(date -u +%FT%TZ)" "${l#\{}"; done
  return 0
}

relay() {
  local ip=$1 dir
  dir=$(mktemp -d)
  trap 'pkill -P $$ 2>/dev/null; rm -rf "$dir"' EXIT
  SPK1_HTTP_PORT=$HTTP_PORT SPK1_HTTPS_PORT=$HTTPS_PORT "$BIN/iroh" relay "$ip" "$dir/iroh" &
  "$BIN/p2p" relay "$ip" "$P2P_PORT" "$dir/p2p" &
  "$BIN/natprobe" serve "$PROBE_UDP" "$PROBE_TCP" &
  while [[ ! -s $dir/iroh || ! -s $dir/p2p ]]; do sleep 0.2; done
  cat <<EOF

Open TCP $HTTP_PORT, $HTTPS_PORT and $PROBE_TCP and UDP 7842, $P2P_PORT, $PROBE_UDP and $((PROBE_UDP + 1)) to this host.
Export these on the listener and the dialer (keep them out of the repository):

export SPK1_RELAY_IP=$ip
export SPK1_IROH_RELAY=$(cat "$dir/iroh")
export SPK1_P2P_RELAY=$(cat "$dir/p2p")

Running; Ctrl-C stops.
EOF
  wait
}

# SPK1_WAIT_FOR_CHANGE=1: start on one network, then wait until this machine's
# public address changes (you switched it to the network under test) and go
# on from there. For a machine that cannot be reached once it is on that
# network, such as a laptop on a mobile hotspot.
wait_for_change() {
  [[ ${SPK1_WAIT_FOR_CHANGE:-} == 1 ]] || return 0
  local was now
  was=$("$BIN/natprobe" whoami "$SPK1_RELAY_IP" "$PROBE_UDP")
  echo "Waiting for this machine to change network; switch it now." >&2
  while now=$("$BIN/natprobe" whoami "$SPK1_RELAY_IP" "$PROBE_UDP" 2>/dev/null); [[ -z $now || $now == "$was" ]]; do
    sleep 5
  done
  echo "Network changed; settling for 15 s." >&2
  sleep 15
}

# With SPK1_SEED the listeners' ids follow from the seed, so the dialer needs
# no ids from the listener's machine.
seed_ids() {
  [[ -n ${SPK1_SEED:-} ]] || return 0
  : "${SPK1_IROH_ID:=$("$BIN/iroh" id iroh)}" "${SPK1_IROH0_ID:=$("$BIN/iroh" id iroh0)}" "${SPK1_P2P_ID:=$("$BIN/p2p" id)}"
  export SPK1_IROH_ID SPK1_IROH0_ID SPK1_P2P_ID
}

# SPK1_WAIT_FOR_LISTENER=1: before the first round, dial the iroh listener
# every 20 s (for up to an hour) until it answers, for a listener that starts
# by itself somewhere else. The check dials are not recorded.
wait_for_listener() {
  [[ ${SPK1_WAIT_FOR_LISTENER:-} == 1 ]] || return 0
  echo "Waiting for the listener to answer." >&2
  for ((i = 0; i < 180; i++)); do
    "$BIN/iroh" dial "=$SPK1_IROH_RELAY" "=$SPK1_IROH_ID" "check>check" 10 2>/dev/null | grep -q '"connected":true' && {
      echo "Listener answers." >&2
      return 0
    }
    sleep 20
  done
  echo "STOPPED: the listener did not answer within an hour." >&2
  exit 1
}

natprobe() {
  # SPK1_NO_PROBE=1 skips the probe, for a rerun on a network already probed.
  [[ ${SPK1_NO_PROBE:-} == 1 ]] && return 0
  echo "NAT probe on $1: about $((${SPK1_PROBE_MAX_S:-300} + 15)) s" >&2
  "$BIN/natprobe" probe "$SPK1_RELAY_IP" "$PROBE_UDP" "$PROBE_TCP" "$1" "${SPK1_PROBE_MAX_S:-300}" | tag "" >> "$RES/real-nat.jsonl"
  tail -1 "$RES/real-nat.jsonl" >&2
}

listen() {
  local net=$1 dir
  label "$net"
  need SPK1_RELAY_IP SPK1_IROH_RELAY SPK1_P2P_RELAY
  mkdir -p "$RES"
  wait_for_change
  natprobe "$net"
  dir=$(mktemp -d)
  trap 'pkill -P $$ 2>/dev/null; rm -rf "$dir"' EXIT
  # iroh twice: as shipped, and without port mapping (libp2p has none), so the
  # two stacks can also be compared like for like.
  "$BIN/iroh" listen "=$SPK1_IROH_RELAY" "$dir/iroh" | tag "$net" >> "$RES/real-listener.jsonl" &
  SPK1_IROH_PORTMAP=0 "$BIN/iroh" listen "=$SPK1_IROH_RELAY" "$dir/iroh0" | tag "$net" >> "$RES/real-listener.jsonl" &
  "$BIN/p2p" listen "=$SPK1_P2P_RELAY" "$dir/p2p" | tag "$net" >> "$RES/real-listener.jsonl" &
  while [[ ! -s $dir/iroh || ! -s $dir/iroh0 || ! -s $dir/p2p ]]; do sleep 0.2; done
  cat <<EOF

Export these on the dialer, next to the relay's settings:

export SPK1_IROH_ID=$(cat "$dir/iroh")
export SPK1_IROH0_ID=$(cat "$dir/iroh0")
export SPK1_P2P_ID=$(cat "$dir/p2p")

Listening on $net; keep this machine on it. Ctrl-C stops after the dialer is done.
EOF
  wait
}

dial() {
  local a=$1 b=$2 runs=${SPK1_RUNS:-10} pair="$1>$2"
  label "$a"
  label "$b"
  [[ $a != "$b" ]] || { echo "the two networks must differ" >&2; exit 2; }
  seed_ids
  need SPK1_RELAY_IP SPK1_IROH_RELAY SPK1_P2P_RELAY SPK1_IROH_ID SPK1_IROH0_ID SPK1_P2P_ID
  mkdir -p "$RES"
  wait_for_change
  # The dialer's public address, kept in memory only: if it changes, the
  # machine has left network A (a dropped hotspot rejoins home Wi-Fi), and
  # later runs would measure the wrong pair.
  local me
  me=$("$BIN/natprobe" whoami "$SPK1_RELAY_IP" "$PROBE_UDP")
  natprobe "$a"
  wait_for_listener
  for ((k = 1; k <= runs; k++)); do
    if [[ $("$BIN/natprobe" whoami "$SPK1_RELAY_IP" "$PROBE_UDP" 2>/dev/null) != "$me" ]]; then
      echo "STOPPED: this machine's public address changed, so it left $a. Results up to run $((k - 1)) stand." >&2
      exit 1
    fi
    echo "run $k of $runs on $pair" >&2
    "$BIN/iroh" dial "=$SPK1_IROH_RELAY" "=$SPK1_IROH_ID" "$pair" 20 | tag "$a" >> "$RES/real.jsonl"
    SPK1_IROH_PORTMAP=0 "$BIN/iroh" dial "=$SPK1_IROH_RELAY" "=$SPK1_IROH0_ID" "$pair" 20 | tag "$a" >> "$RES/real.jsonl"
    "$BIN/p2p" dial "=$SPK1_P2P_RELAY" "=$SPK1_P2P_ID" "$pair" 20 | tag "$a" >> "$RES/real.jsonl"
    tail -3 "$RES/real.jsonl" | cut -c1-200 >&2
  done
  grep -q '"setup":"same-network"' <(tail -$((3 * runs)) "$RES/real.jsonl") &&
    echo "WARNING: some runs report a setup fault (same-network); they will not count." >&2
  return 0
}

case ${1:-} in
  relay) [[ $# == 2 ]] || exit 2; relay "$2" ;;
  listen) [[ $# == 2 ]] || exit 2; listen "$2" ;;
  dial) [[ $# == 3 ]] || exit 2; dial "$2" "$3" ;;
  *) sed -n '2,23p' "$0"; exit 2 ;;
esac
