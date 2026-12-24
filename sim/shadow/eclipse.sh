#!/usr/bin/env bash
# Runs the Shadow DHT eclipse scenario (P1.NET.2) with the real DHT driver
# and checks that the Sybils cannot hide the target. Linux x86-64 with
# Shadow 3.x on PATH; see README.md.
#
#   sim/shadow/eclipse.sh [servers] [sybils]    default: 30 30
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
SERVERS="${1:-30}"
SYBILS="${2:-30}"
DATA="$ROOT/target/shadow/eclipse"
# Sybil node IDs share this many leading bits with the target's.
BITS=6

command -v shadow >/dev/null || { echo "shadow not on PATH (see sim/shadow/README.md)" >&2; exit 2; }
# Under Shadow's emulated clock AWS-LC's CPU-jitter entropy source sees no
# jitter and aborts, so the simulation build seeds from the OS alone.
AWS_LC_SYS_NO_JITTER_ENTROPY=1 \
  cargo build --release --quiet --manifest-path "$ROOT/Cargo.toml" -p love-net --features sim --bin love-dhtnode
BIN="$ROOT/target/release"
export PATH="$BIN:$PATH"
# iroh's UDP layer needs recvmmsg and IP_PKTINFO, which Shadow lacks.
cc -shared -fPIC -O2 -Wall -Werror -o "$BIN/libudpshim.so" "$HERE/udp_shim.c" -ldl

mapfile -t SEEDS < <(love-dhtnode grind --target 1 --bits "$BITS" --count "$SYBILS" --from 1000)
rm -rf "$DATA"
mkdir -p "$(dirname "$DATA")"
python3 "$HERE/eclipse.py" "$SERVERS" "$BIN/libudpshim.so" "${SEEDS[@]}" >"$DATA.yaml"
shadow --version | head -1
shadow --data-directory "$DATA" --progress false "$DATA.yaml" >"$DATA.log" 2>&1 || {
  tail -30 "$DATA.log" >&2
  echo "shadow failed; full log in $DATA.log" >&2
  exit 1
}
python3 "$HERE/check_eclipse.py" "$DATA"
