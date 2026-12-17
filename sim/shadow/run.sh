#!/usr/bin/env bash
# Runs a Shadow scenario with the real love-simnode binary and checks the
# result (P0.QA.4). Linux x86-64 with Shadow 3.x on PATH; see README.md.
#
#   sim/shadow/run.sh [scenario.yaml]    default: two-nodes.yaml
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
SCENARIO="${1:-$HERE/two-nodes.yaml}"
DATA="$ROOT/target/shadow/$(basename "$SCENARIO" .yaml)"
COUNT=10
RTT_MS=50

command -v shadow >/dev/null || { echo "shadow not on PATH (see sim/shadow/README.md)" >&2; exit 2; }
cargo build --release --quiet --manifest-path "$ROOT/sim/node/Cargo.toml"
export PATH="$ROOT/sim/node/target/release:$PATH"

rm -rf "$DATA"
mkdir -p "$(dirname "$DATA")"
shadow --version | head -1
shadow --data-directory "$DATA" --progress false "$SCENARIO" >"$DATA.log" 2>&1 || {
  tail -30 "$DATA.log" >&2
  echo "shadow failed; full log in $DATA.log" >&2
  exit 1
}

# Every node must report all its pongs at the graph's round-trip time.
python3 "$HERE/check.py" "$DATA" "$COUNT" "$RTT_MS"
