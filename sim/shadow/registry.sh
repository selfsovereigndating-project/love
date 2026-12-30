#!/usr/bin/env bash
# Runs the LP-31 registry scenario in Shadow with the real love-dhtnode binary
# and checks that 100 anchors agree on every final root and that revoking an
# issuer expires exactly its entries (P1.ZK.4). Linux x86-64 with Shadow 3.x
# on PATH; see README.md.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
DATA="$ROOT/target/shadow/registry"

command -v shadow >/dev/null || { echo "shadow not on PATH (see sim/shadow/README.md)" >&2; exit 2; }
# Build inside the crate so that sim/dht/.cargo/config.toml applies.
(cd "$ROOT/sim/dht" && cargo build --locked --release --quiet)
export PATH="$ROOT/sim/dht/target/release:$PATH"

rm -rf "$DATA"
mkdir -p "$(dirname "$DATA")"
python3 "$HERE/registry.py" yaml "$DATA.yaml"
shadow --version | head -1
shadow --data-directory "$DATA" --progress false "$DATA.yaml" >"$DATA.log" 2>&1 || {
  tail -30 "$DATA.log" >&2
  for f in "$DATA"/hosts/*/*.stderr; do
    [ -s "$f" ] && { echo "== $f" >&2; tail -5 "$f" >&2; }
  done
  echo "shadow failed; full log in $DATA.log" >&2
  exit 1
}

python3 "$HERE/registry.py" check "$DATA"
