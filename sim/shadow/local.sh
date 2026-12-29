#!/usr/bin/env bash
# Runs a Shadow scenario's love-dhtnode processes on this machine, without
# Shadow, in a Linux container (Docker), and checks the result: minutes per
# try instead of a CI run, with every host's stdout and stderr to read.
#
#   sim/shadow/local.sh registry [data-directory]
#
# The scenario's module must offer `local <data-directory>` (registry.py
# does). Inside the container the scenario's public addresses (70/8, 80/8)
# are routed to loopback, so every node keeps the address and the prefix
# group it has in Shadow: plain 127.0.0.1 would put them all in the one
# group that loopback counts as, and the DHT's per-group limits would turn
# them away. The build and the toolchain stay in Docker volumes between
# runs. Unlike Shadow, all nodes share this machine's processors: try large
# scenarios smaller first (LOVE_SIM_ANCHORS for the registry).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
SCENARIO="${1:?usage: sim/shadow/local.sh <scenario> [data-directory]}"
DATA="${2:-$ROOT/target/shadow-local/$SCENARIO}"
mkdir -p "$DATA"
DATA="$(cd "$DATA" && pwd)"
TOOLCHAIN="$(sed -n 's/^channel = "\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml")"

command -v docker >/dev/null || { echo "docker not on PATH" >&2; exit 2; }
docker run --rm --cap-add NET_ADMIN --ulimit nofile=65536 \
  -v "$ROOT":/w -v "$DATA":/data \
  -v love-sim-target:/t -v love-sim-cargo:/usr/local/cargo/registry \
  -v love-sim-rustup:/usr/local/rustup \
  -e CARGO_TARGET_DIR=/t -e LOVE_DHTNODE=/t/release/love-dhtnode \
  -e LOVE_SIM_ANCHORS="${LOVE_SIM_ANCHORS:-}" -e LOVE_SIM_EPOCH="${LOVE_SIM_EPOCH:-}" \
  ${LOVE_SIM_UNSIGNED:+-e LOVE_SIM_UNSIGNED=1} ${LOVE_SIM_DIRECT:+-e LOVE_SIM_DIRECT=1} \
  -w /w rust:1-bookworm bash -euc "
    command -v ip >/dev/null || { apt-get -qq update && apt-get -qq install -y iproute2; } >/dev/null
    ip route add local 70.0.0.0/8 dev lo
    ip route add local 80.0.0.0/8 dev lo
    (cd sim/dht && cargo +$TOOLCHAIN build --locked --release --quiet)
    find /data -mindepth 1 -delete
    python3 sim/shadow/$SCENARIO.py local /data
  "
