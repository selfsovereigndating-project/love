#!/usr/bin/env bash
# Download iroh and iroh-relay 1.7.0 from crates.io into vendor/ and apply the
# idle-timer patch (SPK1_IROH_PING_S, SPK1_IROH_RESTUN_S). Throwaway spike code.
set -euo pipefail
cd "$(dirname "$0")"
rm -rf vendor && mkdir vendor
for c in iroh iroh-relay; do
  curl -fsSL "https://static.crates.io/crates/$c/$c-1.7.0.crate" | tar -xz -C vendor
done
patch -s -p1 -d vendor < patches/iroh-idle.patch
