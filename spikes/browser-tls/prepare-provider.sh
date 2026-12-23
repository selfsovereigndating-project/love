#!/usr/bin/env bash
# Prepare the experimental provider from its exact crates.io release.
set -euo pipefail
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
version=0.1.1
crate=rustls-provider-rustcrypto-pq
checksum=b7ffbb625218cb0ec4f69418b624c8ee01d303bc07c68e0677a6f20b028e321d
curl --fail --silent --show-error --location \
  "https://static.crates.io/crates/$crate/$crate-$version.crate" \
  --output "$work/provider.crate"
python3 - "$work/provider.crate" "$checksum" <<'PY'
import hashlib
import pathlib
import sys
actual = hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest()
if actual != sys.argv[2]:
    raise SystemExit("Provider archive checksum mismatch")
PY
mkdir "$work/provider"
tar -xzf "$work/provider.crate" -C "$work/provider" --strip-components=1
python3 - "$work/provider/src/kx.rs" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
text = path.read_text()
old = "    // (rustls 0.23 has no named variant for this one)\n    name: NamedGroup::Unknown(0x11ed),"
if text.count(old) != 1:
    raise SystemExit("Expected upstream group declaration missing")
# rustls 0.23.49 names the same RFC 10024 wire code.
path.write_text(text.replace(old, "    name: NamedGroup::secp384r1MLKEM1024,"))
PY
patch --batch --forward -p1 -d "$work/provider" < patches/without-rsa-tls12-suites.patch
if [[ -d .provider ]]; then
    diff -qr "$work/provider" .provider
else
    mv "$work/provider" .provider
fi
printf 'Prepared %s %s\n' "$crate" "$version"
