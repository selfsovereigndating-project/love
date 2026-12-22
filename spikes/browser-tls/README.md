# Experimental browser TLS provider for P1.NET.1

This is an isolated interoperability experiment for [#117](https://github.com/selfsovereigndating-project/love/issues/117).
It is a separate Cargo workspace and is not included in the application or
the root workspace lockfile. It uses fixed, public fixture keys and must
never be used with real users or data.

The native anchor uses the existing LP-20 engine in `love-net` and its
AWS-LC provider. The WebAssembly client uses
`rustls-provider-rustcrypto-pq` 0.1.1. The preparation script verifies the
published archive SHA-256, then changes the group declaration from the
unknown enum variant for wire code 0x11ed to the named
`secp384r1MLKEM1024` variant in rustls 0.23.49. This changes neither the
wire code nor the key exchange algorithm. The second patch removes the
RSA dependency, RSA signing and verification, and advertised TLS 1.2
cipher suites. It leaves the key exchange and other cryptographic
implementations unchanged. The source remains in a gitignored directory.

**Deployment is blocked.** The candidate has no documented independent
security audit. The original candidate's mandatory RSA dependency is affected by
[RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html).
The LP-20 raw-key path exercises only Ed25519 for TLS key verification.
The narrowed experiment excludes RSA entirely, without waiving the
advisory. Its lockfile adds no registry crate versions relative to the
root workspace, but the locally patched provider itself is new code. No
cargo-vet exemptions were granted. An upstream narrow provider profile
and a full review of the remaining dependency and implementation evidence
are needed before adoption. See the
[transport dependency review](../../supply-chain/transport-review.md).

## Reproduce the isolated probe

With the workspace Rust toolchain, Node and wasm-bindgen CLI 0.2.130:

```sh
cd spikes/browser-tls
./prepare-provider.sh
cargo build --locked --bin anchor
cargo build --locked --release --target wasm32-unknown-unknown --lib
wasm-bindgen --target nodejs --out-dir pkg-node \
  target/wasm32-unknown-unknown/release/love_browser_provider_probe.wasm
node probe.mjs target/debug/anchor
```

The Node harness runs the actual WASM client with browser-compatible
WHATWG byte streams connected to the native anchor's standard input and
output. It models the WebTransport stream boundary without HTTP/3.
The fixed partner pins are constructed independently in each process.
A successful session must complete the negotiated-group check, raw key
verification and composite node binding before application data is sent.
The negative scenarios reject the wrong endpoint, composite key, network
and classical-only provider. The classical-only check also verifies that
no bytes are sent. Five malformed hybrid shares must fail.

## Live browser WebRTC check

Build the web bindings using the same optimized WASM:

```sh
wasm-bindgen --target web --out-dir pkg-web \
  target/wasm32-unknown-unknown/release/love_browser_provider_probe.wasm
python3 -m http.server 18765 --bind 127.0.0.1
```

Start the disposable local TURN relay using the command in
[love-net's README](../../core/love-net/README.md). Open
`http://127.0.0.1:18765/browser-test.html` in a browser. Two in-browser
peers negotiate the inner TLS session, exchange and verify composite
proofs, and transfer a request, reply and acknowledgement. The page
reports success only after both peers return successfully.

## Live browser WebTransport check

With the same web bindings, native anchor probe, and HTTP server, start
the isolated HTTP/3 test harness in a second terminal:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-webtransport.txt
.venv/bin/python webtransport_server.py --anchor target/debug/anchor \
  --pin-file webtransport-pin.txt
```

Open `http://127.0.0.1:18765/webtransport-test.html`. The test establishes
a certificate-pinned WebTransport session on UDP loopback port 18443.
The harness generates a short-lived P-256 outer certificate in memory
and bridges the HTTP/3 bidirectional stream to the native AWS-LC anchor.
The browser and native process must both report success after inner TLS,
the composite binding and the request/reply exchange. This Python harness
is not a production carrier implementation or part of the application
dependency graph. Stop the harness, HTTP server and TURN relay after testing.

## Results on 21 December 2026

- The patched candidate compiled for wasm32-unknown-unknown.
- The narrowed candidate passed WASM to native AWS-LC interoperability
  with the LP-20 proof exchange and application payload.
- All four authentication/downgrade negative cases and five malformed
  key-share cases passed.
- Two live browser relay-assisted WebRTC handshakes passed with the
  initial group-name-patched provider at both peers, including the
  request, reply, acknowledgement and EOF.
- A repeat live browser relay-assisted WebRTC handshake passed with the
  narrowed RSA-free provider at both peers, including the same request,
  reply, acknowledgement and EOF.
- Two live browser WebTransport sessions passed with the narrowed
  provider and native AWS-LC anchor. The browser and native process
  independently reported successful authentication and payload exchange.
- Browser version was not captured.
- Direct ICE failed in the earlier carrier test. This experiment does
  not establish NAT-lab coverage or deployability.

The root workspace intentionally has no candidate provider dependency.
