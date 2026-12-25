# love-net

Provisional implementation of [LP-20](../../spec/LP-20.md) under
[ADR-0009](../../docs/adr/0009-transport-stack.md). The caller supplies the
network chosen by genesis policy, a per-device Ed25519 secret, an ML-DSA-65
+ P-384 signer and the peer's authenticated public pins. Never accept pins
from the connection they are meant to verify.

- For native QUIC call `Node::listen` with the network's relay map. Use the
  resulting listener to connect or accept. An empty map disables relays.
  The connection becomes available after the proof exchange on stream 0.
- `Node::listen_with_options` takes the connectivity settings of
  [LP-20 §Connectivity](../../spec/LP-20.md#connectivity). Port mapping
  (PCP, NAT-PMP, UPnP IGD) is on by default and runs whenever a relay is
  configured; `relay_roots` replaces the web roots for relays with a
  certificate authority of their own. Endpoints bind IPv4 and IPv6. A
  connection dialed through a relay moves to a direct path without a second
  handshake; `watch` reports its first and current path class and when it
  went direct, without addresses.
- A relay must offer SecP384r1MLKEM1024, the only group a Love endpoint
  offers, also on relay connections. iroh's stock relay server uses the
  provider's default groups, which lack it, so a Love relay sets its own TLS
  configuration, as the NAT-lab relay in `sim/natlab/peer` does.
- For native TCP or WSS call `Node::connect_443` with a host and carrier.
  On the receiving side pass a TCP stream to `Node::accept` or an HTTPS
  stream to `Node::accept_websocket`. The latter expects an HTTP/1.1 upgrade
  of at most 8 KiB and answers other requests with 400 or 404. A peer that
  leaves more than 64 pongs unread is dropped.
- An anchor can pass a reliable ordered browser stream to `Node::accept`.
  On WebAssembly, `BrowserByteStream::connect_webtransport` opens the
  carrier to an anchor by IP address and endpoint key, with no domain or
  CA: it offers the hashes of the anchor's derived outer certificates
  ([LP-20 §Browser carriers](../../spec/LP-20.md#browser-carriers),
  [ADR-0011](../../docs/adr/0011-browser-carriers.md)) and uses the
  session's first bidirectional stream. `BrowserByteStream::webtransport`
  wraps a stream opened some other way. `BrowserByteStream::webrtc` wraps
  an open, ordered, fully reliable RTC data channel. Native dialers cannot
  use either carrier.
- On native builds, `Node::listen_webtransport` serves WebTransport on a
  UDP address with the derived certificate of the current week
  (`webtransport_certificate`, whose key is public by design). Its HTTP/3
  layer is only what a browser needs (LP-20-R24–R26): `next` returns the
  next session whose carrier is open (`None` once the endpoint is closed).
  A QUIC Retry validates each browser's address; its connection then
  holds a slot until the inner session is authenticated or ends, at most
  64 in all and 8 per IPv4 /24 or IPv6 /48, and setups run concurrently,
  15 seconds each, while `next` is awaited. `WebTransportSession::accept` runs the inner TLS session
  and binding as acceptor. Call `next` again while a session
  authenticates.
- On WebAssembly, `Node::dial_browser` and `Node::accept_browser` require
  an explicitly supplied browser-compatible rustls provider. The provider
  must offer SecP384r1MLKEM1024 and will be restricted to that group. The
  shared TLS engine verifies the same raw key pins, network ALPN, negotiated
  group, exporter and two composite proofs before returning a stream.
  No browser cryptographic provider has been selected or approved yet.
  WebRTC signalling and peer pins are P1.NET.9 part 3 (#356).

## DHT

`love_net::dht` is the LP-21 §2 DHT engine, without I/O, and builds for
WebAssembly too. `Dht` holds the routing table and, in server mode, the
record store; `Dht::handle` turns an encoded request into an encoded answer,
or `None` when the stream must be closed (client mode, invalid request).
`Dht::lookup` starts a `Lookup`: send the requests `Lookup::requests`
returns, report each with `answered` or `failed`, and stop at `done`.
Admit a contact with `Table::admit` only after it answered over a direct,
authenticated connection, passing the address the answer came from; on
`Admit::Full`, ping the contact it names and remove it if the ping fails.
Record types plug in through `Rules`; until NET.4 and DISC.3 add theirs,
servers store nothing. Without an IP-to-ASN table (`AsnTable`, #343) the
ASN limits use /16 and /32 prefixes.

`Driver` runs the engine over a `Wire`: it sends the lookups' requests,
admits contacts by the address they answered from, pings the oldest contact
of a full bucket, bootstraps from seeds and refreshes idle buckets
(`Driver::refresh`, LP-21-R8). Natively, `Driver::quic` uses a `Listener` as
the wire: one connection and one stream per request, pinned by node ID, with
a 10-second timeout, and `Driver::serve` answers inbound DHT streams (in
client mode it resets them) for at most `MAX_SERVED` connections at once,
`MAX_SERVED_PER_PREFIX` from one prefix group (relayed and exempt
connections count as one group), each closed after `MAX_STREAMS` streams,
10 seconds idle or 60 seconds in all.
After answering a node, a server checks it back (LP-21-R21): it pings the
address the connection came from, at most once an hour per node and for at
most `MAX_CHECKED` nodes an hour (`MAX_CHECKED_PER_PREFIX` from one prefix
group, or from relayed and exempt addresses together), which admits servers and leaves phones out.
`Listener::connect_node` and `Listener::accept_any` bind a peer known only by
node ID, or any peer, because the binding proof now carries the node key.
`stream` holds the LP-20 protocol-ID and message frames. Every request opens
a new connection; a connection cache comes later. `sim/dht` runs the driver
in the Shadow eclipse scenario (`sim/shadow/eclipse.py`).

The platform split leaves native AWS-LC and iroh sockets out of the
WebAssembly build. It uses browser-backed randomness, wall time and a
15-second browser timer. The WebRTC adapter bounds queued input and
output and aborts on nonbinary input, overflow, or connection failure.

## Verification

Run `cargo test --locked -p love-net` where UDP loopback and network interface
monitoring are permitted. The QUIC TLS test can also run without sockets. It
exchanges rustls handshake flights, checks the group and performs the COSE
exchange with the live exporters. Only the socket test exercises iroh itself.
The WebSocket test upgrades an in-memory stream and transfers 65,537 bytes
through inner TLS. It does not exercise a public HTTPS listener.

The browser-specific compile and lint checks are:

```sh
cargo check --locked -p love-net --target wasm32-unknown-unknown
cargo clippy --locked -p love-net --target wasm32-unknown-unknown -- -D warnings
node --test core/love-net/browser/carriers.test.mjs
wasm-pack test --node core/love-net
```

The JavaScript tests exercise the stream adapter with a simulated data
channel and the WebTransport opener with a simulated `WebTransport`.
`just browser-e2e` builds `examples/webtransport_anchor.rs`, runs it on
loopback and has headless Chromium and Firefox open the carrier to it
(`tests/browser_e2e.rs`); with no browser TLS provider yet, the browser
sends a malformed ClientHello and the check passes when the anchor's
inner TLS refuses it. The WASM test uses actual WHATWG byte streams in Node to check
bounded writes, fragmented reads, payload integrity and EOF.
For the actual RTC data-channel check, serve the `browser/` folder over
localhost and open `browser-test.html`. It transfers 65,537 ordered bytes
and a reply between real data channels and awaits EOF. A 30-second test
deadline reports the stage, ICE state and candidate counts without
recording candidate addresses.

For a relay-only local check, run this disposable TURN server and open
`browser-test.html?relay=1`:

```sh
docker run --rm -d --name love117-turn -p 127.0.0.1:13478:3478/tcp \
  coturn/coturn:4.7.0-r2 --no-tls --no-dtls --no-cli --lt-cred-mech \
  --realm=love-local-test --user=love-local-test:love-local-test-only \
  --min-port=49160 --max-port=49179 --no-multicast-peers --no-tcp-relay \
  --log-file=stdout --relay-threads=1
# Stop the disposable test service afterwards.
docker stop love117-turn
```

The relay is bound to the host loopback interface and uses fixed test-only
credentials. The check exercises the carrier before the inner TLS
handshake.

Recorded browser carrier results (21 December 2026):

- Direct mode timed out while connecting channels. Both peers finished ICE
  gathering with one candidate each, but remained disconnected. The adapter
  was never reached.
- Relay mode with coturn 4.7.0-r2 passed over a real RTCDataChannel. The page
  reported receipt of all 65,537 ordered bytes, the reply and EOF. It did
  not record the browser version. This establishes relay-assisted carrier
  operation, and does not establish LP-20 inner TLS authentication or the
  full NAT-lab relay matrix.

Before closing #117, run the relay matrix from the NAT lab against the bound
transport, exercise port 443 with a production-style HTTPS endpoint and
record real browser results with the chosen provider and inner TLS. The
earlier echo spike predates node binding. The isolated experiment below
exercises a real WebTransport session to a native anchor probe. A
production carrier implementation remains outstanding.

## Browser TLS provider review

The native backend uses AWS-LC. The browser build needs a Rustls provider
that runs on wasm32-unknown-unknown, supports raw Ed25519 keys and
SecP384r1MLKEM1024, uses browser cryptographic randomness, and has
acceptable dependency evidence. Review on 21 December 2026:

- [rustls-pure 0.15.6](https://crates.io/crates/rustls-pure/0.15.6)
  documents browser support, but offers X25519MLKEM768 rather than the
  required group.
- [rustls-provider-rustcrypto-pq 0.1.1](https://crates.io/crates/rustls-provider-rustcrypto-pq/0.1.1)
  and [rustls-provider-libcrux-pq 0.1.1](https://crates.io/crates/rustls-provider-libcrux-pq/0.1.1)
  implement the required wire group, but declare it as
  `NamedGroup::Unknown(0x11ed)` instead of the named variant supported
  by the pinned rustls version. Both document the absence of an audit.
  The RustCrypto provider also documents an unresolved RSA advisory and
  the libcrux provider relies on an internal P-384 implementation.
  Neither was added to the dependency graph.

The [isolated browser TLS experiment](../../spikes/browser-tls/README.md)
builds the RustCrypto candidate with a group-name compatibility patch
and a narrow TLS 1.3 profile excluding RSA. WASM-to-native AWS-LC
authentication and payload exchange, authentication and malformed-share
rejection, live certificate-pinned WebTransport to a native anchor
probe, and live relay-assisted WebRTC passed with the narrowed profile.
The narrowed
profile introduces no new registry crate versions relative to the root
lockfile and excludes the affected RSA crate. The provider itself is
new, unreviewed code outside the root dependency graph, so adoption
remains blocked.

Do not switch to a weaker group or skip raw key verification. A provider
candidate must pass browser-WASM to native interoperability, malformed
share and downgrade rejection, composite proof verification and the
dependency review before deployment.

## Dependency review

iroh provides QUIC, relays and, through portmapper and igd-next, port mapping. rustls with AWS-LC provides the hybrid group,
raw public keys and TLS exporters. Tokio and tokio-rustls run bounded
asynchronous handshakes. tokio-websockets and futures-util adapt message
frames to ordered I/O. The WebSocket handshake uses httparse, sha1_smol and
base64 directly, because the one in tokio-websockets 0.13.4 can panic and has
no size limit. webpki-roots supplies HTTPS roots. The reference
vector runner uses hex for fixed-width input and output. The browser
adapters reuse already locked iroh-base, wasm-streams, tokio-util, web-sys,
wasm-bindgen, wasm-bindgen-futures, js-sys, gloo-timers, futures-util and
rustls-pki-types versions. No new crate versions or audit exemptions were
added for the browser split.

The [dependency review](../../supply-chain/transport-review.md) lists the
outstanding cargo-vet evidence by crate and version. Include the
[CDLA licence](CDLA-Permissive-2.0.txt) with redistributed root data.
