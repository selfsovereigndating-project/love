# ADR-0011: Browser carriers outside the LP-20 key exchange rule, with derived WebTransport certificates

- **Status:** proposed
- **Date:** 2026-12-24
- **Rules or plan sections it backs:** [LP-20](https://github.com/selfsovereigndating-project/love/blob/main/spec/LP-20.md) (Browser carriers, R20–R26), [ADR-0002](0002-crypto-agility-and-post-quantum.md), [ADR-0009](0009-transport-stack.md), PLAN §6.5 and §10.5, IMPLEMENTATION_PLAN P1.NET.9 and P0.SPK.9

## Context

LP-20-R1 asks every Love session for TLS 1.3 with SecP384r1MLKEM1024 only, and R2 for raw public keys bound to node keys. A browser cannot meet either on its own transports. It reaches servers over WebTransport (HTTP/3) and peers over WebRTC data channels, and on both it runs the outer TLS or DTLS session itself: it picks the groups (X25519MLKEM768 or X25519 today, classical DTLS for WebRTC), it requires an X.509 certificate, and a page cannot change either. P1.NET.1 already answered the key exchange part by running a second, inner TLS session with the LP-20 group and keys inside the stream or channel, and sending nothing before it completes (R5). What was left open is how a browser gets through the outer handshake to an anchor at all.

A browser accepts a WebTransport server certificate in one of two ways: a CA-signed certificate for a domain name, or `serverCertificateHashes`, a list of SHA-256 hashes of certificates that are valid for at most two weeks and use an ECDSA key. Love anchors are home nodes and volunteers' machines, reached at an IP address; the web testnet must work "without any domain or CA" (P1.NET.9, P0.SPK.9). With hashes, a certificate must change at least every two weeks, so a browser needs a hash it cannot have learned before its first connection. Libp2p puts the hashes in addresses (`/certhash/...`) and leaves distribution to the application; a compiled bootstrap list goes stale in two weeks, and a feed of fresh hashes would need a domain, which is what the hashes were meant to avoid.

A test on 2026-12-24 with Chromium 156 and an aioquic server found that Chromium accepts a certificate by hash only if it has a subject alternative name, but does not compare that name with the host.

The anchor then needs an HTTP/3 server for one extended CONNECT. The Rust options were h3 with a QUIC adapter, or wtransport; both run on quinn, a second QUIC stack next to the noq that iroh already brings, and h3 adds its own QPACK and frame layers. A browser needs very little of HTTP/3: one request, the static QPACK table and one bidirectional stream.

## Decision

- **The outer session of a browser carrier is a carrier, not a Love session.** It is exempt from LP-20-R1 and R2 (R23): any group, any signature scheme and the X.509 certificate the browser requires. Nothing Love relies on rests on it. Authentication, the post-quantum key exchange and the network binding come from the inner TLS session and the R3 binding, as on the WebSocket fallback.
- **The WebTransport certificate is derived, not published (R20, R21).** Its P-256 key comes from BLAKE3 over the anchor's Ed25519 endpoint key and a seven-day window number; the certificate is a fixed DER template with that key, nine days of validity and a subjectAltName `love`, signed deterministically. A browser that knows the anchor's endpoint key and address from an authenticated bootstrap or endpoint entry computes the hashes for the previous, current and next window and dials. There is nothing to publish, fetch or rotate by message, and a clock a day off still connects.
- **The derived key is public, and we say so.** Anyone can compute it. That lets anyone on the path end the outer session in place of the anchor. We accept this because the outer session protects nothing Love relies on (above); what such an attacker gains is stated in LP-20 and the threat model (CRY.1, WEB.5).
- **The anchor speaks only the HTTP/3 a browser needs (R24–R26), on noq.** Its WebTransport endpoint is a second noq endpoint with the derived certificate, and its HTTP/3 layer is our own: a SETTINGS frame, one extended CONNECT decoded with the QPACK static table and Huffman literals only, a fixed `:status` 200 answer and the stream header of the carrier. No new crate enters the build. Setups run concurrently with a deadline and caps, in all and per source, after a QUIC Retry, because Firefox opens a second connection and leaves it idle and the port answers anyone.
- **WebRTC peers authenticate by the inner session only.** The DTLS fingerprint in a session description is not an identity, so signalling relays cannot impersonate a peer by rewriting it. The signalling itself is P1.NET.9 part 3.

## Alternatives considered

- **Hashes signed by the anchor and published in its endpoint record (as libp2p's certhash).** The outer session would then resist an active attacker. But a browser has to reach some anchor before it can read any record, the compiled bootstrap list cannot carry hashes that change every two weeks, and a hash feed on a web origin brings back the domain. Rotation would also need overlap rules and a record update every few days, and a stale hash fails the connection. The gain, hiding the inner ClientHello from an active on-path attacker, is small: the ClientHello names Love and the network, which the anchor's listed address already suggests.
- **A CA certificate per anchor (ACME with a DNS name per anchor).** Needs a domain and a CA for every home node, the dependency the web testnet is meant to avoid, and it ties anchors to names someone can take away.
- **A secret outer key with long validity.** Browsers refuse hashed certificates valid for more than two weeks.
- **Deriving the key from the node key or a network secret instead of the endpoint key.** The browser pins the endpoint key for the inner session anyway (R2), so it is the key it certainly has; a network-wide secret would be public in the client bundle.

## Consequences

- A browser reaches any anchor whose endpoint key and address it holds, with no domain, no CA and no extra round trip; anchors rebuild one certificate a week.
- The outer layer of a WebTransport carrier resists passive observers (TLS 1.3 key exchange is ephemeral) but not active ones. An on-path attacker can see the inner ClientHello and drop or delay traffic, as a relay can. Node keys and all data stay protected by the inner session.
- The certificate is a fixed byte template, so another implementation can reproduce it from LP-20 and its vectors. The template is tied to what browsers accept today; a browser that adds a requirement breaks every anchor at once until the template changes, which is a protocol change.
- The browser build carries P-256 ECDSA signing and SHA-256 to derive three certificates per dial; both are already in `love-crypto`.
- We maintain a small HTTP/3 and QPACK decoder (about 300 lines with the Huffman table), tested against the RFC 7541 and RFC 9000 examples, LP-20 vectors that include a request captured from Chromium, and in CI against headless Chromium and Firefox, which opened the carrier to a native anchor on 2026-12-24 (Chromium 159, Firefox 162). A browser that starts to rely on more of HTTP/3 (the dynamic table, a newer WebTransport draft) needs a change here.
- We owe: the WebRTC signalling and peer authentication (P1.NET.9 part 3), a check in Safari as it ships certificate hashes, and a browser TLS provider, without which no browser completes the inner session yet.

## Revisit when

- A browser rejects the template (for example a new required extension or a shorter maximum validity): change the template and the context string together.
- Browsers let a page choose the TLS group or supply a raw public key for WebTransport, so the outer session could meet R1 and R2 itself.
- Love gains an authenticated, domain-free channel a browser can read before its first connection, which would let hashes come from a secret key.
