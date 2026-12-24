# ADR-0009: iroh as the transport stack, with an interim classical transport identity

- **Status:** proposed
- **Date:** 2026-12-19
- **Rules or plan sections it backs:** [LP-20](https://github.com/selfsovereigndating-project/love/blob/main/spec/LP-20.md) (open question "rust-libp2p or iroh?"), [LP-21](https://github.com/selfsovereigndating-project/love/blob/main/spec/LP-21.md), [ADR-0002](0002-crypto-agility-and-post-quantum.md), IMPLEMENTATION_PLAN P0.SPK.1, P1.NET.1, [spike report](../spikes/spk1-transport.md)

This ADR stays proposed until the spike's remaining measurements are in: the direct-connection rate on 20 real networks and idle battery drain on the reference phones. It is written now so that Phase 1 transport work has a stated default to build on, and so the deviation from LP-20 below is on record rather than implied. On 2026-12-24 it was updated with the first real-network results (three networks, six directed pairs); they confirm the choice, and Phase 1 network tasks may build on iroh now.

## Context

LP-20 asks for QUIC with TLS 1.3, node keys proven as raw public keys (RFC 7250), and SecP384r1MLKEM1024 as the only key-exchange group on every connection. ADR-0002 makes node keys composite ML-DSA-65 + P-384. The go criterion for the transport (P0.SPK) is a direct-connection rate of at least 70 %, time to first byte under 2 s at p95, and idle drain under 1 % an hour on phones.

Spike P0.SPK.1 built the same app on rust-libp2p 0.57 and iroh 1.7 and ran it in a NAT lab (25 NAT pairs, 10 runs each, per stack):

- **Direct connections:** equal, 220 of 250 on both; the same three pairs that need both sides to predict a mapping fall back to the relay on both.
- **Time to first byte:** iroh 54 / 66 ms (p50 / p95), rust-libp2p 120 / 124 ms. rust-libp2p runs a second TLS handshake and yamux inside the relayed circuit.
- **LP-20 fit:** iroh restricts key exchange to SecP384r1MLKEM1024 on every connection, relay included, and authenticates by raw public key. rust-libp2p hard-codes X25519MLKEM768 first in its own TLS provider, keeps its QUIC TLS configs private, and uses self-signed X.509 with a P-256 certificate key; meeting LP-20 would need a fork.
- **Node keys:** neither stack accepts a composite ML-DSA + P-384 identity. iroh endpoint ids are Ed25519 throughout; libp2p identities are Ed25519, secp256k1, ECDSA P-256 or RSA.
- **Idle:** with default timers both send about 52–66 packets a minute while waiting. rust-libp2p's timers are public settings: a 25 s keep-alive holds a 30 s NAT mapping at 22 packets a minute. iroh's idle timers are compile-time constants; patched to a 60–100 s relay ping and a 300 s address re-probe, it stays reachable at about 25 packets a minute.
- **Real networks, first three** (a home network whose router does port mapping, and two mobile carriers through phone hotspots; each of the six directed pairs dialed 10 times per variant, relay on a separate public host; 2026-12-23):
  - **Every one of the 180 dials connected.** When no direct path formed, the relay carried the connection. Time to first byte at p95: iroh 729 ms (692 ms with port mapping off), rust-libp2p 1080 ms, all inside the 2 s criterion; the slowest single run took 3.0 s (iroh, port mapping off).
  - **iroh as shipped went direct in 40 of 40 runs that involved the home network**, because it asks the home router for a port mapping (UPnP, NAT-PMP or PCP). rust-libp2p does not, and has no such client to enable.
  - **Hole punching alone was rare.** Without port mapping, iroh went direct in 13 of 60 runs, rust-libp2p in 0 of 60, although it attempted DCUtR every time. In the lab both stacks punched through the same NAT types; the gap is unexplained.
  - **Direction matters.** With port mapping off, home dialing mobile carrier 1 went direct 10 of 10; carrier 1 dialing home, 2 of 10.
  - **Two devices on mobile data are nearly always relayed:** 1 of 60 runs went direct, over both directions and all variants.
  - Overall, iroh as shipped went direct in 40 of 60 runs (67 %), all of them involving the home network; rust-libp2p in 0 of 60.
- **Ecosystem:** rust-libp2p has a Kademlia DHT, implementations in several languages and written specs. iroh has none of these, is 1.x, and has one main maintainer.

## Decision

- **We will build the Love transport (P1.NET) on iroh**, provisionally, pending the measurements named above.
- **Port mapping stays on.** Nodes ask the local router for a port mapping (UPnP, NAT-PMP, PCP), as iroh does by default; on the real networks it produced every direct path to a home network. Settings may turn it off, and a node that turns it off is told it will be reached through relays more often.
- **The relay is a normal path, not a fallback.** Between two devices on mobile data, plan for relayed connections: relay capacity, relay choice and the privacy of what a relay sees (LP-20, threat model) are sized for that.
- **Interim transport identity.** Until iroh can carry the ADR-0002 node key as its endpoint identity, each node runs iroh with an Ed25519 endpoint key generated per device and bound to its Love node key: right after the handshake, each side sends a COSE_Sign1 by its composite node key over the iroh endpoint id and a TLS exporter value (RFC 8446 §7.5, label `EXPORTER-love-transport-binding`), and the connection is dropped unless that verifies. Nothing else is sent before then. The Ed25519 key is a channel key only; it signs no Love record and never appears in one.
- **Key exchange** is restricted to SecP384r1MLKEM1024 through iroh's crypto provider on every endpoint, relay connections included, as the spike ran.
- **LP-20 records this as a stated deviation**: raw public keys are Ed25519 transport keys, not node keys, until the stack changes. The binding above is specified normatively in LP-20 with test vectors, so another implementation can interoperate.
- **LP-20 and LP-21 specify the wire format in full**, including the relay protocol and discovery, rather than pointing at iroh's code.
- **Idle timers:** we will ask upstream for settings for the relay ping and the address re-probe interval, and carry the spike's small patch (relay ping 60 s, re-probe 300 s) if upstream does not take it before Phase 2.

## Alternatives considered

- **rust-libp2p.** Equal on direct connections, with a DHT, specs and several implementations, and tunable idle timers. It lost on time to first byte (twice iroh's) and on LP-20 fit: restricting key exchange and using raw public keys both need a fork of libp2p-tls and libp2p-quic, which we would then carry. It also leaves the composite-identity problem exactly where iroh does.
- **A protocol of our own on quinn.** Full control over identity, key exchange and timers, and nothing to deviate from. It means writing and maintaining hole punching, relays and path migration, which iroh already does well; too costly for a volunteer project before 1.0. It remains the fallback if iroh stops fitting.
- **Wait for the real-network measurements before deciding anything.** Phase 1 transport work would have no default to build on, and the lab already shows the stacks equal on the one measure the real networks will settle.

## Consequences

- Phase 1 builds against iroh's 1.x API, and the relay-first-then-upgrade behaviour the fallback plan asks for comes for free.
- The 70 % direct-connection criterion will likely not hold where most users are on mobile data: there the relay carries most connections whichever stack we use, so relay bandwidth becomes a running cost that grows with the share of mobile users. P1.NET.6 (anchor role) and P1.OPS.4 (rollout) must budget for it.
- Node keys stay out of the TLS handshake for now. The binding adds one round of signatures after the handshake, and the transport keeps a classical Ed25519 key that a quantum attacker could forge; the binding means a forged transport key still cannot impersonate a node, but it can disrupt a connection. This is a recorded gap against ADR-0002.
- LP-20 and LP-21 grow: the relay protocol, hole punching messages and discovery need full specifications, and LP-21 specifies discovery without a DHT from the stack.
- We depend on one main maintainer. We pin versions, follow releases, and keep the transport behind a narrow trait in `love-net` so that a swap is a contained change.
- We owe: the binding spec and vectors in LP-20; an upstream request for idle-timer settings; the battery test with iroh as shipped and patched (P0.QA.3); and, once the real networks are in, this ADR moved to accepted or rejected.

## Revisit when

- The remaining real networks show a clearly better direct rate for rust-libp2p, or iroh's direct rate falls well below the 67 % of the first three networks on networks with a home router. A low rate between mobile networks alone does not reopen the choice: on those, neither stack went direct.
- The battery test misses 1 % an hour with the patched idle timers, or the slower re-probe measurably lowers the direct rate on real networks.
- iroh can take a composite or ML-DSA endpoint key, which ends the interim identity; or rust-libp2p gains raw public keys and a configurable key-exchange group.
- iroh's maintainer steps back or its releases stall for six months.
