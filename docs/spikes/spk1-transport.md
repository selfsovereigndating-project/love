# P0.SPK.1: rust-libp2p or iroh?

**Status:** lab part done (2026-12-18); the 20 real networks are still to be measured. **Recommendation:** iroh, provisionally, pending those networks. Code, raw results and runbook: [`spikes/spk1-transport`](../../spikes/spk1-transport/README.md).

## Question and go criterion

The question (IMPLEMENTATION_PLAN, P0.SPK; LP-20 open question) is which stack the Love transport should build on. The go criterion has three parts:
- a direct-connection rate of at least 70 % overall;
- time to first byte under 2 s at p95;
- idle battery drain under 1 % an hour on phones.

The fallback: if neither stack meets the bar, a relay-first design with opportunistic upgrade.

## Method

The same echo-and-file app was built on both stacks:
- **rust-libp2p 0.57:** QUIC, circuit relay v2, DCUtR, and TLS 1.3 on relayed circuits.
- **iroh 1.7:** its own relay server and hole punching.

In each run:
- the listener joins its relay and waits;
- the dialer knows only the listener's key and the relay's address;
- the dialer measures:
  - the time to the first echoed byte, counted from the dial (both peers are already connected to the relay);
  - whether a direct path forms, and how long it takes;
  - the throughput of an 8 MiB transfer.

The lab puts each peer behind its own NAT, built with network namespaces and nftables:
- **NAT types:** public, full-cone, restricted-cone, port-restricted, and symmetric with a fully random port per destination.
- **Delay:** each NAT's uplink adds 10 ms one way, so a round trip to the relay is 20 ms and one between the peers is 40 ms.
- **Runs:** all 25 ordered pairs, 10 runs each, per stack, for 500 runs in all. Every run rebuilt the topology with fresh keys.
- **Idle:** a reachable listener's traffic was counted over 300 s.

Two harness faults found on the way would have biased the result, so they are recorded here:
- **libp2p:** confirming the relay-observed address by hand stops the swarm from passing that candidate to DCUtR, so no hole punch is attempted.
- **The lab's NATs:** they must drop unsolicited inbound silently, as home routers do. A rejected packet leaves a conntrack entry that steals the mapped port, which makes a port-restricted NAT behave as a symmetric one.

## Numbers (lab)

| Stack | Connected | Direct | First byte p50 / p95 | Direct path after p50 / p95 | 8 MiB transfer, direct / relayed (median) |
|---|---|---|---|---|---|
| iroh | 250/250 | 220 (88 %) | 54 / 66 ms | 101 / 123 ms | 176 / 164 Mbit/s |
| rust-libp2p | 250/250 | 220 (88 %) | 120 / 124 ms | 183 / 195 ms | 158 / 143 Mbit/s |

- **Same pairs fail on both:** the three pairs that need both sides to predict a mapping (port-restricted to symmetric, symmetric to port-restricted, and symmetric to symmetric). Each was 0/10, and each fell back to the relay with no errors.
- **Every other pair:** 10/10 on both stacks.
- **The 88 %:** an artefact of the lab's even mix of NAT types. The real rate depends on how common symmetric NATs are on real networks, which only the real networks can show.
- **First byte:** iroh's is half libp2p's. libp2p runs a second TLS handshake and yamux inside the relayed circuit, while iroh's first packets go through the relay inside the end-to-end QUIC session.
- **Transfer speeds:** the lab runs on a shared kernel, so they show no bottleneck in either stack and do not predict real throughput.
- **Idle:** a reachable listener exchanged about 62–64 packets a minute on both stacks:
  - libp2p: 27 kB in 300 s;
  - iroh: 140 kB in 300 s.

  Packet rate drives radio wake-ups more than bytes do. Both stacks' keepalive intervals can be tuned, and neither was tuned for this spike.

## Fit with ADR-0002 and LP-20

LP-20 requires two things:
- QUIC with TLS 1.3 raw public keys bound to node keys;
- SecP384r1MLKEM1024 as the only key-exchange group.

ADR-0002 makes node keys composite ML-DSA-65 + P-384.

| | iroh 1.7 | rust-libp2p 0.57 |
|---|---|---|
| Key exchange restricted to SecP384r1MLKEM1024 | yes, through the endpoint's crypto provider, relay connections included; the spike ran that way | no: libp2p-tls builds its own aws-lc-rs provider with X25519MLKEM768 first, and libp2p-quic keeps its TLS configs private, so it needs a fork |
| Raw public keys (RFC 7250) | yes | no: self-signed X.509 with a libp2p extension; certificate key fixed to P-256 |
| Composite ML-DSA + P-384 node keys | no: endpoint ids are Ed25519 throughout (relay protocol, addressing) | no: the identity key types are Ed25519, secp256k1, ECDSA P-256 and RSA |
| API maturity | 1.x | 0.x; the stream API used here is 0.5.0-alpha |
| DHT, other languages, written specification | none of these | Kademlia, several implementations, and specs |

**Neither stack meets ADR-0002 as it is.** Both would carry a classical transport identity, with the Love node key proven inside the channel and bound to it with a TLS exporter, until the stack's key type can change. That is a deviation from LP-20 to be recorded in an ADR. rustls already has the ML-DSA-65 and ML-DSA-87 signature schemes; a composite scheme would need a custom one.

## Recommendation

**iroh, provisionally**, for three reasons:
- In the lab it matches rust-libp2p on direct connections.
- Its time to first byte is half as long.
- It already does what LP-20 asks for in the two places libp2p does not: one configurable key-exchange group across every connection, and raw public keys.

The costs it brings, listed in LP-20, remain:
- no DHT, so LP-21 specifies discovery itself;
- a wire format specified only by its code, so LP-20 must specify it in full;
- one main maintainer.

The decision becomes final only after the real networks, and it should be recorded in an ADR.

**Go criterion so far:**
- **Time to first byte:** met with a wide margin in the lab, by both stacks.
- **Direct-connection rate:** not yet measurable.
- **Idle battery:** not yet measurable; it needs phones in the device lab (P0.QA.3, still blocked on GOV.2). The packet rates above are the input to that test.

## Still to do

- **Real networks:** run the 20 networks of the method (campus eduroam, the major mobile carriers, home routers, hotel and corporate Wi-Fi) with the runbook in the spike's README, ten dials per network pair. This needs volunteers on those networks.
- **Battery:** measure idle drain on the reference phones in the device lab, with the keepalive intervals tuned.
- **ADR:** record the decision, and the interim classical transport identity, in an ADR.

## Fallback

If the real networks show fewer than 70 % direct connections on both stacks, use the planned fallback: a relay-first design with opportunistic upgrade. In the lab, iroh behaves that way already: it connects through the relay at once and moves to a direct path, when one forms, after about 100 ms.
