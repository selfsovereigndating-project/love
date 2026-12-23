# P0.SPK.1: rust-libp2p or iroh?

**Status:** lab part done (2026-12-18); three networks of the 20 measured with a valid setup, in both directions (2026-12-23; the first attempt, 2026-12-21, had a faulty setup and does not count). **Recommendation:** iroh, provisionally, pending those networks. Code, raw results and runbook: [`spikes/spk1-transport`](../../spikes/spk1-transport/README.md).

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

  Packet rate drives radio wake-ups more than bytes do. These numbers are with each stack's default timers; the tuning below follows.

## Idle tuning (lab, 2026-12-19)

A phone's idle cost is set by how often its radio wakes, so the question is the lowest packet rate that still keeps a waiting listener reachable through a NAT. Real NATs often drop a UDP mapping after about 30 s of silence, so the lab NAT's UDP timeout was set to 30 s (`NAT_UDP_S=30`). After each 300 s window a public peer dialed the listener once through the relay. Runs were behind a symmetric NAT, which gives a new random port whenever a mapping is recreated; a port-restricted NAT that keeps the port hides a lost mapping, and did so in a first round.

| Stack and timers | Packets/min | Bytes in 300 s | Reachable after idle |
|---|---|---|---|
| rust-libp2p, defaults (QUIC keep-alive 5 s, ping 15 s) | 62 | 27 kB | yes |
| rust-libp2p, keep-alive 25 s, ping 60 s (2 runs) | 22 | 9 kB | yes, 2/2 |
| rust-libp2p, keep-alive 60 s, ping 120 s (2 runs) | 10–11 | 4 kB | **no**, 0/2 |
| iroh, defaults (cannot be changed) | 66 | 153 kB | yes |

- **rust-libp2p:** both timers are public settings (`quic::Config::keep_alive_interval`, `ping::Config::with_interval`). A 25 s keep-alive, just under the 30 s mapping timeout, cuts idle packets by about 64 % and stays reachable. Past the mapping timeout the listener silently becomes unreachable until its next outbound packet, which is the failure a phone must never have.
- **iroh 1.7:** its idle timers are compile-time constants: a relay ping every 15 s (client and relay server), a re-probe of the public address every 20–26 s, and a 5 s QUIC heartbeat on peer connections. The next section measures a patched build.
- **What it means for the go criterion:** the keep-alive must follow the shortest NAT timeout seen on the real networks, so those measurements should also record each network's UDP and TCP mapping timeouts.

Settings: `SPK1_KA_S` and `SPK1_PING_S` for `p2p`, `NAT_UDP_S` for the lab. Raw lines: [`results/idle-tune`](../../spikes/spk1-transport/results/idle-tune).

### iroh with patched idle timers (lab, 2026-12-19)

`spikes/spk1-transport/vendor.sh` downloads iroh and iroh-relay 1.7.0 and applies [`patches/iroh-idle.patch`](../../spikes/spk1-transport/patches/iroh-idle.patch), which makes two timers settings: the relay ping (`SPK1_IROH_PING_S`, client and relay server) and the address re-probe (`SPK1_IROH_RESTUN_S`). The relay link is a TCP WebSocket, so the lab NAT also dropped idle TCP mappings after 120 s (`NAT_TCP_S=120`), next to the 30 s UDP timeout. Symmetric NAT, 300 s windows, then one dial from a public peer.

| iroh timers | Packets/min | Bytes in 300 s | Reachable after idle |
|---|---|---|---|
| as shipped (2 runs) | 52–63 | 126–152 kB | 2/2 |
| relay ping 25 s (2 runs) | 55–56 | 139–147 kB | 2/2 |
| relay ping 25 s, re-probe 60 s | 36 | 67 kB | yes |
| relay ping 60 s, re-probe 300 s (2 runs) | 25 | 31 kB | 2/2 |
| relay ping 100 s, re-probe 300 s (2 runs) | 24–25 | 31 kB | 2/2 |
| relay ping 150 s, re-probe 300 s | 31 | 44 kB | yes |

- **The re-probe dominates, not the relay ping.** Lowering the ping alone changes almost nothing. Lengthening the re-probe to 300 s with a 60–100 s ping cuts idle packets by about 55 % and bytes by about 78 %, to roughly libp2p's tuned rate (22 a minute).
- **A ping past the TCP mapping timeout costs more:** at 150 s against a 120 s TCP timeout the link is rebuilt, and traffic rises again. The relay ping has to sit below the shortest TCP mapping timeout on real networks, which is usually far longer than the UDP one.
- **A floor of about 24 packets a minute remains.** It is probably the 25 s keep-alive on the QUIC connection iroh keeps to the relay for address discovery (`iroh-relay` `quic.rs`); that is not yet confirmed.
- **The cost of a slow re-probe:** a waiting phone learns a changed public address later, so the first direct path after a quiet NAT change may need a fresh probe. Connections still start through the relay at once, and iroh re-probes on network changes it can see. The real networks should show whether this lowers the direct rate.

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

## Real networks (first pair, 2026-12-21)

The first real-network pair: the dialer on a laptop tethered to a phone's mobile data (home network unreachable, a different public address, checked before every run), the listener and both relays on a home server behind a consumer router with port forwards. Raw lines: [`results/real.jsonl`](../../spikes/spk1-transport/results/real.jsonl).

| Pair | Stack | Runs | Connected | Direct | Time to first byte | Direct path after |
|---|---|---|---|---|---|---|
| mobile hotspot → home | iroh | 9 | 9 | 9 | 190–517 ms | 348–1405 ms |
| mobile hotspot → home | rust-libp2p | 10 | 10 | 0 | 364–7757 ms (2 runs over 2 s) | never |

- iroh punched through on every run. rust-libp2p never did: DCUtR did not form a direct path on this pair, so every run stayed on the relay, and two runs missed the 2 s time to first byte.
- The 8 MiB transfer ran at about 1–2 Mbit/s over the mobile link and often hit the 20 s timeout. That measures the uplink, not the stacks.
- A further 21 runs were discarded: during them the laptop was on the home network again, or switching networks.

**This pair does not count (2026-12-23).** Its setup was faulty, which makes it the spike's third harness fault:
- **The fault:** both relays ran on the listener's own home server, behind the same router.
- **Effect on rust-libp2p:** the relay saw the listener from inside the LAN. Its identify reply therefore gave the listener a private address as its only candidate, and DCUtR offered the dialer LAN addresses that cannot be reached. That alone explains 0 of 10.
- **Effect on iroh:** it has UPnP/NAT-PMP/PCP port mapping turned on by default, and the router also had port forwards. Either gives the listener a public address without hole punching, a route the libp2p side does not have.
- **Missing data:** the harness recorded neither the candidates nor the DCUtR outcome, so the explanation cannot be confirmed from these lines.

The raw lines stay in `results/real.jsonl`. `analyze.py --field` lists them as `unchecked` and leaves them out of the thresholds.

## Real networks: the same pair with a separate relay (2026-12-23)

The same two networks, measured again:
- **Setup:** the relays run on a public host of their own. The listener is a home server on the home network, and the dialer is a laptop tethered to a phone's mobile data. Every run passed the setup check.
- **Discarded rounds:** the hotspot dropped after the second round, and the laptop rejoined the home Wi-Fi. The next eight rounds measured two peers on one LAN, so they are in [`results/real-discarded.jsonl`](../../spikes/spk1-transport/results/real-discarded.jsonl), and `field.sh` now stops when the dialer's network changes.
- **Rerun:** eight new rounds, with the home Wi-Fi's auto-join turned off, give the ten valid rounds below.

| Pair | Stack | Valid rounds | Direct | Time to first byte, min / median / max |
|---|---|---|---|---|
| mobile hotspot → home | iroh, as shipped | 10 | 10 | 175 / 302 / 908 ms |
| mobile hotspot → home | iroh, port mapping off | 10 | 2 | 140 / 187 / 1802 ms |
| mobile hotspot → home | rust-libp2p | 10 | 0 | 340 / 573 / 1010 ms |

Both NATs map UDP independently of the destination, according to `natprobe`. The home router keeps the local port, and the mobile network does not. On both, an idle UDP mapping lived 240 s but not 300 s, and an idle TCP mapping lived the full 300 s probed.

- **Port mapping explains iroh's direct rate here, not hole punching.** As shipped, iroh asks the home router for a port mapping (UPnP/NAT-PMP/PCP) and goes direct every time. With that off, it went direct 2 times in 10, on hole punching alone.
- **rust-libp2p did attempt hole punching and failed.** In every one of the ten rounds, the listener's DCUtR held the right public candidate and gave up: nine times after three dial attempts, and once on a stream error. This time the setup was valid, so the failure is real. Port mapping is not tried: rust-libp2p has a UPnP behaviour, but its mapped address does not reach DCUtR (it is confirmed, not a candidate), so it was left out.
- **Not yet explained:** hole punching rarely succeeds between two destination-independent NATs, a pair the lab punched 10 times in 10. One possibility is the home router's filtering timing, and the listener's lines should show it. One pair proves nothing about the 70 % criterion.
- **What it means for the go criterion:** a real-world direct rate will depend heavily on port mapping at the home end. The remaining networks should keep measuring with port mapping both on and off, and LP-20 should treat port mapping as a first-class path, as P1.NET.3's connectivity ladder already does.

## Real networks: a second mobile carrier (2026-12-23)

The second carrier's peer was a laptop on another phone's mobile data. A machine there can't be reached at all, so the listeners took their keys from a shared seed (`SPK1_SEED`), and the laptop started listening by itself once its network changed (`SPK1_WAIT_FOR_CHANGE=1`). All 60 runs passed the setup check, and neither dialer changed network.

| Pair | Stack | Valid rounds | Direct | Time to first byte, min / median / max |
|---|---|---|---|---|
| mobile carrier 1 → mobile carrier 2 | iroh, as shipped | 10 | 0 | 250 / 379 / 514 ms |
| mobile carrier 1 → mobile carrier 2 | iroh, port mapping off | 10 | 0 | 241 / 360 / 3024 ms |
| mobile carrier 1 → mobile carrier 2 | rust-libp2p | 10 | 0 | 493 / 609 / 1769 ms |
| home → mobile carrier 2 | iroh, as shipped | 10 | 10 | 140 / 259 / 368 ms |
| home → mobile carrier 2 | iroh, port mapping off | 10 | 0 | 134 / 169 / 363 ms |
| home → mobile carrier 2 | rust-libp2p | 10 | 0 | 329 / 381 / 597 ms |

The second carrier's NAT maps UDP independently of the destination and does not keep the port. An idle UDP mapping and an idle TCP mapping both lived the full 300 s probed.

- **Between two mobile networks nothing went direct.** Without a home router there is no port to map, so iroh as shipped did no better than iroh without port mapping, and hole punching failed on every stack. Every run still connected, through the relay.
- **With a home router, port mapping is again the whole difference.** It took iroh from 0 to 10 of 10, now against a second carrier.
- **rust-libp2p tried and failed every time.** The laptop's DCUtR held the dialer's public candidate in all 20 runs, and gave up after three dial attempts each time.
- **Hole punching alone, across the three valid pairs:** 2 of 60 attempts formed a direct path (iroh without port mapping and rust-libp2p together). All four NATs map UDP independently of the destination, a combination the lab punched 10 times in 10. The real routers and carriers evidently filter or time differently from the lab's NATs.
- **Where this points:** for two phones on mobile data, the relay is the normal path, not a fallback. That is the planned fallback design (relay-first with opportunistic upgrade), and so far it is what both stacks actually deliver off home networks. Three pairs are still far from the method's 20, and campus, hotel and corporate networks are still missing.

## Real networks: the reverse directions (2026-12-23)

The same three networks, each pair dialed the other way. The 8 MiB transfer was skipped (`SPK1_NO_FILE=1`): on a mobile uplink it measured only the uplink. Each listener had its own seed, and every dialer waited until its listener answered.
- **Discarded runs:** the mobile-carrier-1 listener stopped partway through the mobile carrier 2 → mobile carrier 1 pair, when the session that ran it restarted. The ten runs made after that found nobody listening, so they are in `results/real-discarded.jsonl`. The missing rounds were run later the same day, on the same networks: four rounds of each stack. The first rounds that made each stack up to 10 count; the two extra iroh runs are discarded as surplus.
- **Overlapping pairs:** two pairs ran at the same time with different listeners: home → mobile carrier 1, and mobile carrier 2 → home.

| Pair | Stack | Valid rounds | Direct | Time to first byte, min / median / max |
|---|---|---|---|---|
| home → mobile carrier 1 | iroh, as shipped | 10 | 10 | 163 / 352 / 729 ms |
| home → mobile carrier 1 | iroh, port mapping off | 10 | 10 | 166 / 213 / 692 ms |
| home → mobile carrier 1 | rust-libp2p | 10 | 0 | 339 / 488 / 774 ms |
| mobile carrier 2 → home | iroh, as shipped | 10 | 10 | 156 / 209 / 351 ms |
| mobile carrier 2 → home | iroh, port mapping off | 10 | 0 | 132 / 156 / 486 ms |
| mobile carrier 2 → home | rust-libp2p | 10 | 0 | 296 / 324 / 367 ms |
| mobile carrier 2 → mobile carrier 1 | iroh, as shipped | 10 | 0 | 261 / 546 / 1072 ms |
| mobile carrier 2 → mobile carrier 1 | iroh, port mapping off | 10 | 1 | 216 / 390 / 596 ms |
| mobile carrier 2 → mobile carrier 1 | rust-libp2p | 10 | 0 | 550 / 697 / 1660 ms |

- **Direction matters.** From home to mobile carrier 1, iroh's hole punching went direct 10 times in 10 without port mapping. The other way, from mobile carrier 1 to home, it did so 2 times in 10. Those are the same two networks and the same routers. Only who dials first differs. With carrier 2 the home dialer did not help, so the carrier's own behaviour matters too.
- **rust-libp2p went direct in no run of any pair:** 0 of 60. It attempted hole punching each time.
- **Mobile to mobile is nearly always relayed:** 1 of 60 across both directions and all stacks went direct (iroh without port mapping, carrier 2 dialing carrier 1).
- **Hole punching alone, all six valid pairs:** 13 of 120 attempts formed a direct path (iroh without port mapping and rust-libp2p together), all from iroh. With port mapping on, iroh went direct in all 40 runs that involved the home network.

### Harness changes for the remaining networks (2026-12-23)

- **Setup check:** each peer records how the relay sees it. `same-network` means a private address or the relay's own address, and marks the run invalid.
- **Diagnostics:** each run records its address classes, the direct path's class and the DCUtR outcome. It records no addresses.
- **Like for like:** a third stack, iroh with port mapping off (`SPK1_IROH_PORTMAP=0`), is measured next to iroh as shipped.
- **NAT timeouts:** `natprobe` measures each network's idle UDP and TCP mapping timeouts and whether its UDP mapping depends on the destination port. In the lab it found the timeouts that were set (see the README).
- **Volunteers:** `field.sh` runs the relay, listener and dialer sides with one command each. The relay has to run on a separate public host.

## Recommendation

**iroh, provisionally**, for three reasons:
- In the lab it matches rust-libp2p on direct connections.
- Its time to first byte is half as long.
- It already does what LP-20 asks for in the two places libp2p does not: one configurable key-exchange group across every connection, and raw public keys.

The costs it brings, listed in LP-20, remain:
- no DHT, so LP-21 specifies discovery itself;
- a wire format specified only by its code, so LP-20 must specify it in full;
- one main maintainer.

The decision becomes final only after the real networks; it is drafted as [ADR-0009](../adr/0009-transport-stack.md), proposed until then.

**Go criterion so far:**
- **Time to first byte:** met with a wide margin in the lab, by both stacks.
- **Direct-connection rate:** not yet measurable.
- **Idle battery:** not yet measurable; it needs phones in the device lab (P0.QA.3, still blocked on GOV.2). The packet rates above are the input to that test.

## Still to do

- **Real networks:** six valid directed pairs over three networks (two mobile carriers and a home network, above); the first attempt had a faulty setup. Run the 20 networks of the method (campus eduroam, the major mobile carriers, home routers, hotel and corporate Wi-Fi) with `field.sh`, a relay on a separate public host and ten rounds per network pair. This needs volunteers on those networks.
- **Battery:** measure idle drain on the reference phones in the device lab, with iroh as shipped and patched (relay ping 60 s, re-probe 300 s); ask upstream for both settings.
- **NAT timeouts:** `field.sh` records each real network's UDP and TCP mapping timeouts with `natprobe`, since the keep-alives have to sit below the shortest ones.
- **ADR:** drafted as [ADR-0009](../adr/0009-transport-stack.md) (proposed); move it to accepted or rejected once the real networks and the battery test are in.

## Fallback

If the real networks show fewer than 70 % direct connections on both stacks, use the planned fallback: a relay-first design with opportunistic upgrade. In the lab, iroh behaves that way already: it connects through the relay at once and moves to a direct path, when one forms, after about 100 ms.
