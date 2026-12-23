# P0.SPK.1: rust-libp2p or iroh?

Throwaway spike code (IMPLEMENTATION_PLAN §1, P0.SPK). The report is [docs/spikes/spk1-transport.md](../../docs/spikes/spk1-transport.md). Nothing here is part of the workspace, and none of it is held to the quality gates.

The same echo-and-file app runs on both stacks:
- `p2p`: rust-libp2p 0.57 with QUIC, circuit relay v2 and DCUtR hole punching. Relayed circuits are secured with TLS 1.3 and multiplexed with yamux.
- `iroh`: iroh 1.7 with its own relay server. Every TLS session offers only SecP384r1MLKEM1024 (ADR-0002), the relay's included.

Both stacks run the same sequence. The listener joins the relay and waits. The dialer joins, then dials the listener through the relay, knowing only its key and the relay's address. It then records:
- the time to the first echoed byte;
- whether a direct path forms, and how long it takes;
- the throughput of an 8 MiB transfer.

Each run prints one JSON line.

## In the lab

`lab.sh` puts each peer behind its own NAT, built from network namespaces and nftables like the NAT lab in `sim/natlab`. It runs on Linux as root.

The NAT types are `public`, `full-cone`, `restricted-cone`, `port-restricted` and `symmetric`. Each NAT's uplink adds 10 ms of delay one way. Every run rebuilds the topology, so each one starts with fresh NAT state and fresh keys.

First run `./vendor.sh`: it downloads iroh and iroh-relay 1.7.0 into `vendor/` and applies `patches/iroh-idle.patch`, which turns two iroh idle timers into settings (`SPK1_IROH_PING_S`, `SPK1_IROH_RESTUN_S`); unset, iroh behaves as shipped.

On macOS, build the Linux binaries in a container, then run the lab in a privileged one:

```bash
docker run --rm -v "$PWD:/spk" -v spk1-target:/spk/target -w /spk rust:1-bookworm bash -c "apt-get update -qq && apt-get install -y -qq cmake clang && CARGO_BUILD_JOBS=2 cargo build --release"
```

```bash
docker run --rm --privileged -v "$PWD:/spk:ro" -v spk1-target:/spk/target:ro debian:bookworm bash -c "apt-get update -qq && apt-get install -y -qq iproute2 nftables procps && /spk/lab.sh matrix 10 10" > results/matrix.jsonl
```

```bash
python3 analyze.py results/matrix.jsonl results/idle.jsonl
```

`lab.sh run <p2p|iroh> <nat-a> <nat-b> [runs] [timeout]` runs one pair. `lab.sh idle <p2p|iroh> <nat> <seconds>` measures the traffic of a listener that has joined its relay and is waiting. For idle tuning, `NAT_UDP_S` and `NAT_TCP_S` set the NAT's UDP and TCP mapping timeouts and `SPK1_KA_S` / `SPK1_PING_S` set the `p2p` QUIC keep-alive and ping intervals; after the window a public peer dials the listener once and the line records whether it was reachable.

`lab.sh probe <nat> [max-s]` runs `natprobe` against a NAT with known timeouts (`NAT_UDP_S`, `NAT_TCP_S`), and `lab.sh samenet <stack>` puts the listener inside the relay's own network, where the setup check must warn.

## On real networks

You need three machines:
- **Relay host:** a public IPv4 address on a network of its own, such as a small VPS. Never run the relay behind either test network's router. When the first pair ran that way, rust-libp2p's DCUtR saw only LAN addresses for the listener (see the report).
- **Listener:** a laptop on network B.
- **Dialer:** a laptop on network A.

Build the release binaries on each machine (`./vendor.sh`, then `cargo build --release`). `field.sh` then runs the whole procedure:

1. On the relay host, start the relays and the NAT probe server. It prints the ports to open and three `SPK1_*` settings: export them on both test machines.

   ```bash
   ./field.sh relay <public-ip>
   ```

2. On network B, start the listeners. The script probes the network's NAT first (about 5 minutes), then starts three listeners: iroh as shipped, iroh without port mapping, and rust-libp2p. It prints three more settings for the dialer.

   ```bash
   ./field.sh listen <network-b>
   ```

3. On network A, run the dials. The script probes this NAT too, then runs ten rounds. Each round dials once with each of the three stacks.

   ```bash
   ./field.sh dial <network-a> <network-b>
   ```

4. Summarise:

   ```bash
   python3 analyze.py --field results/real.jsonl --nat results/real-nat.jsonl
   ```

Label networks by kind only, for example `eduroam`, `mobile-carrier1` or `home-fiber`. Never use an address or a place. The results hold address classes, never addresses: `public`, `cgnat`, `private`, `loopback`, `link-local`, `relay-ip` for the relay's own address, or `other` for an address without an IP in it. Still read them before you share them. Keep the relay's address and the `SPK1_*` settings out of the repository. The iroh client skips verification of the relay's certificate, because the relay uses a self-signed one. That is fine for a spike, never for anything else.

### A machine you cannot reach once it is on the network under test

A laptop on a mobile hotspot accepts no incoming connections, so nobody can collect its listener ids or start anything on it once it is there. Two settings handle that:
- **`SPK1_SEED`:** a random value shared by all three machines, for example from `openssl rand -hex 12`. The listeners take their keys from it, so the dialer works out their ids itself (`iroh id iroh`, `iroh id iroh0`, `p2p id`), and needs no ids from the listener. A seeded key is no secret. Use a fresh seed per session, and keep it out of the repository.
- **`SPK1_WAIT_FOR_CHANGE=1`:** start `field.sh listen` or `dial` while the machine is still on a network you can reach, for example in tmux. It waits until the machine's public address changes, which means you switched it to the network under test, and then begins.

```bash
SPK1_SEED=<seed> SPK1_WAIT_FOR_CHANGE=1 ./field.sh listen mobile-carrier2
```

```bash
SPK1_SEED=<seed> ./field.sh dial mobile-carrier1 mobile-carrier2
```

Two more settings help when nobody can watch either machine: `SPK1_WAIT_FOR_LISTENER=1` makes `dial` wait until the listener answers, and `SPK1_NO_FILE=1` skips the 8 MiB transfer (`file_over` is then `skipped`). On a mobile uplink that transfer measures only the uplink and makes each run wait out its timeout. When two listeners use one relay, give each machine its own seed (for example `<seed>-home`), and dial with the listener's seed.

### What each run records

On top of the measurements, each dial line records:
- **`setup`:** `ok` when the relay sees this peer at a public or CGNAT address. It is `same-network` when the relay sees the peer at a private address or at the relay's own address, and the run then does not count.
- **`seen_by_relay`:** the class of the address the relay sees for this peer.
- **`own_cands` and `own_addrs`:** the classes of this peer's own addresses.
- **`remote_addrs`:** the classes of the addresses the dialer learned for the listener. For iroh, these are the addresses it can punch to. For rust-libp2p, they are only the listener's identify listen addresses, usually `loopback` and `private`. Its hole-punch candidates are in the listener file.
- **`path`:** the class of the direct path's remote address, or `own-ip` when it is the dialer's own public address. That, or a private address, means both peers were on one network, and `analyze.py` leaves the run out as `lan-path`.
- **`dcutr`:** rust-libp2p only, the DCUtR outcome, or its error.
- **`portmap` and `extra_public`:** iroh only. Whether port mapping was on, and whether it added a public IPv4 address beyond the one the relay sees.

The listener writes its own setup line, and with rust-libp2p its candidates and DCUtR results, to `results/real-listener.jsonl`.

`natprobe` writes one line per network to `results/real-nat.jsonl`. It records:
- whether the UDP mapping changes with the destination port (`endpoint-independent` or `varies-by-destination-port`);
- whether the NAT kept the local port;
- the longest idle time a UDP and a TCP mapping survived, and the shortest they did not.

The keep-alives have to sit below the shortest of these timeouts.

### By hand

The binaries also run on their own. Pass the relay address and the listener's id as literal values: an argument that starts with `=` is taken as the value itself, not a file to wait for.

```bash
SPK1_HTTP_PORT=8480 SPK1_HTTPS_PORT=8443 ./target/release/iroh relay <public-ip> relay.txt
```

```bash
./target/release/p2p relay <public-ip> 4001 relay.txt
```

```bash
./target/release/natprobe serve 3478 3480
```

```bash
./target/release/iroh listen =https://<public-ip>:8443 id.txt
```

```bash
./target/release/iroh dial =https://<public-ip>:8443 =<listener-id> "<network-a>><network-b>" 20
```

```bash
./target/release/natprobe probe <public-ip> 3478 3480 <network> 300
```

The rust-libp2p listener and dialer take the relay's multiaddress, `=/ip4/<public-ip>/udp/4001/quic-v1/p2p/<relay-id>`, in place of the URL. Set `SPK1_IROH_PORTMAP=0` on both iroh sides to turn port mapping off.
