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

## On real networks

You need a host with a public IPv4 address for the relay, plus two machines or phones on the networks under test. Pass the relay address and the listener's id as literal values: an argument that starts with `=` is taken as the value itself, not a file to wait for.

1. Start the relay on the public host. iroh needs TCP 80 and 443 and UDP 7842; libp2p needs UDP 4001. Both relays listen on every interface and advertise the address you pass, so the host can sit behind a port forward. If 80 and 443 are taken, set `SPK1_HTTP_PORT` and `SPK1_HTTPS_PORT` (for example 8480 and 8443) and use `https://<public-ip>:<https-port>` as the relay address below; the relays need no root for ports above 1023.

   ```bash
   sudo ./iroh relay <public-ip> relay.txt
   ```

   ```bash
   ./p2p relay <public-ip> 4001 relay.txt
   ```

2. Start the listener on network B. It writes its id to `id.txt`.

   ```bash
   ./iroh listen =https://<public-ip> id.txt
   ```

   ```bash
   ./p2p listen =/ip4/<public-ip>/udp/4001/quic-v1/p2p/<relay-id> id.txt
   ```

3. Run the dialer on network A. Each call makes one run and prints one JSON line; the last argument is the timeout in seconds, not a count. Run it ten times per network pair.

   ```bash
   ./iroh dial =https://<public-ip> =<listener-id> "<network-a>><network-b>" 20
   ```

   ```bash
   ./p2p dial =/ip4/<public-ip>/udp/4001/quic-v1/p2p/<relay-id> =<listener-id> "<network-a>><network-b>" 20
   ```

Collect the JSON lines into `results/real.jsonl`. Label networks by kind only (for example `eduroam`, `mobile-carrier1`, `home-fiber`), never by address, and keep the relay's address out of the repository. The iroh client skips verification of the relay's certificate, because the relay uses a self-signed one: this is fine for a spike, never for anything else.

### Compare field runs

Use stable anonymous network labels (lowercase letters, digits and hyphens).
For example, use `home-01>mobile-02` for both stacks on the same dialer and
listener networks. The reverse direction is a separate pair. Keep one JSON
object per line, including failures. Keep lab runs separate.

```bash
python3 analyze.py --field results/real.jsonl
python3 -m unittest test_analyze
```

The report shows missing stacks and attempt counts. It exits 1 and withholds
overall thresholds until there are at least 20 distinct network labels and
exactly ten attempts per stack in each direction tested. Exit 0 means the
comparison is complete even if a stack misses a threshold. Check that the
labels represent distinct real networks and the runs are independent before
using the results. Direct rate includes failed dials in the denominator.
First-byte p95 uses connected attempts, counting a missing echo as a timeout.
Phone battery drain and NAT mapping lifetimes still need separate measurements.
