# NAT lab

Scripted NAT topologies built from Linux network namespaces and nftables (P0.QA.2). Each one puts a client behind a NAT and two public servers on the other side; `natprobe.py` then measures how the NAT behaves and compares it with what the topology is meant to be. Later tasks run the hole-punching and relay tests (LP-21) in the same topologies.

## Topologies

Behaviour uses the terms of RFC 4787:
- **Mapping:** endpoint-independent (EIM), address-dependent (ADM) or address-and-port-dependent (APDM).
- **Filtering:** EIF, ADF or APDF.
- **Port:** the public port is the private one (`preserved`), differs but keeps its parity (`parity`, REQ-4), or is unrelated (`random`).
- **Hairpin:** whether two clients behind the same NAT reach each other through its public address (REQ-9).

| Topology | Built from | Expected |
|---|---|---|
| `full-cone` | source NAT, plus every inbound UDP port forwarded to the client | EIM/EIF, preserved, hairpin |
| `restricted-cone` | source NAT; inbound forwarded only from addresses the client's port has sent to | EIM/ADF, preserved, hairpin |
| `port-restricted-cone` | plain source NAT (conntrack admits exact replies only) | EIM/APDF, preserved, hairpin |
| `parity-preserving` | source NAT with the public port = private port XOR 0x2000 | EIM/APDF, parity, no hairpin |
| `symmetric` | `masquerade fully-random`: a new public port per destination | APDM/APDF, random, no hairpin |
| `cgnat` | a port-restricted home router (no hairpin, drops unsolicited inbound) behind a carrier NAT on 100.64.0.0/24 (RFC 6598) that hairpins, as RFC 6888 requires | EIM/APDF, preserved, hairpin |
| `nat64` | IPv6-only client; tayga translates `2001:db8:64::/96` to IPv4, then source NAT | EIM/APDF, preserved, no hairpin |

Hairpinning is built with nftables rules that send a datagram for public port N back to private port N, which is only right because these NATs keep ports. The rules are used only on such NATs.

All addresses are documentation or shared ranges: the "internet" is 198.51.100.0/24, the NAT's public address .1, the servers .10 and .11. The NAT64 prefix is network-specific because RFC 6052 forbids the well-known `64:ff9b::/96` for non-global IPv4. A NAT64 client reaches the servers at `2001:db8:64::198.51.100.10` and `.11`.

## Running

Linux with root, iproute2, nftables, python3 and tayga (`apt-get install nftables tayga`). CI runs every topology on each pull request (job "NAT lab").

```bash
sudo sim/natlab/natlab.sh check-all
```

```bash
sudo sim/natlab/natlab.sh up symmetric
```

```bash
sudo ip netns exec nl-cli <command>
```

```bash
sudo sim/natlab/natlab.sh down
```

`up` leaves the topology running: `nl-cli` is the client, `nl-nat` the NAT (`nl-home` too for `cgnat`), `nl-srv` the servers. `natlab.sh list` prints the topologies.

On macOS, run it in a privileged Linux container:

```bash
docker run --rm --privileged -v "$PWD/sim/natlab:/natlab:ro" ubuntu:26.04 bash -c "apt-get update -qq && apt-get install -y -qq iproute2 nftables python3 tayga procps && /natlab/natlab.sh check-all"
```

## The probe

`natprobe.py server A1 A2` listens on two addresses and two ports and answers each datagram with the endpoint it saw, optionally from another of its sockets. `natprobe.py client A1 A2 --expect "EIM/APDF port=preserved hairpin=yes"` runs four tests:
- **Mapping:** sends from one socket to three server endpoints.
- **Filtering:** from fresh sockets, asks for answers from another address and another port.
- **Port:** compares private and public ports on 16 fresh sockets; a random allocator keeps parity on all 16 by chance once in 65 536 runs.
- **Hairpin:** two sockets learn their public endpoints, punch to each other, and check that a datagram gets through. The classification logic has unit tests (`just natlab-test`).

## Connectivity matrix (LP-20)

`ladder.sh` puts two love-net peers each behind its own NAT (public, full-cone, restricted-cone, port-restricted or symmetric) with a relay on the internet, 10 ms one way on each uplink, and dials every ordered pair (P1.NET.3). The peers know each other's pins and the relay, never each other's addresses; they authenticate with the full LP-20 binding and offer only SecP384r1MLKEM1024, on the relay too. Each run prints one JSON line with path classes (`relay`, `local`, `ipv4`, `ipv6`), never addresses. `ladder_summary.py` fails unless every run connected and logs the direct rate per pair and per NAT type. The peer and its relay are the `sim/natlab/peer` workspace. Its dependencies (iroh's relay server among them) are exempted for cargo-vet at safe-to-run as a block, not one by one: the binary never ships, and CI builds and runs it, as root, only inside the NAT-lab job's throwaway runner, whose token can only read the repository. The core crates it links are vetted at safe-to-deploy in the root workspace. Path classes are those the dialer sees once its connection is authenticated (LP-20-R9): a pair that went direct during the handshake reports as direct from the start.

```bash
just natlab-ladder
```

```bash
sudo sim/natlab/ladder.sh run symmetric public 3 10
```

The lab has no UPnP or NAT-PMP gateway, so port mapping (on by default) finds nothing here. Pairs where both sides would have to predict a new port per destination stay relayed, as they did on both stacks in the spike.

## Not covered yet

Mapping lifetimes, TCP, DNS64 and NAT64 prefix discovery, 464XLAT (CLAT on the client) and captive portals. The real-world NAT matrix (PLAN §14) covers what a lab cannot.
