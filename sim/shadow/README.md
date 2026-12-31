# Shadow simulation

[Shadow](https://shadow.github.io) runs real, unmodified Linux binaries on a simulated network, in simulated time (PLAN §14). This folder holds the scenarios and the script that runs and checks them (P0.QA.4). Later phases run `loved` here at 1 k, 10 k and 100 k nodes.

## Scenarios

| Scenario | What it shows |
|---|---|
| `two-nodes.yaml` | two hosts, 25 ms apart, each running `love-simnode`; each must get 10 pongs, every one at a 50 ms round trip |
| `eclipse.py` (`eclipse.sh`) | the LP-21 eclipse attack (P1.NET.2): 50 honest DHT servers, each in its own /16, 5 phones in client mode and 48 Sybil identities on 8 hosts in one /16, ground to share the target's first 8 bits, all running `love-dhtnode` over real LP-20 QUIC; every lookup of the target must find it at its own address, no table may hold more than 5 Sybils in a bucket, and some table must hold Sybils |
| `anchors.py` (`anchors.sh`) | the LP-21 anchor role (P1.NET.6): 8 seeds named by the genesis list, 6 home servers and 5 phones, all running the `love-net` anchor role over real LP-20 QUIC with devnet times (a 600 s uptime window, min-uptime 900 per mille); seeds and homes must promote themselves once, homes only after 540 s up, on evidence from phones and seeds that reach them unasked; one home must leave the role when its monthly cap fills and another within a step of losing its operator's consent; phones, on battery, must stay leaves; and phones must hold promoted homes in their routing tables |
| `offline.py` (`offline.sh`) | LP-51 mailboxes (P1.MSG.1): 10 anchors running `love-dhtnode anchor` serve the mailbox protocol over LP-20 QUIC and publish endpoint records; the two that rank first for the inbox leave on day 1 and 3 anchors join on day 2; a sender stores 3 envelopes on day 0 and 2 on day 3; the owner, offline until day 7, must fetch all 5 and leave none after its acks. The mailbox clock runs 60 times faster than the simulated one |
| `registry.py` (`registry.sh`) | LP-31 registry (P1.ZK.4): 100 anchors running `love-dhtnode registrar` carry registrations and signed roots over LP-20 QUIC with 15-second epochs, the last 10 joining at epoch 3 and catching up; a registrant submits 40 registrations to random anchors from the start, while the anchors are still finding one another, and every fourth names an issuer revoked from epoch 7 on. From the start of epoch 4 to the end of epoch 5 the anchors are split in two halves that do not answer each other, so epoch 5 misses finality; its registrations stay in epoch 5 and count in epoch 6's final root (LP-31-R40). No anchor may report a final root of epoch 5; for every other epoch from 2 to 8 every anchor must report the same final root, holding exactly the registrations of that epoch and earlier, without the revoked issuer's from epoch 7. Proofs are checked by a stand-in until mock proofs run in Shadow (P1.QA.5) |

`love-simnode` (in `sim/node/`) is a throwaway UDP ping-pong binary: it pings its peer until it has its pongs, answers the peer's pings, then lingers so the peer can finish. It stands in for `loved` until Phase 1, so the simulation, its CI job and the result checks exist before the daemon does. Because Shadow's clock is simulated, the round-trip times it prints are the graph's latencies, not the machine's speed, so `check.py` can demand them to within 1 ms.

## Running

Shadow 3.x needs Linux on x86-64 (Ubuntu 22.04 or 24.04 are supported). It is not in nixpkgs, so in the dev shell build the pinned version with `just shadow-build` and put `~/.local/shadow/bin` on `PATH`. Then:

```bash
sim/shadow/run.sh
```

The run's data, including each host's stdout, goes to `target/shadow/<scenario>/`. The workflow `.github/workflows/shadow.yml` builds Shadow once, caches it, and runs every night and on pull requests that change `sim/node/`, `sim/dht/`, `sim/shadow/` or `core/love-net/`; a failed nightly run opens a `quality` issue. Run it on a branch with `gh workflow run shadow.yml --ref <branch>`.

Shadow does not run on a Mac with Apple silicon, not even in an x86-64 container: under Rosetta it cannot patch the vDSO. Use an x86-64 Linux machine, or run the workflow on GitHub. On x86-64, Shadow in Docker needs a large `/dev/shm` and no seccomp profile:

```bash
docker run -it --shm-size=4g --security-opt seccomp=unconfined -v "$PWD:/love" ubuntu:24.04
```

`love-dhtnode` (in `sim/dht/`) is the LP-21 DHT of `love-net` behind a small command line: an honest server, all Sybil identities of one host, or a client; or, for the anchor scenario, a seed, a home server or a phone, each stepping the anchor role every 10 seconds. The Sybils answer every lookup with other Sybils and with false claims: the target's node ID at a Sybil's address and a made-up node ID at the target's address. `eclipse.py yaml` writes the Shadow configuration and `eclipse.py check` reads each host's stdout. The node runs `love-net` unchanged with two simulator-only build changes: a [patched `noq-udp`](../../third_party/README.md#noq-udp-simulator-only), because Shadow lacks `IP_PKTINFO` and `recvmmsg`, and AWS-LC without CPU jitter entropy (`sim/dht/.cargo/config.toml`), because Shadow emulates the cycle counter.

`just sim-test` checks `love-simnode` and the Python checkers without Shadow, as part of `just check`; `just sim-dht` checks `love-dhtnode`, in the Shadow workflow.

## Without Shadow

`sim/shadow/local.sh <scenario>` runs a scenario's `love-dhtnode` processes
in a Linux container on any machine with Docker, then checks the result, in
minutes rather than a CI run, with every host's output under
`target/shadow-local/<scenario>/hosts`. The scenario's addresses are routed
to loopback inside the container, so nodes keep their Shadow addresses and
prefix groups. All nodes share the machine's processors, which Shadow does
not model: try large scenarios smaller first (`LOVE_SIM_ANCHORS=20` for
the registry). Scenarios that support it: `registry`.
