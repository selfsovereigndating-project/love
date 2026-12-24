# Shadow simulation

[Shadow](https://shadow.github.io) runs real, unmodified Linux binaries on a simulated network, in simulated time (PLAN §14). This folder holds the scenarios and the script that runs and checks them (P0.QA.4). Later phases run `loved` here at 1 k, 10 k and 100 k nodes.

## Scenarios

| Scenario | What it shows |
|---|---|
| `two-nodes.yaml` | two hosts, 25 ms apart, each running `love-simnode`; each must get 10 pongs, every one at a 50 ms round trip |
| eclipse (`eclipse.sh`) | the real DHT driver against Sybils whose node IDs lie next to a target's: the Sybils must enter honest routing tables, and the honest servers' lookups must still find the target (P1.NET.2) |

`love-simnode` (in `sim/node/`) is a throwaway UDP ping-pong binary: it pings its peer until it has its pongs, answers the peer's pings, then lingers so the peer can finish. It stands in for `loved` until Phase 1, so the simulation, its CI job and the result checks exist before the daemon does. Because Shadow's clock is simulated, the round-trip times it prints are the graph's latencies, not the machine's speed, so `check.py` can demand them to within 1 ms.

## Running

Shadow 3.x needs Linux on x86-64 (Ubuntu 22.04 or 24.04 are supported). It is not in nixpkgs, so in the dev shell build the pinned version with `just shadow-build` and put `~/.local/shadow/bin` on `PATH`. Then:

```bash
sim/shadow/run.sh
```

The run's data, including each host's stdout, goes to `target/shadow/<scenario>/`. The workflow `.github/workflows/shadow.yml` builds Shadow once, caches it, and runs every night and on pull requests that change `sim/node/`, `sim/shadow/`, `core/love-net/` or the DHT and transport code of `love-proto`; a failed nightly run opens a `quality` issue. Run it on a branch with `gh workflow run shadow.yml --ref <branch>`.

Shadow does not run on a Mac with Apple silicon, not even in an x86-64 container: under Rosetta it cannot patch the vDSO. Use an x86-64 Linux machine, or run the workflow on GitHub. On x86-64, Shadow in Docker needs a large `/dev/shm` and no seccomp profile:

```bash
docker run -it --shm-size=4g --security-opt seccomp=unconfined -v "$PWD:/love" ubuntu:24.04
```

### The eclipse scenario

`sim/shadow/eclipse.sh [servers] [sybils]` (default 30 and 30) builds `love-dhtnode`, the `love-net` binary behind the `sim` feature, and runs one target and the honest servers, each in a /16 of its own, against Sybils that share one /16. `love-dhtnode grind` picks the Sybils' seeds so that their node IDs share 6 leading bits with the target's. The honest servers run `love_net::dht::Driver` unchanged: they bootstrap, refresh, and after a 140 s warm-up each looks up the target 5 times. A Sybil answers every find-node with the Sybils closest to the key and pings every server again and again, so the servers check it back (LP-21-R22) and admit it. `eclipse.py` writes the scenario and `check_eclipse.py` checks it: at least one Sybil entry in an honest table, every server done, and at least 95 % of the lookups finding the target.

Shadow 3.3 lacks two things iroh's UDP layer needs: the `recvmmsg` system call, and the `IP_PKTINFO` socket option, whose refusal noq-udp treats as fatal. `udp_shim.c`, preloaded into every node, serves `recvmmsg` with `recvmsg` and accepts `IP_PKTINFO`; Shadow's own libc preload is turned off so that it does not wrap these calls first. Under Shadow's clock AWS-LC's CPU-jitter entropy source sees no jitter and aborts, so the simulation build sets `AWS_LC_SYS_NO_JITTER_ENTROPY=1` and seeds from the operating system alone. Neither change reaches a production build.

`just sim-test` checks `love-simnode` and `check.py` without Shadow, as part of `just check`.
