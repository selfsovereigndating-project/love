#!/usr/bin/env python3
"""Summarise lab.sh output (JSON lines) as Markdown tables for the P0.SPK.1 report.

    python3 analyze.py results/matrix.jsonl [results/idle.jsonl]
    python3 analyze.py --field results/real.jsonl [--nat results/real-nat.jsonl]

In --field mode a run counts only when its setup check passed ("setup": "ok").
Runs from before the check ("unchecked"), runs where the relay shared a
network with a peer ("same-network") and runs whose direct path went to a LAN
address ("lan-path": both peers on one network) are listed but left out of the
thresholds.
iroh runs without port mapping (SPK1_IROH_PORTMAP=0) are their own stack,
"iroh-noportmap", the like-for-like comparison with rust-libp2p.
"""
import argparse
import json
import math
import re
from collections import defaultdict
import statistics

TYPES = ["public", "full-cone", "restricted-cone", "port-restricted", "symmetric"]
SHORT = {"public": "pub", "full-cone": "FC", "restricted-cone": "RC", "port-restricted": "PRC", "symmetric": "sym"}


def pct(xs, p):
    """Nearest-rank percentile; None for no data."""
    if not xs:
        return None
    xs = sorted(xs)
    k = max(0, min(len(xs) - 1, math.ceil(p * len(xs) / 100) - 1))
    return xs[k]


def fmt(v, unit=""):
    if v == math.inf:
        return "timeout"
    return "–" if v is None else f"{v:g}{unit}"


FIELD_STACKS = ("iroh", "iroh-noportmap", "libp2p")


def field_stack(run):
    if run["stack"] == "iroh" and run.get("portmap") is False:
        return "iroh-noportmap"
    return run["stack"]


LAN_PATHS = {"private", "loopback", "link-local", "own-ip"}


def setup_of(run):
    # A direct path to a LAN address means both peers were on one network,
    # whatever the relay saw (a machine that rejoined the other network).
    if run.get("path") in LAN_PATHS:
        return "lan-path"
    return run.get("setup", "unchecked")


def counted(group):
    return [r for r in group if setup_of(r) == "ok"]


def tally(values):
    c = defaultdict(int)
    for v in values:
        c[v] += 1
    return ", ".join(f"{k} {n}" for k, n in sorted(c.items())) or "–"


def field_p95(group):
    # Both dialers mark a connection before waiting for the echo.
    return pct([r["ttfb_ms"] if r.get("ttfb_ms") is not None else math.inf
                for r in group if r["connected"]], 95)


def field_report(runs):
    pairs = defaultdict(lambda: {stack: [] for stack in FIELD_STACKS})
    pairs_seen = set()
    networks = set()
    for i, run in enumerate(runs, 1):
        pair = run["pair"]
        if not re.fullmatch(r"[a-z0-9-]+>[a-z0-9-]+", pair):
            raise ValueError(f"line {i}: expected a directed pair like home-01>mobile-02")
        a, b = pair.split(">")
        if a == b or field_stack(run) not in FIELD_STACKS:
            raise ValueError(f"line {i}: expected distinct networks and iroh or libp2p")
        connected, direct = run["connected"], run["direct"]
        if type(connected) is not bool or type(direct) is not bool or (direct and not connected):
            raise ValueError(f"line {i}: inconsistent connection flags")
        ms = run.get("ttfb_ms")
        if ms is not None and (not connected or type(ms) not in (int, float) or not math.isfinite(ms) or ms < 0):
            raise ValueError(f"line {i}: invalid TTFB")
        pairs[pair][field_stack(run)].append(run)
        if setup_of(run) == "ok":
            networks.update((a, b))
            pairs_seen.add(pair)

    # iroh and rust-libp2p need exactly ten valid attempts per pair; iroh
    # without port mapping is optional (older runs lack it) but, if present, ten too.
    def ten(pair, stack, optional=False):
        n = len(counted(pairs[pair][stack]))
        return n == 10 or (optional and n == 0)

    complete = len(networks) >= 20 and all(
        ten(p, "iroh") and ten(p, "libp2p") and ten(p, "iroh-noportmap", optional=True) for p in pairs_seen
    )
    print(f"### Field coverage — {len(networks)} networks, {len(pairs_seen)} directed pairs with a valid setup\n")
    print("| Pair | Stack | Attempts | Setup | Connected | Direct | TTFB p95 | Direct path to | DCUtR |")
    print("|---|---|---|---|---|---|---|---|---|")
    for pair, stacks in sorted(pairs.items()):
        for stack, group in stacks.items():
            if not group:
                continue
            # Every attempt is shown; only "ok" ones count towards the thresholds.
            ok = group
            connected = sum(r["connected"] for r in ok)
            direct = sum(r["direct"] for r in ok)
            dcutr = tally(r.get("dcutr", "–")[:40] for r in group) if stack == "libp2p" else ""
            print(f"| {pair} | {stack} | {len(group)} | {tally(setup_of(r) for r in group)} | {connected} | {direct} | "
                  f"{fmt(field_p95(ok), ' ms')} | {tally(r['path'] for r in ok if r.get('path'))} | {dcutr} |")
    if not complete:
        print("\nIncomplete comparison. Need ≥20 networks and 10 attempts with a valid setup per stack per directed pair.")
        return False

    print("\n### Field thresholds (phone battery still requires a separate measurement)\n")
    for stack in FIELD_STACKS:
        group = counted([r for r in runs if field_stack(r) == stack])
        direct = sum(r["direct"] for r in group)
        p95 = field_p95(group)
        rate_ok = 100 * direct >= 70 * len(group)
        time_ok = p95 is not None and p95 < 2000
        print(f"- {stack} — direct {direct}/{len(group)} ({'pass' if rate_ok else 'fail'}), "
              f"TTFB p95 {fmt(p95, ' ms')} ({'pass' if time_ok else 'fail'})")
    return True


def nat_report(path):
    rows = [json.loads(line) for line in open(path) if line.startswith("{")]
    print("\n### NAT mapping per network (natprobe)\n")
    print("| Network | UDP mapping | Port kept | Public address | UDP alive / dead after | TCP alive / dead after | Errors |")
    print("|---|---|---|---|---|---|---|")
    bound = lambda a, d, m: f"{fmt(a, ' s')} / {fmt(d, ' s') if d is not None else f'> {m} s'}"
    for r in rows:
        print(f"| {r['network']} | {r['udp_mapping']} | {r['port_preserved']} | {r['public_addr']} | "
              f"{bound(r['udp_alive_s'], r['udp_dead_s'], r['max_s'])} | {bound(r['tcp_alive_s'], r['tcp_dead_s'], r['max_s'])} | "
              f"{len(r['errors'])} |")
    udp = [r["udp_dead_s"] for r in rows if r.get("udp_dead_s") is not None]
    tcp = [r["tcp_dead_s"] for r in rows if r.get("tcp_dead_s") is not None]
    if udp:
        print(f"\nShortest UDP mapping timeout seen: under {min(udp)} s (keep-alives must sit below it).")
    if tcp:
        print(f"Shortest TCP mapping timeout seen: under {min(tcp)} s (the iroh relay ping must sit below it).")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs")
    parser.add_argument("idle", nargs="?")
    parser.add_argument("--field", action="store_true")
    parser.add_argument("--nat", help="natprobe lines (results/real-nat.jsonl), with --field")
    args = parser.parse_args()
    with open(args.runs) as source:
        if args.field:
            if args.idle:
                parser.error("--field takes just the field JSONL file")
            try:
                complete = field_report([json.loads(line) for line in source if line.startswith("{")])
                if args.nat:
                    nat_report(args.nat)
            except (KeyError, TypeError, ValueError) as error:
                parser.error(str(error))
            raise SystemExit(0 if complete else 1)
        runs = [json.loads(line) for line in source if line.startswith("{")]
    stacks = sorted({r["stack"] for r in runs})
    print("### Summary\n")
    print("| Stack | Runs | Connected | Direct | TTFB p50 | TTFB p95 | Direct after p50 | Direct after p95 | File, direct (median) | File, relay (median) | Errors |")
    print("|---|---|---|---|---|---|---|---|---|---|---|")
    for s in stacks:
        rs = [r for r in runs if r["stack"] == s]
        con = [r for r in rs if r.get("connected")]
        dire = [r for r in rs if r.get("direct")]
        ttfb = [r["ttfb_ms"] for r in con if r.get("ttfb_ms") is not None]
        dms = [r["direct_ms"] for r in dire if r.get("direct_ms") is not None]
        fd = [r["file_mbps"] for r in rs if r.get("file_over") == "direct" and r.get("file_mbps")]
        fr = [r["file_mbps"] for r in rs if r.get("file_over") == "relay" and r.get("file_mbps")]
        err = sum(1 for r in rs if r.get("error"))
        med = lambda xs: round(statistics.median(xs)) if xs else None
        print(f"| {s} | {len(rs)} | {len(con)} | {len(dire)} ({100 * len(dire) // max(1, len(rs))} %) | "
              f"{fmt(pct(ttfb, 50), ' ms')} | {fmt(pct(ttfb, 95), ' ms')} | {fmt(pct(dms, 50), ' ms')} | "
              f"{fmt(pct(dms, 95), ' ms')} | {fmt(med(fd), ' Mbit/s')} | {fmt(med(fr), ' Mbit/s')} | {err} |")
    for s in stacks:
        print(f"\n### Direct connections, {s} (dialer's NAT in rows, listener's in columns; direct/runs)\n")
        print("| | " + " | ".join(SHORT[t] for t in TYPES) + " |")
        print("|---" * (len(TYPES) + 1) + "|")
        for a in TYPES:
            cells = []
            for b in TYPES:
                rs = [r for r in runs if r["stack"] == s and r["pair"] == f"{a}>{b}"]
                cells.append(f"{sum(1 for r in rs if r.get('direct'))}/{len(rs)}" if rs else "–")
            print(f"| **{SHORT[a]}** | " + " | ".join(cells) + " |")
    errors = [r for r in runs if r.get("error")]
    if errors:
        print("\n### Errors\n")
        for r in errors:
            print(f"- {r['stack']} {r['pair']}: {r['error']}")
    if args.idle:
        print("\n### Idle traffic of a reachable listener\n")
        print("| Stack | NAT | Window | Sent | Received | Packets sent | Packets received | Packets per minute |")
        print("|---|---|---|---|---|---|---|---|")
        for line in open(args.idle):
            if not line.startswith("{"):
                continue
            i = json.loads(line)
            ppm = (i["tx_packets"] + i["rx_packets"]) * 60 / i["idle_s"]
            print(f"| {i['stack']} | {i['nat']} | {i['idle_s']} s | {i['tx_bytes']} B | {i['rx_bytes']} B | "
                  f"{i['tx_packets']} | {i['rx_packets']} | {ppm:.1f} |")


if __name__ == "__main__":
    main()
