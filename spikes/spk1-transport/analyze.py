#!/usr/bin/env python3
"""Summarise lab.sh output (JSON lines) as Markdown tables for the P0.SPK.1 report.

    python3 analyze.py results/matrix.jsonl [results/idle.jsonl]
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


FIELD_STACKS = ("iroh", "libp2p")


def field_p95(group):
    # Both dialers mark a connection before waiting for the echo.
    return pct([r["ttfb_ms"] if r.get("ttfb_ms") is not None else math.inf
                for r in group if r["connected"]], 95)


def field_report(runs):
    pairs = defaultdict(lambda: {stack: [] for stack in FIELD_STACKS})
    networks = set()
    for i, run in enumerate(runs, 1):
        pair = run["pair"]
        if not re.fullmatch(r"[a-z0-9-]+>[a-z0-9-]+", pair):
            raise ValueError(f"line {i}: expected a directed pair like home-01>mobile-02")
        a, b = pair.split(">")
        if a == b or run["stack"] not in FIELD_STACKS:
            raise ValueError(f"line {i}: expected distinct networks and iroh or libp2p")
        connected, direct = run["connected"], run["direct"]
        if type(connected) is not bool or type(direct) is not bool or (direct and not connected):
            raise ValueError(f"line {i}: inconsistent connection flags")
        ms = run.get("ttfb_ms")
        if ms is not None and (not connected or type(ms) not in (int, float) or not math.isfinite(ms) or ms < 0):
            raise ValueError(f"line {i}: invalid TTFB")
        networks.update((a, b))
        pairs[pair][run["stack"]].append(run)

    complete = len(networks) >= 20 and all(
        len(group) == 10 for stacks in pairs.values() for group in stacks.values()
    )
    print(f"### Field coverage — {len(networks)} networks, {len(pairs)} directed pairs\n")
    print("| Pair | Stack | Attempts | Connected | Direct | TTFB p95 |")
    print("|---|---|---|---|---|---|")
    for pair, stacks in sorted(pairs.items()):
        for stack, group in stacks.items():
            connected = sum(r["connected"] for r in group)
            direct = sum(r["direct"] for r in group)
            print(f"| {pair} | {stack} | {len(group)} | {connected} | {direct} | {fmt(field_p95(group), ' ms')} |")
    if not complete:
        print("\nIncomplete comparison. Need ≥20 networks and 10 attempts per stack per directed pair.")
        return False

    print("\n### Field thresholds (phone battery still requires a separate measurement)\n")
    for stack in FIELD_STACKS:
        group = [r for r in runs if r["stack"] == stack]
        direct = sum(r["direct"] for r in group)
        p95 = field_p95(group)
        rate_ok = 100 * direct >= 70 * len(group)
        time_ok = p95 is not None and p95 < 2000
        print(f"- {stack} — direct {direct}/{len(group)} ({'pass' if rate_ok else 'fail'}), "
              f"TTFB p95 {fmt(p95, ' ms')} ({'pass' if time_ok else 'fail'})")
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs")
    parser.add_argument("idle", nargs="?")
    parser.add_argument("--field", action="store_true")
    args = parser.parse_args()
    with open(args.runs) as source:
        if args.field:
            if args.idle:
                parser.error("--field takes just the field JSONL file")
            try:
                complete = field_report([json.loads(line) for line in source])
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
