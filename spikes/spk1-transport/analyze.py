#!/usr/bin/env python3
"""Summarise lab.sh output (JSON lines) as Markdown tables for the P0.SPK.1 report.

    python3 analyze.py results/matrix.jsonl [results/idle.jsonl]
"""
import json
import statistics
import sys

TYPES = ["public", "full-cone", "restricted-cone", "port-restricted", "symmetric"]
SHORT = {"public": "pub", "full-cone": "FC", "restricted-cone": "RC", "port-restricted": "PRC", "symmetric": "sym"}


def pct(xs, p):
    """Nearest-rank percentile; None for no data."""
    if not xs:
        return None
    xs = sorted(xs)
    k = max(0, min(len(xs) - 1, round(p / 100 * len(xs) + 0.5) - 1))
    return xs[k]


def fmt(v, unit=""):
    return "–" if v is None else f"{v:g}{unit}"


def main():
    runs = [json.loads(line) for line in open(sys.argv[1]) if line.startswith("{")]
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
    if len(sys.argv) > 2:
        print("\n### Idle traffic of a reachable listener\n")
        print("| Stack | NAT | Window | Sent | Received | Packets sent | Packets received | Packets per minute |")
        print("|---|---|---|---|---|---|---|---|")
        for line in open(sys.argv[2]):
            if not line.startswith("{"):
                continue
            i = json.loads(line)
            ppm = (i["tx_packets"] + i["rx_packets"]) * 60 / i["idle_s"]
            print(f"| {i['stack']} | {i['nat']} | {i['idle_s']} s | {i['tx_bytes']} B | {i['rx_bytes']} B | "
                  f"{i['tx_packets']} | {i['rx_packets']} | {ppm:.1f} |")


if __name__ == "__main__":
    main()
