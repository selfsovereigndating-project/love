#!/usr/bin/env python3
"""Checks a Shadow run of the DHT eclipse scenario (P1.NET.2).

    check_eclipse.py <data-directory> [min-found-share]

The Sybils must have entered honest routing tables, so the attack was real,
and the honest servers' lookups must find the target in at least
<min-found-share> of cases (default 0.95): the eclipse fails.
"""
import re
import sys
from pathlib import Path


def read_hosts(data):
    """Host name -> concatenated stdout of its love-dhtnode processes."""
    root = Path(data) / "hosts"
    if not root.is_dir():
        return {}
    return {h.name: "".join(f.read_text() for f in sorted(h.glob("love-dhtnode.*.stdout")))
            for h in sorted(root.iterdir()) if h.is_dir()}


def summary(hosts):
    """Lookups made and found, Sybil entries in honest tables, unfinished servers."""
    sybils = {m.group(1) for text in hosts.values() for m in re.finditer(r"^sybil (\w+)", text, re.M)}
    lookups = found = in_tables = 0
    unfinished = []
    for name, text in hosts.items():
        if name.startswith("sybil"):
            continue
        results = re.findall(r"^lookup found=(true|false)", text, re.M)
        lookups += len(results)
        found += results.count("true")
        table = re.search(r"^table(.*)$", text, re.M)
        in_tables += sum(1 for n in (table.group(1).split() if table else []) if n in sybils)
        if not re.search(r"^done$", text, re.M):
            unfinished.append(name)
    return {"lookups": lookups, "found": found, "sybils": len(sybils),
            "sybils_in_tables": in_tables, "unfinished": unfinished}


def problems(s, min_share):
    """Why the run failed; empty if it passed."""
    out = []
    if s["unfinished"]:
        out.append(f"servers without a done line: {', '.join(s['unfinished'])}")
    if s["lookups"] == 0:
        out.append("no lookups")
    elif s["found"] < min_share * s["lookups"]:
        out.append(f"target found in {s['found']} of {s['lookups']} lookups, below {min_share:.0%}")
    if s["sybils_in_tables"] == 0:
        out.append("no Sybil entered a routing table: the attack never started")
    return out


def main(argv):
    hosts = read_hosts(argv[1])
    min_share = float(argv[2]) if len(argv) > 2 else 0.95
    if not hosts:
        print(f"no hosts in {argv[1]}")
        return 1
    s = summary(hosts)
    print(f"lookups {s['found']}/{s['lookups']} found the target; "
          f"{s['sybils']} Sybils, {s['sybils_in_tables']} entries in honest tables")
    failed = problems(s, min_share)
    for p in failed:
        print(f"FAIL: {p}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
