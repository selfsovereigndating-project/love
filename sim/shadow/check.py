#!/usr/bin/env python3
"""Checks a Shadow run of love-simnode (P0.QA.4).

    check.py <data-directory> <pongs> <rtt-ms>

Every host must print `done pongs=<pongs>`, and every pong's round-trip time
must be within 1 ms of <rtt-ms>: Shadow's time is simulated, so the only
slack is its modelled syscall latency.
"""
import re
import sys
from pathlib import Path

TOLERANCE_MS = 1.0


def check_host(text, pongs, rtt_ms):
    """Problems found in one host's stdout; empty if it passed."""
    problems = []
    done = re.search(r"^done pongs=(\d+)", text, re.M)
    if not done:
        problems.append("no done line")
    elif int(done.group(1)) != pongs:
        problems.append(f"{done.group(1)} pongs, expected {pongs}")
    rtts = [float(x) for x in re.findall(r"^pong seq=\d+ rtt_ms=([\d.]+)", text, re.M)]
    off = [r for r in rtts if abs(r - rtt_ms) > TOLERANCE_MS]
    if off:
        problems.append(f"round trips off {rtt_ms} ms: {off}")
    return problems


def main(argv):
    data, pongs, rtt_ms = Path(argv[1]), int(argv[2]), float(argv[3])
    root = data / "hosts"
    hosts = sorted(p for p in root.iterdir() if p.is_dir()) if root.is_dir() else []
    if not hosts:
        print(f"no hosts in {data}")
        return 1
    failed = False
    for host in hosts:
        text = "".join(f.read_text() for f in sorted(host.glob("love-simnode.*.stdout")))
        problems = check_host(text, pongs, rtt_ms)
        done = re.search(r"^done .*$", text, re.M)
        print(f"{host.name}: {done.group(0) if done else '-'}" + (f"  FAIL: {'; '.join(problems)}" if problems else "  ok"))
        failed |= bool(problems)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
