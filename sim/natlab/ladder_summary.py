#!/usr/bin/env python3
"""Check and summarise the NAT-lab connectivity matrix (ladder.sh, P1.NET.3).

Reads the dialer's JSON lines (a file argument or stdin) and prints a Markdown
summary: runs, connected and direct per ordered pair and per NAT type, with
the path classes seen. Exits 1 unless every run connected (LP-20-R8: a
connection completes through the relay when no direct path forms) and no line
carries an address (LP-20-R9). With GITHUB_STEP_SUMMARY set, the summary is
appended there too.

    python3 sim/natlab/ladder_summary.py results.jsonl [expected-runs]
"""

import collections
import ipaddress
import json
import os
import re
import sys

# Runs of the characters an address literal is made of; each is tried as an
# address, and as one with a port after its last colon ("192.0.2.1:443"), with
# and without the periods around it ("2001:db8::1." ends a sentence).
# Brackets, quotes and "%zone" end a run, so "[::1]:443" yields "::1". A run
# without a digit ("d::" in "std::io") is not taken for an address.
TOKEN = re.compile(r"[0-9a-f:.]+", re.I)
# Four dotted octets not inside a longer number, so "1.2.3.4a" and the IPv4
# tail of "::ffff:10.0.0.1" are found but "999.1.1.1" is not read as
# "99.1.1.1", nor a version "1.2.3.4.5" as "1.2.3.4".
IPV4 = re.compile(r"(?<![0-9.])[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?!\.?[0-9])")


def is_address(candidate):
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def looks_like_address(text):
    if any(is_address(m.group(0)) for m in IPV4.finditer(text)):
        return True
    for match in TOKEN.finditer(text):
        token = match.group(0)
        if not any(c.isdigit() for c in token):
            continue
        for bare in (token, token.strip(".")):
            if is_address(bare) or is_address(bare.rsplit(":", 1)[0]):
                return True
    return False


def parse(lines, expect=None):
    """Runs and problems. Each run is a dict from one dialer line. With
    expect, a matrix with any other number of runs is a problem too: a lab
    that stopped partway must not pass."""
    runs, problems = [], []
    for n, line in enumerate(lines, 1):
        line = line.strip()
        if not line:
            continue
        try:
            run = json.loads(line)
        except json.JSONDecodeError:
            problems.append(f"line {n}: not JSON")
            continue
        if not isinstance(run, dict) or not isinstance(run.get("pair"), str) or ">" not in run["pair"]:
            problems.append(f"line {n}: no pair")
            continue
        # spec: LP-20-R9. Reports name path classes, never addresses.
        if looks_like_address(line):
            problems.append(f"line {n}: {run['pair']} carries an address")
        # spec: LP-20-R8. Every run connects, through the relay if need be.
        if run.get("connected") is not True:
            problems.append(f"line {n}: {run['pair']} did not connect: {run.get('error')}")
        runs.append(run)
    if not runs:
        problems.append("no runs")
    elif expect is not None and len(runs) != expect:
        problems.append(f"expected {expect} runs, got {len(runs)}")
    return runs, problems


def tally(runs, key):
    """Rows of (group, runs, connected, direct, paths) by key(run)."""
    groups = collections.OrderedDict()
    for run in runs:
        for group in key(run):
            row = groups.setdefault(group, [0, 0, 0, collections.Counter()])
            row[0] += 1
            row[1] += run.get("connected") is True
            row[2] += run.get("direct") is True
            row[3][run.get("path") or "none"] += 1
    return [(g, r[0], r[1], r[2], r[3]) for g, r in groups.items()]


def table(title, rows):
    out = [f"### {title}", "", "| | runs | connected | direct | direct rate | last path |", "|---|---|---|---|---|---|"]
    for group, n, connected, direct, paths in rows:
        last = ", ".join(f"{p} {c}" for p, c in sorted(paths.items()))
        out.append(f"| {group} | {n} | {connected} | {direct} | {100 * direct // n} % | {last} |")
    return out


def summary(runs, problems):
    connected = sum(r.get("connected") is True for r in runs)
    direct = sum(r.get("direct") is True for r in runs)
    out = ["## NAT-lab connectivity matrix (LP-20)", ""]
    if runs:
        out.append(f"{len(runs)} runs: {connected} connected ({100 * connected // len(runs)} %), "
                   f"{direct} direct ({100 * direct // len(runs)} %).")
        out.append("")
        out += table("By pair (dialer > listener)", tally(runs, lambda r: [r["pair"]]))
        out.append("")
        out += table("By NAT type (either side)", tally(runs, lambda r: sorted(set(r["pair"].split(">")))))
    if problems:
        out += ["", "### Problems", ""] + [f"- {p}" for p in problems]
    return "\n".join(out) + "\n"


def main(argv):
    expect = int(argv[2]) if len(argv) > 2 else None
    with (open(argv[1], encoding="utf-8") if len(argv) > 1 else sys.stdin) as f:
        runs, problems = parse(f, expect)
    text = summary(runs, problems)
    sys.stdout.write(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(text)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
