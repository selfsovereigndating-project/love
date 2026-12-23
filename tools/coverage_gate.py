#!/usr/bin/env python3
"""Coverage gate (docs/quality.md §2.1).

Reads coverage-exclusions.toml, runs cargo-llvm-cov with branch coverage on the
pinned nightly, prints the exclusions, and fails unless lines, regions,
functions and branches are all at 100 %.
Run: python3 tools/coverage_gate.py [--toolchain nightly-YYYY-MM-DD]
"""
import json
import os
import re
import subprocess
import sys
import tomllib

REQUIRED = ("path", "reason", "covered_by")


def load_exclusions():
    with open("coverage-exclusions.toml", "rb") as f:
        data = tomllib.load(f)
    items = data.get("exclude", [])
    for i, item in enumerate(items):
        missing = [k for k in REQUIRED if not str(item.get(k, "")).strip()]
        if missing:
            sys.exit(f"coverage-exclusions.toml entry {i + 1}: missing {', '.join(missing)}")
    return items


def totals(toolchain, items, branch):
    """Run cargo-llvm-cov and return its totals, or None if the run failed."""
    cmd = ["cargo"] + ([f"+{toolchain}"] if toolchain else []) + [
        "llvm-cov", "--workspace", "--all-targets", "--json", "--summary-only"]
    if branch:
        cmd.append("--branch")
    if items:
        cmd += ["--ignore-filename-regex", "|".join(re.escape(i["path"]) for i in items)]
    # One clean build folder per toolchain: profiles left over from another
    # toolchain's run would otherwise be merged in and show code as uncovered.
    env = dict(os.environ, CARGO_LLVM_COV_TARGET_DIR=f"target/llvm-cov-{toolchain or 'stable'}")
    subprocess.run(cmd[:cmd.index("llvm-cov") + 1] + ["clean", "--workspace"], capture_output=True, env=env)
    out = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if out.returncode != 0:
        print(out.stderr)
        return None
    return json.loads(out.stdout)["data"][0]["totals"]


def missing_branches(toolchain, items):
    """Print every region and branch side no test reached, merged over instantiations.

    Run after a failed gate, from the same profile data, so a branch that is
    covered only in some runs (#311) is named in the CI log.
    """
    cmd = ["cargo"] + ([f"+{toolchain}"] if toolchain else []) + [
        "llvm-cov", "report", "--json", "--branch"]
    if items:
        cmd += ["--ignore-filename-regex", "|".join(re.escape(i["path"]) for i in items)]
    env = dict(os.environ, CARGO_LLVM_COV_TARGET_DIR=f"target/llvm-cov-{toolchain or 'stable'}")
    out = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if out.returncode != 0:
        print(out.stderr)
        return
    seen = {}
    unreached = set()
    files = json.loads(out.stdout)["data"][0]["files"]
    for f in files:
        name = os.path.relpath(f["filename"])
        # A segment is [line, col, count, has_count, region_entry, gap].
        for line, col, count, has_count, entry, gap in f.get("segments", []):
            if has_count and entry and not gap and count == 0:
                unreached.add((name, line, col))
    for f in files:
        for b in f.get("branches", []):
            key = (os.path.relpath(f["filename"]), b[0], b[1])
            true, false = seen.get(key, (0, 0))
            seen[key] = (max(true, b[4]), max(false, b[5]))
    print("Regions no test reached:" if unreached else "Regions no test reached: none")
    for name, line, col in sorted(unreached):
        print(f"  {name}:{line}:{col}")
    print("Branch sides no test reached:")
    for (name, line, col), (true, false) in sorted(seen.items()):
        if 0 in (true, false):
            side = "true" if true == 0 else "false"
            print(f"  {name}:{line}:{col}  {side} side never taken (true {true}, false {false})")


def main() -> int:
    toolchain = sys.argv[sys.argv.index("--toolchain") + 1] if "--toolchain" in sys.argv else None
    items = load_exclusions()
    t_all = totals(toolchain, items, branch=bool(toolchain))
    if t_all is None:
        return 1
    print("Coverage exclusions:" if items else "Coverage exclusions: none")
    for i in items:
        print(f"  - {i['path']}: {i['reason']} (covered by {i['covered_by']})")
    failed = False
    report_missing = False
    for kind in ("lines", "regions", "functions", "branches"):
        if kind == "branches" and not toolchain:
            print(f"  {kind:9} skipped (needs the pinned nightly)")
            continue
        t = t_all.get(kind, {})
        count, covered = t.get("count", 0), t.get("covered", 0)
        pct = 100.0 if count == 0 else 100.0 * covered / count
        ok = covered == count
        failed |= not ok
        print(f"  {kind:9} {covered}/{count} = {pct:.2f} %  {'ok' if ok else 'BELOW 100 %'}")
        if not ok and toolchain and kind in ("lines", "regions", "branches"):
            report_missing = True
    if report_missing:
        missing_branches(toolchain, items)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
