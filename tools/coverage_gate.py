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
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
