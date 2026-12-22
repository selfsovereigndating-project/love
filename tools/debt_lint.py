#!/usr/bin/env python3
"""Debt-marker lint (docs/quality.md §4, rule 1).

Fails if a source file contains a debt marker, a lint allow or a skipped test
that does not link an issue such as `#123`. Vendored crates in third_party/ are
skipped: their markers are upstream's. Files whose first lines say
`@generated` are skipped: they are rebuilt by a tool, not edited by hand.
Run: python3 tools/debt_lint.py
"""
import re
import subprocess
import sys

ISSUE = re.compile(r"#\d+")
CHECKS = [
    ("debt marker", re.compile(r"\b(TODO|FIXME|XXX|HACK)\b")),
    ("lint allow", re.compile(r"#!?\[\s*(allow|expect)\s*\(")),
    ("lint allow", re.compile(r"//\s*ignore:|//\s*ignore_for_file:|eslint-disable|noqa|type:\s*ignore")),
    ("skipped test", re.compile(r"#\[\s*ignore\b|\bskip\s*:\s*true|@skip\b|\b(it|test|describe)\.skip\(")),
]
SOURCE = re.compile(r"\.(rs|dart|kt|kts|swift|ts|tsx|js|py|c|h|cc|cpp|hpp|sh|nix|toml|ya?ml)$")
SKIP = ("tools/debt_lint.py",)
VENDORED = "third_party/"
GENERATED = re.compile(r"@generated\b")
HEADER_LINES = 5


def tracked_files():
    out = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"],
                         capture_output=True, text=True, check=True).stdout
    return [f for f in out.splitlines() if is_ours(f)]


def is_ours(path):
    """Whether a tracked file is source code the lint covers."""
    return bool(SOURCE.search(path)) and path not in SKIP and not path.startswith(VENDORED)


def is_generated(lines):
    """Whether a file marks itself as tool output in its header."""
    return any(GENERATED.search(line) for line in lines[:HEADER_LINES])


def check_line(line):
    """The kinds of untracked debt on one line."""
    return [kind for kind, pattern in CHECKS if pattern.search(line) and not ISSUE.search(line)]


def main() -> int:
    problems = []
    for path in tracked_files():
        try:
            lines = open(path, encoding="utf-8").read().splitlines()
        except (OSError, UnicodeDecodeError):
            continue
        if is_generated(lines):
            continue
        for n, line in enumerate(lines, 1):
            for kind in check_line(line):
                problems.append(f"{path}:{n}: {kind} without an issue link (#123): {line.strip()}")
    for p in problems:
        print(p)
    if problems:
        print(f"\n{len(problems)} untracked debt item(s). Link an issue on the same line, e.g. TODO(#123).")
        return 1
    print("debt lint: no untracked debt")
    return 0


if __name__ == "__main__":
    sys.exit(main())
