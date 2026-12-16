#!/usr/bin/env python3
"""Link check for Markdown (docs/quality.md §3).

Checks every relative link and #anchor in tracked Markdown files: the target
file must exist and the anchor must match a heading in it. External links are
not fetched here (that runs nightly), so this check is fast and never flaky.
Run: python3 tools/link_check.py [files...]
"""
import re
import subprocess
import sys
from pathlib import Path

LINK = re.compile(r"(?<!!)\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)|!\[[^\]]*\]\(([^)\s]+)\)")
FENCE = re.compile(r"^\s*(```|~~~)")
HEADING = re.compile(r"^#{1,6}\s+(.*?)\s*#*\s*$")


def slug(text: str) -> str:
    """GitHub-style heading anchor."""
    text = re.sub(r"`|\*\*|__|\[|\]\([^)]*\)", "", text).strip().lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def strip_code(lines, inline=True):
    """Blank out fenced code blocks and, if `inline`, inline code spans."""
    out, fenced = [], False
    for line in lines:
        if FENCE.match(line):
            fenced = not fenced
            out.append("")
            continue
        out.append("" if fenced else (re.sub(r"`[^`]*`", "", line) if inline else line))
    return out


def anchors(path: Path, cache: dict) -> set:
    if path not in cache:
        seen, found = {}, set()
        for line in strip_code(path.read_text(encoding="utf-8").splitlines(), inline=False):
            m = HEADING.match(line)
            if m:
                base = slug(m.group(1))
                n = seen.get(base, 0)
                seen[base] = n + 1
                found.add(base if n == 0 else f"{base}-{n}")
        cache[path] = found
    return cache[path]


def check(files) -> list:
    problems, cache = [], {}
    for name in files:
        path = Path(name)
        for n, line in enumerate(strip_code(path.read_text(encoding="utf-8").splitlines()), 1):
            for m in LINK.finditer(line):
                target = m.group(1) or m.group(2)
                if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.I):
                    continue  # http:, https:, mailto: and so on
                file_part, _, anchor = target.partition("#")
                dest = (path.parent / file_part).resolve() if file_part else path.resolve()
                if not dest.exists():
                    problems.append(f"{name}:{n}: missing target {target}")
                elif anchor and dest.is_file() and dest.suffix == ".md" and anchor not in anchors(dest, cache):
                    problems.append(f"{name}:{n}: no heading for #{anchor} in {file_part or name}")
    return problems


def tracked_markdown():
    out = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "*.md"],
                         capture_output=True, text=True, check=True).stdout
    return [f for f in out.splitlines() if not f.startswith("design/mockups/")]


def main(argv) -> int:
    files = argv[1:] or tracked_markdown()
    problems = check(files)
    for p in problems:
        print(p)
    if problems:
        print(f"\n{len(problems)} broken link(s).")
        return 1
    print(f"link check: {len(files)} files, no broken links")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
