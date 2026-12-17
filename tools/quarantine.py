#!/usr/bin/env python3
"""Flaky-test quarantine (docs/quality.md §2.5, P0.QA.9).

A flaky test is quarantined, not deleted quietly: it is skipped with a reason
that names its issue and the day it was quarantined, e.g.

    #[ignore = "flaky #123 since 2026-12-17"]          (Rust)
    test('...', () {...}, skip: 'flaky #123 since 2026-12-17');   (Dart)
    @unittest.skip("flaky #123 since 2026-12-17")       (Python)

This lists every quarantined test, for the CI summary, and fails when one
lacks its issue or date, or has been quarantined longer than a week: by then
it is fixed or deleted.
Run: python3 tools/quarantine.py [--summary FILE] [--today YYYY-MM-DD]
"""
import datetime as dt
import re
import subprocess
import sys

MAX_DAYS = 7
SKIP = re.compile(r"""(?:#\[\s*ignore\s*=|skip\s*:|@unittest\.skip\(|@pytest\.mark\.skip\(reason=)\s*["']([^"']*)["']""")
FLAKY = re.compile(r"\bflaky\b", re.I)
ISSUE = re.compile(r"#(\d+)")
SINCE = re.compile(r"\bsince (\d{4}-\d{2}-\d{2})\b")
SOURCE = re.compile(r"\.(rs|dart|py)$")
SELF = ("tools/quarantine.py", "tools/tests/test_quarantine.py")


def scan(files: dict[str, str]) -> list[dict]:
    """Every skip whose reason says flaky, with what it names."""
    found = []
    for path, text in sorted(files.items()):
        for n, line in enumerate(text.splitlines(), 1):
            for m in SKIP.finditer(line):
                reason = m.group(1)
                if not FLAKY.search(reason):
                    continue
                issue, since = ISSUE.search(reason), SINCE.search(reason)
                found.append({"where": f"{path}:{n}", "reason": reason,
                              "issue": issue.group(1) if issue else None,
                              "since": since.group(1) if since else None})
    return found


def problems(entries: list[dict], today: dt.date) -> list[str]:
    out = []
    for e in entries:
        if not e["issue"] or not e["since"]:
            out.append(f"{e['where']}: a quarantined test names its issue and date: \"flaky #N since YYYY-MM-DD\"")
            continue
        try:
            days = (today - dt.date.fromisoformat(e["since"])).days
        except ValueError:
            out.append(f"{e['where']}: {e['since']} is not a real date")
            continue
        if days < 0:
            out.append(f"{e['where']}: quarantined since {e['since']}, which is in the future")
        elif days > MAX_DAYS:
            out.append(f"{e['where']}: quarantined {days} days (issue #{e['issue']}); fix or delete it within {MAX_DAYS}")
    return out


def summary(entries: list[dict], today: dt.date) -> str:
    if not entries:
        return "## Quarantined tests\n\nNone.\n"
    rows = ["## Quarantined tests", "", "| Test | Issue | Since | Days |", "|---|---|---|---|"]
    for e in entries:
        try:
            days = (today - dt.date.fromisoformat(e["since"])).days
        except (TypeError, ValueError):
            days = "?"
        rows.append(f"| `{e['where']}` | #{e['issue'] or '?'} | {e['since'] or '?'} | {days} |")
    return "\n".join(rows) + "\n"


def tracked() -> dict[str, str]:
    out = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], capture_output=True, text=True, check=True).stdout
    files = {}
    for f in out.splitlines():
        if SOURCE.search(f) and f not in SELF:
            try:
                files[f] = open(f, encoding="utf-8").read()
            except (OSError, UnicodeDecodeError):
                pass
    return files


def main(argv: list[str]) -> int:
    today = dt.date.fromisoformat(argv[argv.index("--today") + 1]) if "--today" in argv else dt.date.today()
    entries = scan(tracked())
    text = summary(entries, today)
    if "--summary" in argv:
        with open(argv[argv.index("--summary") + 1], "a", encoding="utf-8") as f:
            f.write(text)
    print(f"quarantine: {len(entries)} quarantined test(s)")
    errs = problems(entries, today)
    for p in errs:
        print(f"error: {p}", file=sys.stderr)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
