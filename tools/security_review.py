#!/usr/bin/env python3
"""Interim AI security review helpers (ADR-0003, .github/workflows/security-review.yml).

  scope FILE...            print the changed files that CODEOWNERS protects
  report OUTPUT.json       render the reviewer's structured output as Markdown
                           and exit 1 if any finding is blocking
"""
import fnmatch
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SEVERITIES = ("blocking", "major", "minor")


def protected_patterns(codeowners: str) -> list[str]:
    """CODEOWNERS paths other than the catch-all `*`: those need two reviews."""
    patterns = []
    for line in codeowners.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        path = line.split()[0]
        if path != "*":
            patterns.append(path)
    return patterns


def is_protected(path: str, patterns: list[str]) -> bool:
    path = "/" + path.lstrip("/")
    for pat in patterns:
        if pat.endswith("/") and path.startswith(pat):
            return True
        if fnmatch.fnmatch(path, pat if pat.startswith("/") else "*/" + pat):
            return True
    return False


def scope(files: list[str], codeowners: str) -> list[str]:
    patterns = protected_patterns(codeowners)
    return [f for f in files if is_protected(f, patterns)]


def render(result: dict) -> tuple[str, bool]:
    """Markdown for the pull request, and whether anything blocks."""
    findings = sorted(result.get("findings", []), key=lambda f: SEVERITIES.index(f["severity"]))
    blocking = any(f["severity"] == "blocking" for f in findings)
    verdict = "**Blocking findings: the change must not merge as is.**" if blocking else "No blocking findings."
    lines = [
        "## Security review (interim, ADR-0003)",
        "",
        "An AI reviewer with no context beyond the diff, the specifications and the quality rules. "
        "It stands in for the second reviewer until there is one; a human maintainer still approves.",
        "",
        result.get("summary", "").strip(),
        "",
        verdict,
    ]
    if findings:
        lines += ["", "| Severity | Where | Finding |", "|---|---|---|"]
        for f in findings:
            title = f["title"].replace("|", "\\|")
            lines.append(f"| {f['severity']} | `{f['file']}:{f['line']}` | {title} |")
        for f in findings:
            lines += ["", f"**{f['severity']}: {f['title']}** (`{f['file']}:{f['line']}`)", "", f["detail"].strip()]
    return "\n".join(lines) + "\n", blocking


def main(argv: list[str]) -> int:
    if len(argv) >= 1 and argv[0] == "scope":
        codeowners = (ROOT / ".github" / "CODEOWNERS").read_text()
        for f in scope(argv[1:], codeowners):
            print(f)
        return 0
    if len(argv) == 2 and argv[0] == "report":
        try:
            result = json.loads(Path(argv[1]).read_text())
        except (OSError, ValueError):
            result = None
        if not isinstance(result, dict) or "findings" not in result:
            # Fail closed: no result means no review, never a pass.
            sys.stdout.write("## Security review (interim, ADR-0003)\n\nThe reviewer returned no result, so the change counts as unreviewed.\n")
            return 1
        text, blocking = render(result)
        sys.stdout.write(text)
        return 1 if blocking else 0
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
