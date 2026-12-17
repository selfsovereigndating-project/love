#!/usr/bin/env python3
"""Interim AI security review helpers (ADR-0003, .github/workflows/security-review.yml).

  prepare BASE OUT [HEAD]  write OUT/files.txt (protected files changed from
                           BASE to HEAD), OUT/diff.patch, OUT/brief.md,
                           OUT/schema.json; print "needed" or "none"
  export REV DIR           write the tree at REV into DIR as plain files, without
                           anything an agent would read as instructions
                           (CLAUDE.md, CLAUDE.local.md, AGENTS.md, .claude/)
  scope FILE...            print the changed files that CODEOWNERS protects
  report OUTPUT.json       render the reviewer's structured output as Markdown
                           and exit 1 if any finding is blocking

The rules (CODEOWNERS, brief, schema, and in CI this script itself) come from
BASE, never from the change under review, so a change cannot weaken the review
that judges it. Only when BASE predates the review do they come from HEAD.
"""
import fnmatch
import json
import io
import os
import re
import subprocess
import tarfile
import sys
from pathlib import Path

# The local recipe runs the base commit's copy of this script from outside the checkout.
ROOT = Path(os.environ.get("SECURITY_REVIEW_ROOT") or Path(__file__).resolve().parents[1])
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


def matches(path: str, pattern: str) -> bool:
    """CODEOWNERS (gitignore-style) matching for one pattern. A pattern with a
    slash other than a trailing one is anchored at the root; one without is
    matched against every path component. A directory pattern covers
    everything beneath it, with or without the trailing slash."""
    path = path.lstrip("/")
    is_dir = pattern.endswith("/")
    body = pattern.strip("/")
    anchored = "/" in body or pattern.startswith("/")
    glob = body.replace("**/", "*").replace("/**", "/*").replace("**", "*")
    parts = path.split("/")
    candidates = ["/".join(parts[:i]) for i in range(1, len(parts) + 1)] if anchored else [
        "/".join(parts[j:i]) for j in range(len(parts)) for i in range(j + 1, len(parts) + 1)]
    for c in candidates:
        if fnmatch.fnmatchcase(c, glob):
            # A leading part is a directory, which any pattern covers; the
            # whole path is a file, which a directory pattern does not.
            return c != path or not is_dir
    return False


def is_protected(path: str, patterns: list[str]) -> bool:
    return any(matches(path, pat) for pat in patterns)


def scope(files: list[str], codeowners: str) -> list[str]:
    patterns = protected_patterns(codeowners)
    return [f for f in files if is_protected(f, patterns)]


def git(*args: str) -> bytes:
    return subprocess.run(["git", "-c", "core.quotePath=off", *args], cwd=ROOT, check=True, capture_output=True).stdout


WORKFLOW = ".github/workflows/security-review.yml"


def present(rev: str, path: str) -> bool:
    return bool(git("ls-tree", "--name-only", rev, "--", path).strip())


def at_base(base: str, path: str, head: str = "HEAD") -> str:
    """A file as committed at BASE. Only while BASE has no review workflow at
    all (the review's own bootstrap) may a missing file come from HEAD; once
    the review exists on the target branch a missing rule is an error, and so
    is any other git failure."""
    git("cat-file", "-e", f"{base}^{{commit}}")
    if present(base, path):
        return git("show", f"{base}:{path}").decode()
    if present(base, WORKFLOW):
        raise FileNotFoundError(f"{path} is missing at {base}, which has the review: refusing the change's own copy")
    return git("show", f"{head}:{path}").decode()


def changed_files(base: str, head: str = "HEAD") -> list[str]:
    """Every path the change touches. Without rename detection a moved file
    shows its old path too, so moving a file out of a protected path counts."""
    out = git("diff", "--no-renames", "--name-only", "-z", f"{base}...{head}")
    return [p for p in out.decode().split("\0") if p]


def prepare(base: str, out: Path, head: str = "HEAD") -> bool:
    out.mkdir(parents=True, exist_ok=True)
    files = scope(changed_files(base, head), at_base(base, ".github/CODEOWNERS", head))
    (out / "files.txt").write_text("".join(f + "\n" for f in files))
    (out / "brief.md").write_text(at_base(base, ".github/security-review/brief.md", head))
    (out / "schema.json").write_text(json.dumps(json.loads(at_base(base, ".github/security-review/schema.json", head))))
    (out / "diff.patch").write_bytes(git("diff", "--no-renames", "--text", "--no-textconv", "--no-ext-diff", f"{base}...{head}") if files else b"")
    return bool(files)


INSTRUCTION_FILES = {"claude.md", "claude.local.md", "agents.md"}


def export(rev: str, dest: Path) -> list[str]:
    """The tree at REV as plain files, minus agent instruction files, so the
    change under review is read as data and never loaded as instructions.
    Reads blobs directly rather than through `git archive`, so the change's
    own .gitattributes cannot hide or rewrite files. Returns the paths left out."""
    dropped, blobs = [], []
    for entry in git("ls-tree", "-r", "-z", "--full-tree", rev).decode().split("\0"):
        if not entry:
            continue
        meta, path = entry.split("\t", 1)
        mode, kind, sha = meta.split()
        parts = Path(path).parts
        # Case-insensitive: macOS file systems usually are.
        folded = [p.casefold() for p in parts]
        if ".claude" in folded or folded[-1] in INSTRUCTION_FILES:
            dropped.append(path)
        elif kind == "blob" and mode != "120000" and ".." not in parts:
            blobs.append((sha, path))
    out = subprocess.run(["git", "cat-file", "--batch"], cwd=ROOT, check=True, capture_output=True,
                         input="".join(sha + "\n" for sha, _ in blobs).encode()).stdout
    pos = 0
    for _, path in blobs:
        header_end = out.index(b"\n", pos)
        size = int(out[pos:header_end].split()[2])
        data = out[header_end + 1:header_end + 1 + size]
        pos = header_end + 1 + size + 1
        target = dest / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return dropped


SECRET_ENV = ("ANTHROPIC_API_KEY", "GH_TOKEN", "GITHUB_TOKEN")
SECRET_PATTERNS = re.compile(r"sk-ant-[A-Za-z0-9_-]+|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}")


EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PUBLIC_EMAILS = {"dev@selfsovereigndating.com", "selfsovereigndating@protonmail.com", "noreply@anthropic.com"}


def redact(text: str) -> str:
    """Model-written text never carries a secret into a public comment."""
    for name in SECRET_ENV:
        value = os.environ.get(name, "")
        if len(value) >= 8:
            text = text.replace(value, "[redacted]")
    text = SECRET_PATTERNS.sub("[redacted]", text)
    # A subscription session knows the maintainer's account email: no address
    # but the project's public ones reaches a comment.
    return EMAIL.sub(lambda m: m.group(0) if m.group(0).lower() in PUBLIC_EMAILS else "[email redacted]", text)


def quiet(text: str) -> str:
    """Model-written text cannot @-mention people or leak a secret."""
    return redact(text).replace("@", "@\u200b")


def inline(text: str) -> str:
    """One line of model-written text, safe inside a table cell or code span."""
    return quiet(" ".join(text.split())).replace("|", "\\|").replace("`", "'")


def block(text: str) -> str:
    """Model-written prose as a quoted block that cannot fake the verdict."""
    return "\n".join("> " + quiet(line) for line in text.strip().splitlines()) or "> (empty)"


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
        block(result.get("summary", "")),
        "",
        verdict,
    ]
    if findings:
        lines += ["", "| Severity | Where | Finding |", "|---|---|---|"]
        for f in findings:
            lines.append(f"| {f['severity']} | `{inline(f['file'])}:{f['line']}` | {inline(f['title'])} |")
        for f in findings:
            lines += ["", f"**{f['severity']}: {inline(f['title'])}** (`{inline(f['file'])}:{f['line']}`)", "", block(f["detail"])]
    return "\n".join(lines) + "\n", blocking


def main(argv: list[str]) -> int:
    if len(argv) in (3, 4) and argv[0] == "prepare":
        print("needed" if prepare(argv[1], Path(argv[2]), *argv[3:]) else "none")
        return 0
    if len(argv) == 3 and argv[0] == "export":
        for path in export(argv[1], Path(argv[2])):
            print(f"left out: {path}")
        return 0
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
