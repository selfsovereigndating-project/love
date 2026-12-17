#!/usr/bin/env python3
"""Sign-off check (docs/contributor-certificate.md, P0.GOV.6).

Every non-merge commit between BASE and HEAD must carry a trailer
`Signed-off-by: Name <address>` whose address is the commit author's: the
sign-off is how a contributor makes the certificate and the patent pledge.
Commits by Dependabot are exempt (version bumps carry no contribution), but
only in a pull request GitHub says Dependabot opened: a commit's author is
whatever the committer typed, so it proves nothing by itself.

  python3 tools/signoff_check.py [--pr-author LOGIN] [BASE]   check BASE..HEAD (default origin/main)
  python3 tools/signoff_check.py --message FILE               check one commit message (commit-msg hook)
"""
import re
import subprocess
import sys

SIGNOFF = re.compile(r"^Signed-off-by:\s*(.+?)\s*<([^<>\s]+@[^<>\s]+)>\s*$", re.M)
BOT_LOGIN = "dependabot[bot]"
BOT_EMAIL = "49699333+dependabot[bot]@users.noreply.github.com"
SEP = "\x1e"


def signoffs(message: str) -> list[tuple[str, str]]:
    return [(name, addr.lower()) for name, addr in SIGNOFF.findall(message)]


def problem(sha: str, author_name: str, author_email: str, message: str, pr_author: str = "") -> str | None:
    """Why this commit fails, or None when it passes. pr_author is the GitHub
    login that opened the pull request, as the event payload gives it."""
    if pr_author == BOT_LOGIN and author_email.lower() == BOT_EMAIL:
        return None
    subject = message.strip().splitlines()[0] if message.strip() else ""
    found = signoffs(message)
    if not found:
        return f"{sha[:10]} \"{subject}\": no Signed-off-by line (commit with `git commit -s`)"
    if author_email.lower() not in {addr for _, addr in found}:
        return f"{sha[:10]} \"{subject}\": signed off, but not by its author <{author_email}>"
    return None


def commits(base: str) -> list[tuple[str, str, str, str]]:
    fmt = SEP.join(["%H", "%an", "%ae", "%B"]) + "\x1f"
    out = subprocess.run(["git", "log", "--no-merges", f"--format={fmt}", f"{base}..HEAD"],
                         capture_output=True, text=True, check=True).stdout
    return [tuple(rec.strip("\n").split(SEP, 3)) for rec in out.split("\x1f") if rec.strip()]


def main(argv: list[str]) -> int:
    if argv[:1] == ["--message"]:
        message = open(argv[1], encoding="utf-8").read()
        message = "\n".join(l for l in message.splitlines() if not l.startswith("#"))
        ident = subprocess.run(["git", "var", "GIT_AUTHOR_IDENT"], capture_output=True, text=True).stdout
        m = re.search(r"<([^<>]*)>", ident)
        why = problem("message", "", m.group(1) if m else "", message)
        if why:
            print(f"{why} (docs/contributor-certificate.md)", file=sys.stderr)
            return 1
        return 0
    pr_author = ""
    if argv[:1] == ["--pr-author"]:
        pr_author, argv = argv[1], argv[2:]
    base = argv[0] if argv else "origin/main"
    if subprocess.run(["git", "rev-parse", "--verify", "--quiet", f"{base}^{{commit}}"],
                      capture_output=True).returncode != 0:
        print(f"signoff: {base} is not a commit here (fetch it, or pass a base)", file=sys.stderr)
        return 2
    found = commits(base)
    problems = [p for c in found if (p := problem(*c, pr_author))]
    for p in problems:
        print(f"error: {p}", file=sys.stderr)
    print(f"signoff: {len(found)} commit(s) since {base}, {len(problems)} without a valid sign-off")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
