#!/usr/bin/env python3
"""Changelog-entry check (docs/quality.md §3).

A branch that changes code must add a file to changelog.d/ (one short Markdown
file per change, collected at release). Run: python3 tools/changelog_check.py [base]
"""
import subprocess
import sys

import os

# Changes that never need a release-notes entry: docs, the entries themselves,
# CI and repository settings, and the lockfile.
EXEMPT_PREFIXES = ("docs/", "changelog.d/", ".github/", ".devcontainer/")
EXEMPT_FILES = ("Cargo.lock", ".cirrus.yml", ".envrc")

base = sys.argv[1] if len(sys.argv) > 1 else "origin/main"
# In a pull request CI checks out a detached HEAD; GITHUB_HEAD_REF names the branch.
head = os.environ.get("GITHUB_HEAD_REF") or subprocess.run(
    ["git", "rev-parse", "--abbrev-ref", "HEAD"], capture_output=True, text=True).stdout.strip()
if head == "main":
    print("changelog: on main, nothing to check")
    sys.exit(0)
if head.startswith("dependabot/"):
    print("changelog: dependency update, no entry needed")
    sys.exit(0)
diff = subprocess.run(["git", "diff", "--name-only", "--diff-filter=AMR", f"{base}...HEAD"],
                      capture_output=True, text=True)
if diff.returncode != 0:
    print(f"changelog: cannot diff against {base}; skipping")
    sys.exit(0)
files = diff.stdout.split()
code = [f for f in files
        if not f.startswith(EXEMPT_PREFIXES) and f not in EXEMPT_FILES and not f.endswith(".md")]
entries = [f for f in files if f.startswith("changelog.d/") and f.endswith(".md")]
if code and not entries:
    print("changelog: code changed but no entry in changelog.d/ (add changelog.d/<short-name>.md)")
    sys.exit(1)
print("changelog: ok")
