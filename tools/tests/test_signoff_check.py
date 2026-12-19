"""Tests for tools/signoff_check.py. Run: python3 -m unittest discover -s tools/tests"""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import signoff_check as so


def scrub_git_env():
    """Drop repo-local git variables a hook sets (GIT_DIR, GIT_INDEX_FILE, ...).

    Inlined rather than imported from tools/tests/gitenv.py: this file is
    protected by CODEOWNERS, so it must not run code from an unprotected module.
    """
    try:
        names = subprocess.run(["git", "rev-parse", "--local-env-vars"], env={"PATH": os.environ.get("PATH", "")},
                               capture_output=True, text=True, check=True).stdout.split()
    except (OSError, subprocess.CalledProcessError):
        names = []
    fallback = {
        "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_CONFIG", "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT", "GIT_OBJECT_DIRECTORY", "GIT_DIR", "GIT_WORK_TREE",
        "GIT_IMPLICIT_WORK_TREE", "GIT_GRAFT_FILE", "GIT_INDEX_FILE",
        "GIT_NO_REPLACE_OBJECTS", "GIT_REPLACE_REF_BASE", "GIT_PREFIX",
        "GIT_SHALLOW_FILE", "GIT_COMMON_DIR",
    }
    for name in set(names) | fallback:
        os.environ.pop(name, None)
    for name in [k for k in os.environ if k.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))]:
        os.environ.pop(name)


scrub_git_env()

# Built in parts so the debt lint and the sign-off check never read fixtures as trailers.
SOB = "Signed" + "-off-by: "


class Problem(unittest.TestCase):
    def test_author_sign_off_passes(self):
        msg = f"Fix it\n\n{SOB}Dr Pseudonym <dev@example.org>\n"
        self.assertIsNone(so.problem("a" * 40, "Dr Pseudonym", "Dev@Example.org", msg))

    def test_missing_sign_off_fails(self):
        self.assertIn("no Signed-off-by", so.problem("a" * 40, "A", "a@x.org", "Fix it\n"))

    def test_someone_elses_sign_off_fails(self):
        msg = f"Fix it\n\n{SOB}B <b@x.org>\n"
        self.assertIn("not by its author", so.problem("a" * 40, "A", "a@x.org", msg))

    def test_dependabot_is_exempt_only_in_its_own_pull_request(self):
        args = ("a" * 40, "dependabot[bot]", so.BOT_EMAIL, "Bump x\n")
        self.assertIsNone(so.problem(*args, "dependabot[bot]"))
        # Anyone can type Dependabot's name and address into a commit.
        self.assertIn("no Signed-off-by", so.problem(*args, "mallory"))
        self.assertIn("no Signed-off-by", so.problem(*args))

    def test_sign_off_must_be_a_trailer_line(self):
        msg = f"Mention {SOB}A <a@x.org> inline\n"
        self.assertIn("no Signed-off-by", so.problem("a" * 40, "A", "a@x.org", msg))


class Repo(unittest.TestCase):
    def test_range_checks_only_new_non_merge_commits(self):
        with tempfile.TemporaryDirectory() as d:
            env = dict(os.environ, GIT_AUTHOR_NAME="A", GIT_AUTHOR_EMAIL="a@x.org",
                       GIT_COMMITTER_NAME="A", GIT_COMMITTER_EMAIL="a@x.org")
            git = lambda *a: subprocess.run(["git", *a], cwd=d, env=env, check=True, capture_output=True, text=True).stdout
            git("init", "-q", "-b", "main")
            git("commit", "-q", "--allow-empty", "-m", "old, unsigned")
            git("checkout", "-q", "-b", "pr")
            git("commit", "-q", "--allow-empty", "-m", f"good\n\n{SOB}A <a@x.org>")
            git("commit", "-q", "--allow-empty", "-m", "bad")
            cwd = os.getcwd()
            os.chdir(d)
            try:
                found = so.commits("main")
            finally:
                os.chdir(cwd)
            self.assertEqual([c[3].splitlines()[0] for c in found], ["bad", "good"])
            self.assertEqual(sum(1 for c in found if so.problem(*c)), 1)

    def test_commit_msg_hook(self):
        import contextlib, io
        os.environ["GIT_AUTHOR_NAME"], os.environ["GIT_AUTHOR_EMAIL"] = "A", "a@x.org"
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write(f"Fix\n\n# {SOB}commented <c@x.org>\n")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(so.main(["--message", f.name]), 1)
        with open(f.name, "w") as g:
            g.write(f"Fix\n\n{SOB}A <a@x.org>\n")
        self.assertEqual(so.main(["--message", f.name]), 0)
        with open(f.name, "w") as g:
            g.write(f"Fix\n\n{SOB}B <b@x.org>\n")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(so.main(["--message", f.name]), 1)


if __name__ == "__main__":
    unittest.main()
