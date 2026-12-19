"""Regression: tests run from a git hook must not touch the outer repo."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gitenv


def git(*args, cwd, env):
    return subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True, text=True).stdout


class Scrub(unittest.TestCase):
    def test_hook_env_does_not_make_outer_repo_bare(self):
        with tempfile.TemporaryDirectory() as outer, tempfile.TemporaryDirectory() as inner:
            git("init", "-q", cwd=outer, env=gitenv.scrub(dict(os.environ)))
            hook_env = dict(os.environ, GIT_DIR=str(Path(outer, ".git")), GIT_INDEX_FILE=str(Path(outer, ".git", "index")))
            with mock.patch.dict(os.environ, hook_env, clear=True):
                gitenv.scrub()
                self.assertNotIn("GIT_DIR", os.environ)
                git("init", "-q", cwd=inner, env=dict(os.environ))
            self.assertTrue(Path(inner, ".git").is_dir())
            bare = git("config", "--file", str(Path(outer, ".git", "config")), "core.bare", cwd=outer, env={"PATH": os.environ["PATH"]})
            self.assertEqual(bare.strip(), "false")

    def test_inlined_scrub_matches_gitenv(self):
        import test_signoff_check
        hook = {"PATH": os.environ["PATH"], "GIT_DIR": "/x/.git", "GIT_INDEX_FILE": "/x/.git/index",
                "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "a.b", "GIT_CONFIG_VALUE_0": "c", "HOME": "/h"}
        saved = dict(os.environ)
        try:
            os.environ.clear()
            os.environ.update(hook)
            test_signoff_check.scrub_git_env()
            inlined = dict(os.environ)
        finally:
            os.environ.clear()
            os.environ.update(saved)
        self.assertEqual(inlined, gitenv.scrub(dict(hook)))
        self.assertEqual(set(inlined), {"PATH", "HOME"})

    def test_modules_that_make_repos_scrub_at_import(self):
        here = Path(__file__).resolve().parent
        for f in sorted(here.glob("test_*.py")):
            text = f.read_text()
            if '"init"' in text and f.name != "test_gitenv.py":
                self.assertTrue("gitenv.scrub()" in text or "\nscrub_git_env()" in text,
                                f"{f.name} runs git init without gitenv.scrub() or an inlined scrub_git_env()")


if __name__ == "__main__":
    unittest.main()
