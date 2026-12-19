"""Keep test git calls away from the repo that runs the tests.

Git hooks run with repo-local variables such as GIT_DIR, GIT_WORK_TREE and
GIT_INDEX_FILE set. A test that inherits them and runs `git init` in a temp
dir re-initialises the real repo instead, and from a linked worktree that sets
`core.bare=true` in the main checkout. Modules that make git repos call
scrub() at import, before any test or tool under test runs git.
"""
import os
import subprocess

# Fallback for `git rev-parse --local-env-vars`, which lists these.
LOCAL_VARS = (
    "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_CONFIG", "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT", "GIT_OBJECT_DIRECTORY", "GIT_DIR", "GIT_WORK_TREE",
    "GIT_IMPLICIT_WORK_TREE", "GIT_GRAFT_FILE", "GIT_INDEX_FILE",
    "GIT_NO_REPLACE_OBJECTS", "GIT_REPLACE_REF_BASE", "GIT_PREFIX",
    "GIT_SHALLOW_FILE", "GIT_COMMON_DIR",
)


def local_vars():
    try:
        out = subprocess.run(["git", "rev-parse", "--local-env-vars"], env={"PATH": os.environ.get("PATH", "")},
                             capture_output=True, text=True, check=True).stdout.split()
    except (OSError, subprocess.CalledProcessError):
        out = []
    return set(out) | set(LOCAL_VARS)


def scrub(env=os.environ):
    """Remove repo-local git variables from env (os.environ by default) and return it."""
    for name in local_vars():
        env.pop(name, None)
    for name in [k for k in env if k.startswith("GIT_CONFIG_KEY_") or k.startswith("GIT_CONFIG_VALUE_")]:
        env.pop(name)
    return env
