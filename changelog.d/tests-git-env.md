Tool tests no longer inherit repo-local git variables (GIT_DIR, GIT_INDEX_FILE, ...) from git hooks, which made a push from a linked worktree set `core.bare=true` in the main checkout.
