# Contributing

Work follows the implementation plan: each task has an ID like `P1.NET.3`, and issues map one to one onto those tasks.

The rules every pull request must meet are in [docs/quality.md](docs/quality.md): 100 % line and branch coverage, no surviving mutants, documented public API, and no untracked debt.

- Every code change ends in a merged pull request with tests in CI.
- Protocol changes start as an LP document in `spec/` (process: LP-1).
- Decisions that are hard to reverse get a record in `docs/adr/`.
- No new cryptographic primitives. No `unsafe` outside `core/love-ffi` and listed exceptions.
- By contributing you agree your work is released under 0BSD (code) or CC0 (spec).
