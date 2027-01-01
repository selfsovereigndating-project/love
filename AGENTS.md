# Agent instructions

Instructions for AI coding agents (Claude Code, Codex and others) working in
this repository. Humans: see [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md),
which these rules follow.

## Sources of truth

- [docs/PLAN.md](docs/PLAN.md) is the design; [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md)
  lists the tasks (`P1.NET.10` and so on). The specifications are the LPs in
  [spec/](spec/); every MUST in them needs a test that names it
  (`// spec: LP-33-R17`).
- Each task has a GitHub issue on the project board. Work one issue at a
  time, on its own branch from `main`.

## Before every commit

- `just check` passes (format, lints, tests, docs, traceability, debt).
- `just coverage` stays at 100 % lines, regions, functions and branches.
- `just mutants` leaves no surviving mutant on the diff.
- Generated files are regenerated, not edited: `tools/cddl_gen.py` for
  `core/love-proto/src/records.rs`, and `LOVE_WRITE_VECTORS=1`,
  `LOVE_WRITE_CORPUS=1` or `LOVE_WRITE_MAINNET=1` for vectors, the fuzz
  corpus and the compiled mainnet genesis.
- Every change gets a `changelog.d/` entry.
- Every commit carries a `Signed-off-by` line (`git commit -s`, DCO).

## Pull requests

- Say which issue the PR closes, and what it leaves for later, with issues
  for the rest.
- Changes to CODEOWNERS-protected paths need the "Security review
  (interim)" status ([docs/security-review.md](docs/security-review.md)):
  run `just security-review <PR>` from a clean checkout of `main` that
  matches `origin/main`. Fix blocking findings and run it again; fix or
  file an issue for the others.
- Merge only when every check is green, then check CI on `main`.
- Protocol changes update the LP, its vectors and, where the attack
  surface changes, the threat model.

## Reporting progress

- When reporting on a long operation (PR checks, `just check`,
  `just coverage`, `just mutants`, a security review), show a text
  progress bar with done and total, an estimate of the time left from
  the usual durations, and the names of the steps still running:

  ```
  PR #493 CI  [███████████████████░]  20/21 checks passed
    ⏳ Shadow (two simnodes, DHT eclipse), up to about 1 h
  ```

## Writing

- Keep texts generic: no city or country names (say "the launch city", "the
  foundation"). The sample places in `design/mockups` may stay.
- Never put a contributor's real name, personal email or personal account
  names in commits, issues, PRs or documents. The project is pseudonymous;
  commits use the project identity configured in the repository.
- Never commit secrets or private keys.
