# ADR-0001: Toolchain and quality gates

- **Status:** accepted
- **Date:** 2026-12-16
- **Rules it backs:** [docs/quality.md](../quality.md)

## Context

Love is built mostly by volunteers, over two to three years, and handles identity documents, private messages and safety reports. Mistakes are costly and contributors come and go. The project needs quality rules a machine can check, so they don't depend on who happens to be reviewing, and one environment so every contributor runs the same tools.

The monorepo holds a Rust core, a Flutter app, bindings in six more languages, a spec with test vectors, and a network simulator (IMPLEMENTATION_PLAN §0.4).

## Decision

### Environment
- **Nix flake** as the single source of tool versions, with a devcontainer generated from it for people who can't run Nix. Chosen over per-tool installers and Docker-only setups because it pins everything, including native toolchains, works on Linux and macOS, and matches the plan's NixOS packaging.
- **just** as the task runner: `just check` (fast stage) and `just ci` (full stage) are the only commands contributors and CI need to know.
- **lefthook** for pre-commit hooks: one binary, no language runtime needed, config shared across languages.
- **Rust toolchain** pinned in `rust-toolchain.toml`; the minimum supported Rust version is declared and tested.

### CI
- **GitHub Actions** for Linux, macOS, Windows, Android and iOS builds; **Cirrus CI** for FreeBSD; QEMU or sourcehut for OpenBSD and NetBSD nightly. The project already lives on GitHub; Cirrus is the established free option for FreeBSD.
- Required status checks on `main`; no merge past a red blocking check, for anyone.

### Rust quality
- `rustfmt`, `clippy` (pedantic, `-D warnings`, `unwrap_used`, `expect_used`).
- `#![forbid(unsafe_code)]` everywhere except `love-ffi`, which runs under **Miri**.
- Dependencies: `cargo-deny`, `cargo-vet`, `cargo-machete`. API stability: `cargo-semver-checks`.

### Testing
- **Coverage:** `cargo-llvm-cov` (line and branch, source-based, accurate on generics and macros), gate at 100 % with a reviewed exclusion file. Dart: `flutter test --coverage`, same gate on the logic layer.
- **Mutation testing:** `cargo-mutants` on the pull request diff, blocking; full run nightly. Chosen because coverage alone can be met by tests that assert nothing.
- **Property tests:** `proptest`. **Fuzzing:** `cargo-fuzz` (libFuzzer). **Simulation:** Shadow (already chosen in the plan).
- **Spec traceability:** requirement IDs in LP documents, a small in-repo tool that matches them to tests.

### Documentation
- `#![deny(missing_docs)]` and doc tests for Rust; **mdBook** for `docs/`, with a link checker; per-file changelog entries collected at release.

### Debt
- A lint (a small in-repo script) that rejects `TODO`, `FIXME`, `HACK`, `XXX`, lint allows and skipped tests without an issue link.
- A cap of 10 open `debt` issues, checked by a bot on every pull request.
- Weekly automated dependency update pull requests.

## Consequences

- **Good:** quality doesn't depend on reviewer stamina; a newcomer gets a working environment with one command; the 100 % gate plus mutation testing makes tests meaningful, not decorative; a broken spec requirement can't merge silently.
- **Costs:**
  - Slower pull requests: mutation testing on the diff adds minutes. Mitigated by running only on changed lines and caching builds.
  - Nix has a learning curve. Mitigated by the devcontainer and a one-page getting-started guide.
  - 100 % coverage takes effort on error paths. That effort is the point for code handling identities and messages; the exclusion file keeps it honest where hardware makes it impossible.
- **Revisit** at the Phase 1 gate with real numbers: CI duration, mutation run time, and how many exclusions accumulated. If pull-request CI exceeds 20 minutes at the median, split stages before relaxing any rule.
