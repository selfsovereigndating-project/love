# Quality rules

How Love keeps its code correct, tested, documented and free of hidden debt. These rules apply to every pull request from the first line of product code. CI enforces each rule marked **(CI)**; reviewers enforce the rest. Tool choices and their reasons are in [ADR-0001](adr/0001-toolchain-and-quality-gates.md).

A rule that blocks a good change is changed by a pull request to this file, with a decision record if the change is hard to reverse. It is never skipped quietly.

---

## 1. Code quality

### 1.1 Rust (`core/`, `daemon/`, `gateway/`)
- **Formatting:** `rustfmt` with the repository config. **(CI)**
- **Lints:** `clippy` with `pedantic` on and `-D warnings`. Individual pedantic lints may be allowed workspace-wide in `Cargo.toml`, each with a one-line reason. **(CI)**
- **No unsafe code** outside `core/love-ffi`: every other crate starts with `#![forbid(unsafe_code)]`. `love-ffi` runs its tests under Miri. **(CI)**
- **Toolchain:** pinned in `rust-toolchain.toml`; minimum supported Rust version declared in `Cargo.toml` and tested. **(CI)**
- **Dependencies:**
  - `cargo-deny`: permissive licences only, no known advisories, no duplicate major versions without an exception. **(CI)**
  - `cargo-vet`: every dependency audited or trusted by a named source. **(CI)** Audits live in `supply-chain/`; audits by Mozilla, Google and the Bytecode Alliance are imported. The dependencies present when vetting began are exempted on the record, and each new dependency needs an audit or an exemption with its reason. An exemption can also record a reviewed finding as accepted under stated conditions (supply-chain/held-crate-exemptions.md); cargo-vet has no weaker criterion, so such a crate still passes the gate, and its conditions must hold before Love depends on it in a release.
  - `cargo-machete`: no unused dependencies. **(CI)**
  - A new dependency needs a sentence in the pull request on why the standard library or an existing dependency won't do.
- **Public API:** `cargo-semver-checks` against the last release, so a breaking change is always deliberate and noted in the changelog. **(CI)**
- **No new cryptographic primitives.** Crypto goes through `love-crypto` wrappers around audited crates.
- **Errors:** typed enums in libraries; no `unwrap`, `expect` or `panic!` outside tests, except where a comment proves the case cannot happen. `clippy::unwrap_used` and `clippy::expect_used` are on. **(CI)**

### 1.2 Flutter and Dart (`app/`)
- **Formatting:** `dart format`. **(CI)**
- **Analysis:** `dart analyze --fatal-infos` with a strict lint set, `strict-casts`, `strict-inference` and `strict-raw-types`. No `dynamic` in app code. **(CI)**
- **Architecture:** UI widgets hold no business logic; logic lives in testable classes behind the SDK's typed API.

### 1.3 Other languages (`bindings/`)
Each binding uses its language's standard formatter and strictest common linter (SwiftLint, ktlint and detekt, ESLint with TypeScript `strict`, Ruff and mypy `--strict`, clang-format and clang-tidy). **(CI)**

### 1.4 Reviews
- At least **one** maintainer approves every pull request; **two** for `love-crypto`, `love-zk`, `love-identity`, `love-media`, `love-chat`, `love-mailbox` and any other crypto code. `CODEOWNERS` enforces this. **(CI)** Until there is a second maintainer, a compartmentalised AI reviewer stands in for the second review as a required check, weaker than a person and recorded as such ([ADR-0003](adr/0003-interim-ai-second-reviewer.md)).
- The pull-request template is the definition of done (§6) as a checklist.
- **Small pull requests:** aim for under 400 changed lines, excluding generated code and test vectors. Larger ones are split unless the reviewer agrees otherwise.
- Changes merge straight into `main` after review (no long-lived branches). Unfinished features sit behind local feature flags.

### 1.5 One environment for everyone
- A **Nix flake** pins every tool: Rust toolchain, Flutter, Android NDK, linters, coverage and mutation tools; Shadow, which nixpkgs lacks, is built from a pinned tag by `just shadow-build`. `nix develop` gives the same environment on Linux and macOS; a devcontainer built from the flake covers everyone else. A weekly CI job proves both reach a green `just check` ([dev-environment.md](dev-environment.md)).
- **One command per stage:** a `justfile` wraps every check, so `just check` runs the fast stage and `just ci` the full one, locally and in CI alike.
- **Pre-commit hooks** (lefthook) run the fast CI checks locally: format, lint, unit tests of the changed crates. CI runs the same commands, so a passing hook means a passing first CI stage.

---

## 2. Testing

### 2.1 Coverage: 100 %, honestly measured
- **Measure:** line **and** branch coverage with `cargo-llvm-cov` for Rust and `flutter test --coverage` for Dart.
- **Gate:** every crate in `core/`, the daemon, the gateway and the app's logic layer are at **100 % lines and branches**. A pull request may not lower any number. **(CI)** Dart's coverage data has lines only, so the app is gated at 100 % of lines (`tools/dart_coverage_gate.py`). Its branches are held to account by review alone until the nightly Dart mutation run (§2.2) exists; that is a known gap, not a met rule.
- **Exclusions** are allowed only for code that cannot run without real hardware or the platform UI: NFC reading, secure-enclave and keystore calls, platform push, camera, and widget build methods that only lay out. Each one is listed in `coverage-exclusions.toml` with:
  - the file and item,
  - why it can't be covered in CI,
  - the device-lab or integration test that covers it instead.

  Adding to the list needs the same reviewers as the code. The list is printed in every coverage report. **(CI)**
- Generated code (CDDL types, FFI glue) is excluded automatically; the generator itself is covered.

### 2.2 Mutation testing: tests must check, not just run
Coverage proves code ran, not that a test would notice it breaking.
- **Rust:** `cargo-mutants` on the lines each pull request changes. **Any surviving mutant fails the pull request**: add a test, or show in review that the mutant is equivalent and mark it in `mutants.toml` with the reason. Code compiled only for a platform the native run cannot build (for example wasm32) may be excluded the same way, with the reason and the CI job that runs its tests on that platform. **(CI)**
- **Whole workspace:** a nightly full run. Survivors are listed by name in one open issue with the `quality` label: opened on the first night, commented on every night after, until it is closed.
- **Dart:** a nightly mutation run on the logic layer, with the same rule for survivors.

### 2.3 Kinds of tests
| Kind | Where | Rule |
|---|---|---|
| Unit | every crate and app class | next to the code; fast (whole workspace under 2 minutes on a laptop) |
| Property | every state machine: key event log, registry, RLN budgets, chat, mailboxes, sync | `proptest`; failing cases saved as regression seeds |
| Fuzz | every decoder and every parser of untrusted input | `cargo-fuzz`; corpus in the repository; nightly at least 1 CPU-hour per target (`just fuzz <target>`); a crash keeps its input as an artifact and goes to one open `quality` issue per target |
| Constant time | every `love-crypto` call on secrets: signing, decapsulation, HPKE open, KDFs, Shamir | `just ct`: secret marks under Valgrind (no branch, address or division on a secret), timing classes against random inputs with planted leaks as controls, a scan for secrets left on the stack; nightly on x86-64 and AArch64. **Not yet built:** `just ct` arrives with P1.DATA.9; until then this is a known gap, not a met rule, and `love-crypto`'s existing calls are unchecked |
| Test vectors | every wire format and every LP | JSON + CBOR hex in `spec/vectors/`; run by every implementation, not only Rust |
| Doc tests | every public API example | compile and run as tests |
| Integration | node to node | real binaries on throwaway **devnets** with synthetic identities (PLAN §8.5), so no test needs a real ID |
| Simulation | network behaviour at scale | Shadow, nightly at 1 k nodes, 10 k at phase gates |
| App widget and snapshot | every screen | light, dark and night; 200 % text; right-to-left; snapshots reviewed like code |
| App end to end | full flows | two or more app instances on a devnet: onboard, match, chat, call |
| Accessibility | every screen | automated semantics and contrast checks, plus the manual screen-reader script each phase |
| Device lab | hardware-only paths | NFC, keystores, push, battery and memory budgets (PLAN §3.9); harness and setup in [device-lab.md](device-lab.md) |

### 2.4 Spec traceability
Every normative statement in an LP document (MUST, MUST NOT, SHOULD, SHOULD NOT) gets a stable ID, like `LP-30-R12`. Tests name the IDs they check. CI produces a traceability report and **fails if any MUST or MUST NOT has no test** once its LP leaves `draft`. **(CI)**
- **Format:** each normative statement starts with its ID in square brackets (`[LP-30-R12] A receiver MUST NOT …`); tests carry a `spec: LP-30-R12` comment, vectors a `"spec"` array. See `spec/LP-TEMPLATE.md`.
- **Draft LPs:** untested requirements are listed as warnings, so the spec can be written ahead of the code; moving an LP to `last-call` makes them blocking.
- **Process LPs** (like LP-1) bind people, not code: their untested MUSTs stay warnings, and the rules a machine can check get tests anyway.
- **Document rules** from LP-1 are checked too: file name and title, header fields, status and type values, required sections, and the index in `spec/README.md`.
- **Also fails CI:** a normative keyword in a statement without an ID, an ID defined twice, a test naming an ID that doesn't exist, an LP status change along a path LP-1 forbids, and a normative change to a final standards LP (both compared with the target branch).
- `just trace` writes the report to `target/traceability.md`; CI adds it to every run's summary.

### 2.5 Deterministic tests
- No `sleep`, no wall clock, no real network in unit and property tests: time comes from an injected clock, randomness from a seeded generator, the network from an in-memory transport.
- A test that fails once in a hundred runs is a bug. Flaky tests are quarantined within a day with an issue, and fixed or deleted within a week. Quarantine is visible in every CI summary. A quarantined test is skipped with a reason that names its issue and day, like `#[ignore = "flaky #123 since 2026-12-17"]`; `tools/quarantine.py` lists them and fails CI for one without both or older than a week.

---

## 3. Documentation

- **API docs:** `#![deny(missing_docs)]` in every crate; every public item says what it does, its errors, and, where it matters, its security assumptions. Examples compile as doc tests. **(CI)**
- **Bindings:** API docs generated for every language binding, published with each release.
- **Contributor docs:** `docs/` is an mdBook: getting started, architecture, how each layer maps to its LP, how to run devnets, how to debug. Built with `just book`; relative links and anchors are checked on every push (`just links`), external links nightly. **(CI)**
- **Decision records:** any choice that is hard to reverse gets an ADR in `docs/adr/`, and the pull request links it.
- **Specification:** wire-visible behaviour is in the matching LP with vectors before the code merges (definition of done, §6).
- **Changelog:** every pull request adds an entry (a small file per change, collected at release), so release notes write themselves. **(CI)**
- **User-facing changes** update the User's Guide on the website in the same release.
- **Comments** explain *why*, not *what*. Commented-out code is deleted.

---

## 4. Zero tech debt, as rules

No codebase has literally zero debt. Ours has no **hidden** debt and a hard cap on known debt.

1. **No untracked markers.** `TODO`, `FIXME`, `XXX`, `HACK`, `#[allow(...)]`, `// ignore:` and skipped tests must link an issue, like `TODO(#123)`. Vendored crates in `third_party/` keep their upstream markers. A lint fails the build otherwise. **(CI)**
2. **Every shortcut is an issue** with the `debt` label, an owner and the phase by which it is paid off.
3. **Debt cap:** at most **10** open `debt` issues. Above that, new feature pull requests wait until the count is back under the cap. A bot posts the count on every pull request, in one comment it keeps current. **(CI)**
4. **Deprecations have dates.** Deprecated APIs and wire versions carry the version they are removed in, and are removed on schedule (two majors for 12 months, PLAN §7). **(CI)**
5. **Spikes are throwaway.** Phase 0 spike code lives in its own folder and never merges into `core/`; only its numbers and findings move on.
6. **Dependencies stay current.** Automated update pull requests weekly; security updates merged within 72 hours.
7. **Phase gates review debt.** At every gate: the debt list, dependency age, quarantined tests, coverage exclusions and survived mutants are reviewed, and the result is recorded in the implementation plan's changelog.

---

## 5. CI stages

| Stage | When | Runs | Blocks merge |
|---|---|---|---|
| Fast | every push | format, lints, unit tests, doc tests, changelog entry, marker lint | yes |
| Full | every pull request | Tier 1 build and test matrix (Linux glibc and musl, Windows (paused, see below), Android arm64 under QEMU, wasm32 in headless Chrome and Firefox, FreeBSD; macOS and iOS nightly, see below), the Flutter app (format, strict analysis, widget tests, then integration tests against the real core on Linux, Windows (paused) and an Android emulator, plus Android and web builds), Miri on `love-ffi`, coverage gate, mutation test on the diff, test vectors, traceability report, dependency checks, semver check, docs build | yes |
| Nightly | daily | macOS tests, iOS builds, app integration tests on macOS and the iOS simulator, Tier 2 platforms, full mutation run, fuzzing, Shadow 1 k, interop matrix, reproducibility check | no; failures become issues |
| Gate | each phase gate | Shadow 10 k, device-lab report, accessibility study, debt review | gates the phase |

macOS tests and iOS builds run nightly rather than on every pull request, because hosted macOS runners are often unavailable for long stretches. A nightly macOS or iOS failure opens a `quality` issue, which must be fixed before the next release.

Windows tests and the Windows app integration tests are paused: aws-lc-sys must assemble its own source (no prebuilt objects), which needs NASM, and the Windows runners do not install it yet. The jobs and their required checks come back with #322, before the next release.

Required checks are set on `main` so nobody, maintainers included, can merge past a red **(CI)** rule.

---

## 6. Definition of done (every code task)

1. Merged to `main` with the required reviews (§1.4).
2. 100 % line and branch coverage of the change, or a reviewed exclusion (§2.1); no surviving mutants (§2.2).
3. Property tests for state machines and parsers; a fuzz target for every new decoder.
4. Wire-visible behaviour described in the matching LP with test vectors; every new MUST has a test (§2.4).
5. Public API documented, with examples; decision record if the change is hard to reverse; changelog entry.
6. No new untracked debt (§4).
7. All blocking CI stages green (§5).
