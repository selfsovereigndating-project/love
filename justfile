# One command per CI stage (docs/quality.md §1.5, §5).
# `just check` = fast stage, `just ci` = full stage.

nightly := "nightly-2026-12-01"

default: check

# Fast stage: every push.
check: fmt lint test doc debt changelog links trace tools-test natlab-test sim-test vectors

# Full stage: every pull request (Tier 1 matrix runs in CI).
ci: check coverage mutants deny vet machete semver miri book

fmt:
    cargo fmt --all -- --check

lint:
    cargo clippy --workspace --all-targets --all-features -- -D warnings

test:
    cargo test --workspace --all-features

doc:
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features

debt:
    python3 tools/debt_lint.py

# Relative links and #anchors in every tracked Markdown file.
links:
    python3 tools/link_check.py

# Spec traceability report in target/traceability.md (docs/quality.md §2.4).
trace:
    python3 tools/spec_trace.py

# Spec test vectors with the reference runner (LP-2). Use `--require-all` once
# every operation is implemented.
vectors *args:
    cargo run -q -p love-vectors -- spec/vectors {{args}}

# Unit tests for the Python tools in tools/.
tools-test:
    python3 -m unittest discover -s tools/tests

# Documentation book from docs/ into target/book.
book:
    mdbook build

# Every change needs a changelog entry in changelog.d/ (skipped on main).
changelog base="origin/main":
    python3 tools/changelog_check.py {{base}}

coverage:
    python3 tools/coverage_gate.py --toolchain {{nightly}}

# Mutation testing on the lines changed since `base`; no survivors allowed.
mutants base="origin/main":
    mkdir -p target && git diff {{base}} > target/pr.diff
    cargo mutants --config mutants.toml --workspace --in-diff target/pr.diff --no-shuffle

mutants-all:
    cargo mutants --config mutants.toml --workspace

deny:
    cargo deny check

machete:
    cargo machete

# Supply-chain audits (supply-chain/): every dependency is audited, covered by
# an imported audit, or exempted on the record. --locked uses imports.lock.
vet:
    cargo vet --locked

# Public API compatibility against the last release tag; no-op until the first release.
semver:
    if git tag -l 'v*' | grep -q .; then cargo semver-checks --workspace --baseline-rev "$(git describe --tags --abbrev=0 --match 'v*')"; else echo "semver: no release yet, nothing to compare"; fi

# Unsafe code runs under Miri; love-ffi is the only crate allowed `unsafe`.
miri:
    cargo +{{nightly}} miri test -p love-ffi

# Flutter shell in app/ (docs/quality.md §1.2): format, strict analysis,
# widget tests with coverage, and the Rust bridge's own tests and lints.
app:
    cd app && flutter pub get
    cd app && dart format --output=none --set-exit-if-changed lib test integration_test
    cd app && flutter analyze --fatal-infos
    cd app && flutter test --coverage
    cd app/rust && cargo clippy --all-targets -- -D warnings
    cd app/rust && cargo test

# The app against the real core on a device: macos, linux, windows, an
# emulator id or a simulator UDID (see `flutter devices`).
app-it device:
    cd app && flutter test integration_test -d {{device}}

# Regenerate the Dart and Rust bridge glue after changing app/rust/src/api/.
app-gen:
    cd app && flutter_rust_bridge_codegen generate

# Rust bridge compiled to wasm for the web build (app/web/pkg).
app-web:
    cd app && flutter_rust_bridge_codegen build-web --release --wasm-pack-rustup-toolchain {{nightly}}
    cd app && flutter build web

# Unit tests for the NAT lab probe (no root needed).
natlab-test:
    python3 -m unittest discover -s sim/natlab/tests

# NAT lab (sim/natlab/README.md): every topology, checked. Linux and root only.
natlab:
    sudo sim/natlab/natlab.sh check-all

# Device-lab battery and memory harness (docs/device-lab.md).
devicelab *args:
    python3 tools/devicelab.py {{args}}

# The throwaway Shadow node and the Shadow result checker (no Shadow needed).
sim-test:
    cd sim/node && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test --quiet
    python3 -m unittest discover -s sim/shadow/tests

# Shadow simulation (sim/shadow/README.md). Linux x86-64 with Shadow on PATH.
shadow *scenario:
    sim/shadow/run.sh {{scenario}}

# Build Shadow (not in nixpkgs) from its pinned tag into ~/.local/shadow, using
# the dev shell's compilers. Linux x86-64 only; keep the tag in step with
# .github/workflows/shadow.yml.
shadow-build version="v3.3.0":
    rm -rf target/shadow-src && git clone --depth 1 --branch {{version}} https://github.com/shadow/shadow.git target/shadow-src
    cd target/shadow-src && ./setup build --clean --prefix "$HOME/.local/shadow" && ./setup install
    @echo 'Add Shadow to PATH: export PATH="$HOME/.local/shadow/bin:$PATH"'

# Interim AI security review of the current branch against origin/main, as in
# CI (ADR-0003, docs/security-review.md). Default: your Claude subscription,
# with memory, hooks, plugins, MCP servers and user settings off (your global
# CLAUDE.md and account email still reach the reviewer). `api`: --bare with
# ANTHROPIC_API_KEY, fully compartmentalised. A heads-up; CI is what counts.
# Usage: just security-review [subscription|api]
security-review mode="subscription":
    #!/usr/bin/env bash
    set -euo pipefail
    repo="$PWD"
    git fetch -q origin main
    base=$(git merge-base origin/main HEAD)
    head=$(git rev-parse HEAD)
    # Run from an empty folder, with the branch exported (without CLAUDE.md,
    # AGENTS.md or .claude/) beside it: nothing on the branch is loaded as
    # settings, hooks or instructions.
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    mkdir -p "$work/run" "$work/head"
    # The target branch's script; the branch's own copy only while main has no review yet.
    if git cat-file -e "$base":.github/workflows/security-review.yml 2>/dev/null; then
      git show "$base":tools/security_review.py > "$work/security_review.py"
    else
      git show "$head":tools/security_review.py > "$work/security_review.py"
    fi
    export SECURITY_REVIEW_ROOT="$repo"
    sr="$work/security_review.py"
    out="$work/run/review"
    if [ "$(python3 "$sr" prepare "$base" "$out" "$head")" != needed ]; then echo "No CODEOWNERS-protected file changed: no second review needed."; exit 0; fi
    python3 "$sr" export "$head" "$work/head"
    prompt="Read review/brief.md and follow it exactly. Review the change in review/diff.patch; the protected files it touches are listed in review/files.txt. The repository as the branch leaves it is in $work/head: read the code, specifications and documents there. Return your result in the required JSON format. Never mention personal names or email addresses that are not in the repository."
    args=(-p "$prompt" --output-format json --json-schema "$(cat "$out/schema.json")" --no-session-persistence --max-turns 40
          --allowedTools "Read(./**)" "Read(/$work/head/**)" --disallowedTools Bash Edit Write WebFetch WebSearch --add-dir "$work/head")
    cd "$work/run"
    case "{{mode}}" in
      subscription) CLAUDE_CODE_DISABLE_AUTO_MEMORY=1 claude "${args[@]}" --setting-sources project --strict-mcp-config < /dev/null > raw.json ;;
      api) : "${ANTHROPIC_API_KEY:?set ANTHROPIC_API_KEY for api mode}"; claude "${args[@]}" --bare < /dev/null > raw.json ;;
      *) echo "mode is subscription or api" >&2; exit 2 ;;
    esac
    mkdir -p "$repo/target/security-review"
    python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); json.dump(r.get("structured_output") or {}, open(sys.argv[2],"w")); print("cost_usd", r.get("total_cost_usd"), "turns", r.get("num_turns"), file=sys.stderr)' raw.json "$repo/target/security-review/result.json"
    python3 "$sr" report "$repo/target/security-review/result.json" | tee "$repo/target/security-review/report.md"
