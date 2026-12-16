# One command per CI stage (docs/quality.md §1.5, §5).
# `just check` = fast stage, `just ci` = full stage.

nightly := "nightly-2026-12-01"

default: check

# Fast stage: every push.
check: fmt lint test doc debt changelog links trace tools-test vectors

# Full stage: every pull request (Tier 1 matrix runs in CI).
ci: check coverage mutants deny machete semver miri book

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
    cargo mutants --workspace --in-diff target/pr.diff --no-shuffle

mutants-all:
    cargo mutants --workspace

deny:
    cargo deny check

machete:
    cargo machete

# Public API compatibility against the last release tag; no-op until the first release.
semver:
    if git tag -l 'v*' | grep -q .; then cargo semver-checks --workspace --baseline-rev "$(git describe --tags --abbrev=0 --match 'v*')"; else echo "semver: no release yet, nothing to compare"; fi

# Unsafe code runs under Miri; love-ffi is the only crate allowed `unsafe` (lands in Phase 1).
miri:
    if [ -d core/love-ffi ]; then cargo +{{nightly}} miri test -p love-ffi; else echo "miri: no love-ffi crate yet"; fi
