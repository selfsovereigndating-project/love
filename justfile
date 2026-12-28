# One command per CI stage (docs/quality.md §1.5, §5).
# `just check` = fast stage, `just ci` = full stage.

nightly := "nightly-2026-12-01"

default: check

# Fast stage: every push.
check: fmt lint test doc debt quarantine changelog links trace tools-test natlab-test sim-test vectors proto-check dev-only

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

# Spec traceability report in target/traceability.md (docs/quality.md §2.4);
# LP status changes are checked against `base` (LP-1-R12).
trace base="origin/main":
    python3 tools/spec_trace.py --base {{base}}

# Spec test vectors with the reference runner (LP-2). Use `--require-all` once
# every operation is implemented.
vectors *args:
    cargo run -q -p love-vectors -- spec/vectors {{args}}

# Browser end-to-end check (P1.NET.9, LP-20-R24): headless Chromium and
# Firefox open the WebTransport carrier to a native anchor on loopback. The
# anchor must report that its inner TLS refused each browser's ClientHello.
browser-e2e port="4433":
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build -q -p love-net --example webtransport_anchor
    log=$(mktemp)
    target/debug/examples/webtransport_anchor "127.0.0.1:{{port}}" > "$log" &
    anchor=$!
    trap 'kill "$anchor" 2>/dev/null || true; rm -f "$log"' EXIT
    for _ in $(seq 50); do grep -q '^listening' "$log" && break; sleep 0.2; done
    LOVE_E2E_ANCHOR="127.0.0.1:{{port}}" wasm-pack test --headless --chrome --firefox core/love-net --test browser_e2e
    cat "$log"
    test "$(grep -c '^session: Tls$' "$log")" -eq 2

# Unit tests for the Python tools in tools/.
tools-test:
    python3 -m unittest discover -s tools/tests

# Documentation book from docs/ into target/book.
book:
    mdbook build

# Flaky tests in quarantine: listed, and failed after a week (docs/quality.md §2.5).
quarantine:
    python3 tools/quarantine.py

# Every change needs a changelog entry in changelog.d/ (skipped on main).
changelog base="origin/main":
    python3 tools/changelog_check.py {{base}}

coverage:
    python3 tools/coverage_gate.py --toolchain {{nightly}}

# Mutation testing on the lines this branch changed since it left `base`
# (against the merge-base); no survivors allowed.
mutants base="origin/main":
    mkdir -p target && git diff {{base}}...HEAD > target/pr.diff
    cargo mutants --config mutants.toml --workspace --in-diff target/pr.diff --no-shuffle

mutants-all:
    cargo mutants --config mutants.toml --workspace

# Fuzz one target of core/love-proto/fuzz (bootstrap, decode, dht or krpc) from its
# corpus for `seconds` of one CPU (docs/quality.md §2.3: nightly, at least
# one CPU-hour per target). Debug assertions and overflow checks are on, so
# integer overflow in a decoder is a crash too. A crash, a hang or running
# out of memory fails the recipe and leaves the input in
# core/love-proto/fuzz/artifacts/<target>.
fuzz target seconds="3600":
    cd core/love-proto && cargo +{{nightly}} fuzz run --debug-assertions {{target}} fuzz/corpus/{{target}} -- -max_total_time={{seconds}} -timeout=10 -rss_limit_mb=2048

# The app's bridge (app/rust), the simulator nodes (sim/node, sim/dht) and
# the NAT-lab peer (sim/natlab/peer) are workspaces of their own and are
# checked too.
deny:
    cargo deny check
    cd app/rust && cargo deny check
    cd sim/node && cargo deny check
    cd sim/natlab/peer && cargo deny check
    cd sim/dht && cargo deny check

machete:
    cargo machete
    cd app/rust && cargo machete
    cd sim/node && cargo machete
    cd sim/natlab/peer && cargo machete
    cd sim/dht && cargo machete

# Crates approved for tests only (supply-chain/dev-only.md) stay out of every
# build graph that ships: normal and build edges, on every target, in every
# workspace. Fails closed: any cargo error but "no such package" fails it.
dev-only:
    #!/usr/bin/env bash
    set -euo pipefail
    # No shipped graph may hold these at all.
    deps="mls-rs mls-rs-core mls-rs-codec mls-rs-codec-derive mls-rs-identity-x509 maybe-async debug_tree critical-section"
    # Workspace crates that nothing may depend on.
    roots="love-vectors"
    err=$(mktemp)
    trap 'rm -f "$err"' EXIT
    for ws in . app/rust sim/node sim/natlab/peer sim/dht; do
        for crate in $deps $roots; do
            if out=$(cd "$ws" && cargo tree --locked --workspace -e normal,build --target all -i "$crate" 2>"$err"); then
                lines=$(printf '%s' "$out" | grep -c . || true)
                allowed=0
                case " $roots " in *" $crate "*) allowed=1 ;; esac
                if [ "$lines" -gt "$allowed" ]; then
                    echo "dev-only: $crate is in a build graph that ships ($ws):" >&2
                    printf '%s\n' "$out" >&2
                    exit 1
                fi
            elif ! grep -q "did not match any packages" "$err"; then
                echo "dev-only: cannot read the dependency graph of $ws for $crate:" >&2
                cat "$err" >&2
                exit 1
            fi
        done
    done
    echo "dev-only: no crate approved for tests only is in a build graph that ships"

# Supply-chain audits (supply-chain/): every dependency is audited, covered by
# an imported audit, or exempted on the record. --locked uses imports.lock.
vet:
    cargo vet --locked
    cd app/rust && cargo vet --locked
    cd sim/node && cargo vet --locked
    cd sim/natlab/peer && cargo vet --locked
    cd sim/dht && cargo vet --locked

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
    cd app && dart format --output=none --set-exit-if-changed lib test integration_test test_driver tool
    cd app && flutter analyze --fatal-infos
    cd app && flutter test --coverage
    python3 -m unittest discover -s spikes/spk5-bridge
    python3 tools/dart_coverage_gate.py
    cd app/rust && cargo clippy --all-targets -- -D warnings
    cd app/rust && cargo test
    just app-host

# Run the actual shell and bridge on the desktop Flutter test engine.
app-host:
    cd app/rust && cargo build --locked
    cd app && FRB_DART_LOAD_EXTERNAL_LIBRARY_NATIVE_LIB_DIR="$PWD/rust/target/debug/" flutter test tool/host_bridge_test.dart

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

# LP-20 connectivity matrix in the NAT lab (P1.NET.3): two love-net peers
# behind every pair of NAT types and a relay; every run must connect, and the
# direct rate is logged. Linux and root only.
natlab-ladder runs="2" timeout="10":
    #!/usr/bin/env bash
    set -euo pipefail
    (cd sim/natlab/peer && cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo build --locked --release)
    mkdir -p target
    sudo sim/natlab/ladder.sh matrix {{runs}} {{timeout}} | tee target/natlab-ladder.jsonl
    # Five NAT types, every ordered pair: a matrix that stopped partway fails.
    python3 sim/natlab/ladder_summary.py target/natlab-ladder.jsonl $((25 * {{runs}}))

# Device-lab battery and memory harness (docs/device-lab.md).
devicelab *args:
    python3 tools/devicelab.py {{args}}

# The throwaway Shadow node and the Shadow result checkers (no Shadow needed).
sim-test:
    cd sim/node && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test --quiet
    python3 -m unittest discover -s sim/shadow/tests

# The Shadow DHT node (no Shadow needed). It builds love-net and iroh in a
# workspace of its own, so it runs in the Shadow workflow, not in `check`.
sim-dht:
    cd sim/dht && cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked --quiet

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

# Interim AI security review (ADR-0003, docs/security-review.md) on your
# Claude subscription, from a clean folder with memory, hooks, plugins, MCP
# servers and user settings off (your global CLAUDE.md and account email still
# reach the reviewer).
#   just security-review N   review pull request N's head, post the report and
#                            set its required status. Run it on an up-to-date,
#                            clean main: the pull request is never checked out,
#                            so none of its code (this recipe included) runs.
#   just security-review     review the current branch and only print, before a push.
security-review $pr="":
    #!/usr/bin/env bash
    set -euo pipefail
    repo="$PWD"
    git fetch -q origin main
    case "$pr" in ""|*[!0-9]*) [ -z "$pr" ] || { echo "The pull request is a number." >&2; exit 2; } ;; esac
    if [ -n "$pr" ]; then
      [ "$(git rev-parse --abbrev-ref HEAD)" = main ] && [ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ] && [ -z "$(git status --porcelain)" ] \
        || { echo "Run this on a clean main that matches origin/main: the review's own code must come from main." >&2; exit 2; }
      info=$(gh pr view "$pr" --json state,baseRefName,headRefOid -q '[.state, .baseRefName, .headRefOid] | @tsv')
      read -r state target head <<< "$info"
      [ "$state" = OPEN ] && [ "$target" = main ] || { echo "Pull request $pr is not open against main." >&2; exit 2; }
      git fetch -q --no-tags origin "+refs/pull/$pr/head:refs/remotes/pr/$pr"
      [ "$(git rev-parse "refs/remotes/pr/$pr")" = "$head" ] || { echo "Pull request $pr moved while fetching; run again." >&2; exit 2; }
    else
      head=$(git rev-parse HEAD)
    fi
    # Rules (CODEOWNERS, brief, schema, script) from main as it is now; the
    # diff is main...head, against the merge-base.
    base=$(git rev-parse origin/main)
    # Run from an empty folder, with the commit exported (without CLAUDE.md,
    # AGENTS.md or .claude/) beside it: nothing in it is loaded as settings,
    # hooks or instructions.
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    mkdir -p "$work/run" "$work/head" "$repo/target/security-review"
    # Main's script; the commit's own copy only while main has no review yet.
    if git cat-file -e "$base":.github/workflows/security-review.yml 2>/dev/null; then
      git show "$base":tools/security_review.py > "$work/security_review.py"
    else
      git show "$head":tools/security_review.py > "$work/security_review.py"
    fi
    export SECURITY_REVIEW_ROOT="$repo"
    sr="$work/security_review.py"
    out="$work/run/review"
    status() {
      [ -n "$pr" ] || return 0
      gh api -X POST "repos/{owner}/{repo}/statuses/$head" -f state="$1" -f context="Security review (interim)" -f description="$2" >/dev/null
      echo "Status on $head: $1 ($2)"
    }
    if [ "$(python3 "$sr" prepare "$base" "$out" "$head")" != needed ]; then
      echo "No CODEOWNERS-protected file changed: no second review needed."
      status success "No protected file changed"
      exit 0
    fi
    python3 "$sr" export "$head" "$work/head"
    prompt="Read review/brief.md and follow it exactly. Review the change in review/diff.patch; the protected files it touches are listed in review/files.txt. The repository as the commit leaves it is in $work/head: read the code, specifications and documents there. Return your result in the required JSON format. Never mention personal names or email addresses that are not in the repository."
    # Only path-scoped Read rules: a bare Grep or Glob permission would let
    # the reviewer search the whole machine.
    cd "$work/run"
    CLAUDE_CODE_DISABLE_AUTO_MEMORY=1 claude -p "$prompt" --output-format json --json-schema "$(cat "$out/schema.json")" \
      --no-session-persistence --max-turns 40 --setting-sources project --strict-mcp-config \
      --allowedTools "Read(./**)" "Read(/$work/head/**)" --disallowedTools Bash Edit Write WebFetch WebSearch \
      --add-dir "$work/head" < /dev/null > raw.json
    python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); json.dump(r.get("structured_output") or {}, open(sys.argv[2],"w")); print("cost_usd", r.get("total_cost_usd"), "turns", r.get("num_turns"), file=sys.stderr)' raw.json "$repo/target/security-review/result.json"
    cd "$repo"
    set +e
    python3 "$sr" report target/security-review/result.json > target/security-review/report.md
    verdict=$?
    set -e
    printf '\n<sub>Local review of %s on the maintainer'"'"'s subscription (`just security-review`).</sub>\n' "$head" >> target/security-review/report.md
    cat target/security-review/report.md
    [ -n "$pr" ] || exit "$verdict"
    # The report must be on the record before any success.
    if ! gh pr comment "$pr" --body-file target/security-review/report.md >/dev/null; then
      status failure "The report could not be posted"; exit 1
    fi
    echo "Report posted on pull request $pr."
    if [ "$verdict" = 0 ]; then status success "Local review passed"; else status failure "Blocking findings: see the report on the pull request"; fi
    exit "$verdict"

# Regenerate core/love-proto/src/records.rs from the CDDL in spec/LP-*.md.
proto:
    python3 tools/cddl_gen.py

# The generated records match the CDDL in the LPs.
proto-check:
    python3 tools/cddl_gen.py --check
