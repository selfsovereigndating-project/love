# Crates approved for tests only

These crates may be used only as dev-dependencies. No crate that ships may
depend on them. `just dev-only` is part of `just check`. It runs `cargo tree`
with `--locked`, over normal and build edges, for every target, in every
workspace of the repository. It fails in two cases:

- one of these crates shows up in the graph: mls-rs, mls-rs-core,
  mls-rs-codec, mls-rs-codec-derive, mls-rs-identity-x509, debug_tree,
  critical-section;
- some crate depends on `love-vectors`.

It fails closed: any cargo error fails the check, except "no such package"
in a workspace whose lockfile does not hold the crate.

## mls-rs (#420)

A maintainer approved this on 27 December 2026 for P1.MSG.4 (#154), under
these conditions:

- `mls-rs` is a `[dev-dependencies]` entry of `love-chat` only, pinned to
  an exact version (`=0.58.2`, without default features, with the `std` and
  `private_message` features).
- Its cargo-vet exemptions use the `safe-to-run` criteria, and each one
  gives a reason in [config.toml](config.toml).
- A check fails if it enters a dependency graph that ships: `just dev-only`.

mls-rs is a second MLS implementation (RFC 9420). The interoperability test
(`core/love-chat/tests/chat/interop.rs`) and the LP-52 interop vectors
(`spec/vectors/LP-52/interop.json`) use it to check Love's OpenMLS groups.
It runs on top of `love-crypto`, through a `CryptoProvider` in
`core/love-chat/tests/chat/mlsrs.rs`. The check therefore covers MLS logic:
the key schedule, the tree, framing, Welcome and commit processing, and the
exporter. It does not cover the primitives the two implementations share
(ML-KEM-1024 with P-384 HPKE, ML-DSA-65, AES-256-GCM, SHA-384). Those are
checked separately by love-crypto's own vectors.

Mls-rs pulls these crates in. Each is exempted `safe-to-run`, for the same
reason:

async-trait, darling, darling_core, darling_macro, debug_tree, ident_case,
itertools 0.14, mls-rs-codec, mls-rs-codec-derive,
mls-rs-core, mls-rs-identity-x509, portable-atomic-util, strsim.

### maybe-async: ships since OpenMLS 0.10 (#466)

A maintainer approved on 30 December 2026 that maybe-async 0.2.11 ships.
`openmls_traits` 0.7.0, which OpenMLS 0.10 needs, depends on it directly:
it is a proc macro that turns the storage traits into sync or async ones at
build time, and pulls in only proc-macro2, quote and syn. It is therefore no
longer on the test-only list, and its exemption is `safe-to-deploy`. Not
audited: the decision accepts the macro without a source review.

### critical-section: one exemption at safe-to-deploy

mls-rs turns on `portable-atomic`'s `critical-section` feature, but only
under `cfg(not(target_has_atomic = "ptr"))`. None of the targets Love builds
for match that cfg. cargo-vet does not evaluate cfgs, and `portable-atomic`
already ships through iroh. So cargo-vet asks for `critical-section 1.2.0`
at `safe-to-deploy`, and its exemption has to use that criterion. That
exemption holds only while no build graph that ships contains the crate.
`just dev-only` checks this: the check fails if a dependency ever turns the
feature on for a target Love builds for.

## love-vectors runs at safe-to-run

`[policy.love-vectors]` sets `criteria = "safe-to-run"`. The reference
test-vector runner (LP-2) is run by tests and CI. It is never shipped or
published. It replays the LP-52 interop vectors with OpenMLS, and to do
that it stores a key package with `openmls_memory_storage`, a crate that
was already exempted `safe-to-run`. The lower bar holds only because nothing
depends on `love-vectors`, and `just dev-only` checks that.
