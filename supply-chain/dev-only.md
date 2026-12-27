# Crates approved for tests only

These crates may be used only as dev-dependencies. No crate that ships may
depend on them. `just dev-only` (part of `just check`) fails if any of them
shows up on a normal or build edge, on any target, in any of the repository's
workspaces.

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
itertools 0.14, maybe-async, mls-rs-codec, mls-rs-codec-derive,
mls-rs-core, mls-rs-identity-x509, portable-atomic-util, strsim.

### critical-section: one exemption at safe-to-deploy

mls-rs turns on `portable-atomic`'s `critical-section` feature, but only
under `cfg(not(target_has_atomic = "ptr"))`. None of the targets Love builds
for match that cfg. cargo-vet does not evaluate cfgs, and `portable-atomic`
already ships through iroh. So cargo-vet asks for `critical-section 1.2.0`
at `safe-to-deploy`, and its exemption has to use that criterion. No build
graph that ships contains it.

## love-vectors runs at safe-to-run

`[policy.love-vectors]` sets `criteria = "safe-to-run"`. The reference
test-vector runner (LP-2) is run by tests and CI. It is never shipped or
published. It replays the LP-52 interop vectors with OpenMLS, and to do
that it stores a key package with `openmls_memory_storage`, a crate that
was already exempted `safe-to-run`.
