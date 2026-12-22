# Vendored crates

Third-party code that Love has to change, kept here until upstream has the
change. The workspace `Cargo.toml` puts it in place with `[patch.crates-io]`.
It is outside the workspace, so Love's lints and coverage do not apply to it.

## openmls_traits

`openmls_traits` 0.6.0 from crates.io (MIT), plus
[openmls_traits.patch](openmls_traits.patch).

OpenMLS keeps its cipher suites in a closed enum, so a private-use suite cannot
be added from outside. The patch adds the KEM `MlKem1024P384` and the suite
`MLS_192_MLKEM1024P384_AES256GCM_SHA384_MLDSA65` at `0xF014`
([LP-52](../spec/LP-52.md) §1). It changes nothing else.
The upstream README and changelog are left out.

`openmls_traits.sha256` lists the hashes of the published files and of the
crate file itself, as on crates.io. `just tools-test` undoes the patch on a copy
and compares every file with that list, so CI fails if the copy drifts.

cargo-deny and cargo-vet look at registry crates only. Check RustSec for
`openmls_traits` by hand when upgrading OpenMLS.

To upgrade, replace the copy with the new release, apply the patch again,
rebuild the hash list and raise the versions pinned in `core/love-chat/Cargo.toml`. Drop the copy once
OpenMLS accepts private-use suites.
