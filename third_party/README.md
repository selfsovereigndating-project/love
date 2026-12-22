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

To check the copy, unpack the published crate and compare:

```sh
curl -sSL https://static.crates.io/crates/openmls_traits/openmls_traits-0.6.0.crate | tar xz
patch -d openmls_traits-0.6.0 -p1 < openmls_traits.patch
diff -r openmls_traits-0.6.0/src openmls_traits/src
```

To upgrade, replace the copy with the new release, apply the patch again and
raise the versions pinned in `core/love-chat/Cargo.toml`. Drop the copy once
OpenMLS accepts private-use suites.
