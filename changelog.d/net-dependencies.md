The transport dependency review removes chrono from Windows route discovery, records version-specific cargo-deny exceptions and reuses trusted audits from the Flutter bridge. It also exempts 42 held crates under recorded conditions, and builds aws-lc-sys from source, without prebuilt objects or a system library. The remaining deployment audit gaps are listed in supply-chain/transport-review.md.

netwatch 0.20.3 is vendored in `third_party/` with its patch and hash list, and the vendored-copy test now allows a different upstream licence file per crate.

deny.toml names exact versions as crate@version, which newer cargo-deny requires.

The 39 transport dependencies left unreviewed are recorded as unaudited cargo-vet exemptions, so the required gate passes; #321 tracks replacing them.

The two jni exemptions carry their review notes and block Android releases until trace logging is compiled out (#331).
