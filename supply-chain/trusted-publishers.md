# Trusted publishers for #117

A maintainer approved **74 entries** on 22 December 2026. They are active in
[audits.toml](audits.toml). Another **25 are held back** and listed at the end.
The [transport review](transport-review.md) still has 48 gaps, so the deployment
gate fails.

## What approval means

Trust accepts who published a version. It does not say that anyone reviewed
the source. Publisher names come from crates.io on 22 December 2026.

Each entry covers one crate, one publisher and one publication day, which is
the day the locked version was published. Later releases are not trusted, so a
publisher account that is compromised tomorrow gains nothing here. The cost is
that each upgrade needs a new entry or audit. Entries do not expire: cargo-vet
dates limit when a version was published, not how long the trust lasts.

The list was tested on a copy of the audit store. Exactly the expected
versions cleared.

## Proposed publishers

This table is the full proposal, including the versions held back.

| Publisher | Purpose | Versions |
|---|---|---|
| `kennykerr` | Windows API bindings (windows-rs) | `windows@0.62.2`, `windows-collections@0.3.2`, `windows-core@0.62.2`, `windows-future@0.3.2`, `windows-implement@0.60.2`, `windows-interface@0.59.3`, `windows-registry@0.101.0`, `windows-result@0.101.0`, `windows-result@0.4.1`, `windows-strings@0.101.0`, `windows-strings@0.5.1`, `windows-sys@0.45.0`, `windows-sys@0.52.0`, `windows-sys@0.61.2`, `windows-threading@0.2.1`, `windows_aarch64_gnullvm@0.42.2`, `windows_aarch64_gnullvm@0.52.6`, `windows_aarch64_msvc@0.42.2`, `windows_aarch64_msvc@0.52.6`, `windows_i686_gnu@0.42.2`, `windows_i686_gnu@0.52.6`, `windows_i686_gnullvm@0.52.6`, `windows_i686_msvc@0.42.2`, `windows_i686_msvc@0.52.6`, `windows_x86_64_gnu@0.42.2`, `windows_x86_64_gnu@0.52.6`, `windows_x86_64_gnullvm@0.42.2`, `windows_x86_64_gnullvm@0.52.6`, `windows_x86_64_msvc@0.42.2`, `windows_x86_64_msvc@0.52.6` |
| `robertbastian` | ICU4X Unicode libraries | `icu_collections@2.4.0`, `icu_locale_core@2.4.0`, `icu_normalizer@2.4.0`, `icu_normalizer_data@2.4.0`, `icu_properties@2.4.0`, `icu_properties_data@2.4.0`, `icu_provider@2.4.0`, `tinystr@0.8.5`, `yoke@0.8.4`, `zerovec@0.11.9`, `zerovec-derive@0.11.7` |
| `BurntSushi` | regex and file utilities | `aho-corasick@1.1.5`, `regex-automata@0.4.19`, `regex-syntax@0.8.12`, `walkdir@2.5.1`, `winapi-util@0.1.11` |
| `Darksonn` | Tokio runtime | `bytes@1.12.2`, `loom@0.7.3`, `tokio@1.54.2`, `tokio-stream@0.1.19`, `tokio-util@0.7.20` |
| `dtolnay` | thiserror and ryu | `ryu@1.0.23`, `thiserror@1.0.69`, `thiserror@2.0.21`, `thiserror-impl@1.0.69`, `thiserror-impl@2.0.21` |
| `wasm-bindgen/wasm-bindgen` | browser bindings | `js-sys@0.3.107`, `wasm-bindgen@0.2.130`, `wasm-bindgen-macro-support@0.2.130`, `wasm-bindgen-shared@0.2.130`, `web-sys@0.3.107` |
| `hds` | Tokio tracing | `tracing@0.1.45`, `tracing-attributes@0.1.32`, `tracing-core@0.1.37`, `tracing-subscriber@0.3.24` |
| `epage` | TOML parsing | `toml_edit@0.25.22+spec-1.1.0`, `toml_parser@1.1.7+spec-1.1.0`, `winnow@1.0.5` |
| `sffc` | ICU4X Unicode libraries | `litemap@0.8.3`, `writeable@0.6.4`, `zerotrie@0.2.5` |
| `google/zerocopy` | byte conversion | `zerocopy@0.8.66`, `zerocopy-derive@0.8.66` |
| `madsmtm` | Apple bindings (objc2) | `dispatch2@0.3.1`, `objc2-system-configuration@0.3.2` |
| `taiki-e` | futures-util and valuable | `futures-util@0.3.34`, `valuable@0.1.1` |
| `taiki-e/pin-project` | pin projection macros | `pin-project@1.2.0`, `pin-project-internal@1.2.0` |
| `time-rs/time` | time library | `time@0.3.55`, `time-macros@0.2.32` |
| `Amanieu` | thread_local | `thread_local@1.1.10` |
| `cuviper` | indexmap | `indexmap@2.15.0` |
| `jdm` | Apple bindings, Servo project | `core-foundation@0.10.1` |
| `jhpratt/deranged` | bounded integers for time | `deranged@0.5.9` |
| `KodrAus` | bitflags | `bitflags@2.13.2` |
| `Manishearth` | URL parsing, Servo project | `url@2.5.9` |
| `matklad` | once_cell | `once_cell@1.21.4` |
| `rust-lang-owner` | Rust project | `cmake@0.1.58` |
| `rust-lang/hashbrown` | Rust project | `hashbrown@0.17.2` |
| `rust-lang/jobserver-rs` | Rust project | `jobserver@0.1.36` |
| `rust-lang/log` | Rust project | `log@0.4.35` |
| `rust-lang/socket2` | Rust project | `socket2@0.6.7` |
| `seanmonstar` | tower | `tower@0.5.3` |
| `smallvec/smallvec` | Servo project | `smallvec@1.16.6` |
| `taiki-e/pin-project-lite` | pin projection macros | `pin-project-lite@0.2.19` |
| `taiki-e/portable-atomic` | atomics | `portable-atomic@1.15.0` |
| `Thomasdezeeuw` | Mio, used by Tokio | `mio@1.2.6` |
| `valenting` | IDNA, Servo project | `idna@1.1.0` |

## Held back

- **Prebuilt Windows libraries (15).** The `windows_*` packages contain
  binary import libraries that source review cannot cover. Decide before
  Windows ships: reproduce them, or accept the publisher's build.
- **Recent releases (10).** These were published within the two weeks before
  this draft, so others have had little time to spot a bad release.
  Look at them again in January 2027:
  `mio@1.2.6` (2026-12-11), `socket2@0.6.7` (2026-12-11), `tokio@1.54.2` (2026-12-11), `tracing-attributes@0.1.32` (2026-12-11), `tracing-core@0.1.37` (2026-12-11), `indexmap@2.15.0` (2026-12-12), `tracing@0.1.45` (2026-12-14), `tracing-subscriber@0.3.24` (2026-12-14), `jobserver@0.1.36` (2026-12-16), `toml_edit@0.25.22+spec-1.1.0` (2026-12-17).
- **Tokio runs the network I/O.** Decide whether it needs a source review
  before trusting its publisher.

## Left out on purpose

**Security-critical (0 of 45 left).** TLS, QUIC, cryptography, trust stores,
HTTP parsing and peer networking need their own review. Twenty-four have
[audits](transport-review.md#security-critical-source-review).

Held with a [conditional exemption](held-crate-exemptions.md#active-security-critical-21) (21):
`h2@0.4.21`, `hyper@1.13.1`, `hyper-util@0.1.22`, `reqwest@0.13.5`,
`http@1.6.0`, `httparse@1.10.1`, `noq@1.7.0`, `noq-udp@1.7.0`,
`schannel@0.1.31`, `security-framework@3.7.0`, `tokio-websockets@0.13.4`,
`tower-http@0.6.11`, `netwatch@0.20.3`, `noq-proto@1.7.0`, `ring@0.17.14`,
`rustls@0.23.49`, `iroh@1.7.0`, `iroh-relay@1.7.0`, `aws-lc-rs@1.20.0`, `aws-lc-sys@0.48.0`,
`objc2-security@0.3.2`.

**On hold (9).** Open findings in the transport review:
`backon@1.6.0`, `diatomic-waker@0.2.3`, `n0-future@0.3.2`, `n0-watcher@1.0.1`, `same-file@1.0.6`, `scoped-tls@1.0.1`, `slab@0.4.12`, `windows-numerics@0.3.1`, `yoke-derive@0.8.4`.

**Other publishers (5 of 46 left).** Twenty have audits and 21 have
[conditional exemptions](held-crate-exemptions.md). The two jni versions wait
for a logging change. The three winapi packages were not read, and two of
them have no recorded publisher, so publisher trust cannot cover them:
`jni@0.21.1`, `jni@0.22.5`, `winapi@0.3.9`, `winapi-i686-pc-windows-gnu@0.4.0`, `winapi-x86_64-pc-windows-gnu@0.4.0`.

## Entries held back (not active)

```toml
[[trusted.indexmap]]
criteria = "safe-to-deploy"
user-id = 539 # cuviper
start = "2026-12-12"
end = "2026-12-13"
notes = "Locked version 2.15.0 only: indexmap. Publisher trust, source not reviewed."

[[trusted.jobserver]]
criteria = "safe-to-deploy"
trusted-publisher = "github:rust-lang/jobserver-rs"
start = "2026-12-16"
end = "2026-12-17"
notes = "Locked version 0.1.36 only: Rust project. Publisher trust, source not reviewed."

[[trusted.mio]]
criteria = "safe-to-deploy"
user-id = 6025 # Thomasdezeeuw
start = "2026-12-11"
end = "2026-12-12"
notes = "Locked version 1.2.6 only: Mio, used by Tokio. Publisher trust, source not reviewed."

[[trusted.socket2]]
criteria = "safe-to-deploy"
trusted-publisher = "github:rust-lang/socket2"
start = "2026-12-11"
end = "2026-12-12"
notes = "Locked version 0.6.7 only: Rust project. Publisher trust, source not reviewed."

[[trusted.tokio]]
criteria = "safe-to-deploy"
user-id = 6741 # Darksonn
start = "2026-12-11"
end = "2026-12-12"
notes = "Locked version 1.54.2 only: Tokio runtime. Publisher trust, source not reviewed."

[[trusted.toml_edit]]
criteria = "safe-to-deploy"
user-id = 6743 # epage
start = "2026-12-17"
end = "2026-12-18"
notes = "Locked version 0.25.22+spec-1.1.0 only: TOML parsing. Publisher trust, source not reviewed."

[[trusted.tracing]]
criteria = "safe-to-deploy"
user-id = 172786 # hds
start = "2026-12-14"
end = "2026-12-15"
notes = "Locked version 0.1.45 only: Tokio tracing. Publisher trust, source not reviewed."

[[trusted.tracing-attributes]]
criteria = "safe-to-deploy"
user-id = 172786 # hds
start = "2026-12-11"
end = "2026-12-12"
notes = "Locked version 0.1.32 only: Tokio tracing. Publisher trust, source not reviewed."

[[trusted.tracing-core]]
criteria = "safe-to-deploy"
user-id = 172786 # hds
start = "2026-12-11"
end = "2026-12-12"
notes = "Locked version 0.1.37 only: Tokio tracing. Publisher trust, source not reviewed."

[[trusted.tracing-subscriber]]
criteria = "safe-to-deploy"
user-id = 172786 # hds
start = "2026-12-14"
end = "2026-12-15"
notes = "Locked version 0.3.24 only: Tokio tracing. Publisher trust, source not reviewed."

[[trusted.windows_aarch64_gnullvm]]
criteria = "safe-to-deploy"
user-id = 64539 # kennykerr
start = "2023-03-13"
end = "2023-03-14"
notes = "Locked version 0.42.2 only: Windows API bindings (windows-rs). Publisher trust, source not reviewed."

[[trusted.windows_aarch64_gnullvm]]
criteria = "safe-to-deploy"
user-id = 64539 # kennykerr
start = "2024-07-03"
end = "2024-07-04"
notes = "Locked version 0.52.6 only: Windows API bindings (windows-rs). Publisher trust, source not reviewed."

[[trusted.windows_aarch64_msvc]]
criteria = "safe-to-deploy"
user-id = 64539 # kennykerr
start = "2023-03-13"
end = "2023-03-14"
notes = "Locked version 0.42.2 only: Windows API bindings (windows-rs). Publisher trust, source not reviewed."

[[trusted.windows_aarch64_msvc]]
criteria = "safe-to-deploy"
user-id = 64539 # kennykerr
start = "2024-07-03"
end = "2024-07-04"
notes = "Locked version 0.52.6 only: Windows API bindings (windows-rs). Publisher trust, source not reviewed."

[[trusted.windows_i686_gnu]]
criteria = "safe-to-deploy"
user-id = 64539 # kennykerr
start = "2023-03-13"
end = "2023-03-14"
notes = "Locked version 0.42.2 only: Windows API bindings (windows-rs). Publisher trust, source not reviewed."

[[trusted.windows_i686_gnu]]
criteria = "safe-to-deploy"
user-id = 64539 # kennykerr
start = "2024-07-03"
end = "2024-07-04"
notes = "Locked version 0.52.6 only: Windows API bindings (windows-rs). Publisher trust, source not reviewed."

[[trusted.windows_i686_gnullvm]]
criteria = "safe-to-deploy"
user-id = 64539 # kennykerr
start = "2024-07-03"
end = "2024-07-04"
notes = "Locked version 0.52.6 only: Windows API bindings (windows-rs). Publisher trust, source not reviewed."

[[trusted.windows_i686_msvc]]
criteria = "safe-to-deploy"
user-id = 64539 # kennykerr
start = "2023-03-13"
end = "2023-03-14"
notes = "Locked version 0.42.2 only: Windows API bindings (windows-rs). Publisher trust, source not reviewed."

[[trusted.windows_i686_msvc]]
criteria = "safe-to-deploy"
user-id = 64539 # kennykerr
start = "2024-07-03"
end = "2024-07-04"
notes = "Locked version 0.52.6 only: Windows API bindings (windows-rs). Publisher trust, source not reviewed."

[[trusted.windows_x86_64_gnu]]
criteria = "safe-to-deploy"
user-id = 64539 # kennykerr
start = "2023-03-13"
end = "2023-03-14"
notes = "Locked version 0.42.2 only: Windows API bindings (windows-rs). Publisher trust, source not reviewed."

[[trusted.windows_x86_64_gnu]]
criteria = "safe-to-deploy"
user-id = 64539 # kennykerr
start = "2024-07-03"
end = "2024-07-04"
notes = "Locked version 0.52.6 only: Windows API bindings (windows-rs). Publisher trust, source not reviewed."

[[trusted.windows_x86_64_gnullvm]]
criteria = "safe-to-deploy"
user-id = 64539 # kennykerr
start = "2023-03-13"
end = "2023-03-14"
notes = "Locked version 0.42.2 only: Windows API bindings (windows-rs). Publisher trust, source not reviewed."

[[trusted.windows_x86_64_gnullvm]]
criteria = "safe-to-deploy"
user-id = 64539 # kennykerr
start = "2024-07-03"
end = "2024-07-04"
notes = "Locked version 0.52.6 only: Windows API bindings (windows-rs). Publisher trust, source not reviewed."

[[trusted.windows_x86_64_msvc]]
criteria = "safe-to-deploy"
user-id = 64539 # kennykerr
start = "2023-03-13"
end = "2023-03-14"
notes = "Locked version 0.42.2 only: Windows API bindings (windows-rs). Publisher trust, source not reviewed."

[[trusted.windows_x86_64_msvc]]
criteria = "safe-to-deploy"
user-id = 64539 # kennykerr
start = "2024-07-03"
end = "2024-07-04"
notes = "Locked version 0.52.6 only: Windows API bindings (windows-rs). Publisher trust, source not reviewed."
```
