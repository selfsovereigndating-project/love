# cargo-vet store for app/rust

The exemptions in `config.toml` without notes are this workspace's initial
baseline: the dependencies in `Cargo.lock` as it stood on main when vetting
began (docs/quality.md §1.1). The same change made only the updates needed to
pass cargo-deny, and each exemption they added carries a note with its reason:

- futures crates 0.3.29 -> 0.3.34 and pin-project-lite 0.2.13 -> 0.2.19
  (yanked versions; this also drops the unmaintained pin-utils). futures-macro
  0.3.34 brings proc-macro2 1.0.107, quote 1.0.47 and syn 3.
- unicode-ident 1.0.12 -> 1.0.27 (1.0.12 is Unicode-DFS-2016, which deny.toml
  rejects).
- backtrace 0.3.69 -> 0.3.77, replacing the unmaintained adler
  (RUSTSEC-2025-0056) with adler2. It moves addr2line, gimli, libc,
  miniz_oxide, object and rustc-demangle with it.

Some exemptions sit at a version not in the lockfile (futures-task and
futures-util at 0.3.21, object at 0.28.4): cargo-vet exempts the base of an
imported delta-audit chain, not the version in use.

From here on, each new dependency needs an audit or an exemption with its
reason.
