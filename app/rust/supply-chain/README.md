# cargo-vet store for app/rust

The exemptions in `config.toml` without notes are this workspace's initial
baseline: the dependencies in `Cargo.lock` as it stood on main when vetting
began (docs/quality.md §1.1). The same change made only the updates needed to
pass cargo-deny: the futures crates to 0.3.34 and pin-project-lite to 0.2.19
(0.3.29 and 0.2.13 were yanked; this also drops the unmaintained pin-utils),
and unicode-ident to 1.0.27 (1.0.12 is Unicode-DFS-2016, which deny.toml
rejects). Each exemption those updates added carries a note with its reason. The
futures-task and futures-util exemptions sit at 0.3.21 because cargo-vet
exempts the base of an imported delta-audit chain (0.3.21 → 0.3.34), not the
version in the lockfile.

Known and left in place: adler 1.0.2 (unmaintained, RUSTSEC-2025-0056), via
backtrace 0.3.69 and miniz_oxide 0.7. app/rust/deny.toml ignores the advisory
explicitly, with this reason. Removing it needs
backtrace 0.3.77, which also moves libc, object and gimli across many
releases, so it waits for its own reviewed change (#247).

From here on, each new dependency needs an audit or an exemption with its
reason.
