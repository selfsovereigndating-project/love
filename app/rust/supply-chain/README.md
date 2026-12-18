# cargo-vet store for app/rust

The exemptions in `config.toml` without notes are this workspace's initial
baseline: the dependencies in `Cargo.lock` as it stood on main when vetting
began (docs/quality.md §1.1). The same change made only the updates needed to
pass cargo-deny: the futures crates to 0.3.34 and pin-project-lite to 0.2.19
(0.3.29 and 0.2.13 were yanked; this also drops the unmaintained pin-utils),
and unicode-ident to 1.0.27 (1.0.12 is Unicode-DFS-2016, which deny.toml
rejects). Each exemption those updates added carries a note with its reason.

Known and left in place: adler 1.0.2 (unmaintained, RUSTSEC-2025-0056), via
backtrace 0.3.69 and miniz_oxide 0.7. cargo-deny 0.22.3, the version the flake
and CI pin, does not report it; newer cargo-deny does. Removing it needs
backtrace 0.3.77, which also moves libc, object and gimli across many
releases, so it waits for its own reviewed change.

From here on, each new dependency needs an audit or an exemption with its
reason.
