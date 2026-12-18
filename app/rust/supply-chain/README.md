# cargo-vet store for app/rust

The exemptions in `config.toml` without notes are this workspace's initial
baseline: the dependencies in `Cargo.lock` as it stood on main when vetting
began (docs/quality.md §1.1). The same change made only the updates needed to
pass cargo-deny (yanked futures and pin-project-lite, unmaintained pin-utils
and adler, the Unicode-DFS-2016 licence of unicode-ident); each exemption
those updates added carries a note with its reason. From here on, each new
dependency needs an audit or an exemption with its reason.
