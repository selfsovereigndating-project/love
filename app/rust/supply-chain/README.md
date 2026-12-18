# cargo-vet store for app/rust

The exemptions in `config.toml` are this workspace's initial baseline,
recorded when vetting began for it (docs/quality.md §1.1). The lockfile was
refreshed in the same change to drop yanked and unmaintained crates, so the
exemptions cover those refreshed versions. From here on, each new dependency
needs an audit or an exemption with its reason. (cargo-vet rewrites
`config.toml` and drops comments, so this note lives here.)
