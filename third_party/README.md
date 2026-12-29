# Vendored crates

Third-party code that Love has to change, kept here until upstream has the
change. The workspace `Cargo.toml` puts it in place with `[patch.crates-io]`.
It is outside the workspace, so Love's lints and coverage do not apply to it.

## openmls_traits

`openmls_traits` 0.7.0 from crates.io (MIT), plus
[openmls_traits.patch](openmls_traits.patch).

OpenMLS keeps its cipher suites in a closed enum, so a private-use suite cannot
be added from outside. The patch adds the suite
`MLS_192_MLKEM1024P384_AES256GCM_SHA384_MLDSA65` at `0xF014`
([LP-52](../spec/LP-52.md) §1): the enum variant, its row in the algorithm
table, its decode arm and the matching ciphersuite count in the upstream test.
The KEM `MlKem1024P384` it uses is upstream since 0.7.0. The patch also drops
the manifest's `readme` line. It changes nothing else.
The upstream README and changelog are left out.

`openmls_traits.sha256` lists the hashes of the published files and of the
crate file itself, as on crates.io. `just tools-test` undoes the patch on a copy
and compares every file with that list, so CI fails if the copy drifts.

cargo-deny and cargo-vet look at registry crates only. Check RustSec for
`openmls_traits` by hand when upgrading OpenMLS.

To upgrade, replace the copy with the new release, apply the patch again,
rebuild the hash list and raise the versions pinned in `core/love-chat/Cargo.toml`. Drop the copy once
OpenMLS accepts private-use suites.

## netwatch

`netwatch` 0.20.3 from crates.io (MIT or Apache 2.0), plus
[netwatch-0.20.3.patch](netwatch-0.20.3.patch). `netwatch-0.20.3.sha256` lists
the published files it keeps, and the same test checks the copy.

The source is the [crates.io release](https://crates.io/crates/netwatch/0.20.3)
from n0 team, repository revision `900a2e64d244f21bbf0dfd610506d511fae5a45a`.
The original archive has SHA-256
`e3e277344dc7e07c1e91ed254bf5cbc944feb2ab523caa9a7067de21ac6a0c18`.
This copy uses the [Apache 2.0 option](netwatch-0.20.3/LICENSE-APACHE). The upstream README's
MIT link points to the online text because the archive omitted the licence files.

The Rust source, tests and build script match the archive byte for byte.
The normalized Cargo manifest drops the Windows chrono version floor and
disables WMI default features to remove both paths to the unmaintained crate
([RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543.html)).
The route query in `src/interfaces/windows.rs` reads only a string called
`Name`. It needs no datetime conversion. Two unused direct dependencies,
`bytes` and `tokio-util`, are omitted. The upstream lockfile, original manifest
and VCS metadata are unnecessary for this path dependency.

cargo-vet vets the copy as the crates.io release (`audit-as-crates-io = true`),
so the upstream code stays under its held exemption, recorded in
supply-chain/transport-review.md; the patch changes only the manifest and the
README and is reviewed here. Remove the path patch and its cargo-vet
policy together once a compatible registry version drops chrono. Verify with `cargo tree -p love-net --target all -i chrono`,
the Windows test job and the root dependency checks.

## noq-udp (simulator only)

`noq-udp` 1.7.0 from crates.io (MIT or Apache 2.0), plus
[noq-udp-1.7.0.patch](noq-udp-1.7.0.patch). The source is the
[crates.io release](https://crates.io/crates/noq-udp/1.7.0) from n0 team,
repository revision `192aa482b8f4cdbf39f97b757cebb6b4a787f023`; the crate file
has SHA-256
`644078bb3d5ba45fcc5319a86bef2edcfbfd513affa0ac0a4d81a0d7a9079684`.
`noq-udp-1.7.0.sha256` lists the published files, and the same test checks the
copy.

Only the Shadow DHT node (`sim/dht`, P1.NET.2) uses this copy; the root
workspace and the app use the registry crate. Shadow 3.3 has neither the
`IP_PKTINFO` socket option nor `recvmmsg`, so iroh cannot bind a socket or
receive under it. The patch treats `IP_PKTINFO` as optional, as the crate
already does on platforms that lack it, and receives one datagram per call
on Linux, as the BSDs do. The simulated nodes then get no destination
address on received packets and no batched receive, which changes nothing
the eclipse scenario measures.

`sim/dht/supply-chain` vets the copy as the crates.io release
(`audit-as-crates-io = true`). Upgrade it together with iroh, or drop it once
Shadow supports both calls.
