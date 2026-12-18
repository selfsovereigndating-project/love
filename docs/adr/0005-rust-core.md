# ADR-0005: A Rust core, reached from every language through bindings

- **Status:** accepted
- **Date:** 2026-12-18
- **Plan sections it backs:** PLAN D2, §10.1, §10.2, §11.4

## Context

Love has to run on phones, desktops, browsers, home servers and BSD daemons, and to be embeddable by other clients. Its logic handles identity documents, zero-knowledge proofs, end-to-end encryption and untrusted network input, where memory-safety bugs are security bugs. Writing the protocol once per platform would multiply both the work and the attack surface.

## Decision

All protocol logic lives in one Rust workspace under `core/` (love-proto, love-crypto, love-identity, love-zk, love-net, love-store, love-discovery, love-media, love-mailbox, love-chat, love-call, love-node). Apps and SDKs reach it only through `love-ffi`: UniFFI for Swift, Kotlin and Python, a C ABI through cbindgen, wasm-bindgen for the web and napi-rs for Node, with flutter_rust_bridge for the reference app.

- `unsafe` is allowed only in `love-ffi` and listed exceptions, each reviewed (docs/quality.md).
- The core uses existing, audited crates for cryptography, MLS and networking (OpenMLS, rust-libp2p or iroh after spike P0.SPK.1) and adds no new primitives.
- The toolchain is pinned in `rust-toolchain.toml`, and the minimum supported Rust version is declared in `Cargo.toml`.

## Alternatives considered

- **Go core with gomobile.** Simpler concurrency and fast builds, but a garbage-collected runtime inside mobile apps and the browser, a weaker FFI story to Swift and Kotlin, and a smaller ecosystem for MLS and ZK provers.
- **C or C++ core.** Universal ABI, but memory-unsafe exactly where Love parses untrusted input.
- **Kotlin Multiplatform.** Good on Android and iOS, weak on the web, on daemons and for third-party SDKs in other languages.
- **Native code per platform.** The best fit for each platform, at several times the cost, with several protocol implementations that would drift apart.

## Consequences

- One implementation to test, fuzz, mutation-test and audit; conformance across platforms comes from sharing it.
- Contributors need Rust to work on the protocol, which narrows the pool; app and SDK work does not need it.
- Binding generators become critical dependencies, and every FFI surface needs Miri runs (already a required check for love-ffi).
- Rust's build times and cross-compilation add CI cost, paid by caching and the pinned environment.

## Revisit when

A binding generator becomes unmaintained, or a target platform cannot run Rust code acceptably (for example, a measured wasm size or memory limit on low-end phones).
