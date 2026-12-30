# Transport dependency review for #117

**Deployment remains blocked.** The root workspace's locked cargo-vet
review lacks `safe-to-deploy` evidence for 48 crate versions in the
cargo-vet graph reachable from love-net. The tables give one immediate
parent on a shortest path from love-net. A crate may also serve other
workspace members. “Run only” marks an existing `safe-to-run` exemption
that does not cover deployment. Build flags describe the published targets.

## Review results

- The baseline had 300 gaps. The [netwatch patch](../third_party/README.md#netwatch)
  removed chrono, iana-time-zone and iana-time-zone-haiku. The patched crate
  itself remains in the queue.
- The [bridge audit lock](../app/rust/supply-chain/imports.lock) supplied
  unchanged Bytecode Alliance and Mozilla audit records from the same
  configured sources. Cargo-vet accepted the chains for futures,
  futures-channel, futures-core, futures-executor, futures-io, futures-macro
  and futures-sink at 0.3.34 and hex at 0.4.3. The online refresh of the
  configured Bytecode Alliance, Google and Mozilla imports covered another
  30 versions.
- A maintainer approved publisher trust for 74 locked versions on
  22 December 2026. Their source was not reviewed. The
  [trust list](trusted-publishers.md) names them and those held back.
- A maintainer approved 42 [exemptions](held-crate-exemptions.md) for held
  crates on 22 December 2026. Each accepts a known upstream problem under a
  stated condition. They are not audits.
- Cargo-deny passed with the refreshed RustSec database at
  `6fe4086e32f60eab01f048dee05c271c9b681994` dated 20 December 2026.
  [Version-specific exceptions](../deny.toml) cover ten groups with
  incompatible requirements and the two Mozilla trust data packages.
  Include [the CDLA text](../core/love-net/CDLA-Permissive-2.0.txt) when
  distributing those data. Recheck advisories and yanks online before release.
- The [isolated browser TLS experiment](../spikes/browser-tls/README.md)
  verifies a pinned provider archive and narrows its profile to remove
  RSA and advertised TLS 1.2 cipher suites. Its separate lockfile adds no
  registry crate versions relative to this workspace. The patched provider
  itself is new, unreviewed code, outside the root lockfile. Successful
  interoperability probes do not establish security audit evidence. The
  locked review of the root workspace also remains blocking.

- The locked check accepts 105 version-specific AI source audits. Each
  [audit entry](audits.toml) identifies its AI reviewer. Audits replaced
  the exemptions for either 1.19.0 and windows-link 0.2.1. The
  windows-targets delta covers the Rust wrapper. Its binary dependencies
  remain in the queue.

## Security-critical dependency review

GPT-6.3 Astra reviewed TLS and the native providers. GPT-6.2 Astra reviewed
QUIC, Tokio and the vendored netwatch source. The agents inspected cached
registry archives, manifests, selected source paths and project call sites.
Each reviewed registry archive checksum matches Cargo.lock. These were
scoped integration and provenance reviews. Deployment evidence is still
outstanding for each of these versions.

| Scope | Findings |
|---|---|
| rustls 0.23.49, tokio-rustls 0.26.6, rustls-pki-types 1.16.0 | The browser experiment locks the same three crate archives as the root workspace. Love's [TLS adapter](../core/love-net/src/tls.rs) pins raw peer keys, verifies handshake signatures, forces TLS 1.3, disables server tickets and checks the negotiated ALPN and key exchange group before channel binding. |
| rustls-webpki 0.103.17 and iroh-relay 1.7.0 | The [WebSocket client](../core/love-net/src/websocket.rs) validates the server name and chain against bundled roots before the upgrade and the inner peer handshake. The server adapter expects its caller to establish HTTPS. The iroh relay client uses embedded roots for TLS, but configured `http` and `ws` relay URLs use raw TCP. Confirm production relay configuration requires HTTPS if the outer relay connection must be encrypted. The review did not identify a production cleartext relay. |
| Browser provider experiment | The [preparation script](../spikes/browser-tls/prepare-provider.sh) verifies the upstream archive before applying the patch. Love checks the supplied provider's advertised group and set size. Those checks cannot establish the provenance or correctness of the provider implementation. The patched provider remains outside the root audit lock and needs an independent review. |
| iroh 1.7.0, noq, noq-proto and noq-udp 1.7.0, Tokio 1.54.2 | The [QUIC adapter](../core/love-net/src/quic.rs) starts with iroh's empty preset, explicitly sets the ALPN and ticket policy, uses only the supplied relay map and checks the destination against the pinned endpoint ID before dialing. The three noq archives declare the same Git revision. The source wires noq to noq-proto and noq-udp. The vendored netwatch Rust source, tests and build script match the cached registry version byte for byte. The netwatch dependency patch remains in the queue. |
| aws-lc-rs 1.20.0, aws-lc-sys 0.48.0 | The dependency graph enables prebuilt NASM objects. On non-FIPS Windows x86-64, a build may use the bundled objects if NASM is absent. [AWS documents the fallback](https://aws.github.io/aws-lc-rs/requirements/windows.html). The locked build script also probes for a system AWS-LC by default. To require the locked native source in release builds, set `AWS_LC_SYS_USE_SYSTEM=0`. Set `AWS_LC_SYS_PREBUILT_NASM=0` and provide NASM for Windows x86-64 release builds. The review did not reproduce the bundled objects or exercise these settings on Windows. |
| ring 0.17.14 | The offline workspace graph with all features and targets showed no active inverse path, while the locked cargo-vet report still lists ring. Its cached archive matches Cargo.lock. The archive's VCS metadata marks the source tree dirty, so the recorded revision alone cannot establish equivalence to the archive. |

### Additional frontier reviews

GPT-6.2 Astra reviewed discovery and DNS. GPT-6.3 Astra reviewed trust
stores, HTTP and WebSocket integration, and platform entropy configuration.
These reviews used the exact locked archives and selected integration
paths. They did not exercise network or platform behavior.

| Scope | Findings |
|---|---|
| iroh-base and iroh-dns 1.7.0, n0-dns-resolver 0.1.2, simple-dns 0.13.1, reqwest 0.13.5 | Native Love endpoints inherit iroh's default DNS configuration. A system DNS failure can send the queried hostname to a public fallback resolver, even when Love supplies a custom relay map. Review that behavior against the privacy policy. The DNS-over-HTTPS client disables HTTP redirects. No live disclosure was observed. |
| rustls-native-certs 0.8.5, rustls-platform-verifier 0.7.1, rustls-platform-verifier-android 0.2.0, webpki-root-certs and webpki-roots 1.0.12 | Both WebPKI datasets identify the Mozilla CCADB report as their source. The review did not regenerate them. Love's outer WebSocket and default iroh relay TLS use bundled roots. Platform verification can use environment-selected roots on Linux. If the Android platform verifier is used, verify the separately distributed Maven artifact and JNI initialization. [Upstream Android integration guide](https://github.com/rustls/rustls-platform-verifier#android). |
| h2 0.4.21, hyper 1.13.1, hyper-util 0.1.22, hyper-rustls 0.27.11, tokio-websockets 0.13.4 | The Hyper crates are transitive. Love uses tokio-websockets directly with a 32 KiB message limit, a 15-second establishment deadline and inner peer authentication. The server verifies the path after sending the upgrade response. Route before upgrading if callers require an HTTP rejection for other paths. A path mismatch returns no authenticated stream. |
| getrandom 0.2.17 and 0.4.4, rand 0.10.5, der 0.8.3, spki 0.8.1, pem-rfc7468 1.0.0, x509-cert 0.3.2 | The native graph selects platform entropy through getrandom 0.4.4 and the browser graph enables Web Crypto. The offline graph showed no active path to getrandom 0.2.17. Some rand and tokio-websockets paths panic on entropy failures. Certificate parsing in love-zk is separate from WebSocket server certificate verification. |

### Platform, browser and relay review

GPT-6.2 Astra reviewed network configuration packages. GPT-6.3 Astra
reviewed platform trust, HTTP, browser bindings, relay serialization and
Windows import libraries. The cached crates in these reviews matched their
locked checksums. These findings do not establish whole-crate deployment safety.

| Scope | Findings |
|---|---|
| netdev 0.48.1, netlink-sys and netlink-packet-core 0.9.0, netlink-proto 0.13.0, netlink-packet-route 0.33.0, system-configuration 0.8.0, ipconfig 0.3.5 | Netwatch uses the Linux and Android netlink crates for kernel routing queries and notifications. The netdev build script selects the SystemConfiguration framework on Apple builds without fetching code. Apple and Windows DNS settings enter via n0-dns-resolver. Packet parsers and platform FFI need fuller review. |
| schannel 0.1.31, security-framework 3.7.0, security-framework-sys 2.17.0, openssl-probe 0.2.2, JNI packages | The Apple verifier applies server-name SSL policy with system anchors. The Windows platform verifier uses native chain and policy calls. The Android verifier calls Java and can panic if initialization was skipped. No initialization call was found in Love. Establish whether the Android runtime path uses this verifier before shipping it. |
| bytes 1.12.2, http 1.6.0, http-body-util 0.1.5, httparse 1.10.1 | Love's WebSocket request and response parsers cap header counts at 64 and 25. The reviewed upgrade codecs show no cumulative handshake byte cap. The 15-second deadline covers the upgrade, and the 32 KiB message limit applies after it. Review a separate byte budget for establishment. No runtime tests ran. |
| wasm-bindgen 0.2.130 package family, js-sys 0.3.107, wasm-streams 0.5.0 | The browser experiment's generated files matched each other where expected, including the bridge snippet. The documentation specifies wasm-bindgen CLI 0.2.130. The reviewed lockfiles do not pin the executable, and the available local wasm-pack cache binary reports 0.2.92 from the separate app path. The review could not identify which CLI produced the spike outputs. Record the CLI digest and rebuild before relying on those outputs. [Upstream CLI guide](https://wasm-bindgen.github.io/wasm-bindgen/reference/cli.html). |
| postcard 1.2.0, postcard-derive 0.2.3, serde, serde_core and serde_derive 1.0.230, cobs 0.3.0 | The relay handshake uses a 1 MiB WebSocket limit. Relay data messages have a separate 64 KiB limit. Postcard checks available bytes and UTF-8 before decoding the denial string. The plain Postcard API permits trailing bytes, and the reviewed relay path does not require full payload consumption. No runtime tests ran. |
| Windows import library packages 0.42.2 and 0.52.6, winapi GNU target packages 0.4.0 | Seventeen locked archives and their extracted files matched. Member headers matched the declared architectures. Build scripts select directories of bundled import libraries. The winapi packages lack embedded Git provenance. Independent verification still needs pinned source, SDK definitions, generators and toolchains to reproduce and compare the libraries. |

### QUIC admission and browser stream review

GPT-6.3 Astra inspected the locked transport defaults and active browser
adapter. The four newly inspected stream archives matched Cargo.lock.
The review resolved dependencies offline and inspected source. It did
not measure resource use or exercise runtime cancellation.

- Love's QUIC listener inherits iroh/noq admission and flow-control
  defaults. The 15-second authentication deadline starts after dequeue.
  Before dequeue, noq-proto 1.7.0 applies its own pending-attempt and
  buffer limits. The default pool permits 65,536 pending attempts and
  100 MiB of buffered data across them, excluding initial packets. No
  Love-level limit on concurrent accepted handshakes or established
  connections surfaced in the reviewed listener. Set explicit budgets
  before relying on the listener on resource-constrained devices.
  Tokio's timeout is cooperative. [Tokio timeout documentation](https://docs.rs/tokio/latest/tokio/time/fn.timeout.html).
- Love's browser path uses tokio-util 0.7.20 with wasm-streams. It bounds
  RTC incoming queues and write sizes. Dropping the read adapter
  requests cancellation without awaiting completion. The abort path
  releases the writer before requesting abort and discards asynchronous
  abort errors. Runtime cancellation still needs testing.
- ws_stream_wasm 0.7.5, async_io_stream 0.3.3 and pharos 0.5.3 occur in
  the combined dependency graph. Neither the reviewed native macOS nor
  Love browser build graph includes them. If browser iroh is enabled
  later, review queue limits and flush semantics. Its default observer
  channels are unbounded, and the WebSocket wrapper's flush does not
  establish that the browser's send buffer has drained.

## Security-critical source review

Claude Opus 5.6 read the locked source of all 45 security-critical
crates: 24 now have an audit and 21 are held. There was one reader and no second reviewer. Upstream tests, Miri
and Loom were not run, and platform code was not run on Windows, Android or
iOS.

**Audited (24).** The limits of each review are in its
[audit entry](audits.toml): ed25519, ed25519-dalek, getrandom 0.2.17,
http-body-util, hyper-rustls, iroh-base, iroh-dns, iroh-metrics,
n0-dns-resolver, n0-error, netdev, openssl-probe, pem-rfc7468, postcard, rand,
rustls-native-certs, rustls-pki-types, rustls-platform-verifier,
rustls-webpki, security-framework-sys, simple-dns, tokio-rustls,
webpki-root-certs and webpki-roots.

**Held (21).** Each has an active
[conditional exemption](held-crate-exemptions.md#active-security-critical-21),
which accepts the finding and is not an audit. The noq-proto entry blocks
deployment on its own. love-net avoids the
tokio-websockets problems, but iroh-relay still reaches the client ones. A
maintainer [accepted that risk](held-crate-exemptions.md#accepted-relay-risk-tokio-websockets).

| Crate | Finding | Evidence |
|---|---|---|
| aws-lc-rs 1.20.0 | The AEAD and HKDF paths Love uses check every length before calling into C; most other unsafe code was not read. Enables prebuilt NASM objects by default. | AEAD open and seal and HKDF read |
| aws-lc-sys 0.48.0 | The vendored AWS-LC C and assembly were not read. Ships 26 prebuilt NASM objects, which a Windows x86-64 build without NASM links instead of assembling the source, because the `prebuilt-nasm` feature is on. [.cargo/config.toml](../.cargo/config.toml) turns that off. | Objects and selection logic found; objects not compared with upstream |
| h2 0.4.21 | Streams that wait for connection send capacity are never freed if the peer resets them first, so a peer can grow memory without limit on one connection. Separately, a server that promises a stream and drops it panics once the promise expires unsent, and cleanup aborts the process. | Both reproduced from safe code; 500 of 500 reset streams stayed, as server and as client |
| http 1.6.0 | Printing a partly consumed header map iterator with `Debug` reads values that were already moved out and freed. | Reproduced from safe code, debug and release |
| httparse 1.10.1 | A hidden public module lets safe code build an invalid string. Normal parsing is not affected. | Reproduced from safe code |
| hyper 1.13.1 | The C interface exposes safe functions that read any pointer they are given. It needs a feature and an unstable build flag. No problem was found in the HTTP code. | Crash reproduced from safe code with both enabled |
| hyper-util 0.1.22 | The Tokio read adapters trust a buffer that a reader can replace, which exposes memory that was never filled. | Reproduced from safe code: 4,096 stale bytes became readable |
| iroh 1.7.0 | No unsafe code, so no memory-safety hole of its own. The relay-client frame decoder is bounds-checked and fuzzed, the WebSocket payload is capped at 1 MiB, and NAT traversal rides noq-proto's QUIC frames. The endpoint and socket orchestration were not read line by line. | Decoders and recv paths read; `presets::Empty` leaves the DNS and pkarr parsers unreached in Love |
| iroh-relay 1.7.0 | The server feature is not compiled; only the relay client and frame protos build, and those are bounds-checked with no-panic fuzz tests. The production TLS verifier is caller-supplied; the no-verify config is test-only. Inherits the tokio-websockets client risk. | 1 MiB WebSocket payload cap confirmed |
| netwatch 0.20.3 | Every UDP sender on one socket shares a single waker, so a queued sender can miss its wake-up when another sends on the same socket. A possible self-deadlock in `poll_send` was not reproduced. | Lost wake-up reproduced in isolation; from reading otherwise |
| noq-proto 1.7.0 | An unresolved finding, reported privately upstream. Details stay private until a fix is released. | Held pending the upstream fix |
| noq-udp 1.7.0 | The safe socket wrapper accepts a TCP socket, and then returns an address made from uninitialised memory. | Reproduced from safe code on macOS, debug and release |
| noq 1.7.0 | If the peer closes a new path before the application polls `OpenPath`, the call still returns a path. Asking that path for statistics then panics while a lock is held, and cleanup aborts the process. | Reproduced from safe code |
| objc2-security 0.3.2 | Generated Security framework bindings, not read. Compiled only on macOS for the `AuthorizationRef` type; no Love path calls its functions. | Callers in netdev and objc2-system-configuration checked |
| reqwest 0.13.5 | After a redirect to another host, the next redirect within that host sends the original credentials, as in tower-http. | Reproduced with two local servers |
| ring 0.17.14 | Not compiled into Love; the archive's recorded VCS revision is marked dirty, so it cannot establish equivalence to the archive. The C and assembly were not read. | Dependency graph empty for all features and targets; archive matches Cargo.lock |
| rustls 0.23.49 | Forbids unsafe code, so it has no memory-safety hole of its own; the handshake and certificate-verification logic were not read in full. | `forbid(unsafe_code)` confirmed; protocol logic read only in part |
| schannel 0.1.31 | An empty application protocol list creates a reference two bytes larger than its allocation. | Structure size calculated; not run on Windows |
| security-framework 3.7.0 | Safe functions accept raw system pointers, and `Authorization::set_right` passes strings that were already freed. | Crash reproduced from safe code with an invalid pointer; the freed strings were found by reading only |
| tokio-websockets 0.13.4 | A malformed request panics the server handshake, and an overlong accept value in the reply panics the client handshake. Handshake headers have no size limit. Pong replies queue without limit when the peer does not read. | Panics and memory growth reproduced |
| tower-http 0.6.11 | The default redirect policy removes credentials on the first redirect to another host, then sends them on the next redirect within that host. | Reproduced with a test service |

In tower-http, the redirect, file serving, authorization, CORS, compression
and header code was read. The builder, timeout, path normalization, panic
catching, request validation and part of the tracing code were not all read.

The h2 leak was tested with h2 alone, as server and as client, and not
through hyper. hyper reserves send capacity in the same way when it sends a
body, so HTTP/2 services built on it are probably exposed. Love can reach the
client side: when system DNS fails, iroh by default posts queries over HTTPS
to public DNS resolvers, and a hostile one could slowly grow memory. A maintainer
[accepted that risk](held-crate-exemptions.md#accepted-resolver-risk-h2). Most of
hyper's C interface, the Huffman table in h2 and the test code were not read.
The published archives were not compared with their repositories.

The noq-proto issue is reachable through iroh, which cannot turn it off. Its stream,
crypto and transport-parameter paths, and most of netwatch's platform code,
rustls's handshake and ring's C and assembly, were not read. iroh has no
unsafe code and its relay-client decoder is bounds-checked and fuzzed; its
endpoint and socket orchestration, and parts of the relay client, were not
read line by line, and Love disables iroh's DNS and pkarr discovery, so those
parsers are not reached. In aws-lc-rs only the AEAD and HKDF paths were
read; the AWS-LC C and assembly in aws-lc-sys and the generated objc2-security
bindings were not read. [.cargo/config.toml](../.cargo/config.toml) sets the
aws-lc-sys variables listed below.

What Love has to do, whatever the audit result:

- **Android:** initialise rustls-platform-verifier and ship its Kotlin class.
  Without them verification panics.
- **Windows:** certificates with unknown revocation status are accepted.
- **DNS:** iroh-dns falls back to public DNS servers by default, and TXT
  lookups are not authenticated.
- **Logs:** iroh-base logs the full relay URL when its trailing slash is
  missing, and n0-dns-resolver logs queries at debug level.
- **Timeouts:** tokio-rustls has no handshake timeout, so the caller sets one.
- **Metrics:** the optional iroh-metrics service has no authentication.
- **Builds:** set `AWS_LC_SYS_USE_SYSTEM=0` and `AWS_LC_SYS_PREBUILT_NASM=0`,
  so that aws-lc-sys uses neither a system library nor prebuilt objects.

## How to update this review

Run `cargo vet` with access to the configured peers and review any imported
changes. Reproduce the locked queue with
`cargo vet --locked --frozen --output-format json`. Compare each
`failures` entry by name, version and criterion. Use
`cargo tree --locked --target all -i NAME@VERSION` to see every parent.
Prioritize direct dependencies, the TLS and QUIC path, and code executed
during builds. For unresolved entries, obtain a matching trusted audit,
review the exact source or delta, or remove the dependency.

The 39 entries left unresolved when this review closed are recorded as
`Unaudited` exemptions in supply-chain/config.toml, so the required gate
passes. They are not reviewed: replace each with an audit or a held
exemption, or remove the dependency (#321).

## Direct dependencies (3)

| Unresolved version | One parent | Review notes |
|---|---|---|
| `iroh@1.7.0` | `love-net@0.0.0` | build script |
| `rustls@0.23.49` | `love-net@0.0.0` | build script |
| `tokio@1.54.2` | `love-net@0.0.0` | run only |
| `tokio@1.55.0` | `love-net@0.0.0` | not reviewed: locked since #463 by maintainer decision, review outstanding |

## TLS, identity and transport (8)

| Unresolved version | One parent | Review notes |
|---|---|---|
| `aws-lc-rs@1.20.0` | `rustls@0.23.49` | build script |
| `aws-lc-sys@0.48.0` | `aws-lc-rs@1.20.0` | build script |
| `iroh-relay@1.7.0` | `iroh@1.7.0` | build script |
| `n0-future@0.3.2` | `iroh@1.7.0` | build script |
| `n0-watcher@1.0.1` | `iroh@1.7.0` | — |
| `netwatch@0.20.3` | `iroh@1.7.0` | build script, patched |
| `noq-proto@1.7.0` | `iroh@1.7.0` | — |
| `ring@0.17.14` | `rustls-webpki@0.103.17` | build script |

## Build scripts and procedural macros (21)

| Unresolved version | One parent | Review notes |
|---|---|---|
| `jni@0.22.5` | `n0-dns-resolver@0.1.2` | build script |
| `tracing-attributes@0.1.32` | `tracing@0.1.45` | proc macro |
| `winapi-i686-pc-windows-gnu@0.4.0` | `winapi@0.3.9` | build script |
| `winapi-x86_64-pc-windows-gnu@0.4.0` | `winapi@0.3.9` | build script |
| `winapi@0.3.9` | `dlopen2@0.8.2` | build script |
| `windows_aarch64_gnullvm@0.42.2` | `windows-targets@0.42.2` | build script |
| `windows_aarch64_gnullvm@0.52.6` | `windows-targets@0.52.6` | build script |
| `windows_aarch64_msvc@0.42.2` | `windows-targets@0.42.2` | build script |
| `windows_aarch64_msvc@0.52.6` | `windows-targets@0.52.6` | build script |
| `windows_i686_gnu@0.42.2` | `windows-targets@0.42.2` | build script |
| `windows_i686_gnu@0.52.6` | `windows-targets@0.52.6` | build script |
| `windows_i686_gnullvm@0.52.6` | `windows-targets@0.52.6` | build script |
| `windows_i686_msvc@0.42.2` | `windows-targets@0.42.2` | build script |
| `windows_i686_msvc@0.52.6` | `windows-targets@0.52.6` | build script |
| `windows_x86_64_gnu@0.42.2` | `windows-targets@0.42.2` | build script |
| `windows_x86_64_gnu@0.52.6` | `windows-targets@0.52.6` | build script |
| `windows_x86_64_gnullvm@0.42.2` | `windows-targets@0.42.2` | build script |
| `windows_x86_64_gnullvm@0.52.6` | `windows-targets@0.52.6` | build script |
| `windows_x86_64_msvc@0.42.2` | `windows-targets@0.42.2` | build script |
| `windows_x86_64_msvc@0.52.6` | `windows-targets@0.52.6` | build script |
| `yoke-derive@0.8.4` | `yoke@0.8.4` | proc macro |

## Other transitive dependencies (16)

| Unresolved version | One parent | Review notes |
|---|---|---|
| `backon@1.6.0` | `iroh@1.7.0` | — |
| `diatomic-waker@0.2.3` | `futures-buffered@0.2.14` | — |
| `indexmap@2.15.0` | `h2@0.4.21` | — |
| `jni@0.21.1` | `netdev@0.48.1` | — |
| `jobserver@0.1.36` | `cc@1.14.0` | — |
| `mio@1.2.6` | `tokio@1.54.2` | — |
| `objc2-security@0.3.2` | `objc2-system-configuration@0.3.2` | — |
| `same-file@1.0.6` | `walkdir@2.5.1` | — |
| `scoped-tls@1.0.1` | `loom@0.7.3` | — |
| `slab@0.4.12` | `futures-util@0.3.34` | run only |
| `socket2@0.6.7` | `tokio@1.54.2` | — |
| `toml_edit@0.25.22+spec-1.1.0` | `proc-macro-crate@3.5.0` | — |
| `tracing-core@0.1.37` | `tracing@0.1.45` | — |
| `tracing-subscriber@0.3.24` | `loom@0.7.3` | — |
| `tracing@0.1.45` | `iroh@1.7.0` | — |
| `windows-numerics@0.3.1` | `windows@0.62.2` | — |

## Windows FFI follow-up

GPT-6.2 Sol reviewed the complete macro packages against the locked
archives. GPT-6.3 Astra checked the ABI tokens used by direct callers on
Love's Windows targets. Cargo Vet accepts all three versions. Individual
DLL exports and Windows link and runtime behavior remain unverified.

| Package | Findings |
|---|---|
| `windows-link@0.2.1` | The macro emits extern declarations with optional symbol renaming and undecorated x86 imports. Callers supply the DLL, ABI and signature. |
| `windows-link@0.100.0` | Adds unsafe extern blocks and matching unsafe function pointer types. The declarations perform no runtime lookup or calls. Callers must verify the symbol signature. |
| `windows-link@0.101.0` | Adds ordinal imports with a compile-time range check from 1 through 65535. A valid number alone cannot establish that the export is stable across supported DLL versions. |

To reproduce the triage order from the workspace root with Python 3.11+,
save the locked JSON report above and run
`python3 supply-chain/review_queue.py < report.json > queue.csv`.
The script checks cached crates.io archives against Cargo.lock before
counting all Rust lines, including tests. Flags are heuristic. Inspect
generated code, bundled data and native libraries separately. The initial
queue contained 258 verified archives, including 18 with binary file
extensions, and the local netwatch patch. Archive integrity alone provides
no deployment approval.


## Additional source review follow-up

- Keep same-file 1.0.6 open for descriptor ownership review. Its Unix
  standard-stream wrapper can drop a process descriptor if metadata
  lookup fails before the ownership flag is set.
- Keep windows-numerics 0.3.1 open pending verification of its Direct2D
  signatures and target ABI.
- Keep yoke-derive 0.8.4 open pending review of its generated unsafe
  lifetime conversions.
- Keep scoped-tls open. Its public, hidden fields leave type and lifetime
  invariants outside the API boundary that dereferences stored values.
- Keep slab open. Its optional Serde adapter uses the size hint and may
  allocate up to a supplied sparse index. Love does not enable that feature.
- Keep n0-future, n0-watcher and backon open. Follow up on browser timer
  ranges, wake callbacks under a lock, and pinned future and backoff
  arithmetic contracts.
- Keep diatomic-waker open pending stronger concurrency evidence. The
  reviewer inspected its Loom tests. The local offline test run could
  not resolve the required pollster 0.3.0 archive.

## Second reviewer

Claude Opus 5.6 continued the queue and read 23 crate versions in full
against archives that match Cargo.lock. It recorded 19 audits. These were
source reviews. No upstream tests, Miri runs or Loom runs were performed.

- num_enum_derive 0.7.6 was open pending a review of its generated unsafe
  code. The catch-all conversion reads the tag of an enum that must carry
  exactly one primitive `repr`, and Rust defines that layout. The other
  unsafe output is an explicitly unsafe transmute. The hold is resolved.
- Four holds above stand. The second reading confirmed the same-file
  descriptor close on a metadata error, the public scoped-tls fields, the
  slab Serde allocation and the n0-watcher wake under a lock.
- noq-proto hashes stream IDs without mixing them. A peer influences those
  IDs, so the stream limits also bound collision cost. Review this map
  before raising the limits.
- n0-dns-resolver reads the Android context when it loads the system DNS
  configuration. ndk-context panics if nothing initialized that context.
  A text search found no initialization in Love. Add it, and test it on a
  device, before iroh runs on Android.

## Other-publisher review

This batch covered the 46 versions whose publishers are neither trusted nor
security-critical. Claude Sonnet 5.6 read the source first. Claude Opus 5.6
then checked the main findings and the important unsafe code before
recording anything. Nothing was compiled, and no upstream tests, Miri runs or
Loom runs were performed. The result is 20 audits, 23 holds and 3 versions
that were not read.

A version stays open if safe code can break memory safety through it, even in
a feature Love does not enable, or if malformed input can crash or exhaust it
without a limit. The last column says what the reviewers found by searching
for uses. It is not proof that the code is unreachable. All of these versions are now
[exempted](held-crate-exemptions.md) under conditions; the two jni versions
block Android releases until trace logging is compiled out.

| Held version | Finding | Use from Love |
| --- | --- | --- |
| jni 0.21.1, jni 0.22.5 | `take_rust_field` frees the value when its lock is busy or poisoned, while Java still holds the pointer. 0.21.1 also reverses the type check in `get_string`. With trace logging on, both read uninitialized bytes when they log small arguments. | Android; `take_rust_field` is not called, but the trace path is reachable |
| jni-macros 0.22.5 | The export option can define any symbol name without the author writing `unsafe`. | Android |
| jni-sys 0.4.1 | Debug output of a `jvalue` reads uninitialized bytes. | Android |
| netlink-sys 0.9.0 | Cloning a socket copies the descriptor, so it is closed twice. | Linux and Android |
| system-configuration 0.8.0 | Callback contexts have no lifetime or thread bound, and one address buffer is freed with the wrong layout. | The resolver uses no callbacks |
| widestring 1.2.1 | `Utf32String::insert` has no bounds check and can corrupt the heap. | Only UTF-16 conversion through ipconfig |
| data-encoding 2.11.1 | A hidden public constructor accepts tables that unchecked writes rely on. | iroh-base calls it through a macro with a fixed, valid table |
| combine 4.6.10 | The tokio-03 adapter trusts a buffer that a reader can replace. | Feature off |
| derive_more-impl 2.1.1 | Generated code reaches `unreachable_unchecked` through names the caller can shadow. | Affected derive not seen |
| lru 0.18.5, lru 0.19.2 | `retain` frees a node even if the map lookup missed, which leaves a dangling pointer. The 0.18.5 iterator is also sendable without `Sync` values. | No use of either |
| seize 0.5.1 | A guard kept in thread-local storage can outlive its thread ID, which another thread then shares. A panic in `reclaim_all` leaves an invalid batch pointer. | Through papaya |
| papaya 0.2.5 | Dropping a map with a shared collector frees values that other guards still protect. `HashSet` is `Sync` without requiring `Send` keys. | iroh uses a private collector and no set |
| arc-swap 1.9.5 | When the generation counter wraps, a load panics after giving up its node. Two nodes can then share one hand-over buffer. This takes about a billion slow loads on one thread of a 32-bit target. | DNS operations only, too few to reach the limit |
| spin 0.10.1 | The `lock_api` upgrade releases the lock when it fails, and a downgrade overwrites concurrent reader counts. | Only the spin mutex is compiled |
| cordyceps 0.3.5 | Queue consumers can be shared across threads, and the mutable cursor yields aliasing references. | Only its queue, with exclusive access |
| generator 0.8.16 | Suspended coroutines are sendable even with thread-bound values on their stack. | Only in Loom test builds |
| slotmap 1.1.1 | Cloning a `HopSlotMap` can read uninitialized free-list fields. | Only `DenseSlotMap` |
| dlopen2 0.8.2 | `Ref` is sendable without `Sync` data, and containers expose symbols that outlive the library. | Android, raw interface only |
| netlink-packet-route 0.33.0 | Malformed messages can panic, and nested attributes recurse without a limit. | Reads kernel messages |
| plist 1.10.5, quick-xml 0.42.0 | Malformed or deeply nested files can panic or use excessive memory and stack. | Reads two local macOS files |

winapi 0.3.9 and its two GNU import-library packages were not read. They hold
about 6 MB of bindings and 2,803 prebuilt files. The library packages have
no recorded publisher. Decide on them together with the held-back Windows
libraries.

Three findings affect Love's own behaviour and need a test or a fix:

- ipconfig passes a full registry path as a value name when it looks up
  search domains, so they are probably never found. Test this on Windows.
- iroh-relay puts its access token in the browser WebSocket address, and
  ws_stream_wasm can write that address to the log. Keep that logging off if
  browser clients use relay tokens.
- netwatch does not check who sent a netlink message. A forged one can
  raise a false change event. A malformed one can panic the parser and stop
  route monitoring.

## What closes the rest

The remaining entries need one of these:

- a decision on the 25 versions held back in the
  [trust list](trusted-publishers.md): 15 prebuilt Windows libraries and
  10 releases that were less than two weeks old,
- a build change that compiles out trace logging on Android, which the two
  jni entries in the [exemption list](held-crate-exemptions.md) require
  before any Android release,
- a decision on the three winapi packages,
- an audit, a recorded exemption or removal for each other version, or
- excluding Windows until it ships.

The security-critical versions need their own review first.
