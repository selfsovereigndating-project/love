# Exemptions for held crates (#117)

A maintainer approved **42 entries** on 22 December 2026. They are active in
[config.toml](config.toml): 21 from the first review and 21
[security-critical ones](#active-security-critical-21). **Two jni entries are
not active.** Two entries accept a problem that Love can still reach:
[tokio-websockets](#accepted-relay-risk-tokio-websockets) through a malicious
relay, and [h2](#accepted-resolver-risk-h2) through a hostile public DNS
resolver. The findings are in the [transport review](transport-review.md).

## What approval means

An exemption accepts a known upstream problem because Love does not reach
it, or, for tokio-websockets and h2, because a maintainer accepted the remaining risk. It is not an audit, and it does not say the crate is sound.

- Each entry covers one exact version, so an upgrade needs a new decision.
- Each entry names the problem, how the crate is used, and the condition that
  must stay true. Cargo-vet does not check the condition. A dependency update
  or new Love code can break it without a warning.
- The uses come from reading and searching the locked source of each direct
  parent. Nothing was run, and no device was tested.

Repeat the search when a parent crate changes, and remove an entry once a
fixed release is in use.

## Active (21)

```toml
[[exemptions.arc-swap]]
version = "1.9.5"
criteria = "safe-to-deploy"
notes = "Reviewed and held. After about a billion slow-path loads on one 32-bit thread, a load panics and two nodes can share a hand-over buffer. Use: iroh-dns loads one resolver pointer per DNS operation. That rate cannot practically reach the limit, and 64-bit targets cannot wrap the counter. Condition: Do not use it in hot loops on 32-bit targets."

[[exemptions.combine]]
version = "4.6.10"
criteria = "safe-to-deploy"
notes = "Reviewed and held. The tokio-03 adapter trusts a buffer that a reader can replace. Use: Only jni 0.21.1 uses it, to parse method signatures. The tokio-03 feature is off. Condition: Keep the tokio features off."

[[exemptions.cordyceps]]
version = "0.3.5"
criteria = "safe-to-deploy"
notes = "Reviewed and held. Queue consumers can be shared across threads, and the mutable list cursor yields aliasing references. Use: Only futures-buffered uses it, and only the queue's raw dequeue behind exclusive access. It uses neither consumers nor cursors. Condition: No direct use."

[[exemptions.data-encoding]]
version = "2.11.1"
criteria = "safe-to-deploy"
notes = "Reviewed and held. A hidden public constructor accepts invalid tables, which lets unchecked writes go out of bounds. Use: iroh-base calls that constructor through new_encoding!, which builds a valid table from a fixed specification at compile time. Other uses are built-in encodings. Condition: Never call internal_new directly or build an encoding from untrusted input."

[[exemptions.derive_more-impl]]
version = "2.1.1"
criteria = "safe-to-deploy"
notes = "Reviewed and held. The equality derive emits unreachable_unchecked behind names that the caller can shadow. Use: The eq feature is off, so that code is not compiled. Condition: Keep the eq feature off."

[[exemptions.dlopen2]]
version = "0.8.2"
criteria = "safe-to-deploy"
notes = "Reviewed and held. Ref is sendable without Sync data, containers expose symbols that outlive the library, and names with inner NUL bytes are not rejected. Use: Android only. netdev opens the constant libc.so once through the raw interface, looks up two functions and never unloads it. The symbor and wrapper features are off. Condition: Raw interface with constant names only."

[[exemptions.generator]]
version = "0.8.16"
criteria = "safe-to-deploy"
notes = "Reviewed and held. Suspended coroutines are sendable with thread-bound values on their stack. Use: Compiled only when cordyceps is built with cfg(loom). No shipped build may set that. Condition: Never set cfg(loom) in a shipped build."

[[exemptions.jni-macros]]
version = "0.22.5"
criteria = "safe-to-deploy"
notes = "Reviewed and held. The export option can define any symbol name without the author writing unsafe. Use: Android only. Dependencies use only the string and signature macros, and jni itself uses no export option. Condition: Do not use the export option without reviewing the symbol name."

[[exemptions.jni-sys]]
version = "0.4.1"
criteria = "safe-to-deploy"
notes = "Reviewed and held. Debug output of a jvalue reads uninitialized bytes. Use: Android only. A search of both jni versions found no use of that Debug implementation. Condition: Never format a jvalue."

[[exemptions.lru]]
version = "0.18.5"
criteria = "safe-to-deploy"
notes = "Reviewed and held. retain frees a node even if the map lookup missed, and iterators are sendable without Sync values. Use: n0-dns-resolver uses integer keys behind a mutex and calls only get, push, pop, pop_lru and clear. Condition: No retain and no iterators."

[[exemptions.lru]]
version = "0.19.2"
criteria = "safe-to-deploy"
notes = "Reviewed and held. retain frees a node even if the map lookup missed. Use: The iroh-relay key cache is behind a mutex and calls only get_key_value and put. Condition: No retain."

[[exemptions.netlink-packet-route]]
version = "0.33.0"
criteria = "safe-to-deploy"
notes = "Reviewed and held. Malformed messages can panic, and nested attributes recurse without a limit. Use: Linux and Android. netdev accepts only messages from the kernel. The netwatch monitor does not check the sender, and a parser panic would stop route monitoring. Condition: Parse kernel messages only. Never feed it network or file data."

[[exemptions.netlink-sys]]
version = "0.9.0"
criteria = "safe-to-deploy"
notes = "Reviewed and held. Cloning a socket copies the descriptor, so it is closed twice. Use: Linux and Android. A search of netdev, netlink-proto and netwatch found no socket clone. Condition: Never clone a Socket."

[[exemptions.papaya]]
version = "0.2.5"
criteria = "safe-to-deploy"
notes = "Reviewed and held. Dropping a map with a shared collector frees values that other guards protect, HashSet is Sync without Send keys, and a panicking value destructor can corrupt cleanup. Use: iroh wraps one map with a private collector, one writer, channel senders as values and a randomly keyed hasher. It uses no set and no owned guard. Condition: No shared collector, set, owned guard or value whose destructor can panic."

[[exemptions.plist]]
version = "1.10.5"
criteria = "safe-to-deploy"
notes = "Reviewed and held. Malformed files can panic, and shared references or deep nesting can exhaust memory or stack. Use: macOS only. netdev reads two fixed files under /Library/Preferences/SystemConfiguration, which only an administrator should be able to change. Condition: Never parse files from users or the network."

[[exemptions.quick-xml]]
version = "0.42.0"
criteria = "safe-to-deploy"
notes = "Reviewed and held. Malformed input can panic, and custom entities can expand exponentially. Use: macOS only, through plist, which reads the two system files and does not use custom entities. Condition: Never parse files from users or the network."

[[exemptions.seize]]
version = "0.5.1"
criteria = "safe-to-deploy"
notes = "Reviewed and held. A guard kept in thread-local storage can outlive its thread ID, and a panic during reclaim_all leaves an invalid pointer. Use: Used only through papaya. iroh keeps guards on the stack within one function, and dropping its values does not run caller code. Condition: Never store a guard in thread-local storage."

[[exemptions.slotmap]]
version = "1.1.1"
criteria = "safe-to-deploy"
notes = "Reviewed and held. Cloning a HopSlotMap can read uninitialized fields. Use: n0-watcher uses only DenseSlotMap. Condition: Do not use HopSlotMap."

[[exemptions.spin]]
version = "0.10.1"
criteria = "safe-to-deploy"
notes = "Reviewed and held. The lock_api upgrade releases the lock when it fails, and a downgrade overwrites concurrent reader counts. Use: Only futures-buffered uses it, with the spin mutex alone. The rwlock and lock_api features are off. Condition: Keep the rwlock and lock_api features off."

[[exemptions.system-configuration]]
version = "0.8.0"
criteria = "safe-to-deploy"
notes = "Reviewed and held. Callback contexts have no lifetime or thread bound, and one address buffer is freed with the wrong layout. Use: Apple platforms only. n0-dns-resolver reads one DNS dictionary from the dynamic store and registers no callback. Condition: No callbacks and no reachability by address."

[[exemptions.widestring]]
version = "1.2.1"
criteria = "safe-to-deploy"
notes = "Reviewed and held. Utf32String::insert has no bounds check and can corrupt the heap. Use: Windows only. ipconfig converts two adapter names from UTF-16 and uses no UTF-32 type. Condition: No UTF-32 types."
```

## Active by maintainer decision, blocked for Android releases (2)

The faulty functions in both jni versions are not called. Tracing the calls
found one more problem: both versions copy a partly uninitialized value when
they log an argument at trace level. netdev reaches this on every Android
target. The maintainer activated both so the deployment gate passes; no
Android release may ship until Android builds compile out trace logging, for
example with a maximum level feature of the log crate.

```toml
[[exemptions.jni]]
version = "0.21.1"
criteria = "safe-to-deploy"
notes = "Reviewed and held. take_rust_field frees a value that Java still points to when its lock is busy or poisoned, and get_string reverses its type check. With trace logging on, converting an argument smaller than 64 bits reads uninitialized bytes. Use: Android only. netdev never calls take_rust_field, and it calls get_string only on a method declared to return a string. It does pass 32-bit integers, so the trace path is reachable. Condition: Compile out trace logging in every Android build. No Rust values in Java fields."

[[exemptions.jni]]
version = "0.22.5"
criteria = "safe-to-deploy"
notes = "Reviewed and held. take_rust_field has the same bug as 0.21.1, and nonvirtual calls and field writes lack class checks. With trace logging on, converting an argument smaller than 64 bits reads uninitialized bytes. Use: Android only. n0-dns-resolver and rustls-platform-verifier use none of the faulty functions. Their arguments are object references and one 64-bit integer, so the trace path matters on 32-bit Android. Condition: Compile out trace logging in every Android build. No Rust values in Java fields, nonvirtual calls or field writes."
```

## Test

Before approval, the entries were added to a copy of the audit store, and the locked check ran
against that copy. The first group clears exactly its 21 versions, from 105
to 84. Both groups together clear exactly 23, from 105 to 82. Activating the
first group had the same effect. The last four, h2, hyper, hyper-util and
reqwest, clear exactly their own versions, from 52 to 48. The deployment gate still fails.

## Active, security-critical (21)

These come from the [security-critical source review](transport-review.md#security-critical-source-review).
A maintainer approved them on 22 December 2026 and they are active in
[config.toml](config.toml).

**Widened use, awaiting re-approval.** Since P1.NET.9 part 2 (#355),
love-net also uses noq and noq-proto directly, for the anchor's
WebTransport endpoint, which answers anyone before authentication. The
`noq` and `noq-proto` entries below list that use. It needs a maintainer's
re-approval, recorded on its pull request. The exposure is of the same kind
as iroh's public QUIC endpoint, which already runs noq-proto for untrusted
peers. The noq-proto condition still holds: Love is not deployed to
untrusted peers on this version. The new code uses neither `OpenPath` nor
`Path::stats`.

```toml
[[exemptions.aws-lc-rs]]
version = "1.20.0"
criteria = "safe-to-deploy"
notes = "Reviewed and held. The AEAD open and seal paths and HKDF, which Love's QUIC and TLS use, check every length before calling into C, and each pointer is passed with its own slice length; most of the 394 unsafe sites elsewhere were not read. The prebuilt-nasm feature is on by default. Use: the crypto provider for rustls, noq-proto and iroh through their aws-lc-rs features. Condition: Use it only through rustls and noq-proto, and build releases with AWS_LC_SYS_PREBUILT_NASM=0 and AWS_LC_SYS_USE_SYSTEM=0."

[[exemptions.aws-lc-sys]]
version = "0.48.0"
criteria = "safe-to-deploy"
notes = "Reviewed and held. The vendored AWS-LC C and assembly (53 MB) and the pregenerated bindings were not read; trust rests on AWS-LC's own review, not this one. The crate ships 26 prebuilt NASM objects, and because the prebuilt-nasm feature is on, a Windows x86-64 build without NASM links them instead of assembling the reviewed source. The archive has no VCS metadata. Use: the C cryptography under aws-lc-rs. Condition: Build Windows releases with NASM installed and AWS_LC_SYS_PREBUILT_NASM=0, and never with AWS_LC_SYS_USE_SYSTEM=1."

[[exemptions.h2]]
version = "0.4.21"
criteria = "safe-to-deploy"
notes = "Reviewed and held. A peer can reset streams that wait for connection send capacity, and they are then never freed, so memory grows without limit on one connection. A server that promises a stream and drops it can abort the process. Use: Only hyper and reqwest use it, as a client. The relay probes of iroh send no request body, so they are not affected. When system DNS fails, iroh by default posts small queries over HTTPS to public DNS resolvers. Accepted risk: a hostile one of those resolvers could slowly grow memory. Condition: No HTTP/2 server, no server push, and no other HTTP/2 request with a body to an untrusted server."

[[exemptions.http]]
version = "1.6.0"
criteria = "safe-to-deploy"
notes = "Reviewed and held. Printing a partly consumed owned header map iterator with Debug reads freed values. Use: A search of the locked parents found one stored iterator, in h2, which consumes it inside its encoder without printing it. Condition: Never format an http header IntoIter with Debug."

[[exemptions.httparse]]
version = "1.10.1"
criteria = "safe-to-deploy"
notes = "Reviewed and held. A hidden public module lets safe code build an invalid string. Use: love-net, hyper and tokio-websockets use only the normal parser, which is not affected. Condition: Never use httparse::_benchable."

[[exemptions.hyper]]
version = "1.13.1"
criteria = "safe-to-deploy"
notes = "Reviewed and held. The optional C interface exposes safe functions that read any pointer they are given. The rest of the crate held up. Use: iroh-relay and reqwest use the HTTP client. The interface needs the ffi feature and the hyper_unstable_ffi build flag, and Love sets neither. Condition: Never enable the ffi feature or that flag."

[[exemptions.hyper-util]]
version = "0.1.22"
criteria = "safe-to-deploy"
notes = "Reviewed and held. The Tokio read adapters trust a buffer that a reader can replace, so safe code can expose memory that was never filled. Use: iroh-relay, hyper-rustls and reqwest wrap only Tokio sockets and TLS streams, which fill the buffer they are given. Condition: Never wrap a reader in TokioIo or WithHyperIo that replaces its buffer."

[[exemptions.iroh]]
version = "1.7.0"
criteria = "safe-to-deploy"
notes = "Reviewed and held. No unsafe code in the crate, so no memory-safety hole of its own. The relay-client frame decoder is bounds-checked and fuzzed, the WebSocket payload is capped at 1 MiB, and holepunching rides noq-proto's QUIC frames, reviewed separately. The endpoint and socket orchestration were not read line by line. Use: love-net builds its QUIC endpoint on it with presets::Empty, which disables the built-in DNS and pkarr discovery, and a custom relay map, so those address-lookup parsers are not reached. Condition: Keep presets::Empty and a custom relay map; a fixed noq-proto release is still required, because iroh reaches the noq-proto multipath panic."

[[exemptions.iroh-relay]]
version = "1.7.0"
criteria = "safe-to-deploy"
notes = "Reviewed and held. The server feature is not compiled, so only the relay client and frame protos build. The frame decoder is bounds-checked with no-panic fuzz tests, the WebSocket payload is capped at 1 MiB, handshake frames are postcard on a bounded buffer, and the production TLS verifier is supplied by the caller; the no-verify config is test-only. It uses tokio-websockets, so it inherits that crate's accepted relay risk. Use: pulled in by iroh for the relay client. Condition: Never enable the server feature; keep verifying relay certificates."

[[exemptions.netwatch]]
version = "0.20.3"
criteria = "safe-to-deploy"
notes = "Reviewed and held. Every UDP sender on one socket shares a single waker, so a queued sender can miss its wake-up when another sends on the same socket; reproduced in isolation but not shown reachable through iroh's use, and a possible self-deadlock in poll_send was not reproduced. illumos and the OpenBSD route parser were not read; the unsafe FFI otherwise looked sound. Use: iroh uses it for local interface discovery and UDP I/O. The copy is vendored and pinned. Condition: Recheck if the lost wake-up proves reachable in iroh, or iroh changes how many senders share a socket."

[[exemptions.noq]]
version = "1.7.0"
criteria = "safe-to-deploy"
notes = "Reviewed and held. A path opened after the peer already closed it panics when asked for statistics, which aborts the process. Use: iroh and iroh-relay, and love-net's anchor WebTransport endpoint, which uses only Endpoint::server, Incoming, Connection and its streams. iroh gets paths by a checked lookup and reads statistics through a call that can return nothing. Condition: Never use noq OpenPath or Path::stats directly."

[[exemptions.noq-proto]]
version = "1.7.0"
criteria = "safe-to-deploy"
notes = "Reviewed and held. An unresolved finding was reported privately upstream; details stay private until a fix is released. Use: iroh's QUIC transport and love-net's anchor WebTransport endpoint. Condition: Do not deploy Love to untrusted peers on this version; take the fixed release when it ships."

[[exemptions.noq-udp]]
version = "1.7.0"
criteria = "safe-to-deploy"
notes = "Reviewed and held. The safe socket wrapper accepts any socket type and reads an unset sender address for TCP sockets. Use: noq and netwatch pass only UDP sockets. Condition: Pass only UDP sockets."

[[exemptions.objc2-security]]
version = "0.3.2"
criteria = "safe-to-deploy"
notes = "Reviewed and held. The crate is generated Security framework bindings and was not read. It compiles only on macOS and only with the Authorization feature, which objc2-system-configuration enables for the AuthorizationRef type in its SCPreferences signatures. Use: netdev calls only SCNetworkInterfaceCopyAll from objc2-system-configuration; no Love path calls an objc2-security function. Condition: Recheck if any dependency starts calling Security framework functions through it."

[[exemptions.reqwest]]
version = "0.13.5"
criteria = "safe-to-deploy"
notes = "Reviewed and held. After a redirect to another host, the next redirect sends the original credentials to that host. Use: Only the iroh libraries use it. Their DNS and network report clients turn redirects off, and the pkarr client, which love-net does not enable, sets no authorization header. Condition: Never send credentials through reqwest with redirects on."

[[exemptions.ring]]
version = "0.17.14"
criteria = "safe-to-deploy"
notes = "Reviewed and held. Not compiled into Love: the offline dependency graph with all features and targets shows no path to it, though the locked cargo-vet report still lists it. The cached archive matches Cargo.lock, but the archive's recorded VCS revision is marked dirty, so the revision alone cannot establish equivalence to the archive. The C and assembly were not read. Use: none active; only rustls-webpki names it as an alternative provider Love does not select. Condition: Never select the ring crypto provider without a full review."

[[exemptions.rustls]]
version = "0.23.49"
criteria = "safe-to-deploy"
notes = "Reviewed and held. The crate forbids unsafe code, so it has no memory-safety hole of its own; the handshake and certificate-verification logic were not read in full, so protocol correctness is not vouched. Use: Love's TLS adapter forces TLS 1.3 regardless of the enabled tls12 feature, selects the aws-lc-rs provider, pins raw peer keys, disables tickets, and checks the negotiated ALPN and key-exchange group. Condition: Keep that adapter; never switch provider or allow TLS 1.2 without a fresh review."

[[exemptions.schannel]]
version = "0.1.31"
criteria = "safe-to-deploy"
notes = "Reviewed and held. An empty application protocol list creates a reference two bytes larger than its allocation. Use: Only rustls-native-certs uses it, to read Windows certificate stores. It does not open TLS streams. Condition: Do not use the tls_stream module."

[[exemptions.security-framework]]
version = "3.7.0"
criteria = "safe-to-deploy"
notes = "Reviewed and held. Safe functions accept raw system pointers, and Authorization::set_right uses freed strings. Use: Apple only. rustls-native-certs reads trust settings and rustls-platform-verifier checks server certificates. Those paths were read and are not affected. Condition: Use only certificate, policy, trust and trust settings calls. Never use the authorization, code signing or CMS modules."

[[exemptions.tokio-websockets]]
version = "0.13.4"
criteria = "safe-to-deploy"
notes = "Reviewed and held. Both built-in handshakes can panic on hostile input and have no size limit, and pong replies queue without limit. Use: love-net does its own limited handshake, uses only serve and take_over, and limits unread pongs. iroh-relay still uses connect_on. Accepted risk: a malicious relay can panic that connection's task, which iroh catches, or send an endless handshake response, which nothing limits in memory. Condition: Never call ServerBuilder::accept or a ClientBuilder connect method in Love, and keep the pong limit."

[[exemptions.tower-http]]
version = "0.6.11"
criteria = "safe-to-deploy"
notes = "Reviewed and held. After a redirect to another host, the next redirect sends the original credentials to that host. Use: Only reqwest uses it, with the follow-redirect feature and its own policy, which has the same leak. The iroh libraries were not found to send credentials through reqwest. Condition: Never send credentials through reqwest or tower-http with redirects on."
```

## Accepted resolver risk: h2

When system DNS fails, iroh 1.7.0 by default posts queries over HTTPS to public
DNS resolvers. A hostile one could reset requests that wait for send capacity,
and h2 0.4.21 would never free them, so memory could slowly grow. The leak was
reproduced with h2 alone. The path from iroh was read in the source and not
run.

A maintainer accepted that risk on 22 December 2026. Remove the exemption once
a fixed release is in use.

## Accepted relay risk: tokio-websockets

Love's own [WebSocket transport](../core/love-net/src/websocket.rs) no longer
reaches the known problems. It performs the handshake itself with a limit of
8 KiB in both directions, uses only `serve` and `take_over`, and drops a peer
that leaves more than 64 pongs unread. Tests cover each case.

iroh-relay 1.7.0 still calls `connect_on` for relay connections. A malicious
relay can send a `Sec-WebSocket-Accept` value that is too long, which panics
that connection's task, or a handshake response without end. iroh 1.7.0
catches the panic and logs it, so the relay connection is lost but the
process continues. This was read in the source and not run through iroh.
The missing size limit is not contained.

A maintainer accepted that remaining risk on 22 December 2026. Remove the
exemption once a fixed release is in use.
