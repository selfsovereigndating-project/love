P1.NET.1 introduces the LP-20 transport crate with hybrid-only QUIC and TLS, composite channel binding, TCP and WebSocket fallbacks, and inner TLS for ordered browser streams. The draft specifies peer pins, framing and network-specific ALPN with wire vectors.

The shared inner handshake now compiles for browser WebAssembly, with adapters for established WebTransport streams and reliable ordered WebRTC data channels. An isolated provider experiment passes authenticated WebTransport to a native AWS-LC probe, relay-assisted WebRTC, and negative authentication and malformed-share tests. Production provider selection and dependency review remain outstanding.

The WebSocket fallback checks its own handshake with an 8 KiB limit, because the dependency can panic on hostile requests and replies. It drops peers that leave more than 64 pongs unread.

love-net now reaches 100 % test coverage. The port 443 dialer takes its port and outer TLS configuration from an internal entry point, so tests can run it against local servers, and the binding exchange no longer depends on the signer type.

love-net is now owned by the security reviewers in CODEOWNERS, and a test checks that inner TLS neither sends session tickets nor accepts early data (LP-20-R1).

The browser entry points get wasm tests for the WebRTC-only carrier check and the hybrid-group check, the aws-lc-sys build settings override the environment, and cargo-vet vets the vendored netwatch as its crates.io release.

The linux-musl job installs musl-tools so aws-lc-sys can compile its C source, and the coverage gate names every region no test reached when lines or regions fall short.

port_dialer_times_out dials over WebSocket, so only connect_to's own timeout can end it and the coverage gate no longer flakes.
