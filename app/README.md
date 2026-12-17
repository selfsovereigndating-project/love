# app/

Flutter app over the Rust core (flutter_rust_bridge), for iOS, Android, macOS, Windows, Linux and the web.

For now it is a shell (P0.QA.1): it loads `love-ffi` and shows the core's version, which proves the bridge works on every platform.

## Layout

- `lib/`: the Dart app. `lib/src/rust/` is generated; do not edit it.
- `rust/`: the `love_bridge` crate. Only `rust/src/api/` is written by hand; `rust/src/frb_generated.rs` is generated. It is a Cargo workspace of its own, so the generated glue stays outside the core's lint and coverage rules.
- `rust_builder/`: cargokit, which builds `love_bridge` inside each platform's build.
- `test/`: widget tests, no native code. `integration_test/`: tests against the real core.

## Commands

From the repository root:

- `just app`: format check, strict analysis, widget tests with coverage, bridge lints and tests.
- `just app-it <device>`: integration tests on `macos`, `linux`, `windows`, an emulator or a simulator.
- `just app-gen`: regenerate the bridge after changing `rust/src/api/`.
- `just app-web`: build the bridge to wasm and the web app. It needs the pinned nightly and `wasm-pack`, and the page must be served with cross-origin isolation headers (`Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Embedder-Policy: require-corp`).
