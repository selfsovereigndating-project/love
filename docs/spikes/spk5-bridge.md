# P0.SPK.5 — Flutter and Rust across platforms

**Web checks passed locally, 21 December 2026.** Chromium passed the
[Web spike](https://github.com/selfsovereigndating-project/love/issues/94).
The macOS Flutter test engine also passed and the FreeBSD probe linked.
[Phase 2 issue #296](https://github.com/selfsovereigndating-project/love/issues/296)
tracks packaged native runs, FreeBSD execution and physical phone timings.
These checks do not block the Web testnet MVP.

The local toolchain was Flutter 3.50.1,
Dart 3.14.0, flutter_rust_bridge 2.13.0 and Rust 1.95.0.

## What the shell checks

The shell awaits Rust's `core_info` and shows a warning on an ABI mismatch.
For a compatible library it waits for the startup stream to verify the ABI
before rendering the version. The integration test checks the displayed
version, ordered delivery of `loaded` and `abiVerified`, and stream closure.
It also requests an incompatible ABI, checks the error and closes a fresh
subscription after one event, then opens another. The probe is finite.
This tests cancellation at the Dart boundary only.

## Evidence and remaining runs

| Target | Check | Evidence so far |
|---|---|---|
| macOS arm64 | `just app-host` and `just app-it macos` | Desktop test engine passed with the real debug dylib. Xcode could not apply the Swift package sandbox, so the packaged app run is pending. |
| Linux and Windows | CI integration tests on each OS | Desktop app runs pending |
| Android and iOS | CI Android emulator and nightly iOS simulator | Pending. Local adb listed no devices and CoreSimulator was unavailable. |
| Web | Release integration build in Chromium 156.0.8078.159 on Linux arm64 | Passed with optimized Rust WASM and local CanvasKit. The Flutter driver returned success with no failures. |
| FreeBSD amd64 | Cross-build the headless host, then run on FreeBSD | Linked the probe using a FreeBSD 14.5 sysroot and rust-lld. Verified the ELF target and interpreter. Native execution pending. |

The local `just app` run passed, including three widget tests, 100% measured
Dart line coverage and the host bridge test. The host test uses
`tester.runAsync` for native callbacks. It shares the app startup and stream
assertions with the packaged integration test. Check platform packaging
separately because the host test loads the library from Cargo's debug output.

Local Chrome could not start under macOS process restrictions. For the Web
run, build `integration_test/core_test.dart` with `flutter build web` and
`--no-web-resources-cdn` after building the WASM bridge. Serve the result
with the isolation headers below and collect the integration driver's
`request_data` response. The Linux browser run covers the web target only.

Run `just app` first. The desktop and mobile targets use `just app-it <device>`.
For Web, run `just app-web` and use the ChromeDriver commands in the CI web
job. Serve the app with COOP `same-origin` and COEP `require-corp` for shared
WASM memory. Record the OS, compiler, device or browser version and CI run
for each result. If one fails, isolate library loading, async dispatch and
stream delivery on that platform before choosing a workaround.

The headless probe links the same Rust core without Flutter. It exercises
process startup, status requests and shutdown on EOF. Full anchor operation
belongs to P1.OPS.2. On FreeBSD with the workspace toolchain installed, run

```sh
printf 'status\n' | cargo run --locked -q -p love-ffi --example daemon_probe
```

Expect one line with the workspace version and ABI 1, followed by exit 0.

## Mid-range phone cold start

Build a release APK with `cd app && flutter build apk --release`. Install it
on a dedicated, unlocked mid-range Android phone. From the repository root run

```sh
python3 spikes/spk5-bridge/cold_start.py DEVICE_SERIAL
```

The script force-stops only the Love test app before each of ten launches.
Use a phone that reports `LaunchState` in Activity Manager. Record the model,
OS, build revision and all ten `TotalTime` values in milliseconds. This is
process start to initial display with the core check on the startup path.
The OS file cache may be warm. Report the median, maximum and count strictly
below 1,500 ms. Keep slow launches in the results. Emulator timings cannot
establish the phone target.
