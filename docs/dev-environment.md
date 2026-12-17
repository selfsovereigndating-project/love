# Development environment

One environment for everyone (quality.md §1.5, P0.QA.5): a Nix flake pins every tool, so a fresh Linux or macOS machine reaches a green `just check` with one command, and a devcontainer built from the same flake covers everyone else.

## One command

With [Nix](https://nixos.org/download) installed and flakes enabled:

```bash
nix develop --command just check
```

`nix develop` on its own opens a shell with every tool and installs the lefthook git hooks. With direnv, the repository's `.envrc` enters the shell on `cd`.

Without Nix, open the repository in the devcontainer (VS Code "Reopen in Container", or GitHub Codespaces). It installs Nix, builds the same shell and runs `just check` once when it is created.

## What the shells hold

| Shell | Tools |
|---|---|
| `default` | Rust (the toolchain in `rust-toolchain.toml`, with the wasm32, musl and iOS targets), the pinned nightly as `cargo-nightly`, just, lefthook, Python; cargo-llvm-cov, cargo-mutants, cargo-deny, cargo-vet, cargo-machete, cargo-semver-checks, cargo-fuzz; mdBook, lychee; cross, wasm-pack; Flutter, flutter_rust_bridge codegen, cargo-expand. On Linux also the NAT lab (iproute2, nftables, tayga) and what Shadow needs to build. |
| `devices` | everything in `default`, plus the Android SDK and NDK and JDK 21, for the app and the device lab (docs/device-lab.md). |

Every version comes from `flake.lock`. Update it on purpose, in its own pull request, with `nix flake update`.

### The Android SDK licence

The Android SDK is published under Google's own licence, which Nix makes you accept explicitly. The flake does not accept it for you. Read it, then enter the `devices` shell with:

```bash
NIXPKGS_ACCEPT_ANDROID_SDK_LICENSE=1 nix develop --impure .#devices
```

### What is not in the flake

- **Shadow** is not in nixpkgs. Inside the shell on Linux x86-64, `just shadow-build` builds the pinned version into `~/.local/shadow` (sim/shadow/README.md).
- **Xcode** comes from Apple and has to be installed on the Mac; the iOS and macOS app builds use it from outside the shell.
- **pymobiledevice3**, the iPhone tool of the device lab, is installed with `pipx install pymobiledevice3`: nixpkgs currently marks one of its dependencies broken.
- **Browsers** for `wasm-pack test` (Chrome, Firefox) come from the system; CI runs those tests.

## Hooks

lefthook (`lefthook.yml`) runs on every commit: rustfmt and clippy when Rust files change, dart format and flutter analyze when Dart files change, and the debt lint. Before every push it runs `just check`. These are the fast CI stage's own commands, so a passing hook means a passing first CI stage.

## Proof in CI

The workflow `.github/workflows/devenv.yml` runs `nix develop --command just check` on fresh Ubuntu and macOS runners and inside the devcontainer. It runs on pull requests that change the environment, weekly, and on demand; a failed weekly run opens a `quality` issue.
