{
  description = "Love: development environment (docs/quality.md §1.5, docs/dev-environment.md)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, rust-overlay, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [ (import rust-overlay) ];
        };
        inherit (pkgs) lib stdenv;

        # Same toolchain as rust-toolchain.toml, plus the cross targets the
        # Tier 1 matrix and the app build for.
        stable = (pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml).override {
          targets = [ "wasm32-unknown-unknown" ]
            ++ lib.optionals stdenv.hostPlatform.isLinux [ "x86_64-unknown-linux-musl" ]
            ++ lib.optionals stdenv.hostPlatform.isDarwin [ "aarch64-apple-ios" "aarch64-apple-ios-sim" ];
        };
        # Pinned nightly for branch coverage, Miri and the wasm bridge build;
        # keep the date in step with `nightly` in the justfile.
        nightly = pkgs.rust-bin.nightly."2026-12-01".minimal.override {
          extensions = [ "llvm-tools" "miri" "rust-src" ];
          targets = [ "wasm32-unknown-unknown" ];
        };
        nightlyCargo = pkgs.writeShellScriptBin "cargo-nightly" ''exec ${nightly}/bin/cargo "$@"'';

        # One Python per shell: networkx for building Shadow on Linux, plus
        # whatever a shell adds.
        python = extra: pkgs.python3.withPackages (ps:
          lib.optionals stdenv.hostPlatform.isLinux [ ps.networkx ] ++ extra ps);

        common = [
          stable
          nightlyCargo
          pkgs.just
          pkgs.lefthook
          pkgs.git
          # quality gates (docs/quality.md)
          pkgs.cargo-llvm-cov
          pkgs.cargo-mutants
          pkgs.cargo-deny
          pkgs.cargo-vet
          pkgs.cargo-machete
          pkgs.cargo-semver-checks
          pkgs.cargo-fuzz
          pkgs.mdbook
          pkgs.lychee
          # Tier 1 targets (P0.QA.1)
          pkgs.cargo-cross
          pkgs.wasm-pack
          # app and bridge (app/README.md)
          pkgs.flutter
          pkgs.flutter_rust_bridge_codegen
          pkgs.cargo-expand
        ];

        # NAT lab (P0.QA.2) and what Shadow (P0.QA.4) needs to build: Linux only.
        linuxOnly = lib.optionals stdenv.hostPlatform.isLinux [
          pkgs.iproute2
          pkgs.nftables
          pkgs.tayga
          pkgs.procps
          pkgs.cmake
          pkgs.gnumake
          pkgs.pkg-config
          pkgs.glib
          pkgs.llvmPackages.libclang
          pkgs.gcc
          pkgs.xz
        ];

        shellHook = ''
          lefthook install >/dev/null 2>&1 || true
          export LIBCLANG_PATH="${pkgs.llvmPackages.libclang.lib}/lib"
          echo "Love dev shell: 'just check' (fast stage), 'just ci' (full stage)."
        '';

        # Android SDK and NDK for the app and the device lab (P0.QA.3). The SDK
        # is unfree, so it comes from a package set of its own that allows
        # unfree; every other tool comes from `pkgs`, which does not. Its
        # licence is a separate matter: nobody accepts it on anyone's behalf,
        # so the `devices` shell needs NIXPKGS_ACCEPT_ANDROID_SDK_LICENSE=1
        # and `--impure` (docs/dev-environment.md).
        androidPkgs = import nixpkgs { inherit system; config.allowUnfree = true; };
        android = (androidPkgs.androidenv.composeAndroidPackages {
          platformVersions = [ "36" ];
          buildToolsVersions = [ "37.0.0" ];
          includeNDK = true;
          ndkVersions = [ "30.0.16248370" ];
          includeEmulator = false;
        }).androidsdk;
      in {
        devShells.default = pkgs.mkShell {
          packages = common ++ linuxOnly ++ [ (python (ps: [ ])) ];
          inherit shellHook;
        };

        # Everything above plus the Android SDK for the app and the device lab
        # (pymobiledevice3 is installed with pipx: nixpkgs marks a dependency
        # broken). Accept the Android SDK licence yourself first:
        #   NIXPKGS_ACCEPT_ANDROID_SDK_LICENSE=1 nix develop --impure .#devices
        devShells.devices = pkgs.mkShell {
          packages = common ++ linuxOnly ++ [
            android
            pkgs.jdk21
            (python (ps: [ ]))
          ];
          shellHook = shellHook + ''
            export ANDROID_HOME="${android}/libexec/android-sdk"
            export ANDROID_NDK_HOME="$ANDROID_HOME/ndk-bundle"
            export JAVA_HOME="${pkgs.jdk21.home}"
          '';
        };
      });
}
