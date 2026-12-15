{
  description = "Love: development environment (docs/quality.md §1.5, ADR-0001)";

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
        pkgs = import nixpkgs { inherit system; overlays = [ (import rust-overlay) ]; };
        # Same toolchain as rust-toolchain.toml.
        stable = pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
        # Pinned nightly for branch coverage and Miri; keep in step with `nightly` in the justfile.
        nightly = pkgs.rust-bin.nightly."2026-12-01".minimal.override {
          extensions = [ "llvm-tools" "miri" "rust-src" ];
        };
        nightlyCargo = pkgs.writeShellScriptBin "cargo-nightly" ''exec ${nightly}/bin/cargo "$@"'';
      in {
        devShells.default = pkgs.mkShell {
          packages = [
            stable
            nightlyCargo
            pkgs.just
            pkgs.lefthook
            pkgs.python3
            pkgs.git
            pkgs.cargo-llvm-cov
            pkgs.cargo-mutants
            pkgs.cargo-deny
            pkgs.cargo-vet
            pkgs.cargo-machete
            pkgs.cargo-semver-checks
            pkgs.cargo-fuzz
            pkgs.mdbook
            pkgs.lychee
          ];
          shellHook = ''
            lefthook install >/dev/null 2>&1 || true
            echo "Love dev shell: run 'just check' (fast) or 'just ci' (full)."
          '';
        };
      });
}
