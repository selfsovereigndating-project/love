# SP1 signature workloads (throwaway)

```sh
cargo prove install-toolchain        # once
cd script && cargo build --release
../target/release/main passport-rsa execute     # cycles only
../target/release/main passport-rsa core        # core STARK proof
../target/release/main passport-rsa compressed  # recursively compressed proof
```

Cases are defined in `../sigcase/src/lib.rs`. The workspace patches `sha2`, `rsa` and `p256` with the SP1 6.10 accelerated forks.
