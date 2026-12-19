# RISC Zero signature workloads (throwaway)

There is no aarch64-linux RISC Zero toolchain, and the macOS host needs the Metal toolchain. So the guest is built on macOS, and the host runs on the CPU in a Linux container:

```sh
rzup install                                                   # once, on macOS
RISC0_SKIP_BUILD_KERNELS=1 cargo build --release -p methods    # guest ELF
cp target/riscv-guest/methods/sig/riscv32im-risc0-zkvm-elf/release/sig.bin /tmp/sig.bin
docker run --rm --memory 7g -e SIG_ELF=/s/sig.bin -e SEG_PO2=18 -e CARGO_TARGET_DIR=/w/r0/target-linux \
  -v "$PWD/..":/w -v /tmp:/s rust:1.97-bookworm \
  bash -c 'cd /w/r0 && cargo build -q --release -p host && ./target-linux/release/host passport-rsa composite'
```

Modes: `execute` (cycles only), `composite`, `succinct`. `SEG_PO2=18` is needed to stay under 7 GB: the default of 20 runs out of memory. The guest patches `sha2`, `rsa`, `p256` and `crypto-bigint` with the RISC Zero forks.
