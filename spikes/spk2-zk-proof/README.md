# Spike P0.SPK.2: ZK proof systems (throwaway)

Report: [`docs/spikes/spk2-zk-proof.md`](../../docs/spikes/spk2-zk-proof.md).

```sh
cargo build --release
./target/release/stark 128                     # Plonky3 STARK, 128 SHA-256 compressions
BLOWUP=4 QUERIES=25 ./target/release/stark 128 # FRI parameters
./target/release/stark_zk 128                  # the same in hiding (zero-knowledge) mode
./target/release/groth16 16                    # Groth16 BN254, SHA-256 over 16 blocks
./target/release/groth16 rln                   # Groth16 RLN, Merkle depth 20
```

Each run prints one JSON line. Raw results from an Apple M2 Pro are in `results/desktop.jsonl` and, for hiding mode, `results/stark-zk.jsonl`. Thread count: `RAYON_NUM_THREADS`.

## Signature verification in a STARK zkVM

`sigcase/` holds the shared workloads: RSA-2048/4096 PKCS#1 v1.5, ECDSA P-256, P-384 and brainpoolP384r1, and passport-shaped combinations. `sp1/` and `r0/` run them in SP1 6.10 and RISC Zero 3.2; see the README in each. Raw results: `results/sp1-*.jsonl` and `results/r0-*.jsonl`.
