# Spike P0.SPK.2: ZK proof systems (throwaway)

Report: [`docs/spikes/spk2-zk-proof.md`](../../docs/spikes/spk2-zk-proof.md).

```sh
cargo build --release
./target/release/stark 128                     # Plonky3 STARK, 128 SHA-256 compressions
BLOWUP=4 QUERIES=25 ./target/release/stark 128 # FRI parameters
./target/release/groth16 16                    # Groth16 BN254, SHA-256 over 16 blocks
./target/release/groth16 rln                   # Groth16 RLN, Merkle depth 20
```

Each run prints one JSON line. Raw results from an Apple M2 Pro are in `results/desktop.jsonl`. Thread count: `RAYON_NUM_THREADS`.
