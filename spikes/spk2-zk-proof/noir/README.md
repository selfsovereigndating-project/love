# Noir / UltraHonk baseline (throwaway)

Tools: `nargo` 1.0.0 and `bb` 6.0.0 (`noirup -v 1.0.0`, `bbup -v 6.0.0`), the versions [zkpassport/circuits](https://github.com/zkpassport/circuits) pins.

**Gate counts of ZKPassport's circuits** (`results/noir-zkpassport-gates.jsonl`). From a clone of that repository:

```sh
nargo compile --package sig_check_id_data_tbs_1000_ecdsa_brainpool_512r1_sha512
bb gates -b target/sig_check_id_data_tbs_1000_ecdsa_brainpool_512r1_sha512.json
```

**Proving-time calibration** (`results/noir-calib.jsonl`). `calib/` is a chain of Poseidon2 permutations. Set the global `N` (the runs used 1100, 2200, 4400 and 8800, giving 81 k–651 k gates), then:

```sh
nargo execute
bb prove --write_vk --verify -b target/calib.json -w target/calib.gz -o target/p
```

UltraHonk proving time depends on the circuit size, not on what the gates compute, so these times stand in for ZKPassport's circuits of the same size. Times include writing the verification key and verifying. The first run of each size includes loading the CRS, which is why the `all` thread rows are slower.
