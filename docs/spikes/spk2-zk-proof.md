# P0.SPK.2: ZK document proof on phones

**Status:** first lab part done (2026-12-18): hashing and RLN measured on a desktop ARM machine, open circuits surveyed. Not yet done: signature verification inside the proof, zero-knowledge (hiding) mode, recursion, NFC reading and the three reference phones. **Recommendation so far:** keep the transparent hash-based system as the default (ADR-0002 §6). Its hashing cost is negligible, and its proof size is the problem to solve. Code and raw results: [`spikes/spk2-zk-proof`](../../spikes/spk2-zk-proof/README.md).

## Question and go criterion

The question (IMPLEMENTATION_PLAN, P0.SPK.2) is which proof system can produce the registration proof π_reg and the RLN proof on phones. The go criterion:
- π_reg in at most 30 s on a mid-range phone and 60 s on the €150 phone;
- RLN in at most 1.5 s;
- at most 25 MB added to the app;
- proof sizes and verification times recorded for every candidate, as input to the stub budget (P1.DISC.11, issue #73).

## What π_reg has to compute

The registration proof needs three kinds of work.

**SHA-256 hashing:**
- the document's data groups (DG1, and others where they are bound);
- the eContent (LDS security object);
- the signed attributes;
- the document signer certificate's TBS part.

This comes to about 40–100 compressions per document, depending on its size and on whether it uses SHA-256 or SHA-384/512.

**Two signature checks:**
- the document signer's signature over the signed attributes;
- the CSCA's signature over the document signer certificate.

Both use RSA-2048/3072/4096, or ECDSA over P-256, P-384, brainpoolP256/384/512r1. They are non-native to every proof field, and they dominate cost in every published circuit.

**The Love-specific parts:** the age and expiry comparisons, N_doc, the commitment C, and the issuer disclosure above K. These are small.

## Method

A throwaway Rust crate runs two systems on an Apple M2 Pro (ARM64, 16 GB). The workload is SHA-256 compressions, plus an RLN-shaped circuit.

**Plonky3 uni-stark 0.9.0-rc.2** (transparent, FRI over BabyBear, Keccak Merkle commitments):
- uses the upstream `p3-sha256-air`, one compression per trace row, 7,728 columns;
- the FRI blowup and query count were varied at about 100 conjectured bits of security, with 16 bits of grinding.

**arkworks Groth16 on BN254 0.6** (pairing-based, per-circuit trusted setup):
- the SHA-256 gadget over N blocks, with the digest as a public input;
- the RLN circuit: a Poseidon Merkle path of depth 20, the share `y = a0 + a1·x` and the nullifier.

Universal-setup systems (Noir with UltraHonk, halo2) were not built in this part. Their numbers below come from published benchmarks.

## Results

| System | Circuit | Prove | Verify | Proof | Peak RAM | Key or setup |
|---|---|---|---|---|---|---|
| Plonky3 STARK, blowup 2, 100 queries | SHA-256 ×128 | 38 ms (1 thread) | 13 ms | 3.25 MB | 31 MB | none |
| Plonky3 STARK, blowup 16, 25 queries | SHA-256 ×128 | 105 ms | 9 ms | 0.92 MB | – | none |
| Groth16 BN254 | SHA-256 ×16 (662 k constraints) | 7.0 s (1 thread), 1.4 s (all cores) | <1 ms | 128 B | – | 139 MB proving key |
| Groth16 BN254 | SHA-256 ×64 (2.65 M constraints) | 8.5 s (all cores) | 1 ms | 128 B | 1.4 GB | 555 MB proving key |
| Groth16 BN254 | RLN, depth 20 (5.6 k constraints) | 70 ms | 1 ms | 128 B | – | 1.2 MB proving key |

Three findings:
- **Hashing is cheap in a STARK.** 128 compressions, more than a document needs, take under 0.1 s on one desktop core. Even at a phone that is 3–5 times slower, that leaves almost all of the 30 s budget for the signature checks. In Groth16, the same hashing alone would take tens of seconds on a phone. Its proving key (555 MB) breaks the 25 MB app budget unless it is downloaded separately, which happens on first registration.
- **A raw STARK proof is far too large.** Size is roughly columns × queries × 4 bytes, so the 7,728-column SHA-256 AIR gives 0.9–3.3 MB. Recursion into a narrow verifier AIR is needed to shrink it. Published Plonky3 and Stwo recursive proofs are around 100–300 kB. That still does not fit a 4 kB stub, so π_reg cannot travel in stubs under any transparent system. Anchors verify and keep it, and stubs carry only the commitment and the anchor's attestation (issue #73, P1.DISC.11).
- **RLN fits easily.** At 70 ms in Groth16 it is far under 1.5 s. The same Poseidon2 work in a STARK is a few dozen permutations, which is smaller still. That gives RLN a choice of systems. A pairing-based RLN would add the ADR-0002 risk for a short-lived proof, so the hash-based system is preferred here too, unless its proof size hurts the message envelope (LP-50).

## Published numbers for the signature part

- **ZKPassport** ([circuits](https://github.com/zkpassport/circuits), Apache-2.0, Noir with UltraHonk, universal KZG setup):
  - sub-circuits of 74–205 k gates prove in 1.0–6.4 s on a laptop;
  - the outer aggregation circuit (3.0 M gates) needs 37–87 s and 3.85 GB, too much for a 4 GB phone ([independent measurement](https://github.com/smart-social-contracts/ic-passport-proof/pull/6)).
- **Rarimo** ([Circom](https://github.com/rarimo/passport-zk-circuits) and [Noir](https://github.com/rarimo/passport-zk-circuits-noir), MIT):
  - the Noir circuits report about 60 s for brainpoolP512r1 and 67 s for secp521r1 on Android, using 2.7–2.9 GB of RAM;
  - this misses the €150 budget for the largest curves.
- **Self / OpenPassport** (Circom, Groth16): its own code is MIT, but it builds on GPL circomlib, so it is not reusable directly under the permissive-only rule.
- **Mopro** ([performance pages](https://zkmopro.org/docs/0.2/performance/)) shows the usual mobile gap: Noir Keccak-256 takes 1.3 s on a Pixel 6 and 0.35 s on iOS.

None of these circuits is hash-based. ZKPassport and Rarimo's Noir circuits are the closest reusable logic: the ASN.1 parsing, the DG and eContent offsets, and the per-country signature-scheme coverage. Porting that logic to a STARK backend is the main cost of the hash-based path.

## Open before the go decision

1. **Signature verification in a STARK.** Measure RSA-2048/4096 and ECDSA (P-256, brainpoolP384r1/P512r1) verification: either as Plonky3 AIRs with lookup-based big-integer arithmetic, or in a STARK zkVM with precompiles (OpenVM, SP1). Measure the worst curve on the €150 phone class.
2. **Hiding mode.** Plonky3's uni-stark as measured is not zero-knowledge. Rerun with the hiding FRI PCS and random trace padding, and record the overhead.
3. **Recursion.** Measure the proof size and phone time after one recursive compression step, and record the anchor's verification cost.
4. **Chaining.** Bind the compression rows into whole messages, with the outputs feeding the signature checks, through lookups or a permutation argument.
5. **Devices.** Read NFC on Dutch and German ID cards and passports, and run on the three reference phones. This needs the device lab (P0.QA.3).
6. **App size.** Build the prover as a mobile library and measure what it adds to the binary.

**Fallback:** unchanged from the plan. Use another proof system, or split proving across onboarding: hash and per-signature sub-proofs at scan time, aggregated later on Wi-Fi and power. A pairing-based system is used only if the hash-based one misses the budgets, with a planned migration (ADR-0002 §6).
