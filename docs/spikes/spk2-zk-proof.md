# P0.SPK.2: ZK document proof on phones

**Status:** two lab parts done. On 2026-12-18, hashing and RLN were measured on a desktop ARM machine and open circuits were surveyed. On 2026-12-19, signature verification was measured in two STARK zkVMs, and ZKPassport's Noir circuits were sized and timed with UltraHonk. Later the same day, Plonky3's hiding (zero-knowledge) mode was measured. Not yet done: hand-written signature AIRs, NFC reading and the three reference phones. **Recommendation so far:** for 1.0, ZKPassport's circuits on UltraHonk with a public DSC registry. That fits the phone budget by estimate, under the ADR-0002 §6 exception for pairing-based systems. The transparent hash-based system stays the migration target: hashing in it is cheap, but curves without an accelerator are not yet. Code and raw results: [`spikes/spk2-zk-proof`](../../spikes/spk2-zk-proof/README.md).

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

## Signature verification in STARK zkVMs

The same guest program runs in two STARK zkVMs: SP1 6.10 (built on Plonky3) and RISC Zero 3.2. Both are transparent, with no pairing in the core proof. The program checks:
- RSA PKCS#1 v1.5 signatures (2048 and 4096 bits);
- ECDSA signatures over P-256, P-384 and brainpoolP384r1;
- three passport-shaped combinations. Each has a 3 kB eContent hash, a document signer signature over 104 bytes of signed attributes and a CSCA signature over a 1 kB TBS:
  - **RSA:** RSA-2048 document signer, RSA-4096 CSCA;
  - **EC:** P-256 document signer, P-384 CSCA;
  - **brainpool:** brainpoolP384r1 for both.

Both use their projects' accelerated crate forks: SP1 for `sha2`, `rsa` and `p256`; RISC Zero also for `crypto-bigint`. Neither accelerates P-384 or brainpool, so those run as plain RISC-V code.

SP1 proving ran natively on the M2 Pro (16 GB). RISC Zero proving ran in a Linux container on the same machine, using its 12 cores and 8 GB. RISC Zero has no ARM64 Linux toolchain, and its macOS prover needs Metal.

**Cycles** (millions of RISC-V cycles; the same everywhere, unlike time):

| Workload | SP1 | RISC Zero |
|---|---|---|
| RSA-2048 | 0.27 | 0.16 |
| RSA-4096 | 0.69 | 0.26 |
| ECDSA P-256 | 0.12 | 0.25 |
| ECDSA P-384 (not accelerated) | 15.9 | 62.2 |
| ECDSA brainpoolP384r1 (not accelerated) | 11.2 | 57.1 |
| Passport, RSA path | 1.0 | 1.0 |
| Passport, EC path | 16.1 | 63.2 |
| Passport, brainpool path | 22.5 | 114.7 |

The SHA-256 of 4 kB takes 0.08 M cycles in SP1 but 0.62 M in RISC Zero. That suggests RISC Zero's `sha2` accelerator was not active in this build. It hardly matters next to the signatures.

**Proving the RSA passport path** (about 1 M cycles):

| System | Proof kind | Time | Peak RAM | Proof |
|---|---|---|---|---|
| SP1, CPU | core (one STARK per shard) | 27 s | 5.3 GB | 2.9 MB |
| SP1, CPU | compressed (recursive) | 70 s | 6.0 GB | 1.3 MB |
| RISC Zero, CPU, 2^18-cycle segments | composite | 136 s | 2.4 GB | 1.3 MB |
| RISC Zero, CPU, 2^18-cycle segments | succinct (recursive) | 223 s | 2.4 GB | 223 kB |

**The EC and brainpool paths did not prove** on this machine:
- SP1 was killed after 10 minutes of a P-384 proof, with a peak memory footprint of 39 GB.
- RISC Zero ran out of memory with its default 2^20-cycle segments. Smaller segments would fit, but at its measured rate of about 7.5 k cycles/s, the 63 M-cycle EC path would take about 2.3 hours.

Four findings:
- **Generic zkVMs miss the phone budget even in the best case.** The cheapest document, RSA with accelerators, takes 27 s on a desktop with 5 GB of RAM. A mid-range phone is roughly 3–5 times slower and has 6–8 GB shared with the OS. That projects to 1.5–2.5 minutes, against a budget of 30 s.
- **Curves without an accelerator are out of reach.** P-384 and brainpool cost 15–60 times the RSA path in cycles. Several EU issuers use brainpool curves, and a large share of other issuers use ECDSA. These curves cannot be left out.
- **The cost is in non-native field arithmetic,** not in hashing or RSA. An accelerated curve costs about 0.1–0.25 M cycles; the same arithmetic as plain RISC-V costs 11–62 M. So the hash-based path needs dedicated big-integer and elliptic-curve AIRs: hand-written, or as zkVM precompiles for each curve in use (P-384, brainpoolP256/384/512r1).
- **Recursion gets the proof down to about 220 kB,** in RISC Zero's succinct receipt. That matches the 100–300 kB estimate from the first part. The stub conclusion stands: anchors keep π_reg, and stubs carry only a commitment.

## Baseline: ZKPassport's circuits on UltraHonk

[ZKPassport](https://github.com/zkpassport/circuits) (Apache-2.0) splits the registration proof into sub-circuits:
- **`dsc`:** the CSCA's signature over the DSC;
- **`id-data`:** the document signer's signature over the signed attributes;
- **`integrity`:** the data-group and eContent hashes;
- small disclosure circuits.

They use Noir with UltraHonk, a universal-setup system: KZG commitments on BN254, so pairing-based, with no per-circuit ceremony. The circuits were compiled with the versions the repository pins (nargo 1.0.0, bb 6.0.0) to get their sizes. Proving time depends on size, not on what the gates compute. So it was calibrated on the same machine with a synthetic circuit of 81 k–651 k gates. Raw data and commands: [`spikes/spk2-zk-proof/noir`](../../spikes/spk2-zk-proof/noir/README.md).

| ZKPassport circuit | Gates |
|---|---|
| Integrity (SHA-256 data groups and signed attributes) | 78 k |
| Document signer signature, RSA-2048 / RSA-4096 | 142 k / 235 k |
| Document signer signature, P-256 or brainpoolP256r1 | 178 k |
| Document signer signature, P-384 or brainpoolP384r1 | 326 k |
| Document signer signature, brainpoolP512r1 | 486 k |
| CSCA signature over the DSC, RSA-4096 / P-384 | 228 k / 376 k |

| Calibration circuit | Prove, write key and verify | Peak RAM | Proof |
|---|---|---|---|
| 163 k gates | 0.85 s | 0.38 GB | 14.6 kB |
| 326 k gates | 1.5 s | 0.69 GB | 14.6 kB |
| 651 k gates | 3.1 s | 1.38 GB | 14.6 kB |

Assembled, a registration proof using the DSC registry ([design note](spk2-dsc-registry.md)) has the worst-case document signer signature (486 k), integrity (78 k), and the age, expiry and commitment logic plus a registry Merkle path (well under 100 k). That is about 650 k gates: **about 3 s and 1.4 GB on the desktop, and roughly 10–15 s on a mid-range phone at a 3–5× slowdown.** Without the registry, the CSCA circuit adds up to 376 k gates, about 5 s on the desktop. Both are inside the budget.

Anchors can verify the 3–4 sub-proofs separately (about 15 kB each), so no recursive aggregation is needed on the phone. ZKPassport's own outer aggregation circuit (3 M gates, 3.85 GB) is the part that does not fit phones, and this design drops it.

The catch is ADR-0002: UltraHonk's soundness rests on pairings, which the advisory names, so it is not post-quantum sound. For the registration proof this is the case ADR-0002 §6 foresees: the hash-based system misses the budget, so a pairing-based one may be used, with system IDs on proofs, per-system registry roots and a planned migration. The risk is bounded, because π_reg protects soundness at registration time, not the privacy of past data. A future quantum attacker could forge registrations, but could not de-anonymize existing ones: UltraHonk proofs are zero-knowledge regardless of pairings.

## Zero-knowledge mode in Plonky3

The Plonky3 STARK measured above is not zero-knowledge: its Merkle leaves and FRI codewords leak trace data. On 2026-12-19 the same SHA-256 AIR, hashes and FRI parameters ran in Plonky3's hiding mode (`stark_zk`):
- `MerkleTreeHidingMmcs`, which salts every leaf with 4 BabyBear elements (about 124 bits) from the OS RNG;
- `HidingFriPcs` with 4 random codewords, which also commits the trace over a domain twice as large.

Apple M2 Pro, all cores, median of 3 runs. Raw data: `results/stark-zk.jsonl`.

| Compressions | FRI | Prove, plain → hiding | Peak RAM, plain → hiding | Proof, plain → hiding | Verify |
|---|---|---|---|---|---|
| 128 | blowup 4, 50 queries | 44 → 102 ms (2.3×) | 37 → 60 MB | 1.70 → 1.74 MB (+2 %) | 11 ms, unchanged |
| 128 | blowup 16, 25 queries | 105 → 262 ms (2.5×) | 83 → 155 MB | 0.92 → 0.94 MB (+3 %) | 9 ms, unchanged |
| 128 | blowup 2, 100 queries | 37 ms → **refused** | – | – | – |
| 512 | blowup 2, 100 queries | 100 → 341 ms (3.4×) | 59 → 223 MB | 3.28 → 3.35 MB (+2 %) | 14 ms, unchanged |
| 512 | blowup 4, 50 queries | 136 → 366 ms (2.7×) | 86 → 168 MB | 1.71 → 1.75 MB (+3 %) | 11 ms, unchanged |
| 512 | blowup 16, 25 queries | 391 → 988 ms (2.5×) | 274 → 555 MB | 0.93 → 0.96 MB (+3 %) | 9 ms, unchanged |

Three findings:
- **Hiding costs 2.3–3.4 times the proving time and about twice the memory,** and almost nothing in proof size or verification. For the hashing part of π_reg that is still well under a second on the desktop, so hiding does not change the budget picture: the signature checks remain the problem.
- **Small traces cannot be hidden at many queries.** At 128 rows and 100 queries the prover refuses with `HidingBudgetExceeded`: the random masks must be taller than the number of opened points (queries × opening points × extension degree) or they leak. A hidden trace must therefore be padded to a minimum height, or use fewer queries with a larger blowup. This matters for small circuits such as RLN, where padding sets the floor on proving time.
- **The zkVM numbers above are not zero-knowledge either.** SP1 and RISC Zero's STARK receipts are hiding only after their Groth16 wrapping, which is pairing-based. A transparent zero-knowledge zkVM proof would pay a similar factor on top of the measured times.

## Open before the go decision

1. **Take the CSCA signature off the phone.** A public registry of document signer certificates, checked once in the open, leaves only the document signer's signature in π_reg ([design note](spk2-dsc-registry.md)). For the EC path that is 16.1 M cycles down to about 0.25 M.
2. **Dedicated signature circuits.** Build or adopt non-native big-integer and elliptic-curve AIRs for the curves in use, either in Plonky3 directly or as zkVM precompiles. Measure them against the published Noir/UltraHonk numbers (Rarimo: about 60 s for brainpoolP512r1 on Android). If no transparent option gets the worst curve near 60 s on the €150 phone, take the fallback below.
3. **Hiding mode.** Measured for the SHA-256 AIR (above): 2.3–3.4× proving time and about 2× memory. Still open: the overhead on the signature circuits once they exist, the minimum padded height for RLN at the chosen query count, and a security review of the hiding parameters (salt size, number of random codewords).
4. **Recursion on the phone.** Desktop recursion is measured above (about 220 kB, 1.6–2.6 times the base proving time). Phone time and the anchor's verification cost are still open.
5. **Chaining.** Bind the compression rows into whole messages, with the outputs feeding the signature checks, through lookups or a permutation argument.
6. **Devices.** Read NFC on ID cards and passports of at least two EU member states, covering at least one issuer that signs with brainpool curves, one with RSA and one with NIST curves, so the worst-case signature path is measured, and run on the three reference phones. This needs the device lab (P0.QA.3).
7. **App size.** Build the prover as a mobile library and measure what it adds to the binary.

**Current direction:** ZKPassport's circuits on UltraHonk, with the DSC registry, as the 1.0 registration proof under the ADR-0002 §6 exception. The hash-based system remains the migration target once dedicated curve circuits make it fast enough. The decision ADR follows the phone runs.

**Fallback:** use another proof system, or split proving across onboarding: hash and per-signature sub-proofs at scan time, aggregated later on Wi-Fi and power. Per-signature proofs bound memory, and the CSCA proof can be shared by every holder of the same document signer certificate. A pairing-based system is used only if the hash-based one misses the budgets, with a planned migration (ADR-0002 §6).
