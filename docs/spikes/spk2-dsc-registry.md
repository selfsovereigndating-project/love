# Design note: a public registry of document signer certificates

**Status:** proposal from spike P0.SPK.2, 2026-12-19, to be checked against the threat model before it changes PLAN §8.3 or LP-30. **Problem:** the on-device registration proof π_reg verifies two signatures: the document signer's over the SOD, and the CSCA's over the document signer certificate (DSC). The second is often the most expensive part of the proof, because CSCA keys are usually the largest in the chain (RSA-4096, P-384, brainpoolP384/512r1). In the [spike measurements](spk2-zk-proof.md), the P-384 CSCA signature alone was 15.9 M of the 16.1 M zkVM cycles of an EC passport.

## Idea

A DSC is public data. It is printed into every document of its batch (inside the SOD), shared by thousands to millions of documents, and many states publish their DSCs in the ICAO PKD anyway. Checking it against the CSCA master list therefore needs no zero knowledge. It can happen once per DSC, in the open, instead of once per user inside every proof.

1. **DSC registry.** Anchors keep a second sparse Merkle tree whose leaves are DSC public keys (with algorithm, curve, validity and the CSCA they chain to). A DSC enters the tree only after an anchor has verified its chain to the threshold-signed CSCA master list (PLAN §8.3) with ordinary code. Roots are finalized per epoch like personhood-registry roots: at least two thirds of the anchors listed in the network's genesis or policy sign the same root (LP-31).
2. **Feeding it.** DSCs come from the ICAO PKD and national publications, loaded by maintainers' tooling, and from users: when the app reads a chip whose DSC is not in the current root, it submits that DSC through a relay (as with registration) and waits for the next epoch.
3. **Smaller π_reg.** The proof shows that the SOD is signed under a DSC key that is a leaf of a recent DSC root, with a Merkle path of hashes instead of a CSCA signature check. Everything else stays: DG1 match, age, expiry, N_doc, the commitment C.
4. **Issuer disclosure.** Unchanged in meaning. Below the K threshold the proof reveals only membership in the whole DSC tree ("other"). Above it, it reveals the leaf, and so the issuing certificate, as PLAN §8.3 already allows.
5. **Revocation and curve suspension** get simpler: a revoked DSC, or every DSC on a suspended curve, is removed from the next root. Entries proven against an older root are handled by the periodic re-proof (P1.ZK.12).

## What it saves

The CSCA signature leaves the phone entirely. In the spike workloads:

| Passport path | Before (SP1 cycles) | After | Remaining signature |
|---|---|---|---|
| RSA-2048 DS, RSA-4096 CSCA | 1.0 M | about 0.35 M | RSA-2048 |
| P-256 DS, P-384 CSCA | 16.1 M | about 0.25 M | P-256 |
| brainpoolP384r1 DS and CSCA | 22.5 M | about 11 M | brainpoolP384r1 |

The DS signature stays on the phone, so curves without an accelerator, used for DS keys, remain the open problem (see the spike report). But the cost now scales with one signature, usually the smaller key, instead of two.

## Threats to check

- **A forged DSC enters the tree.** Its chain check is deterministic and public, so any anchor or auditor can recheck every leaf against the master list. A root needs two thirds of the listed anchors, the same assumption the personhood registry already makes. A wrong root is evidence of misbehaviour, not a silent failure.
- **Submitting a new DSC reveals interest in one batch.** Relayed submission hides the network address, and preloading from the PKD makes user submissions rare. Small batches are what K already protects; the note adds no new disclosure.
- **Availability.** A user whose DSC is missing waits one epoch, as registration batching already makes them do. Onboarding can read the chip early and submit the DSC before the user finishes the other steps.
- **Post-quantum.** The tree is hash-based. No new pairing or trusted setup is involved.
- **Governance.** The master list stays threshold-signed by maintainers. The DSC tree adds no new authority, only a cache of checks anyone can repeat.

## Next steps

1. Review against the threat model (P0.SEC.1, #86); if it holds, update PLAN §8.3 and LP-30 (registration) and add a task for the DSC registry next to P1.ZK.3.
2. Measure the reduced π_reg in the chosen proof system (spike report, open item 1).
