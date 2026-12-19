# Design note: a public registry of document signer certificates

**Status:** proposal from spike P0.SPK.2, 2026-12-19, checked against the [threat model](../threat-model.md) the same day (below). It changes PLAN §8.3 and LP-31 only once the changes that check requires are in. Until then it is a proposal. **Problem:** the on-device registration proof π_reg verifies two signatures: the document signer's over the SOD, and the CSCA's over the document signer certificate (DSC). The second is often the most expensive part of the proof, because CSCA keys are usually the largest in the chain (RSA-4096, P-384, brainpoolP384/512r1). In the [spike measurements](spk2-zk-proof.md), the P-384 CSCA signature alone was 15.9 M of the 16.1 M zkVM cycles of an EC passport.

## Idea

A DSC is public data. It is printed into every document of its batch (inside the SOD), shared by thousands to millions of documents, and many states publish their DSCs in the ICAO PKD anyway. Checking it against the CSCA master list therefore needs no zero knowledge. It can happen once per DSC, in the open, instead of once per user inside every proof.

1. **DSC snapshot.** A sparse Merkle tree whose leaves are DSCs, each with the full certificate (algorithm, curve, validity and the CSCA it chains to). The maintainers' tooling builds it from public sources only: the ICAO PKD and national publications. It ships with releases and with the threshold-signed trust-list updates (PLAN §8.3, O5). A DSC enters only if its chain to the master list verifies. Users never submit certificates.
2. **Two ways to prove the chain.** π_reg is split into sub-proofs bound together by a commitment to the DSC key, as ZKPassport already does. The commitment must be hiding: a domain-separated hash of the key and fresh randomness from the OS CSPRNG for every proof (R5). Otherwise, since the DSC set is public, anyone could test every certificate against it. One sub-proof shows that the SOD is signed under the committed key. A second shows that the key is valid, in one of two ways:
   - **Known DSC:** the key is a leaf of the current snapshot root, shown with a Merkle path of hashes, and the certificate is not in the trust list's revocation set (R3). DSCs of suspended issuers and curves are removed from the snapshot. Proofs are accepted against the current snapshot root or the one before it, for one grace period that covers relayed, epoch-batched submission (proposal: 48 hours after a new snapshot), and never against older roots. This is the cheap path.
   - **Unknown DSC:** the key's certificate is signed by a CSCA on the master list, shown by verifying that signature inside the proof. The proof also shows that the certificate is not on the trust list's revocation set, and that neither its issuer nor its curve is suspended (R3). This is today's path; it covers DSCs newer than the snapshot and issuers that publish nowhere.
3. **Everything else is unchanged:** DG1 match, age, expiry, N_doc and the commitment C.
4. **Issuer disclosure.** Unchanged in meaning. Below the K threshold the proof reveals only membership in the whole tree, or in the master list ("other"). Above it, it reveals the issuing certificate, as PLAN §8.3 already allows.
5. **Revocation and curve suspension** go through the threshold-signed trust list, as in PLAN §8.3. A revoked DSC, or every DSC on a suspended curve, is added to the trust list's revocation set and leaves the next snapshot. Both paths check the revocation set, so removing a leaf cannot be bypassed by the unknown path (R3). Entries proven against an older snapshot or trust list are handled by the periodic re-proof (P1.ZK.12).
6. **Waiting for the snapshot.** If the chip's DSC is not in the snapshot but was issued recently, the app waits for the next snapshot by default, since most DSCs reach the PKD within weeks. It takes the unknown path only after a set time (proposal: six weeks), for issuers known not to publish, or when the user asks for it (R4).

## What it saves

The CSCA signature leaves the phone entirely. In the spike workloads:

| Passport path | Before (SP1 cycles) | After | Remaining signature |
|---|---|---|---|
| RSA-2048 DS, RSA-4096 CSCA | 1.0 M | about 0.35 M | RSA-2048 |
| P-256 DS, P-384 CSCA | 16.1 M | about 0.25 M | P-256 |
| brainpoolP384r1 DS and CSCA | 22.5 M | about 11 M | brainpoolP384r1 |

The DS signature stays on the phone, so curves without an accelerator, used for DS keys, remain the open problem (see the spike report). But the cost now scales with one signature, usually the smaller key, instead of two.

A user with an unknown DSC pays for both signatures. On UltraHonk the worst case is about 1.04 M gates: brainpoolP512r1 document signer, P-384 CSCA, integrity and the rest. That is about 5 s on the desktop and an estimated 15–25 s on a mid-range phone, still inside the budget. Proving the sub-proofs one after another keeps peak memory under about 1 GB, which matters on the €150 phone.

## Threat-model check (2026-12-19)

Each tree the registry touches, with the result. The check found two changes the design needed, and two rounds of security review found three more. **The design above already includes them (R1–R5).** The threat model gets two new leaves, FRG.4 and STA.1.5, marked as conditional on adoption.

### Changes to the design

The first draft let anchors keep the tree and let users submit missing DSCs. The check found two problems with that, and two rounds of interim security review found three more. All five are fixed in the design above:

- **R1. The tree is computed, not trusted.** In the first draft, two thirds of the policy's anchors signing a root was enough. Today those anchors can only finalise which registrations exist: each π_reg still proves the CSCA chain itself against the maintainers' threshold-signed master list, so colluding anchors cannot admit a fake person. A trusted DSC root would let them add a DSC whose key they hold and register any number of fake adults.
  - *Fix:* every leaf carries the full certificate. The set is public and small (tens of thousands worldwide). Every verifier rebuilds the root from the leaves, checking each against the master list, and rejects a snapshot it cannot reproduce. A bad leaf is a self-contained fraud proof.
  - Soundness rests on the master list alone, as before, and the snapshot adds no authority.
- **R2. No user submissions.** When a user submits a DSC that no public source has, everyone learns that at least one holder of that batch is registering, even below K. Timing could also tie the submission to the registration that follows. Delays and preloading only made this rarer.
  - *Fix:* users never submit certificates. An unknown DSC takes the in-proof path, which reveals nothing new, and the snapshot grows only from public sources.
  - This also removes the timing attack and the risk of anchors censoring submissions, because there are none.

- **R3. Both paths check revocation.** Found in the security review. A DSC whose key has leaked is still validly signed by its CSCA. If revocation only removed it from the snapshot, an attacker would simply take the unknown path and keep registering. The unknown path therefore proves non-membership in the trust list's revocation set (a sorted Merkle tree of revoked certificates) and that the certificate's curve is not suspended. This is new: PLAN §8.3 today expires registry entries and suspends issuers and curves through the trust list, but has no revocation set that a proof can check. It needs a new trust-list format (LP-33, O5) and a new non-membership circuit.
- **R4. Wait instead of revealing recency.** Found in the security review. The unknown group is mostly every state's DSCs issued since the last snapshot. So taking the unknown path also says that the document is a few months old at most, and the issuing state knows which citizens got documents recently. That shrinks the anonymity set that STA.1.1 and STA.1.2 rely on, most in sparse regions and early on. By default the app therefore waits for the next snapshot (item 6). The unknown path is then mostly used for issuers that publish nowhere.
- **R5. A hiding commitment between sub-proofs.** Found in the second security review. A deterministic commitment to the DSC key would identify the certificate below K, by testing every public DSC against it, and would link registrations under the same DSC. It must use fresh randomness per proof, with a test that two proofs under the same DSC carry unlinkable commitments.

What is left is which path a registration took. The two sub-proofs have different verification keys, so the registry sees whether a DSC was in the snapshot. With R4, the unknown group is mostly issuers outside the PKD, plus users who chose not to wait. The app also takes the unknown path at random for a share of known DSCs as cover, about 10 %, at the cost of a slower proof for those users. The draw is made once per registration and kept for every periodic re-proof (P1.ZK.12). Otherwise, a user who takes the unknown path again and again, long after their DSC would have reached the snapshot, would stand out from cover users, whose draws vary. With a sticky draw, real and cover users behave the same at every re-proof. Hiding the path entirely needs one verification key for both, through a recursive wrapper over the sub-proofs. That is to be measured on phones before it is ruled out. This is residual STA.1.5.

### Tree by tree

| Tree | Effect of the registry | Result |
|---|---|---|
| BOT.1.1, FRG (fake adults) | A fake DSC in the snapshot would let anyone holding its key register | **mitigated by R1** (new leaf FRG.4) |
| FRG.1 (leaked document-signer key) | Revocation stays on the trust list; both paths check its revocation set, and the leaf also leaves the snapshot | unchanged, given R3 (the first draft weakened it) |
| FRG.2 (small issuer hidden in "other") | Unchanged; the re-proof uses the current snapshot | unchanged |
| SUP.6 (malicious trust-list update) | The master list stays the only authority; the DSC tree is a cache anyone can recompute (R1) | **unchanged:** no new authority. O5 still applies |
| STA.1.3 (nationality from the registry) | Below K, π_reg proves membership in the whole DSC tree and reveals no leaf | unchanged, given the hiding commitment (R5) |
| STA.1.2 (linking by timing) | No submissions, so no leaf arrival to correlate with a registration | unchanged (R2) |
| STA.1.5 (which path a proof took) | The registry sees whether the DSC was in the snapshot, which hints at the issuer and at a recently issued document | **residual:** reduced by waiting for the snapshot (R4) and random cover; a recursive wrapper would remove it (new leaf STA.1.5) |
| Issuer aggregates (PLAN §8.3, goal 3) | The snapshot comes only from public sources, so it says nothing about who registers | unchanged (R2) |
| ANC.3.3 (withholding roots) | The snapshot ships with releases and trust-list updates, not through anchors; an unknown DSC still registers by the in-proof path | unchanged |
| CRY.3 (forged proofs) | The known path drops the in-proof CSCA check, but the design adds circuits whose soundness matters: the commitment binding between sub-proofs, the Merkle path, revocation non-membership, the curve-suspension check, and possibly a recursive wrapper | **larger surface:** these circuits go on the list for review, negative tests and the audit (P3.SEC.3) |
| A8 (one human, one card) | Unchanged: N_doc, cooldown and binding are untouched | unchanged |

## Next steps

1. Update PLAN §8.3 and LP-31 (registration), with R1–R5 as requirements and the two-path π_reg. Name the new parts as requirements with tests: the revocation set in the trust-list format (LP-33, O5), the non-membership circuit, the hiding commitment and the Merkle-path circuit. Add a task for the snapshot tooling next to P1.ZK.3, and make the snapshot part of the trust-list update format (LP-33, O5).
2. Measure both paths in the chosen proof system on the reference phones (spike report, open items).
3. Choose the cover rate and the waiting time for STA.1.5 once real path frequencies are known, and measure a recursive wrapper that would hide the path.
