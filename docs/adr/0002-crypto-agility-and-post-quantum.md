# ADR-0002: Cryptographic agility and the post-quantum response

- **Status:** proposed
- **Date:** 2026-12-16
- **Affects:** PLAN §7 (cryptography inventory), §8, §9.5, §11.1; LP-10, LP-20, LP-30, LP-31, LP-32, LP-52; spike P0.SPK.2

## Context

### What happened

On 2 December 2026 the NSA published a cybersecurity advisory, *Immediate Actions to Push Toward Post-Quantum*, with a press release and a joint statement from ONCD, NSA and CISA. As reported by the sources below, it:

- asks operators to inventory their cryptography and flag anything outside CNSA 1.0 and 2.0, naming among others elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman groups and pairing-based cryptography;
- cites discoveries responsibly disclosed by frontier AI companies that affect some cryptography in use, while saying the threat is not immediate and widespread;
- accepts RSA-3072 and P-384 as interim choices for roots of trust, and points to ML-KEM and ML-DSA as the destination.

The advisory does not name P-256 or Curve25519, and publishes no attack. Readings differ. Filippo Valsorda concludes that 256-bit elliptic curves (P-256, and Curve25519 with X25519 and Ed25519) are likely broken or much weaker than thought, probably by a classical attack, since no quantum progress is cited. Others, such as Jonas Nick, find the evidence thin, noting that P-384 is still recommended. The industry is moving anyway: Chrome plans to stop trusting CA keys on P-256 from 15 March 2027, Mozilla is considering similar steps, Android 17 adds ML-DSA-65 and ML-DSA-87 to Keystore (hardware-backed on supported devices), and iOS 26 CryptoKit offers ML-KEM and ML-DSA, with Secure Enclave support.

**Not yet checked against the primary text:** the advisory PDF could not be fetched (HTTP 403). Everything above comes from the press coverage and analyses listed under Sources. This ADR stays *proposed* until someone reads the advisory itself.

### Where Love is exposed

The plan's v1 inventory (PLAN §7) leans on exactly the primitives in question:

| Use | Plan v1 | Exposure |
|---|---|---|
| Identity and rotation keys (LP-30) | Ed25519 | flagged (EdDSA; 256-bit curve) |
| Device keys in secure hardware | P-256 (ES256) | flagged; most deployed phone hardware offers only P-256 among classical curves |
| Node keys in TLS raw public keys (LP-20) | Ed25519 | flagged |
| Encryption: HPKE, likes, media keys | X-Wing (X25519 + ML-KEM-768) | holds while ML-KEM holds: this is what the hybrid was for |
| TLS key exchange (LP-20) | not yet specified | classical-only exchange would be exposed to harvest-now, decrypt-later |
| MLS chat (LP-52) | X-Wing suite, `0x0003` (X25519, Ed25519) as fallback | the fallback is exposed |
| ZK proofs (LP-31, LP-32) | Groth16, decided in spike P0.SPK.2 | pairing-based, flagged; on BN254 also already below 128-bit security |
| Identity documents (LP-31) | ECDSA or RSA chosen by each issuing state, often on 256-bit curves | outside our control |
| Hashes, AEAD, password hashing | BLAKE3, ChaCha20-Poly1305, Poseidon, Argon2id | not affected |

Two failure modes matter, and they differ. A broken **key exchange** exposes recorded traffic later, so it must be fixed before anything ships. A broken **signature** lets an attacker forge from the moment of the break on, but does not reveal past secrets: for Love that means forged records, forged key events, fake registrations or budget bypass. Groth16 proofs are perfectly zero-knowledge, so even a broken curve would not de-anonymize proofs already made; the risk there is forged proofs, not lost privacy.

## Decision

### 1. Agility before anything else
- Every algorithm is named by an identifier, never implied: COSE `alg` for signatures, HPKE suite IDs for encryption, MLS cipher suites, TLS groups and signature schemes, and a proof-system ID on every proof. LP-10 holds the registry.
- Each network's genesis (LP-33) lists the algorithms it accepts, with sunset dates. Retiring an algorithm is a policy update plus a versioned protocol change, never a flag day.
- A record signed with an algorithm past its sunset date is rejected.

### 2. Key establishment: hybrid post-quantum everywhere, no classical-only path
- HPKE keeps X-Wing (X25519 + ML-KEM-768).
- LP-20 requires hybrid TLS 1.3 key exchange (X25519MLKEM768). There is no classical-only fallback, including inside the WebSocket tunnel.
- LP-52 drops the `0x0003` fallback: chat runs only on a post-quantum hybrid MLS suite.
- ML-KEM-768 stays the default. ML-KEM-1024 (the CNSA 2.0 level) is an open question below.

### 3. Signatures: composite ML-DSA everywhere
- Target: a composite signature of ML-DSA-65 and a classical signature, valid only if both verify, for identity and rotation keys, device keys, node keys, witnesses, labelers, release signing and the threshold signatures on trust lists.
- The classical half is a hedge against flaws in the younger ML-DSA, not the main protection. Which curve it uses is an open question below.

### 4. Device keys: hardware where it can, honest fallback where it can't
- Where the platform offers ML-DSA in secure hardware (iOS 26 and later, Android 17 and later on supported hardware), both halves of the composite live in hardware.
- Elsewhere (older phones, TPMs, browsers), the classical half stays in hardware (P-256, or P-384 where the hardware has it) and the ML-DSA half is a software key encrypted at rest under a hardware-bound key. A thief then needs both the encrypted key and use of the hardware key. Clients record which mode a device key uses, and the person can see it.

### 5. Key event logs: keep pre-rotation, commit to composite next keys
- Next-key commitments are digests, which no curve break affects. Rotation therefore stays the escape hatch: when an algorithm falls, identities rotate to a new suite using keys they committed to earlier.
- For that to work, next keys are composite from inception, so the committed key is never a classical-only key.

### 6. Zero-knowledge proofs: decide with post-quantum soundness on the table
- Spike P0.SPK.2 gains a criterion: soundness that does not rest on pairings. It evaluates at least one hash-based, transparent-setup system (STARK or FRI-based) next to Groth16. A transparent setup would also remove the trusted-setup ceremony.
- If Groth16 is kept for 1.0 on performance grounds, proofs carry their system ID, registry roots are kept per system, and the risk is written down in PLAN §11.1 with a migration plan.

### 7. Identity documents: what we can and can't do
- Issuer signatures are chosen by states and last as long as their documents, up to ten years. Love can't change them.
- The trust list records each issuer certificate's algorithm and curve. A network's policy can suspend a curve or an issuer through the existing threshold-signed trust-list update.
- The residual risk is stated plainly in PLAN §11.1: if issuer signatures on a curve can be forged, fake documents on that curve can register. Moving to post-quantum credentials (for example EUDI wallets, from 1.1) is the long-term answer.

### 8. Unchanged
BLAKE3, ChaCha20-Poly1305 with 256-bit keys, Poseidon and Argon2id stay. Quantum search only halves their effective strength, which their sizes allow for.

## Consequences

- **Bigger records.** ML-DSA-65 signatures are 3,309 bytes and public keys 1,952 bytes, against 64 and 32 for Ed25519. A card stub of about 500 bytes grows to about 4 KB, so syncing a shard of 10,000 stubs grows from about 5 MB to about 40 MB. That is a real cost for private-by-download discovery (LP-40) and needs its own measurement.
- **Bigger chat setup.** Post-quantum MLS key packages and welcomes are several kilobytes instead of a few hundred bytes.
- **Younger building blocks.** Composite signatures, ML-DSA in COSE and TLS, and post-quantum MLS suites are standardized or near it, but implementations are younger than the classical ones. Library choices become part of the spikes.
- **Uneven hardware.** Hardware ML-DSA exists only on recent phones. The software fallback is weaker than full hardware protection, and clients say so.
- **More to specify and test,** in return for not having to rush when the next primitive falls.
- PLAN §7, §9.5 and §11.1 and IMPLEMENTATION_PLAN need updating once this ADR is accepted (follow-ups below).

## Open questions

Each question has a proposed answer, open for discussion until this ADR is accepted.

**Which classical curve goes in the composite signature?**
*Proposal: P-384, except for device keys on hardware that offers only P-256, where the classical half stays P-256 in hardware (§4).*
The classical half is insurance against a flaw in ML-DSA, so it should come from outside the flagged group. Ed25519 is smallest but sits in that group, so its insurance may be worthless. Ed448 is strong but falls under the advisory's EdDSA flag as a class, has fewer libraries and no hardware support. P-384 is the advisory's own interim choice, exists in TPMs and Android's TEE, and has mature libraries. Its extra size (96-byte signatures) is noise next to ML-DSA-65's 3,309 bytes.

**Should card stubs use a smaller signature?**
*Proposal: keep ML-DSA-65 as the default and decide by measurement, with real shard sizes, once spike P0.SPK.2 has chosen a proof system. Reconsider FN-DSA once its standard is final and constant-time implementations exist.*
ML-DSA-44 saves only about 27 % at a lower security level. FN-DSA (Falcon-512, about 666 bytes) is five times smaller, but its standard is not final and its floating-point signing is hard to protect against side channels on phones. The binding proof may dominate anyway: Groth16 proofs are about 200 bytes, while hash-based proofs can be tens or hundreds of kilobytes, which would make the signature choice secondary.

**ML-KEM-768 or ML-KEM-1024?**
*Proposal: ML-KEM-768, through X-Wing in HPKE and X25519MLKEM768 in TLS. Moving to 1024 later is a versioned change under §1.*
768 is the mainstream choice, the only one X-Wing defines, and the best supported in libraries and platforms. 1024 adds margin and matches CNSA 2.0, which applies to national security systems; Love is not one. Using 1024 would need a different hybrid (for example with P-384) for 400 to 500 extra bytes per exchange.

**Can registry entries reveal the issuing country, to spot forgery waves and revoke leaked issuer keys?**
*Proposal: yes, under four safeguards, with the design goals restated to match. Entries carry the issuing certificate (and so the country), subject to the same threshold, so a leaked or broken issuer key can be revoked precisely. Periodic re-proof against the current trust list covers entries grouped as "other".*

What a country tag would add is narrower than it sounds. The issuing state can already recognize its citizens' entries, because it can compute `N_doc` from its own document data (PLAN §8.3), so it learns nothing new. Profiles stay unlinkable as long as binding proves membership in the whole registry. What is new is a country label on registry entries, visible to everyone, which could leak further through timing, network addresses and small groups. The safeguards close those paths:

- **A. Registry only, never on cards.** Binding always proves membership in the global registry, never in a per-country subset.
- **B. Relayed submission.** Clients submit registrations only through an anchor relay (LP-21), so no anchor sees both the network address and the entry.
- **C. Small groups grouped as "other".** The registration circuit reveals the country, or issuing certificate, only if the registry already holds at least K active entries for it (for example K = 1,000); otherwise it reveals "other". Registry counts are public, so the rule is deterministic and verifiable.
- **D. Delayed binding.** A card binds only to a registry root at least N epochs newer than its own registration, so it hides among every registration in that window. The cost is a short wait, for example a few hours, before a first card goes live.

Restated goals:

1. **Unlinkability:** nobody, the issuing state included, can link a profile to a document or to a nationality.
2. **Registry disclosure:** a registry entry may carry its issuing country or certificate only if it cannot be linked to a profile (A), to a network address (B), to a small group (C) or by timing (D).
3. **Aggregates:** registration counts per country may be published. This is a deliberate choice, because such counts can be politically sensitive; the threshold in C limits it.

This is more useful against a stolen issuing key, which is more likely than a broken curve, than against curve breaks. Without issuer data, registrations made with a stolen key stay valid forever; with it, a network expires exactly the affected entries. Encrypted tags counted per epoch by a threshold of anchors would hide labels better, but need much more machinery and, under this ADR, a homomorphic scheme on elliptic curves would itself be suspect, so they are not proposed.

## Revisit when

- the advisory's primary text has been read, or attack details are published;
- post-quantum MLS suites, ML-DSA in TLS or ML-DSA in COSE reach final standards or change materially;
- the ZK spike reports, or hardware ML-DSA becomes available on a platform Love targets.

## Follow-ups after acceptance

1. *(Applied in PLAN v0.7.)* PLAN §7: rewrite the cryptography inventory; §9.5: drop the MLS fallback; §11.1: add the document and proof-system residual risks; §8.3: the restated unlinkability goals and registry disclosure.
2. LP-10: algorithm registry, composite signatures, per-network accepted algorithms and sunsets.
3. LP-20: hybrid TLS key exchange required; node-key signature scheme.
4. LP-21 and LP-31: relayed registration submission; issuing-certificate disclosure threshold; delayed binding; periodic re-proof.
5. LP-30: composite identity, rotation and device keys; composite next-key commitments; `did:love` key types (this replaces the earlier proposal to publish P-256 keys).
6. LP-31 and LP-32: trust-list algorithm annotations; proof-system IDs; the outcome of P0.SPK.2.
7. LP-52: post-quantum hybrid MLS suite only.
8. *(Applied in IMPLEMENTATION_PLAN v0.6.)* P0.SPK.2: add the post-quantum soundness criterion and a hash-based candidate.
9. *(Applied in IMPLEMENTATION_PLAN v0.6, P1.DISC.11.)* A new measurement in the discovery work: stub size and shard-sync cost with post-quantum signatures.

## Sources

- Filippo Valsorda, [What to Make of the NSA Advisory](https://words.filippo.io/nsa-advisory/), 2 December 2026.
- [Is NIST P-256 Broken? Security Risks and What Comes Next](https://www.bitsight.com/blog/is-nist-p-256-elliptic-curve-broken), Bitsight.
- [NSA urges immediate post-quantum shift after AI labs report cryptography breakthroughs](https://www.csoonline.com/article/4256210/nsa-urges-immediate-post-quantum-shift-after-ai-labs-report-cryptography-breakthroughs.html), CSO Online.
- [The NSA's December 2026 Post-Quantum Advisory: what it says, who it covers, and the elliptic-curve question](https://pqc-security.org/articles/nsa-december-2026-post-quantum-advisory-elliptic-curves), PQC Security.
- [NSA Post-Quantum Advisory: Accelerate, Don't Panic](https://postquantum.com/security-pqc/nsa-post-quantum-advisory/), PostQuantum.com.
- Primary documents, not yet read: [advisory PDF](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), [NSA press release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/), [joint ONCD, NSA and CISA statement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/).
- Platforms: [Post-quantum cryptography in Android](https://blog.google/security/security-for-the-quantum-era-implementing-post-quantum-cryptography-in-android/), Google; [Quantum-secure cryptography on Apple devices](https://support.apple.com/en-au/guide/security/quantum-secure-cryptography-apple-devices-secc7c82e533/web), Apple.
- MLS: [Post-Quantum OpenMLS](https://cryspen.com/post/pq-openmls/), Cryspen; [MLS Cipher Suites with ML-KEM](https://www.ietf.org/archive/id/draft-ietf-mls-pq-ciphersuites-06.html), IETF draft.
