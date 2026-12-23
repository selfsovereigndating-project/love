# ADR-0002: Cryptographic agility and the post-quantum response

- **Status:** accepted, with changes after reading the advisory (P0.SEC.4)
- **Date:** 2026-12-18 (proposed 2026-12-16)
- **Affects:** PLAN §7 (cryptography inventory), §8, §9.5, §11.1; LP-10, LP-20, LP-30, LP-31, LP-32, LP-33, LP-52; spike P0.SPK.2

## Context

### What happened

On 2 December 2026 the NSA published a cybersecurity advisory, *Immediate Actions to Push Toward Post-Quantum* (PP-26-4956, version 1.0), with a press release and a joint statement from ONCD, NSA and CISA. **The advisory itself was read for this ADR on 2026-12-18.** It is a list of six actions for operators: inventory cryptography; move TLS to 1.3 with approved profiles; stand up post-quantum certificate authorities; replace certificates and code-signing keys; update software to enable post-quantum algorithms; and isolate and monitor what cannot be upgraded. What matters for Love:

- **The inventory flags** "algorithms not approved in CNSA 2.0 or CNSA 1.0", naming DSA, elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman groups and pairing-based cryptography.
- **Hybrid key exchange in TLS 1.3** is to follow RFC 10024 (post-quantum/traditional hybrid key agreement for TLS 1.3), and products are to be configured to use the approved profile exclusively: "Do not leave non-PQC defaults in place."
- **Roots of trust** should use RSA-3072 or P-384 as the base size while post-quantum infrastructure is built.
- **The destination** is CNSA 2.0, which its appendix lists: AES-256, ML-KEM-1024, ML-DSA-87, SHA-384 or SHA-512, and LMS or XMSS for signing software and firmware. CNSA 1.0 (P-384 ECDH and ECDSA, RSA-3072, SHA-384) is the interim.

**What the advisory does not say.** It publishes no attack and gives no reason for the flags. It does not mention discoveries by AI companies; that claim comes from the press release and the joint statement, which were not read for this ADR. It does not name P-256 or Curve25519 individually: both fall under "curves other than P-384 or P-521". CNSA applies to US national security systems, which Love is not, so the advisory binds Love only as evidence of where the risk lies.

Readings of the flags still differ. Filippo Valsorda concludes that 256-bit elliptic curves are likely broken or much weaker than thought; Jonas Nick and others find the evidence thin, noting that P-384 is still recommended. The industry is moving anyway: Chrome plans to stop trusting CA keys on P-256 from 15 March 2027, Android 17 adds ML-DSA-65 and ML-DSA-87 to Keystore, and iOS 26 CryptoKit offers ML-KEM and ML-DSA, with Secure Enclave support.

**What reading it changed.** The proposal kept X25519 as the classical half of every key exchange, while choosing P-384 for the classical half of signatures because the classical half is insurance and "should come from outside the flagged group". The advisory flags every curve other than P-384 and P-521 for ECDH as plainly as for ECDSA, and points hybrid TLS at RFC 10024, which defines a P-384 hybrid. The same reasoning therefore applies to key exchange, and the decision below moves it to P-384 with ML-KEM-1024. The advisory's explicit flag on pairing-based cryptography also hardens the zero-knowledge decision.

### Where Love is exposed

The plan's v1 inventory (PLAN §7) leans on exactly the primitives in question:

| Use | Plan v1 | Exposure |
|---|---|---|
| Identity and rotation keys (LP-30) | Ed25519 | flagged (EdDSA; 256-bit curve) |
| Device keys in secure hardware | P-256 (ES256) | flagged; most deployed phone hardware offers only P-256 among classical curves |
| Node keys in TLS raw public keys (LP-20) | Ed25519 | flagged |
| Encryption: HPKE, likes, media keys | X-Wing (X25519 + ML-KEM-768) | holds while ML-KEM holds, but its classical half, X25519, is in the flagged group, so it insures nothing |
| TLS key exchange (LP-20) | not yet specified | classical-only exchange would be exposed to harvest-now, decrypt-later |
| MLS chat (LP-52) | X-Wing suite, `0x0003` (X25519, Ed25519) as fallback | the fallback is exposed; the X-Wing suite's classical half is flagged |
| ZK proofs (LP-31, LP-32) | Groth16, decided in spike P0.SPK.2 | pairing-based, flagged; on BN254 also already below 128-bit security |
| Identity documents (LP-31) | ECDSA or RSA chosen by each issuing state, often on 256-bit curves | outside our control |
| Hashes, AEAD, password hashing | BLAKE3, ChaCha20-Poly1305, Poseidon, Argon2id | not affected |

Two failure modes matter, and they differ. A broken **key exchange** exposes recorded traffic later, so it must be fixed before anything ships. A broken **signature** lets an attacker forge from the moment of the break on, but does not reveal past secrets: for Love that means forged records, forged key events, fake registrations or budget bypass. Groth16 proofs are perfectly zero-knowledge, so even a broken curve would not de-anonymize proofs already made; the risk there is forged proofs, not lost privacy.

## Decision

### 1. Agility before anything else
- Every algorithm is named by an identifier, never implied: COSE `alg` for signatures, HPKE suite IDs for encryption, MLS cipher suites, TLS groups and signature schemes, and a proof-system ID on every proof. LP-10 holds the registry.
- Each network's genesis (LP-33) lists the algorithms it accepts, with sunset dates. Retiring an algorithm is a policy update plus a versioned protocol change, never a flag day.
- A record signed with an algorithm past its sunset date is rejected.

### 2. Key establishment: hybrid post-quantum everywhere, P-384 with ML-KEM-1024, no classical-only path
- **HPKE** (likes, media keys, mailboxes, telemetry uploads) uses a hybrid KEM of P-384 and ML-KEM-1024 built with a standardized combiner from the IETF and CFRG hybrid-KEM work, never a home-made one. LP-10 names the construction and pins its suite identifier; until the identifier is final, a private-use identifier for that same construction is announced in each network's genesis, and LP-10 cannot reach last-call while no standardized construction exists.
- **TLS 1.3** (LP-20) requires the hybrid group SecP384r1MLKEM1024 from RFC 10024. There is no classical-only group, including inside the WebSocket tunnel. **Browsers** choose their own outer key exchange: X25519MLKEM768 on WebTransport, and classical DTLS on WebRTC data channels. Love therefore never relies on it: on both browser transports the web client's WASM core runs Love's own TLS 1.3 session with SecP384r1MLKEM1024 and raw public keys inside the stream or data channel, exactly as on the WebSocket fallback, and no Love traffic, public stubs and lookups included, flows before that inner handshake completes. The browser's outer layer is then only a carrier and reveals what any carrier does: addresses, timing and sizes. Native clients never use the browser transports and never fall back to them, so an attacker who blocks QUIC and TCP cannot push a native node onto them.
- **MLS** (LP-52) uses only a post-quantum hybrid suite pairing ML-KEM-1024 with P-384 for key exchange, with ML-DSA signatures, built on the same standardized combiner as HPKE; the `0x0003` fallback is dropped.
- ML-KEM-1024 is the CNSA 2.0 level. It costs about 550 bytes more per encapsulation than X-Wing (1,568 + 97 bytes against 1,120), well inside the envelope padding buckets (LP-10, PLAN §9.4).

### 3. Signatures: composite ML-DSA everywhere
- A composite signature of ML-DSA and P-384, valid only if both verify, for identity and rotation keys, device keys, node keys, witnesses, labelers, release signing and the threshold signatures on trust lists and network policy. P-384 is the advisory's own interim curve; the classical half is a hedge against flaws in the younger ML-DSA, not the main protection.
- **ML-DSA-65** for everything signed often or carried in bulk: card stubs, records, key events, chat messages, witness receipts, labels.
- **ML-DSA-87** (the CNSA 2.0 level) for the few long-lived roots whose signatures are rare and whose compromise would reach everyone: release signing, trust-list and network-policy signers, and genesis records. Its larger size (4,627-byte signatures) does not matter there.
- Stateful hash-based signatures (LMS, XMSS), which CNSA 2.0 allows for software signing, are not used: a threshold of independent signers would have to share signature state, which is error-prone. ML-DSA-87 serves the same purpose without state.

### 4. Device keys: hardware where it can, honest fallback where it can't
- Where the platform offers ML-DSA in secure hardware (iOS 26 and later, Android 17 and later on supported hardware), both halves of the composite live in hardware.
- Elsewhere (older phones, TPMs, browsers), the classical half stays in hardware (P-256, or P-384 where the hardware has it) and the ML-DSA half is a software key encrypted at rest under a hardware-bound key. A thief then needs both the encrypted key and use of the hardware key. Clients record which mode a device key uses, and the person can see it.

### 5. Key event logs: keep pre-rotation, commit to composite next keys
- Next-key commitments are digests, which no curve break affects. Rotation therefore stays the escape hatch: when an algorithm falls, identities rotate to a new suite using keys they committed to earlier.
- For that to work, next keys are composite from inception, so the committed key is never a classical-only key.

### 6. Zero-knowledge proofs: transparent and hash-based by default
- The advisory names pairing-based cryptography explicitly. Spike P0.SPK.2 therefore starts from a transparent, hash-based system (STARK or FRI-based) as the default, with soundness that does not rest on pairings and no trusted-setup ceremony; Groth16 and KZG-based systems are measured as the alternatives.
- A pairing-based system is used for 1.0 only if the hash-based one misses the phone budgets (proving time, memory, proof size in stubs) by the spike's measurements. Then proofs carry their system ID, registry roots are kept per system, the risk stays written down in PLAN §11.1, and a migration to the hash-based system is planned before 1.0.

### 7. Identity documents: what we can and can't do
- Issuer signatures are chosen by states and last as long as their documents, up to ten years. Love can't change them.
- The trust list records each issuer certificate's algorithm and curve. A network's policy can suspend a curve or an issuer through the existing threshold-signed trust-list update.
- The residual risk is stated plainly in PLAN §11.1: if issuer signatures on a curve can be forged, fake documents on that curve can register. Moving to post-quantum credentials (for example EUDI wallets, from 1.1) is the long-term answer.

### 8. Unchanged
BLAKE3, ChaCha20-Poly1305 with 256-bit keys, Poseidon and Argon2id stay. Quantum search only halves their effective strength, which their sizes allow for. They are outside CNSA 2.0, which names AES-256 and SHA-384 or SHA-512, but the advisory flags none of them, and CNSA's choices reflect government procurement rather than a known weakness. AES-256-GCM remains available where hardware acceleration favours it.

## Consequences

- **Bigger records.** ML-DSA-65 signatures are 3,309 bytes and public keys 1,952 bytes, against 64 and 32 for Ed25519. A card stub of about 500 bytes grows to about 4 KB, so syncing a shard of 10,000 stubs grows from about 5 MB to about 40 MB. That is a real cost for private-by-download discovery (LP-40) and needs its own measurement.
- **Bigger chat setup.** Post-quantum MLS key packages and welcomes are several kilobytes instead of a few hundred bytes, and ML-KEM-1024 adds about 0.5 KB per key package over ML-KEM-768.
- **Fewer ready-made suites.** X-Wing is the best-supported hybrid in libraries; P-384 with ML-KEM-1024 is standard in TLS (RFC 10024) but younger in HPKE and MLS, so Love may need private-use identifiers for a while. The web client pays for a second TLS handshake inside its browser carriers, run by the WASM core.
- **Younger building blocks.** Composite signatures, ML-DSA in COSE and TLS, and post-quantum MLS suites are standardized or near it, but implementations are younger than the classical ones. Library choices become part of the spikes.
- **Uneven hardware.** Hardware ML-DSA exists only on recent phones. The software fallback is weaker than full hardware protection, and clients say so.
- **More to specify and test,** in return for not having to rush when the next primitive falls.
- PLAN §7, §9.5 and §11.1 and IMPLEMENTATION_PLAN were updated when this ADR was accepted (follow-ups below).

## Settled questions

These were open while the ADR was proposed. Each is settled below, with the reason.

**Which classical curve goes in the composite signature?**
*Settled: P-384, except for device keys on hardware that offers only P-256, where the classical half stays P-256 in hardware (§4).*
The advisory confirms P-384 as the interim choice for roots of trust and keeps it in CNSA 1.0. Ed25519 and Ed448 fall under its EdDSA flag. P-384 exists in TPMs and Android's TEE and has mature libraries, and its 96-byte signatures are noise next to ML-DSA's.

**Should card stubs use a smaller signature?**
*Settled for v1: ML-DSA-65, revisited by measurement.* Stub size and shard-sync cost are measured in P1.DISC.11 once spike P0.SPK.2 has chosen a proof system; FN-DSA is reconsidered when its standard is final and constant-time implementations exist.
ML-DSA-44 saves only about 27 % at a lower security level. FN-DSA (Falcon-512, about 666 bytes) is five times smaller, but its standard is not final and its floating-point signing is hard to protect against side channels on phones. A hash-based binding proof may dominate stub size anyway.

**ML-KEM-768 or ML-KEM-1024?**
*Settled: ML-KEM-1024 with P-384 (§2). This reverses the proposal.*
The proposal chose ML-KEM-768 through X-Wing because it was the best supported. The advisory flags X25519's curve for ECDH and points TLS at RFC 10024, which defines SecP384r1MLKEM1024. Keeping X25519 would leave the classical half of every key exchange in the flagged group, which the signature decision already refused for the same reason. The cost, about half a kilobyte per exchange, is small next to the post-quantum signatures already accepted.

**Can registry entries reveal the issuing country, to spot forgery waves and revoke leaked issuer keys?**
*Settled as proposed: yes, under four safeguards, with the design goals restated to match. Entries carry the issuing certificate (and so the country), subject to the same threshold, so a leaked or broken issuer key can be revoked precisely. Periodic re-proof against the current trust list covers entries grouped as "other".*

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

## Addendum, 2026-12-23: threshold approvals are lists

Anthropic's crypto-notes, [note 000001](https://github.com/anthropics/crypto-notes/tree/main/notes/000001-threshold-ml-dsa), map threshold signers that output a standard ML-DSA signature. Every such design costs tens of kilobytes to megabytes per signer, or needs an honest majority, helpers or assumptions beyond ML-DSA's own (FHE, circular security, module-LWE at other sizes). A plain list of separate signatures needs no protocol and no new assumption, keeps its proof under adaptive corruption, and names each signer, so a double signer is evident to anyone. The note concludes that in many cases the list is the right choice.

*Settled: every threshold approval in v1 is a list of separate composite signatures, each under its signer's own key and checked by the unmodified verifier: release signing, trust-list and network-policy updates (LP-33), witness receipts (LP-30) and the tally root of a voting period.* No threshold ML-DSA scheme is used. Our thresholds are small (2 of 3 to 3 of 5), so a list of two or three signatures costs about 7 to 10 kB at ML-DSA-65, or 9 to 14 kB at ML-DSA-87. Revisit only if a threshold scheme reaches a few kilobytes and milliseconds under the standards' own assumptions.

The same note brings three smaller rules, taken into the plan:

1. **Blank keys.** FIPS 204 accepts any bytes of the right length as a public key, and anyone can sign under an ML-DSA key whose bytes are all 0x00 or all 0xFF; anyone can decapsulate what is sent to an ML-KEM key of zeros. In a composite key the classical half still has to verify, so such a key does not let anyone forge, but it silently drops the post-quantum half. Whoever forms or approves a list of keys, and whoever encapsulates to a key, refuses blank keys (P1.DATA.8).
2. **Side channels.** The note's timing tests found small data-dependent timing in Rust crates on most server cores, secret words used as addresses under speculative store bypass, and secrets left in registers and dead stack frames that `zeroize` does not reach. `love-crypto` gets constant-time and residue checks (P1.DATA.9) and processes holding secrets get SSBD, DIT and stack wiping (P1.DATA.10).
3. **Old shares.** A fresh sharing of the same secret helps only if every old share is destroyed, which untrusted holders cannot be made to do. Replacing a media keyholder is therefore a full rotation of the media key and the item keys (LP-41, P1.DISC.8), and each approval is bound to the key and the set of holders it acts for, without a value shared across holders that would let them link their shares (P1.SPEC.3).

Checked and unchanged: Love stores ML-DSA keys as their 32-byte seed and signs in hedged mode, so the fault attack on a corrupted expanded key that the note recalls does not apply.

## Revisit when

- attack details are published, or the advisory, its press release or the joint statement is revised;
- browsers let pages require SecP384r1MLKEM1024 on WebTransport, so the inner TLS session on that carrier can be dropped;
- post-quantum MLS suites, ML-DSA in TLS or ML-DSA in COSE reach final standards or change materially;
- the ZK spike reports, or hardware ML-DSA becomes available on a platform Love targets.

## Follow-ups after acceptance

1. *(Applied in PLAN v0.7.)* PLAN §7: rewrite the cryptography inventory; §9.5: drop the MLS fallback; §11.1: add the document and proof-system residual risks; §8.3: the restated unlinkability goals and registry disclosure.
2. *(Applied with acceptance.)* LP-10: P-384 + ML-KEM-1024 HPKE suite in scope. Still to write: the algorithm registry, composite signatures, per-network accepted algorithms and sunsets.
3. *(Applied with acceptance.)* LP-20: SecP384r1MLKEM1024 required on every transport, tunnelled inside the browser carriers. Still to write: the node-key signature scheme.
4. LP-21 and LP-31: relayed registration submission; issuing-certificate disclosure threshold; delayed binding; periodic re-proof.
5. LP-30: composite identity, rotation and device keys; composite next-key commitments; `did:love` key types (this replaces the earlier proposal to publish P-256 keys).
6. LP-31 and LP-32: trust-list algorithm annotations; proof-system IDs; the outcome of P0.SPK.2.
7. *(Applied with acceptance.)* LP-33: genesis records and trust-list and network-policy signers use composite ML-DSA-87 and P-384 signatures.
8. *(Applied with acceptance.)* LP-52: post-quantum hybrid MLS suite only, ML-KEM-1024 with P-384.
9. *(Applied in IMPLEMENTATION_PLAN v0.6, updated on acceptance.)* P0.SPK.2: add the post-quantum soundness criterion and a hash-based candidate.
10. *(Applied in IMPLEMENTATION_PLAN v0.6, P1.DISC.11.)* A new measurement in the discovery work: stub size and shard-sync cost with post-quantum signatures.

## Sources

- Filippo Valsorda, [What to Make of the NSA Advisory](https://words.filippo.io/nsa-advisory/), 2 December 2026.
- [Is NIST P-256 Broken? Security Risks and What Comes Next](https://www.bitsight.com/blog/is-nist-p-256-elliptic-curve-broken), Bitsight.
- [NSA urges immediate post-quantum shift after AI labs report cryptography breakthroughs](https://www.csoonline.com/article/4256210/nsa-urges-immediate-post-quantum-shift-after-ai-labs-report-cryptography-breakthroughs.html), CSO Online.
- [The NSA's December 2026 Post-Quantum Advisory: what it says, who it covers, and the elliptic-curve question](https://pqc-security.org/articles/nsa-december-2026-post-quantum-advisory-elliptic-curves), PQC Security.
- [NSA Post-Quantum Advisory: Accelerate, Don't Panic](https://postquantum.com/security-pqc/nsa-post-quantum-advisory/), PostQuantum.com.
- Primary text, read 2026-12-18: [advisory PDF](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) (PP-26-4956, version 1.0). Not yet read: the [NSA press release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/), [joint ONCD, NSA and CISA statement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/).
- Platforms: [Post-quantum cryptography in Android](https://blog.google/security/security-for-the-quantum-era-implementing-post-quantum-cryptography-in-android/), Google; [Quantum-secure cryptography on Apple devices](https://support.apple.com/en-au/guide/security/quantum-secure-cryptography-apple-devices-secc7c82e533/web), Apple.
- Standards cited by the advisory: [RFC 10024](https://datatracker.ietf.org/doc/rfc10024/), post-quantum/traditional hybrid key agreement for TLS 1.3; CNSS Policy 15 (CNSA 2.0 and 1.0).
- MLS: [Post-Quantum OpenMLS](https://cryspen.com/post/pq-openmls/), Cryspen; [MLS Cipher Suites with ML-KEM](https://www.ietf.org/archive/id/draft-ietf-mls-pq-ciphersuites-06.html), IETF draft.
