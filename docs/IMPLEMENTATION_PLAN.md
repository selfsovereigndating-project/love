# Love: implementation plan

> Companion to [PLAN.md](PLAN.md) (v0.8). PLAN.md says **what and why**; this file says **how, in what order, and when it counts as done**.
> Status: v0.10, 2027-01-01. Build model: volunteer-first (PLAN §13.4). Pace: about 24–30 months to 1.0 (PLAN §16.1); see the capacity check in §8.1 for what that pace requires.

---

## 0. How to read and use this plan

### 0.1 Task IDs and format
Each task has an ID `P<phase>.<workstream>.<n>` (for example `P1.NET.3`). In every table:
- **Needs:** tasks that must be done first. A short ID (`DISC.5`) means the same phase; a task from another phase carries its prefix (`P1.DISC.5`). `—` means nothing blocks it.
- **Size:** S ≤ 2 volunteer-weeks, M ≤ 6, L ≤ 12, XL means split it before starting. One volunteer-week is about 10 hours.
- **Done when:** a check that can be verified. Each one ends in a merged PR, a test in CI, or a published measurement.

Tasks map one-to-one onto issues in the tracker. Milestones map onto phases except for milestone 6, which groups the Web testnet subset across phases (§7). Epics map onto workstreams.

### 0.2 Workstreams
| Code | Workstream | Lead role (PLAN §13.4) |
|---|---|---|
| GOV | Foundation, legal, funding, community | trust and safety / community lead |
| SPEC | LP documents, test vectors, conformance | protocol lead |
| ID | Identity, KEL, devices, backup | protocol + crypto |
| ZK | Personhood registration, binding, RLN | crypto |
| NET | Transport, overlay, NAT ladder, relays, bootstrap | protocol |
| DATA | Records, blobs, encryption, local store | protocol |
| DISC | Shards, stubs, sync, locked media | protocol |
| MSG | Likes, mailboxes, push, MLS chat, calls | protocol + crypto |
| SDK | FFI, bindings, packaging, docs | SDK / devrel |
| APP | Flutter app | app |
| UX | Research, design system, usability, accessibility | design |
| SAFE | Labelers, reports, copilot, nudity shield | trust and safety |
| QA | Simulation, NAT lab, device lab, chaos, fuzzing | everyone, owned by protocol lead |
| SEC | Threat model, formal models, audits, supply chain | crypto |
| OPS | Anchors, push gateways, releases, signing | protocol + community |

### 0.3 Definition of done (every code task)
The full rules are in [quality.md](quality.md) (§6 there); tool choices in [ADR-0001](adr/0001-toolchain-and-quality-gates.md). In short:
1. Code merged to `main` with review by one maintainer, or **two** for anything under `love-crypto`, `love-zk`, `love-identity`, `love-media`, `love-chat` or `love-mailbox`, or any other crypto code.
2. **100 % line and branch coverage** of the change, or a reviewed exclusion naming the device-lab or integration test that covers it; **no surviving mutants** on the changed lines.
3. Property tests where state machines or parsers are involved. Fuzz target for every decoder.
4. Wire-visible behaviour is described in the matching LP document, with test vectors; every MUST has a test (traceability report).
5. Public API documented with examples; a decision record if the change is hard to reverse; a changelog entry.
6. No untracked debt: every `TODO`, lint allow or skipped test links an issue; open `debt` issues stay at 10 or fewer.
7. CI is green on the Tier 1 matrix (§0.5).

### 0.4 Repository layout (monorepo)
```
love/
├─ spec/                 LP-n documents (Markdown + CDDL), test vectors (JSON + CBOR hex)
├─ core/                 Rust workspace
│  ├─ love-proto/        CDDL → generated types; dCBOR; COSE helpers
│  ├─ love-crypto/       thin wrappers: ML-DSA, P-384, P-256, composite signatures, ML-KEM, hybrid KEMs, HPKE, AEAD, BLAKE3 (no new primitives)
│  ├─ love-identity/     AID, KEL, devices, backup
│  ├─ love-zk/           circuits (separate dir), provers, verifiers, registry tree
│  ├─ love-net/          rust-libp2p composition, NAT ladder, relays, endpoint records
│  ├─ love-store/        SQLCipher store, blob store, migrations
│  ├─ love-discovery/    shards, stubs, sync, ranking hooks
│  ├─ love-media/        chunking, encryption, locked media, key release
│  ├─ love-mailbox/      intro inbox, conversation inboxes, push capabilities
│  ├─ love-chat/         OpenMLS integration
│  ├─ love-call/         WebRTC stack wrapper, call signalling
│  ├─ love-node/         the node: composes everything, event bus, config
│  └─ love-ffi/          UniFFI, C ABI, wasm-bindgen, napi-rs facades
├─ daemon/               `loved` (home node / anchor) and `lovectl`
├─ gateway/              push gateway (stateless)
├─ bindings/             generated + hand-written idiomatic layers per language
├─ app/                  Flutter app (flutter_rust_bridge)
├─ sim/                  Shadow configs, scenario scripts, NAT lab (netns)
├─ docs/                 contributor guide, architecture, ADRs (docs/adr/NNNN-*.md)
└─ tools/                release, signing, reproducibility checks
```

### 0.5 CI matrix
- **Tier 1, every PR:** Linux x86_64 (glibc, musl), macOS arm64, Windows x86_64, Android arm64 (cross build + emulator tests), iOS (sim build), wasm32 (headless Chrome + Firefox), FreeBSD (Cirrus CI).
- **Nightly:** Linux aarch64, Windows arm64, OpenBSD and NetBSD (QEMU or sourcehut), interop matrix, Shadow smoke scenario (1 k nodes), fuzzing (≥ 1 CPU-hour per target), reproducibility check.
- **Gates, every PR:** format; clippy pedantic `-D warnings`; `unsafe` only in `love-ffi` (under Miri); `cargo-deny` (permissive licences only), `cargo-vet`, `cargo-machete`, `cargo-semver-checks`; coverage 100 % lines and branches with the reviewed exclusion file; `cargo-mutants` on the diff with no survivors; test vectors; spec traceability; docs build and link check; changelog entry; debt-marker lint and debt cap.
- **Nightly, non-blocking:** full mutation run (Rust and Dart); survivors and other failures become issues.
- Stages, required checks and the reasons for each tool: [quality.md §5](quality.md) and [ADR-0001](adr/0001-toolchain-and-quality-gates.md).

### 0.6 Version and branch policy
`main` is always releasable to testnet. Feature flags live in local config, never remote. Pre-1.0 wire versions are `0.x` and may break with a migration note. From spec 1.0 on, two majors stay supported for 12 months (PLAN §7).

---

## 1. Phase 0 · Foundations and spikes (M0–M3)

**Goal:** a legal home, a working contributor setup, and **measured answers** to the nine riskiest technical questions before anyone writes production code.
**Demo at the end:** a public "spike report" with numbers, plus a recorded walkthrough of each prototype.

### P0.GOV: foundation and community
| ID | Task | Needs | Size | Done when |
|---|---|---|---|---|
| P0.GOV.1 | Draft foundation statutes with the charter clauses (PLAN §1.3, §13.2); notary; registration | — | M | foundation registered, board of ≥ 3 named |
| P0.GOV.2 | Bank account; Open Collective / Liberapay pages | GOV.1 | S | first donation can be received |
| P0.GOV.3 | Public-benefit (charitable) status application | GOV.1 | S | application filed |
| P0.GOV.4 | D-U-N-S number; Apple and Google organization developer accounts | GOV.1 | S | both accounts active |
| P0.GOV.5 | Code of conduct, contributor guide, governance doc (maintainers, two-reviewer rule, decision records) | — | S | merged in `docs/` |
| P0.GOV.6 | Patent non-assertion pledge text; contributor sign-off flow (DCO-style) | — | S | CI checks sign-off on every PR |
| P0.GOV.7 | First NLnet / NGI Zero grant proposal covering Phase 1 milestones (§9) | SPEC.1 | M | proposal submitted |
| P0.GOV.8 | Trademark clearance search for "Love" (dating, classes 9, 38, 42, 45) and domain choice | — | S | written result; domain registered by the foundation |
| P0.GOV.9 | Academic outreach: universities in the launch city (theses, campus anchors); academic institutions and research organizations with expertise in applied cryptography, zero-knowledge proofs and protocol security (crypto review) | — | S | ≥ 1 thesis topic posted, ≥ 1 review contact |

### P0.SPEC: process and skeletons
| ID | Task | Needs | Size | Done when |
|---|---|---|---|---|
| P0.SPEC.1 | **LP-1: process** (states draft → last call → final; editors; rough consensus; numbering) | — | S | LP-1 merged |
| P0.SPEC.2 | LP skeletons with scope and open questions: LP-10, 20, 21, 30, 31, 32, 33, 40, 41, 50, 51, 52, 53 (calls), 60, 70 | SPEC.1 | M | all skeletons merged |
| P0.SPEC.3 | Test-vector format (JSON wrapper, CBOR hex, expected outcomes) and a runner stub | — | S | runner passes on a sample vector |

### P0.SEC: threat model and decision records
| ID | Task | Needs | Size | Done when |
|---|---|---|---|---|
| P0.SEC.1 | Threat model v1 (PLAN §11.1 expanded into attack trees per adversary) | — | M | `docs/threat-model.md` reviewed by 2 people |
| P0.SEC.2 | ADR template; first ADRs: monorepo, Rust core, Flutter, dCBOR/COSE, 0BSD/CC0 | — | S | ADR template and the five ADRs merged (numbered 0004–0008, since 0002 and 0003 were taken first) |
| P0.SEC.3 | Dependency policy (allowed licenses, vetting, pinning) wired into CI | QA.1 | S | `cargo deny` + `cargo vet` gate active |
| P0.SEC.4 | Read the primary text of the NSA advisory of 2 December 2026 and any published attack details; accept, revise or reject [ADR-0002](adr/0002-crypto-agility-and-post-quantum.md) and settle its open questions | — | S | ADR-0002 status is no longer *proposed*; PLAN §7 and the LPs match it |

### P0.QA: infrastructure
| ID | Task | Needs | Size | Done when |
|---|---|---|---|---|
| P0.QA.1 | Monorepo scaffold, CI matrix (§0.5) on a hello-world crate + FFI + Flutter shell | — | M | all Tier 1 targets green |
| P0.QA.2 | NAT lab: Linux network namespaces emulating full-cone, restricted, port-restricted, symmetric NAT, CGNAT and IPv6-only + NAT64 | — | M | scripted topologies, documented |
| P0.QA.3 | Device lab: €150 Android, 4-year-old iPhone, Pixel 6a, Raspberry Pi 4; battery and memory harness | GOV.2 | S | harness logs battery and RSS per test |
| P0.QA.4 | Shadow simulator bootstrapped with 2 dummy nodes running real binaries | QA.1 | S | Shadow run in nightly CI |
| P0.QA.5 | Dev environment: Nix flake pinning every tool (Rust, Flutter, Android NDK, linters, coverage and mutation tools, Shadow), devcontainer built from it, lefthook pre-commit hooks mirroring the fast CI stage | — | M | a fresh Linux and macOS machine reach a green `just check` with one command; devcontainer passes the same |
| P0.QA.6 | Quality gates in CI (quality.md §5): rustfmt, clippy pedantic, `forbid(unsafe_code)`, Miri on `love-ffi`, cargo-deny/vet/machete/semver-checks, Dart strict analysis, required checks on `main`, PR template with the definition of done, CODEOWNERS for two-reviewer crates | QA.1 | M | a PR that breaks any rule is blocked; branch protection verified by a test PR |
| P0.QA.7 | Coverage and mutation gates: cargo-llvm-cov line and branch at 100 % with `coverage-exclusions.toml`, Dart coverage on the logic layer, cargo-mutants on the PR diff (blocking) and nightly full runs, survivor-to-issue bot | QA.1 | M | a PR adding an untested branch or a test without assertions is blocked |
| P0.QA.8 | Spec traceability and docs: requirement IDs in the LP template, tool matching IDs to tests, mdBook for `docs/` with link check, `missing_docs` deny, changelog-entry check | QA.1, P0.SPEC.1 | M | report lists every MUST with its tests; a MUST without a test fails CI |
| P0.QA.9 | Debt controls: marker lint (TODO, FIXME, allows, skipped tests need an issue link), `debt` label with a cap of 10 and a PR bot, weekly dependency update PRs, flaky-test quarantine with visible list | QA.6 | S | an unlinked TODO fails CI; the debt count shows on every PR |

### P0.SPK: the nine spikes (throwaway code, real numbers)
Each spike is sized M (≤ 6 volunteer-weeks), runs in parallel with the others, and ends with a two-page report: method, numbers, recommendation, fallback. Reports go to `docs/spikes/`.

| ID | Question | Method | Go criterion | Fallback |
|---|---|---|---|---|
| P0.SPK.1 | **rust-libp2p or iroh?** | Same echo-and-file app on both; run on the NAT lab and 20 real networks (campus eduroam; the major mobile carriers; home routers; hotel and corporate Wi-Fi) | direct-connect rate ≥ 70 % overall; time to first byte < 2 s p95; idle battery < 1 %/h on phones | pick the better one; if neither meets the bar, relay-first design with opportunistic upgrade |
| P0.SPK.2 | **ZK document proof on phones** | Adapt existing open circuits; read ID cards and passports of at least two EU member states over NFC, covering at least one issuer that signs with brainpool curves, one with RSA and one with NIST curves; prove on 3 reference phones; plus an RLN proof. Start from a transparent hash-based system (STARK or FRI-based), the default under ADR-0002 §6, and measure Groth16 (pairing-based, per-circuit trusted setup) and a universal-setup system against it; a pairing-based system is chosen only if the hash-based one misses the budgets in the done column, and then with a planned migration; survey reusable open circuits by licence (permissive only for direct reuse) | registration proof ≤ 30 s on mid-range, ≤ 60 s on the €150 phone; RLN ≤ 1.5 s; app size impact ≤ 25 MB; proof sizes and verification times recorded for every candidate, as input to the stub budget (P1.DISC.11) | different proof system; split proving across onboarding; signed-budget fallback for RLN (PLAN §8.4) |
| P0.SPK.3 | **MLS in the iOS push extension** | OpenMLS decrypt of a queued message inside a Notification Service Extension | peak memory under the extension limit with ≥ 30 % headroom; < 2 s | lighter "notification key" ratchet just for previews |
| P0.SPK.4 | **Film pipeline** | 15 s capture → H.264 720p → chunk → encrypt → seed on 2 nodes → play on a third | first frame < 1 s on Wi-Fi, < 1.5 s on 4G | lower bitrate, poster frame first |
| P0.SPK.5 | **Flutter + Rust on Web** | Release Flutter Web shell calling an async Rust WASM API and receiving an event stream through flutter_rust_bridge | Chromium verifies version, ordered events, ABI mismatch handling, stream closure, cancellation and resubscription | document browser workarounds |
| P0.SPK.6 | **Content-free push** | Prototype gateway; APNs + FCM + UnifiedPush; wake → fetch → local notification | p95 < 5 s from mailbox write to visible notification | longer polling windows on Android without push |
| P0.SPK.7 | **Video date** | WebRTC call between two phones on mobile networks, TURN on a self-hosted anchor; CallKit + PushKit on iOS, ConnectionService on Android; pick the core's Rust WebRTC stack (str0m or webrtc-rs) | ringing < 3 s p95; ≥ 95 % calls connect; Apple's VoIP rules satisfied | audio-first calls; call only when both apps are open |
| P0.SPK.8 | **Blind matching** (moved into 1.0 by the threat-model review) | Write a proof sketch for mutual-only like detection; prototype both designs from PLAN §9.3, a threshold committee of anchors running a plaintext-equality test on pair pseudonyms and a two-party computation between the pair, naming every primitive used; measure on the NAT lab and 3 reference phones | proof sketch reviewed by a cryptographer other than its author; a modified client learns nothing about a non-mutual like; ≤ 2 s added to a match p95; every primitive is in ADR-0002's inventory or accepted in a new ADR (threshold or homomorphic encryption and oblivious transfer are not there yet), preferring post-quantum constructions; what the committee or the parties learn is stated and bounded (threat model BLM) | sealed likes with local mutual detection (P1.MSG.3) ship in 1.0, and the app states that a modified client can see pending likes |
| P0.SPK.9 | **Browser to an anchor on an Umbrel node** (web testnet MVP, §7) | Run `loved` as an Umbrel app on amd64 and Raspberry Pi arm64; connect a browser over WebTransport with certificate hashes and over WebRTC; check the QUIC/UDP host port, Umbrel's `app_proxy` and home-router port forwarding | a browser on another network syncs from the Umbrel anchor without any domain or CA; reachability measured over ≥ 10 home networks | anchors on hosted machines serve browsers, and Umbrel nodes act as home nodes only |

### P0.UX: research
| ID | Task | Needs | Size | Done when |
|---|---|---|---|---|
| P0.UX.1 | 20 interviews in the launch city (6 aged 60+, international students, LGBTQ+, ENM, women who left mainstream apps) | — | M | synthesis doc with top 10 needs and fears |
| P0.UX.2 | Paper and Figma prototypes: onboarding (verified and look-around), deck, match, chat, call | UX.1 | M | 8 moderated tests; changes logged |
| P0.UX.3 | Brand basics for "Love": wordmark, colours, type, tone-of-voice guide (honest, warm, no dark patterns) | UX.1 | S | brand sheet in `docs/brand/` |

### Phase 0 exit gate
- [ ] All nine spike reports published with a go or a named fallback.
- [ ] ADRs record the transport choice (SPK.1), the proof system (SPK.2) and the Rust WebRTC stack (SPK.7).
- [x] ADR-0002 accepted or revised (P0.SEC.4): accepted with changes on 2026-12-18.
- [ ] Foundation registered, developer accounts active, first grant proposal submitted.
- [ ] CI green on the Tier 1 matrix; NAT lab and device lab usable by any contributor.
- [ ] At least 4 core maintainers (PLAN §13.4) and a named owner for every Phase 1 workstream; staffing checked against §8.1.

---

## 2. Phase 1 · Protocol core and SDK alpha (M3–M12)

**Goal:** a working, verifiable protocol and a browser testnet client: identities, connectivity, personhood, discovery, likes, chat and call signalling, usable from the CLI and the Tier 1 SDKs.
**Demo at the end:** two laptops behind different NATs find each other, verify with real ID cards (and, on a devnet, with synthetic identities and no card), see each other's stubs, unlock locked media, match, chat and call, **with no server anywhere**. Shadow passes at 10 k nodes.

**Build order (critical path):** DATA → (ID ∥ NET) → ZK → (DISC ∥ MSG) → SDK. Work in parallel wherever **Needs** allows.

### P1.DATA: records, crypto wrappers, store (LP-10)
| ID | Task | Needs | Size | Done when |
|---|---|---|---|---|
| P1.DATA.1 | `love-proto`: CDDL schemas for all records in LP skeletons; codegen to Rust types; dCBOR encoder/decoder with canonical checks | P0.SPEC.2 | M | round-trip property tests; non-canonical input rejected; fuzz target |
| P1.DATA.2 | `love-crypto`: wrappers for ML-DSA-65, P-384 and P-256 (hardware halves), composite signatures (both must verify), ML-KEM-1024 with P-384 (hybrid KEM, standardized combiner), ML-DSA-87 for root signers, HPKE, ChaCha20-Poly1305 and AES-256-GCM, BLAKE3, with zeroize on secrets (Poseidon lives with the circuits in `love-zk`) | — | M | known-answer tests from upstream vectors; a composite with either half invalid is rejected; no new primitives |
| P1.DATA.3 | COSE_Sign1 and COSE_Encrypt helpers; signature domain separation labels per record type | DATA.1, DATA.2 | S | cross-record signature reuse is impossible (negative tests) |
| P1.DATA.4 | Content-addressed blobs: chunking, BLAKE3 tree (verified streaming), range fetch | DATA.2 | M | corrupted chunk detected at first byte of bad chunk |
| P1.DATA.5 | `love-store`: SQLCipher DB, schema migrations, blob store with quotas and GC, key from secure hardware wrap | DATA.1 | M | crash-safety tests (kill -9 during write); migration tests |
| P1.DATA.6 | Expiry, tombstones and replacement rules (sequence numbers, latest-wins) | DATA.1 | S | LP-10 draft with vectors |
| P1.DATA.7 | Algorithm registry (LP-10): identifiers for every signature, KEM, MLS suite, TLS group and proof system; per-network accepted algorithms and sunset dates from genesis | DATA.2, NET.10 | S | a record signed with an algorithm past its sunset is rejected; vectors in LP-10 |
| P1.DATA.8 | Blank-key refusal ([ADR-0002](adr/0002-crypto-agility-and-post-quantum.md), addendum): `love-crypto` refuses a *blank* ML-DSA public key (more than 96 coefficients of t1 equal to 0 or 1023, as all-0x00 and all-0xFF keys are, which anyone can sign under) and a blank ML-KEM key (an aligned block of 32 coefficients of t̂ that is all zero, which anyone can decapsulate) wherever a key is listed or encapsulated to: signer sets, witness and keyholder sets, HPKE and MLS recipients; key generation draws again on a blank key (chance below 2⁻⁸³); LP-10 gains the requirement | DATA.2 | S | vectors in LP-10 with zeroed and 0xFF halves rejected in a genesis signer set, a witness set and as an HPKE recipient; Wycheproof's zero-key cases run in CI |
| P1.DATA.9 | Constant-time and residue checks (`just ct`): secret marks plus Valgrind report every branch, address or division that depends on a secret in `love-crypto` signing, decapsulation, HPKE open, the KDFs and the Shamir code; timing classes (zero, sparse, edge and fixed values against random ones) with planted leaks as controls; a scan of secrets left in dead stack frames and registers; differential tests and a fuzz target comparing the `ml-dsa` crate with an independent FIPS 204 implementation used only as a test oracle (for example the Lean-verified crate of [note 000001](https://github.com/anthropics/crypto-notes/tree/main/notes/000001-threshold-ml-dsa)) | DATA.2 | M | the planted branch, index and timing leak are detected on x86-64 and AArch64; no unaccepted finding in the listed calls; the oracle agrees on all vectors and the fuzz corpus; nightly job in CI |
| P1.DATA.10 | Hardening of processes that hold secrets ([threat model](threat-model.md) CRY.6): `loved` on Linux disables speculative store bypass for itself (`prctl(PR_SET_SPECULATION_CTRL)`, SSBD) at start; signing and decapsulation run with data-independent timing (DIT) on AArch64 cores that have it, and wipe their stack afterwards | DATA.2, DATA.9 | S | `loved` reports the SSBD state at start and a test asserts it on Linux; DIT set inside the calls on AArch64 (device lab); DATA.9's stack scan finds no secret after a wiped call |

### P1.ID: identity (LP-30)
| ID | Task | Needs | Size | Done when |
|---|---|---|---|---|
| P1.ID.1 | Inception event with pre-rotation commitment (weighted threshold over digests of composite keys, each tagged with its algorithm); AID derivation | DATA.3 | M | vectors; AID is stable across encodings; a commitment with several weighted keys validates (guardian-ready, single key used in v1) |
| P1.ID.2 | Rotation, device delegation, revocation and deletion events; KEL validation state machine | ID.1 | L | property test: random event sequences never accept an invalid KEL |
| P1.ID.3 | Witness selection (five from at least three operators, threshold three, never also keyholders), composite receipts, finality at three receipts; duplicity detection (two events at same sequence); clients as watchers | ID.2, NET.4 | M | forked KEL detected and flagged in tests; an event with two receipts is not final |
| P1.ID.4 | Composite device keys in secure hardware: both halves where the platform holds ML-DSA (iOS 26+, Android 17+ on supported hardware); otherwise the classical half in Secure Enclave, StrongBox/Keystore, TPM (Windows), Keychain (macOS) or WebCrypto non-extractable, and the ML-DSA half encrypted under a hardware-bound key; the mode is recorded and shown | ID.2 | L | sign through each platform keystore in CI or device lab; each device reports its mode correctly |
| P1.ID.5 | QR device linking (new device shows QR, old device signs delegation over a direct or relayed session) | ID.2, NET.3 | M | link across two NATs in NAT lab |
| P1.ID.6 | Encrypted backup: passkey PRF and passphrase (Argon2id) modes; export/import | ID.2 | M | restore on a fresh device reproduces AID and devices |
| P1.ID.7 | Printed recovery card (pre-rotation key as words + QR) and recovery rotation | ID.2 | S | recovery after "all devices lost" test |
| P1.ID.8 | `did:love` resolver (LP-30 appendix): composite JWKs, historical resolution by KEL sequence, deactivation, no service endpoints; plain JWK binding for credentials | ID.2 | S | resolves to a DID document; universal-resolver style test |
| P1.ID.9 | Testnet name derivation (PLAN §8.5): CC0 name lists (≥ 2,000 first names per style, ≥ 5,000 surnames, many regions, public figures screened out), style in the inception event, derivation from the AID, tag; vectors in LP-33 | ID.1 | S | every implementation derives the same name from the vectors; no API or record field can set a name on a testnet |

### P1.NET: transport and overlay (LP-20, LP-21)
Uses the stack chosen in P0.SPK.1. Tasks assume rust-libp2p; rename if iroh won.

| ID | Task | Needs | Size | Done when |
|---|---|---|---|---|
| P1.NET.1 | QUIC transport with composite node keys bound to TLS raw public keys and hybrid SecP384r1MLKEM1024 key exchange on every transport, tunnelled inside WebTransport and WebRTC carriers for browsers; TCP/TLS + WebSocket fallback on 443 with the same key exchange; negative tests that no Love traffic flows before the inner handshake and that native clients refuse the browser transports | P0.SPK.1, DATA.2 | M | connects in all NAT-lab topologies with relay; a peer offering any group other than SecP384r1MLKEM1024 is refused on every transport; no Love bytes flow on a browser carrier before the inner handshake; native clients refuse the browser transports |
| P1.NET.2 | Kademlia DHT with S/Kademlia disjoint lookups and IP/ASN diversity limits; phones run client mode only | NET.1 | L | eclipse scenario in Shadow fails to isolate target |
| P1.NET.3 | Connectivity ladder: mDNS, UPnP/NAT-PMP/PCP, IPv6, AutoNAT, hole punching (DCUtR-style), bounded hard-NAT port probing, relay v2; path upgrade from relayed to direct | NET.1 | L | NAT-lab matrix: 100 % reachability; direct rate logged per topology |
| P1.NET.4 | Endpoint records (signed, TTL ≤ 1 h) published in the DHT; Mainline DHT (pkarr-style) fallback publication | NET.2, ID.2 | M | resolve a peer with Kademlia disabled |
| P1.NET.5 | Bootstrap: compiled anchor list, DNS TXT seeds, Mainline DHT rendezvous key, LAN, invite links/QR with the inviter's anchors; persistent, diverse address book | NET.2, NET.4 | M | cold start works with any single source alone |
| P1.NET.6 | Anchor role: reachability + uptime + unmetered checks, consent flag, caps (storage, bandwidth, monthly), demotion | NET.3 | M | auto-promotion and demotion in Shadow |
| P1.NET.7 | Backoff and admission control: jittered exponential reconnects, per-IP limits, QUIC retry tokens, load shedding order (mailboxes before discovery) | NET.1 | M | Skype-2007 storm scenario (50 % reconnect in 60 s) recovers in Shadow |
| P1.NET.8 | Two-hop publish path for stubs (PLAN §11.1) | NET.3 | S | destination anchor never sees publisher IP (test) |
| P1.NET.9 | Browser transports: WebTransport with certificate hashes to anchors; WebRTC to peers | NET.1 | M | browser node syncs from an anchor without any domain or CA |
| P1.NET.10 | Networks (LP-33): genesis record, network ID in protocol IDs, ALPN, DHT keys, COSE headers, registry and nullifier scopes; per-network bootstrap lists; signed registration, epoch and budget policy (§7); mainnet genesis compiled in | NET.1, DATA.3 | M | replay tests: every record type signed on one network fails on another; mainnet rejects test trust lists, dev keys, mock mode and fast registry epochs |
| P1.NET.11 | Devnets: create a network and a QR invite; LAN-only bootstrap; genesis flag `anchors: any` lets phones take anchor roles | NET.10, NET.5, NET.6 | M | two nodes on one offline LAN join by QR, discover each other and serve anchor roles without any external node; phone match, chat and call tested in QA.5 |

### P1.ZK: personhood, binding, budgets (LP-31, LP-32)
| ID | Task | Needs | Size | Done when |
|---|---|---|---|---|
| P1.ZK.1 | NFC document reading: MRZ OCR or typed CAN, PACE/BAC, read SOD, DG1, DG2 on iOS and Android | P0.SPK.2 | M | reads the spike's ID cards and passports (brainpool, RSA and NIST-curve issuers) in device lab |
| P1.ZK.2 | CSCA master list handling: parse, verify, ship; threshold-signed update format; each issuer certificate's algorithm and curve recorded; suspension of a curve or an issuer | — | M | update with 2-of-3 maintainer signatures accepted, 1-of-3 rejected; documents on a suspended curve fail registration |
| P1.ZK.3 | Registration circuit π_reg (chain to CSCA, DG1 match, ≥ 18, not expired, N_doc, commitment C, issuing certificate revealed only above the K threshold, otherwise "other") from SPK.2 choice; submission through a relay | ZK.1, ZK.2 | XL (split into one task per signature scheme before starting) | proofs verify; negative tests (expired, under 18, wrong chain, suspended curve) fail; below K the issuer is never revealed |
| P1.ZK.4 | Personhood registry CRDT (latest-wins per N_doc, 90-day cooldown) and sparse Merkle tree; registrations batched per epoch; hourly epoch roots (15 seconds on mock networks), final at two thirds of the anchors in genesis or policy (LP-31); expiry of entries by issuer certificate. Use mock registration until QA.5 integrates real proofs | DATA.6, NET.2, NET.10, ZK.11 | L | same root on 100 anchors in Shadow after shuffled arrival; revoking an issuer certificate expires exactly its entries |
| P1.ZK.5 | Binding proof π_bind (membership in the whole registry + N_bind, signal = AID), against a final root at least three epochs newer than the registration | ZK.4, ZK.14 | M | one N_bind → one active card enforced by anchors; both epoch lengths reject pending roots and roots fewer than three epochs newer |
| P1.ZK.6 | RLN: per-scope epochs, message indices, share reveal, secret recovery on overspend, 30-day suspension; device partitioning of indices | ZK.4 | L | double-spend in test recovers the secret and suspends; partitioned devices never collide |
| P1.ZK.7 | Prover service on device: background proving, precompute while charging, batching, progress events | ZK.3, ZK.6 | M | registration proving runs while onboarding continues (event stream) |
| P1.ZK.8 | On-device face match selfie vs DG2 (local model, client-attested result) | ZK.1 | M | false-accept / false-reject rates measured and documented |
| P1.ZK.9 | Signed per-identity budgets (PLAN §8.4), enforced by anchors under signed genesis policy independently of RLN | NET.10, ZK.5 | S | likes and roses respect quotas across anchors with RLN disabled; replay, overspend, wrong network and wrong scope fail; fast registry epochs never refill a budget |
| P1.ZK.10 | Development proving keys for testnet (single-party setup if Groth16, clearly marked insecure); key-rotation path for the production ceremony (P3.SEC.7) | ZK.3, ZK.5, ZK.6 | S | testnet runs on dev keys; clients refuse dev keys on a production network ID |
| P1.ZK.11 | Synthetic documents (PLAN §8.5): test CSCA with published key in the genesis, document signer, DG1/SOD generator with the tester's birth date and the derived name; π_reg chains to the genesis trust list; selfie step marked "not checked"; genesis flag `registration: mock` until ZK.3 lands | ZK.2, ID.9, NET.10 | M | fresh install creates a synthetic document and mock registration request in ≤ 2 s without NFC; under-18 dates and mainnet mock requests fail; finality timed separately in APP.1 |
| P1.ZK.12 | Periodic re-proof against the current trust list for entries grouped as "other" (PLAN §8.3) | ZK.3, ZK.4, ZK.7 | M | an entry whose issuer is suspended loses its active status after the next re-proof round; re-proof runs in the background |
| P1.ZK.13 | Document-signer snapshot (LP-31 §5, LP-33 §7): build it from the ICAO PKD and national publications; revocation set and suspension list in the trust-list state; root recomputation and leaf checks on every client and anchor; known and unknown chain paths with the hiding commitment, the acceptance window and the sticky cover bit | ZK.2, ZK.3 | L | a client rejects a state with a bad leaf or root; a revoked DSC key, a suspended issuer and a suspended CSCA or DSC curve each fail on both paths, from the first epoch whose reference state includes the change, also when the proof names the previous state's roots inside the grace period; a proof naming previous roots is rejected after a CSCA or leaf removal; records naming a started epoch are dropped; anchors agree on each epoch's reference state; two proofs under one DSC carry unlinkable commitments; the cover bit survives re-proof |
| P1.ZK.14 | Proposer-based BFT finality for registry epochs (ADR first, then LP-31): registrations gossip to all anchors as a pool; each epoch a rotating proposer proposes the set, or its root and state digest; anchors prevote and precommit with locking; a timeout moves to the next proposer within the epoch; ⌊2n/3⌋ + 1 precommits form a finality certificate. Every epoch ends final; a registration not in the epoch it names is refused and resubmitted by the client. Catch-up fetches final epochs in order; a new anchor syncs from a certified state snapshot. Replaces the leaderless finality of ZK.4 (dropped epochs, base chain, carry-over) | ZK.4, NET.6 | L | ADR decided by the maintainer; safety and liveness under f < n/3 with partial synchrony stated against the protocol followed; in Shadow with 100 anchors, a faulty or silent proposer, a partition that heals, one anchor revealing registrations late every epoch and an anchor away for more than 64 epochs all still reach a final root every epoch; a withheld older registration can never displace a newer one or pass a later revocation |

### P1.DISC: discovery and locked media (LP-40, LP-41)
| ID | Task | Needs | Size | Done when |
|---|---|---|---|---|
| P1.DISC.1 | H3 cells: resolution cap 6, Discreet coarsening to 5, distance buckets | — | S | vectors; finer cells rejected |
| P1.DISC.2 | Card stub record (modes, intent, style, partners, thumbhash, media root, pressure, block filter, binding, expiry); Discreet variant (blank thumbhash, coarser cell, wider age range); silent renewal before the 7-day expiry | DATA.1, DISC.1, ZK.5 | M | validation rules in LP-40 with vectors; an unrenewed stub vanishes from all shard anchors in ≤ 7 days |
| P1.DISC.3 | Shard provider records; anchors join shards near them | NET.2, DISC.1 | S | anchors discoverable per shard |
| P1.DISC.4 | Ingest validation at anchors (signature, KEL, π_bind, expiry, N_bind uniqueness) | DISC.2, ZK.5 | M | invalid stubs never replicate (fuzzed) |
| P1.DISC.5 | Range-based set reconciliation (Negentropy inside Love framing) between anchors and leaf ↔ anchor sync; multi-anchor fingerprint comparison; phones verify a random sample of binding proofs through a relay | DISC.3, DISC.4 | L | 50 k stubs: initial sync ≤ 200 MB, daily delta ≤ 30 MB (ceiling; tightened by DISC.11) |
| P1.DISC.6 | Anonymous sync rate limits, QUIC retry tokens and small proof-of-work under load; member priority lane (look-around mode) | DISC.5, ZK.5 | S | flood from one IP degrades only that IP |
| P1.DISC.7 | Locked media: per-item keys, manifest under K_m, second "after match" manifest for Discreet mode; seeding by the owner plus 5 anchors chosen by HRW; K_m rotation on edit | DATA.4, DISC.3 | M | seeders hold ciphertext only (test inspects storage) |
| P1.DISC.8 | Threshold key release: Shamir 3-of-7 to keyholders, release on RLN unlock proof + policy; owner-online path; replacing a keyholder is always a full rotation (LP-41): new K_m and new per-item keys, items re-encrypted and re-seeded, all seven shares dealt anew; never a fresh sharing of the same key, because departed keyholders keep their old shares ([crypto-notes on old shares](https://github.com/anthropics/crypto-notes/blob/main/notes/000001-threshold-ml-dsa/ideas/across/old-shares.md)) | DISC.7, ZK.6 | L | 2 colluding keyholders learn nothing; unlock works with 4 keyholders offline; after a keyholder is replaced, its share of the old dealing plus the old-dealing shares that two remaining keyholders kept open neither the current manifest nor any current item, so the test fails for a re-sharing of the same K_m or a rotation that keeps item keys |
| P1.DISC.9 | Pairwise-blinded block filter (Bloom over H(DH)) | DISC.2 | S | only the blocked party can test membership |
| P1.DISC.10 | Ranking hooks API (filters, scorers, explanations) for the app to plug into | DISC.5 | S | sample ranker with "why this card" output |
| P1.DISC.11 | Stub-size and shard-sync measurement with post-quantum signatures and the SPK.2 proof choice (ADR-0002); decide the stub budget, compression and whether a smaller signature is needed | DISC.2, DISC.5, P0.SPK.2 | S | measured stub sizes and sync costs published; LP-40 budget confirmed or revised |

### P1.MSG: likes, mailboxes, chat, calls (LP-50 to LP-53)
| ID | Task | Needs | Size | Done when |
|---|---|---|---|---|
| P1.MSG.1 | Mailbox placement (rendezvous hashing over shard anchors) and store-and-forward with acks, TTL 30 days, padding buckets (2/8/32/128 KB) | NET.4, DISC.3 | M | delivery survives the target being offline 7 days |
| P1.MSG.2 | Intro inbox for sealed likes and roses under the network budget policy | MSG.1, ZK.9 | M | mock anchors accept valid signed allowances only; missing, replayed, overspent or wrong-mode submissions fail; RLN path tested in QA.5 |
| P1.MSG.3 | Sealed like envelope (HPKE, liker AID, stub ref, KeyPackage, rose flag) and local mutual detection; match-confirm with MLS Welcome | MSG.2, MSG.4 | M | match forms in either order of likes |
| P1.MSG.4 | `love-chat`: OpenMLS groups of both people's devices; post-quantum hybrid ciphersuite only (ML-KEM-1024 + P-384, ML-DSA-65), private-use codepoint from genesis until IETF assignment, migration by group re-creation; no classical fallback | DATA.2, ID.2 | L | add/remove device keeps history going; interop test across two implementations' vectors; a group migrates codepoints without losing history |
| P1.MSG.5 | Conversation inboxes: rotating addresses from MLS exporter, write capabilities, revocation on unmatch | MSG.1, MSG.4 | M | revoked partner cannot write (test) |
| P1.MSG.6 | Attachments: encrypted blobs pinned by mailbox anchors, key in message | DATA.4, MSG.4 | S | photo send/receive across NATs |
| P1.MSG.7 | Unmatch and block flows: MLS removal, tombstones, K_m rotation | MSG.5, DISC.8 | S | blocked party loses chat and future unlocks (official client) |
| P1.MSG.8 | Push capabilities: registration with gateway, encrypted hand-off to mailbox anchors, wake calls | MSG.1, OPS.1 | M | gateway logs show no identity or content |
| P1.MSG.9 | `love-call`: Rust WebRTC stack from SPK.7; SFrame end-to-end media encryption keyed from MLS; call signalling inside MLS; ICE with anchors as STUN/TURN; TURN service in `loved` with its own caps, credentials issued for RLN proofs in the call scope; signed call-setup records | MSG.4, NET.3, NET.6, ZK.6 | L | CLI-to-CLI audio/video call across two NATs; a relay sees only SFrame ciphertext |
| P1.MSG.10 | Partner links (co-signed records, revocation) and "together" / "friends" beacons with RLN | DISC.2, ZK.6 | M | counter counts unique people; forged links rejected |
| P1.MSG.11 | Blind matching from SPK.8: likes as encrypted values that open only on a mutual match; committee or two-party flow behind a flag until audited; falls back to P1.MSG.3 if SPK.8 named its fallback | P0.SPK.8, MSG.3, ZK.6 | L | an instrumented modified client cannot tell whether a non-mutual like exists (test); match forms in either order; ≤ 2 s added p95 |

### P1.OPS, P1.APP, P1.SAFE and P1.SDK
| ID | Task | Needs | Size | Done when |
|---|---|---|---|---|
| P1.OPS.1 | Push gateway service (stateless, APNs incl. VoIP, FCM, UnifiedPush), batching and cover pushes | P0.SPK.6 | M | deployed by 2 independent operators |
| P1.OPS.2 | `loved` daemon: home-node and anchor modes, config file, metrics endpoint (local only), systemd/rc.d/launchd units | NET.6 | M | runs on Linux, macOS, Windows, FreeBSD, OpenBSD, Raspberry Pi |
| P1.OPS.3 | `lovectl`: identity, verify (phone-assisted NFC or a USB PC/SC reader), stubs, likes, chat, call, anchor admin | OPS.2, ZK.7 | M | Phase 1 demo runs fully on `lovectl` |
| P1.OPS.5 | OCI image of `loved` and an Umbrel community app for testnet anchors (the minimal part of P3.OPS.4 and P3.OPS.5, moved up for the web testnet MVP): multi-arch image pinned by digest; anchor opt-in, caps from NET.6, an explicit QUIC/UDP port; serves the web testnet client via the community store | OPS.2, P0.SPK.9, NET.10 | M | clean amd64 and arm64 installs serve the client and join the staging network as opt-in anchors, or as home nodes on the documented §7 fallback |
| P1.SAFE.1 | Public testnet safeguards for text chat (PLAN §3.11, LP-60): block, unmatch, revoke writes, report selected signed messages with consent, staffed labeler with signed labels, reasons, expiry and appeal | DISC.9, MSG.3, MSG.5 | L | two-client test stops contact immediately, rejects later writes and forged reports, delivers a report to a moderator and hides a flagged card until label expiry or successful appeal |
| P1.APP.1 | Web testnet client (the MVP form of P2.APP.17 and P2.APP.18, browser only): WASM core in a Web Worker, OPFS/IndexedDB, non-extractable WebCrypto keys; synthetic onboarding through SPEC.2; deck, like, match and chat; TEST stamps on every screen; UI stack per P0.SPK.5 | P0.SPK.5, SPEC.2, NET.9, NET.11, ZK.11, DISC.5, DISC.9, MSG.3, MSG.5, SAFE.1 | L | two fresh browsers on the public testnet match and exchange a message in ≤ 3 min from launch including binding on the §7 deployment path; first-run warning, budget privacy notice, read-only names, TEST markings and safety controls pass UI tests; the web-hardening items of threat-model O10 are closed or moved to a residual with a reason |
| P1.OPS.4 | Public testnet with synthetic identities (PLAN §3.11): ≈ 20 anchors (campus with IT consent, contributors' home nodes, 2 foundation anchors), registration throttling per IP and epoch with proof of work under load, a new genesis every 90 days announced 7 days ahead; status page fed by opt-in health beacons | OPS.2, OPS.5, NET.10, ZK.11, SAFE.1, QA.4 | M | before public access verify moderation coverage, throttling under load, reset notice and isolation on staging; publish ≥ 99% aggregate anchor availability over 30 consecutive days on the public network |
| P1.SDK.1 | `love-node` public API (async, event streams, errors as typed enums) and API review; drafts start at M6 so the app can mock it | DISC.5, MSG.5, ZK.7 | M | API freeze for alpha |
| P1.SDK.2 | Bindings Tier 1 (PLAN §10.2): Rust (native), Swift, Kotlin, Dart (flutter_rust_bridge), TypeScript (wasm + napi-rs), Python (UniFFI/PyO3), C/C++ (cbindgen) | SDK.1 | L | the same sample app (create → verify → like → chat) runs in all 7 languages |
| P1.SDK.3 | Packaging: crates.io, SwiftPM/XCFramework, Maven, pub.dev, npm `@loveprotocol/*`, PyPI wheels, C headers | SDK.2 | M | install-and-run docs tested on clean machines |
| P1.SDK.4 | Docs site: concepts, quickstarts per language, LP index | SDK.2 | M | published |

### P1.QA and P1.SPEC
| ID | Task | Needs | Size | Done when |
|---|---|---|---|---|
| P1.QA.1 | Shadow scenarios: churn, NAT mix, partition, eclipse, 10 k nodes running real `loved` | NET.*, MSG.1 | L | all scenarios in nightly; 10 k pass |
| P1.QA.2 | Interop harness: implementation × platform × NAT topology; vectors for every LP; signed conformance report format | P0.SPEC.3 | M | nightly report published |
| P1.QA.3 | Fuzz targets for every decoder and state machine (KEL, registry, RLN, MLS envelope, stubs) | — | M | ≥ 30 targets, corpus shared |
| P1.QA.4 | Browser MVP on throwaway mock devnets on every PR, using the APP.1 build before public rollout | NET.11, SPEC.2, ZK.5, ZK.9, DISC.5, DISC.9, MSG.3, MSG.5, SAFE.1, NET.9, P0.SPK.5 | M | two clean browser profiles register, publish, like, match, chat, block and report; negative isolation tests and TEST markings pass in CI without NFC or calls |
| P1.QA.5 | Full Phase 1 integration beyond the MVP: real registration verifier, synthetic documents, RLN inbox enforcement and calls on throwaway devnets | QA.4, ZK.3, ZK.6, ZK.10, MSG.9 | M | circuit accepts real and synthetic fixtures only on their own networks; RLN inbox rejects missing proofs and signed-budget substitution; create → register → publish → like → match → chat → call passes on every PR across Tier 1 without physical IDs; two phones repeat offline on one Wi-Fi in the device lab |
| P1.SPEC.1 | Bring LP-10…53, 60, 70 to "draft" with vectors | per workstream | L | all drafts merged; vectors run in CI |
| P1.SPEC.2 | Testnet-only browser sign-up: on a network whose genesis sets `registration: mock`, a browser may create an identity with a synthetic document instead of joining as a device linked from a phone (P2.APP.17); LP-33 gains the genesis flag and the threat model the residual risk | NET.10, ZK.11 | S | vectors in LP-33; a mainnet genesis rejects browser sign-up (negative test); threat model updated |
| P1.SPEC.3 | Bind every approval to its key and its signer set: each value a party signs or releases names the key and the set of signers or holders it acts for, so one anchor serving many people or networks cannot have an approval moved between them. LP-41's key responses are bound to one keyholder's handle (redrawn on every rotation) and share index and sealed to the requester's reply key, and neither requests nor responses carry a value common to all keyholders of a key that would let them link their handles (as drafted, every field of `key-request` is one: `root`, `reply` and the RLN unlock proof's nullifier; the task redesigns the request with per-keyholder values, an unlock proof costing one unit of budget, or records the residual in LP-41 and the threat model); LP-33 records that the network ID already fixes the trust-list signers (genesis) and keeps it so if signer sets ever change; witness receipts (LP-30) already name the AID, sequence number and event | P1.DISC.8 | S | vectors in LP-41; a response replayed for another media key or keyholder set is rejected (negative test); a response from an earlier dealing is rejected; the seven requests and the seven responses for one key share no field that links them, RLN fields included, or the remaining link is recorded as a residual (privacy test) |

### Phase 1 exit gate
- [ ] Web testnet MVP gate (§7) and full QA.5 suite both pass.
- [ ] Phase 1 demo recorded and reproducible by an outside contributor from the docs.
- [ ] Shadow 10 k nodes: delivery ≥ 99.9 % in 24 h; Skype-2007 storm recovered.
- [ ] NAT lab: 100 % reachability; direct rates published.
- [ ] Registration proof and RLN times on reference phones within the SPK.2 go criteria.
- [ ] Tier 1 SDK samples green in CI. Wire version frozen as `0.1` for the app alpha.

---

## 3. Phase 2 · App alpha (M9–M18, overlaps Phase 1)

**Goal:** the real Love app on all six GUI targets, used by a closed group in the launch city.
**Demo at the end:** a real first date arranged and video-called through the app. Performance budgets (PLAN §3.9) met on reference devices. Grandma test ≥ 80 % unaided.
**Start condition:** the APP shell, design system and look-around mode can begin at M9 against SDK mocks. Features that depend on P1 tasks start when those merge.

### P2.UX: design system and research
| ID | Task | Needs | Size | Done when |
|---|---|---|---|---|
| P2.UX.1 | Design system in Figma and Flutter: tokens, type scale up to 200 %, colour (contrast AA+), motion with reduce-motion variants, components | P0.UX.3 | L | component gallery app; a11y lint clean |
| P2.UX.2 | Copy deck in English and the launch region's languages; tone guide applied; no technical words in UI (PLAN App. B) | P0.UX.3 | M | all strings externalized; review by native speakers |
| P2.UX.3 | Hi-fi flows: onboarding (verified, look-around, Discreet choice), deck, card, match, chat, call, safety, settings, under the hood | UX.1 | L | tested with 8 users per flow |
| P2.UX.4 | Grandma study round 1 (60+ cohort) and screen-reader study | APP.3, APP.12 | M | ≥ 80 % unaided onboarding; issues triaged |

### P2.APP: the Flutter app
| ID | Task | Needs | Size | Done when |
|---|---|---|---|---|
| P2.APP.1 | App shell: navigation, state management, flutter_rust_bridge integration, background service per platform, crash reporting **local only** (user can export) | P0.SPK.5, P2.APP.19 | M | shell runs on all six targets |
| P2.APP.2 | Look-around mode: approximate location or typed city, preferences, private profile draft, blurred deck, area stats, honest waitlist counter, invite link/QR (no rewards) | APP.1, P1.DISC.6 | M | ≤ 60 s from install to deck (timed test) |
| P2.APP.3 | Verified onboarding: Face ID/PIN key creation, MRZ scan, NFC read with guidance animation, selfie, background proving progress, Discreet choice (with optional random first-publication delay ≤ 72 h), backup step and recovery card | P1.ZK.7, P1.ZK.8, P1.ID.4, P1.ID.6 | L | median ≤ 4 min in tests; proving never blocks the UI |
| P2.APP.4 | Profile capture: up to 6 photos (crop, EXIF strip, AVIF ≤ 1440 px, ThumbHash), up to 2 films of ≤ 15 s (record, trim, H.264 720p), auto-captions to WebVTT (platform speech APIs; whisper.cpp on desktop), signed "Captured in-app" badge, 3 prompts, modes, intent, style, languages, dealbreakers, partner link invite | P1.DISC.7, P1.MSG.10 | L | films play back with captions; EXIF absent (test) |
| P2.APP.5 | Deck: local ranker (mutual hard filters, scores, "already liked you" boost, ~15 % exploration, attention fairness, inspectable learned model with reset), daily deck of 20–30, travel mode, prefetch next 5 cards' keys and media, swipe + buttons + undo + rose, "why this card?", end-of-deck screen | P1.DISC.8, P1.DISC.10, P1.ZK.6 | L | next card ≤ 100 ms p95; budgets enforced via RLN |
| P2.APP.6 | Match moment and icebreaker; Focus limits per mode, with "not for me" to close a conversation | P1.MSG.3 | S | match in both like orders shown correctly |
| P2.APP.7 | Chat: bubbles, reactions, photos, read receipts toggle, unmatch, block, report entry, nudity shield, scam copilot banners, momentum nudge (video date, then "Let's meet"), private post-date check-in | P1.MSG.4–7, SAFE.2–4 | L | offline queue and delivery states correct across restarts |
| P2.APP.8 | **Video dates** (`flutter_webrtc`): CallKit (iOS) + PushKit only for call invites, ConnectionService and full-screen intent (Android), desktop and web ringing; camera-off start, optional 10-minute timer, audio-only fallback on weak links, end-and-block, "How did that feel?" check, FLAG_SECURE on Android | P1.MSG.9 | L | ringing ≤ 3 s p95; App Store VoIP rules checklist passed |
| P2.APP.9 | Push: APNs NSE fetch and decrypt, FCM/UnifiedPush handlers, foreground-service mode for de-Googled Android, Web Push | P1.MSG.8 | M | match notification p95 < 30 s with phone asleep |
| P2.APP.10 | Pause profile (renewal stops), delete in two taps with chat export, shame-free "Welcome back" re-entry. Full graduation flows follow in P3.APP.4, as in PLAN §16.1 | P1.DISC.2 | S | profile disappears from network ≤ 7 days after pause (testnet check) |
| P2.APP.11 | Safety UX: Discreet mode, app lock, hidden notification content, disguised icon (iOS alternate icons, Android activity-alias), panic wipe, share-my-date, check-in timer | APP.1 | M | each feature covered by a UI test |
| P2.APP.12 | Accessibility pass: semantics on every widget, focus order, gesture alternatives, captions, RTL layout check | UX.1 | M | automated a11y checks green; manual VoiceOver/TalkBack script passes |
| P2.APP.13 | Under the hood: node map, identity and KEL view, proof details, budgets, ranking weights, labeler subscriptions, export, Help-the-network toggle with caps and stats | P1.NET.6, P1.SDK.1 | M | values match `lovectl` output |
| P2.APP.14 | Home-node mode in desktop builds (one toggle: "Keep me reachable when my phone sleeps"), pairing with the phone by QR | P1.OPS.2, P1.ID.5 | M | phone asleep, desktop serves media keys and mailbox |
| P2.APP.15 | Settings and data: export everything (CBOR/JSON), delete identity (revocation + tombstones), languages, notifications | P1.ID.2 | S | export re-imports cleanly |
| P2.APP.17 | Web client (PLAN §10.5), building on P1.APP.1: WASM core in a Web Worker, OPFS/IndexedDB, non-extractable WebCrypto keys and passkeys, attach to your own home node or local `loved` (the GUI path for BSD desktops), signed reproducible bundle with published hashes. Browsers cannot read ID chips, so a browser joins as a device linked from a verified phone | APP.1, P1.NET.9, P1.ID.5 | M | full flow in the PWA after QR linking; BSD desktop uses the app through its local daemon |
| P2.APP.16 | Performance work against PLAN §3.9 budgets on reference devices | most APP | M | all budgets met in device-lab report |
| P2.APP.18 | **Testnet mode** (PLAN §3.11): switch in Under the hood with restart into a separate store; synthetic onboarding (name style, then a generated read-only name and last name); editable birth date (18+ enforced), map or city location, all other profile fields; generated avatars and sample films; TEST band, card and chat stamps, icon badge, "Love Test" notifications; first-run notice; *start over as someone new*; private test network by QR; reset warning | APP.1, APP.3, APP.4, P1.ZK.11, P1.ID.9, P1.NET.11 | M | two fresh installs reach a match, chat and video call in ≤ 3 min with no ID; UI tests prove name fields are read-only; screenshot test finds no testnet screen without the TEST band |
| P2.APP.19 | Native follow-up to P0.SPK.5 ([#296](https://github.com/selfsovereigndating-project/love/issues/296)) | P0.SPK.5 | M | Packaged bridge checks pass on iOS, Android, macOS, Windows and Linux, FreeBSD probe runs, cold start < 1.5 s on a physical mid-range phone. Record results and platform workarounds. |

### P2.SAFE: trust and safety
| ID | Task | Needs | Size | Done when |
|---|---|---|---|---|
| P2.SAFE.1 | Labeler record format and client subscription (LP-60): labels on cards or N_bind with reason, expiry and appeal policy; "suspected underage" hides a card until re-verified; default labeler service run by the foundation | P1.DISC.2 | M | labels hide cards and show reasons; unsubscribe works |
| P2.SAFE.2 | Verifiable reports: signed MLS plaintext excerpts + signed call-setup records + RLN report proof → labeler inbox; categories include mode mismatch (PLAN R19) | P1.MSG.4, P1.MSG.9 | M | labeler verifies authorship; forged excerpt rejected |
| P2.SAFE.3 | Scam copilot v1: rules (money, crypto, gift cards, urgency, off-platform moves) + small on-device classifier; all UI languages | — | M | precision/recall on a labelled test set published; nothing leaves device |
| P2.SAFE.4 | Nudity shield: integrate an open on-device classifier for incoming images | — | S | blur by default; tap to reveal; latency < 200 ms |
| P2.SAFE.5 | Labeler moderation tooling (queue, decisions with reasons and expiry, appeals) for the default labeler | SAFE.1 | M | 2 trained volunteer moderators using it in alpha |
| P2.SAFE.6 | Community labelers onboarding kit (for local LGBTQ+ groups, women's safety groups) | SAFE.1 | S | ≥ 1 community labeler live in alpha |

### P2.OPS: distribution and alpha operations
| ID | Task | Needs | Size | Done when |
|---|---|---|---|---|
| P2.OPS.1 | Release pipeline: reproducible builds (Android, desktop, web), threshold signing (2-of-3), SBOMs, release-hash registry with a transparency log, in-app "Is this the real app?" check, the web client checking its own bundle hash against the registry (threat-model O10), staged rollouts for `loved` and anchors (PLAN R13) | P0.SEC.3 | L | an outsider reproduces the Android APK bit-for-bit; a web client served a bundle whose hash is not in the registry refuses to run it (threat-model O10) |
| P2.OPS.2 | TestFlight, Play internal testing, F-Droid repo (own repo for alpha), desktop installers (notarized DMG, MSIX, Flatpak/AppImage), PWA hosting via static mirrors | OPS.1 | M | all channels deliver the same version |
| P2.OPS.3 | Call-capable anchors: TURN enabled with separate caps on ≥ 5 anchors in the launch city | P1.OPS.4, P1.MSG.9 | S | relayed calls work under load test |
| P2.OPS.4 | Closed alpha in the launch city: 150–300 invited testers (balanced by gender, age, orientation, mode), feedback channel, weekly builds | APP.*, SAFE.1, SAFE.5, OPS.2, OPS.3 | M | 8 weeks of alpha; issue triage SLA 72 h |
| P2.OPS.5 | App-store review path: review notes with step-by-step testnet instructions and a reviewer devnet kept online during each review | APP.18, OPS.2 | S | a build passes TestFlight and Play review using only the testnet path |

### Phase 2 exit gate
- [ ] At least one real date arranged and video-called through the app (alpha testers' consent to share).
- [ ] PLAN §3.9 performance budgets met on reference devices.
- [ ] Grandma test ≥ 80 % unaided; screen-reader study with no blocking issues.
- [ ] Zero known critical security issues; threat model updated for the app.
- [ ] Reproducible Android build verified by an outside party.

---

## 4. Phase 3 · Beta and hardening (M18–M26)

**Goal:** prove the system is safe, robust and liked enough to open to the public in the launch city.
**Demo at the end:** public beta live in the launch city, density thresholds met, audit reports published.

### P3.SEC: security assurance
| ID | Task | Needs | Size | Done when |
|---|---|---|---|---|
| P3.SEC.1 | Formal models (ProVerif or Tamarin): like/match handshake including blind matching, mailbox capabilities, KEL rotation, threshold key release | Phase 1 LPs | L | models and results published; any flaw fixed in spec and code |
| P3.SEC.2 | Proof sketches and external review of novel constructions (binding unlinkability, locked media, RLN scopes) by academic partners | P1.ZK.*, P1.DISC.8 | M | written review; issues closed |
| P3.SEC.3 | External audit #1: cryptography and protocol core | SEC.1 | L | report published; no open critical/high |
| P3.SEC.4 | External audit #2: app, platform keystores, push and call paths, supply chain | P2 complete | L | report published; no open critical/high |
| P3.SEC.5 | Bug bounty (funded by donations), `security.txt`, 90-day disclosure policy, security advisories process | — | S | first external report handled end-to-end |
| P3.SEC.6 | Privacy review and DPIA (GDPR Art. 9), with legal counsel; questions from the supervising data protection authority answered | P0.GOV.1 | M | DPIA signed off |
| P3.SEC.7 | Production trusted-setup ceremony if Groth16 was chosen: circuits frozen after audit #1, phase-2 MPC per circuit with ≥ 20 independent contributors (several outside the project), transcripts and a verification tool published; any later circuit change needs a new ceremony | SEC.3, P1.ZK.10 | M | anyone can verify the transcripts; clients ship the production keys |
| P3.SEC.8 | Publish the centralization-surface audit (PLAN §11.3) and keep it in the release checklist | — | S | published and linked from the app's "Under the hood" |

### P3.QA: scale, chaos, real networks
| ID | Task | Needs | Size | Done when |
|---|---|---|---|---|
| P3.QA.1 | Shadow at 100 k nodes: churn, partitions, eclipse attempts, scraping attempts | P1.QA.1 | L | delivery ≥ 99.9 % in 24 h; no eclipse success |
| P3.QA.2 | **Skype regression suite:** kill 30 % of anchors at once; reconnect 50 % of nodes in 60 s | QA.1 | M | < 5 % delivery degradation, no cascade |
| P3.QA.3 | Real-world NAT matrix re-run with the production stack (≥ 20 networks) | — | S | ≥ 85 % direct home, ≥ 65 % mobile, 100 % reachable |
| P3.QA.4 | Battery, memory and data budgets on the device lab over 7-day soak tests | P2.APP.16 | M | ≤ 2 %/day idle battery; ≤ 30 MB/day cellular |
| P3.QA.5 | Second implementation start (Go or TypeScript) of LP-10/20/30 against vectors, by a separate contributor group | P1.SPEC.1 | L | interop with the Rust core on identity and records |

### P3.UX and P3.APP
| ID | Task | Needs | Size | Done when |
|---|---|---|---|---|
| P3.UX.1 | Accessibility audit by an external reviewer (WCAG 2.2 AA) | P2.APP.12 | M | no AA failures open |
| P3.UX.2 | Grandma study round 2 (60+), international students, ENM and LGBTQ+ groups | P2 | M | ≥ 90 % unaided onboarding; SUS ≥ 80 |
| P3.APP.1 | Fix list from alpha, audits and studies | — | L | all P0/P1 issues closed |
| P3.APP.2 | Private metrics (LP-70): opt-in DAP/Prio-style aggregation with two independent aggregators, or local DP | SEC.6 | M | PLAN §15 dashboards show only aggregates |
| P3.APP.3 | Store readiness: App Review notes (4.3(b) uniqueness case, 1.2 UGC, 5.1.1(v) deletion), privacy labels, screenshots in all UI languages, listing "Love – open dating"; Google Play data-safety form | P2 | M | TestFlight external review and Play pre-launch review passed |
| P3.APP.4 | Graduation flows (PLAN §5.5): "We're together" / "We're friends", pause by default vs keep looking for ENM and polyamory, beacons, home-screen counter, optional one-time tip link | P1.MSG.10, P2.APP.10 | M | counter on testnet counts unique people; a friendship never pauses a profile |

### P3.GOV and P3.OPS: going public in the launch city
| ID | Task | Needs | Size | Done when |
|---|---|---|---|---|
| P3.GOV.1 | Legal sign-off: DSA position, age-assurance compliance, encryption export notices, terms and privacy notice (plain language) | SEC.6 | M | counsel's written opinion |
| P3.GOV.2 | Launch partners: student and sports associations, cultural groups, local LGBTQ+ groups; presence at the student introduction week and large local festivals | — | M | ≥ 10 partner groups signed up |
| P3.GOV.3 | Waitlist and density tracking per cell (client-side counts) | P2.APP.2 | S | the launch city's cells pass 500 verified and the 2:1 balance rule |
| P3.OPS.1 | Anchor capacity plan for beta: ≥ 50 anchors, ≥ 10 call-capable, reserve community anchors, 2 push gateway operators; track the anchor-to-user ratio (PLAN R7) | P2.OPS.3 | M | load test at 3× expected beta peak passes |
| P3.OPS.2 | Incident runbook: anchor outage, bad release (rollback via signed previous release), gateway outage, abuse wave | — | S | two drills run |
| P3.OPS.3 | Public beta in the launch city (stores' beta channels + F-Droid + PWA) | all above | M | 8 weeks of beta with PLAN §15 targets tracked |
| P3.OPS.4 | Daemon packaging: OCI image, Nix/NixOS module, Homebrew, winget, deb/rpm, FreeBSD and OpenBSD ports, pkgsrc, Umbrel, Start9, YunoHost, OpenWrt; anchor opt-in offered at desktop install | P1.OPS.2 | M | `loved` installs from each channel on a clean machine |
| P3.OPS.5 | Umbrel app `love` (PLAN §10.4) in a foundation-run community app store (`getumbrel/umbrel-community-app-store` template): `umbrel-app.yml` (id never changes, unique `port`), `docker-compose.yml` with `loved` + web-client services behind `app_proxy` (Umbrel auth on), explicit QUIC/UDP host port, images pinned `tag@sha256` multi-arch index digests from the signed release set, state bind-mounted under `${APP_DATA_DIR}/data` with `.gitkeep` dirs, `exports.sh` with `derive_entropy` secrets only, anchor opt-in off by default; `npm run lint:apps -- love --check-images` in CI | P3.OPS.4, P2.APP.17 | M | installs on a clean Umbrel (amd64 and Raspberry Pi arm64), opens in the browser, links to a verified phone by QR, keeps keys and media across restart and update |

### Phase 3 exit gate
- [ ] No open critical or high findings from either audit; formal models clean; production proving keys from the ceremony (if Groth16).
- [ ] Skype regression suite and Shadow 100 k pass.
- [ ] All PLAN §15 1.0 targets met in beta (onboarding ≥ 90 %, SUS ≥ 80, delivery ≥ 99.9 %, crash-free ≥ 99.8 %).
- [ ] DPIA and legal opinion signed off.

---

## 5. Phase 4 · Love 1.0 (~M26–M30)

| ID | Task | Needs | Size | Done when |
|---|---|---|---|---|
| P4.SPEC.1 | Spec 1.0: LPs move to "final"; wire format frozen; two-major support policy starts | P3 | M | LP index shows final for all 1.0 LPs |
| P4.SDK.1 | SDK 1.0 for Tier 1 languages with semver guarantees; migration guide from 0.x | SPEC.1 | M | packages published at 1.0.0 |
| P4.OPS.1 | Store releases (App Store, Google Play, EU alternative marketplaces), F-Droid main repo submission, desktop installers, PWA | P3.APP.3 | M | 1.0 live everywhere from one signed, reproducible build set |
| P4.GOV.1 | First transparency report ("we hold no user data", requests received, labeler stats) | — | S | published |
| P4.GOV.2 | Next-city selection using PLAN §16.4 criteria; partner outreach | P3.GOV.3 | S | city chosen, waitlist open |
| P4.GOV.3 | Retrospective and roadmap for 1.x; maintainer rotation | — | S | published |
| P4.SEC.1 | Pre-1.0 audit of everything changed since the beta audits (PLAN §11.4) | P3 | M | report published; no open critical/high |
| P4.OPS.2 | Bootstrap list for 1.0: ≈ 20 anchors from ≥ 8 independent operators in ≥ 5 countries (PLAN §6.6) | P3.OPS.1 | S | list compiled into the release; operators named |
| P4.OPS.3 | Submit `love` to the official Umbrel App Store: PR to `getumbrel/umbrel-apps` (one app, upstream and image source, testing, host ports, permissions, project age and release history; screenshots and logo in the PR body, not committed); per-release update PRs with migration hooks for new bind-mount dirs | P3.OPS.5, P4.OPS.1 | S | listed in the official store; first update shipped through it |
| P4.QA.1 | Signed conformance reports published for every Tier 1 SDK and for the second implementation's covered LPs | SPEC.1 | S | reports in the LP index |

### Phase 4 exit gate (1.0 release criteria)
- [ ] Spec 1.0 final; SDK 1.0 published; conformance reports signed.
- [ ] Pre-1.0 audit clean; release reproducible and threshold-signed on every channel.
- [ ] Bootstrap diversity met; transparency report and centralization audit published.

---

## 6. 1.x and 2.0 (outline)

**1.x backlog, in rough priority:** events mode (BLE / LAN, offline) → vouches → voice notes → live captions in calls → partner introductions (small MLS groups) → EUDI wallet and mDL credentials → verified age brackets → ZK non-membership proofs for blocks → social recovery → Tier 2 SDKs (C#, Go, Java, Ruby) → next cities.

**2.0 research tracks** run as theses or grant projects with go/no-go gates (PLAN §16.3): issuer-hiding registration, mixnet transport, private federated learning, PQ signatures in KELs. Each track starts with an LP draft and a proof sketch, never with production code.

---

## 7. Critical path and dependencies

```mermaid
flowchart LR
  S0[P0 spikes + ADRs] --> D[P1.DATA records/crypto/store]
  D --> I[P1.ID identity]
  D --> N[P1.NET transport/overlay]
  I --> Z[P1.ZK registry/binding/RLN]
  N --> Z
  Z --> DI[P1.DISC stubs/sync/locked media]
  N --> M[P1.MSG mailboxes/chat/calls]
  Z --> M
  DI --> SDK[P1.SDK bindings]
  M --> SDK
  SDK --> APP[P2 app]
  APP --> A[P2 closed alpha]
  A --> AU[P3 audits + scale]
  AU --> B[P3 public beta]
  B --> R[P4 1.0]
```

**Longest chain:** spikes → records → identity → registry + RLN → locked media + mailboxes → SDK → app deck and chat → alpha → audits → beta. The ZK registration circuit (P1.ZK.3, and with Groth16 the ceremony P3.SEC.7 between audit #1 and beta) and the call stack (P1.MSG.9 → P2.APP.8) are the items most likely to slip. Start both as early as their Needs allow, with a dedicated pair of contributors each.

### 7.1 Web testnet MVP (milestone 6, target M12)

The following groups cover the milestone. APP.1 supplies a staging build for OPS.5 and QA.4 as soon as its UI tests pass. Only the public measurement requires the live network. Run independent tasks in parallel according to **Needs**. Unprefixed tasks here belong to Phase 1.

1. P0.SPK.1, P0.SPK.5 and P0.SPK.9. DATA.1–3 and DATA.6, ID.1–2 and ID.9, ZK.2 and DISC.1 supply the foundations.
2. NET.1–6 and NET.9–11 provide connectivity, anchor roles and network isolation. NET.10 → ZK.11 → SPEC.2 enables browser sign-up.
3. ZK.11 → ZK.4 → ZK.14 → ZK.5 → ZK.9. ZK.14 replaces the registry's leaderless finality with proposer-based BFT votes per epoch before binding builds on it. The signed mock genesis selects 15-second registry epochs, three-epoch delayed binding to a final root and signed budgets (PLAN §8.5). No change to mainnet or budget windows.
4. DISC.2–5 and DISC.9, MSG.1–5, then SAFE.1. Build APP.1 and package OPS.2 and OPS.5 for staging.
5. QA.4 tests the browser build before public access. OPS.4 opens the network after staging passes. Measure APP.1 on that network while OPS.4 collects availability. Neither task waits for the other's final measurement to begin.

**MVP exit gate** (PLAN §16.1)
- [ ] Publish the P0.SPK.9 report. Use Umbrel anchors only for the browser demo unless the report documents failed reachability and selects hosted anchors with Umbrel home nodes. Test both Umbrel architectures on the selected path. Official store submission stays in P4.OPS.3.
- [ ] Before opening registration, pass QA.4, SAFE.1 and the OPS.4 staging checks, including mainnet rejection of test credentials and browser sign-up.
- [ ] Record the selected path and the APP.1 public demo from fresh launch to exchanged chat in ≤ 3 minutes. Publish the OPS.4 30-day availability report for about 20 anchors at ≥ 99% aggregate availability.

NFC, real registration proofs, RLN, locked media, push, calls and native apps retain their full phase requirements. QA.5 covers the deferred proof and call integration. P1.MSG.7 and P2.SAFE.1–2 extend the MVP safeguards to locked media, subscriptions and call evidence.

### 7.2 Parallel work

**Parallel from day one:** GOV, UX research, NAT lab, design system, scam copilot, nudity shield, docs.

**Testnet takes the ID path off the app's critical path.** With synthetic identities on devnets (P1.ID.9, P1.NET.10–11, P1.ZK.11 with `registration: mock`), the app and its tests can run end to end long before NFC reading and the registration circuit are finished.

---

## 8. Staffing the workstreams (volunteer-first)

| Workstream | Regular contributors needed | Good thesis or student topics |
|---|---|---|
| NET + QA | 2 | NAT traversal measurement on launch-region networks; Shadow scenarios |
| ID + ZK + SEC | 2 (one with crypto background) | RLN on mobile; circuit benchmarking; formal models |
| DISC + MSG | 2 | set reconciliation at scale; MLS multi-device |
| SDK + OPS | 1 | binding generators; reproducible builds |
| APP + UX | 2 + 1 designer | accessibility for older adults; onboarding usability |
| SAFE + GOV | 1–2 | on-device scam detection; community moderation |

The table totals about 11–12 regular contributors. That is more than the 4–6 core maintainers in PLAN §13.4 on purpose: maintainers review and own the workstreams, while grantees, thesis students and occasional contributors carry much of the task load.

Rule: no critical-path task is held by one person for more than 4 weeks without a visible PR. Stalled tasks get paired or reassigned, kindly and openly.

### 8.1 Capacity check
Summing the task sizes at midpoints (S = 1.5, M = 4, L = 9, XL = 16 volunteer-weeks):

| Phase | Tasks | ≈ volunteer-weeks | Window | Needed per calendar week |
|---|---|---|---|---|
| P0 (incl. 9 spikes) | 37 | 108 | 13 weeks | ≈ 8.3 |
| P1 | 85 | 389.5 | 39 weeks | ≈ 10.0 |
| P2 | 33 | 154.5 | 39 weeks (overlaps P1 by 13) | ≈ 4 on top of P1 during the overlap |
| P3 | 27 | 125.5 | 35 weeks | ≈ 3.6 |
| P4 | 10 | 25 | ≈ 17 weeks | ≈ 1.5 |
| **Total** | **192** | **802.5** | | |

**The target stays 24–30 months to 1.0.** Holding it takes about 10.0 volunteer-weeks per calendar week in Phase 1 and 14.0 while Phase 2 overlaps it, so **about 10–14 people active at once in Phases 1–2**: the 4–6 core maintainers plus grantees and thesis students, as in the table above. The core team alone (4–6 volunteer-weeks per week) would not hold the M-windows.

How the target is protected:
- **Staffing check at every gate.** Compare the active contributors and measured velocity with the next phase's "needed per calendar week". A shortfall triggers recruiting (grant milestone, thesis topics, hack weekend) before the phase starts, not halfway through.
- **Grant pipeline sized to the gap.** From P0 on, keep enough milestone grants (§9) in flight to fund the 3–6 contributors beyond the core team.
- **Trim before slipping.** If a phase is still short of capacity, move work that 1.0 does not require: the second implementation (P3.QA.5, needed before 2.0), daemon packaging channels beyond OCI, Nix and FreeBSD (P3.OPS.4), and any 1.x idea that crept in. Nothing that an exit gate or the PLAN §3.2 "Must" list depends on is trimmed. **Release gates themselves never bend** (§10).
- Re-measure velocity at every gate and record changes in the changelog.

---

## 9. Grant milestones (for NLnet / NGI Zero style proposals)

| Milestone | Contents | Evidence |
|---|---|---|
| M-A Foundations | P0 complete: spikes, ADRs, CI, threat model | spike reports, CI badge |
| M-B Identity and records | P1.DATA + P1.ID | LP-10/30 drafts, vectors, device-lab keystore tests |
| M-C Connectivity | P1.NET + testnet | NAT-lab report, Shadow 10 k, testnet status page |
| M-D Personhood | P1.ZK | proofs on reference phones, registry convergence test |
| M-E Discovery and messaging | P1.DISC + P1.MSG | Phase 1 demo video |
| M-F SDKs | P1.SDK | samples in all 7 Tier 1 languages |
| M-G App alpha | P2 | alpha report, performance report |
| M-H Hardening | P3.SEC + P3.QA | audit reports, Skype regression results |
| M-I 1.0 | P4 | release hashes, transparency report |

Each milestone is sized so one or two contributors can finish it in 2–4 months and be paid for that work by the grant.

---

## 10. Keeping this plan honest
- Re-plan at every phase gate: update sizes from actual velocity, move tasks, record changes in a dated changelog at the bottom of this file.
- Any change to scope, budgets or gates also updates PLAN.md.
- **Gates never bend to dates.** If a gate fails, the phase continues. Nobody launches a dating app with known critical safety issues to hit a calendar.

### Changelog
- 2026-12-13 · v0.1 · first full plan from PLAN.md v0.4.
- 2026-12-13 · v0.2 · review pass: prefixed cross-phase dependencies; numbered all sections; added the trusted-setup tasks (P1.ZK.10, P3.SEC.7), the pre-1.0 audit, a Phase 4 exit gate, the web client (browsers cannot read ID chips), daemon packaging, and the centralization audit; moved full graduation flows to Phase 3 to match PLAN §16.1; filled gaps against PLAN §3–§12 (CAN entry, hard-NAT probing, bootstrap sources, media seeding, stub renewal, TURN in `loved`, Rust and C/C++ bindings, ranking details, R7/R13/R19 mitigations); added the capacity check (§8.1).
- 2026-12-13 · v0.2.1 · 24–30 months kept as the target; §8.1 now states the staffing it needs (8–12 active in Phases 1–2), a staffing check at every gate, and what may be trimmed without touching gates.
- 2026-12-15 · v0.3 · testnet mode with synthetic identities (PLAN §3.11, §8.5): name derivation (P1.ID.9), networks and devnets (P1.NET.10–11), synthetic documents (P1.ZK.11), devnet end-to-end tests (P1.QA.4), the app's testnet mode (P2.APP.18), the app-store review path (P2.OPS.5); P1.OPS.4 becomes the public testnet with 90-day resets.
- 2026-12-16 · v0.4 · quality rules ([quality.md](quality.md), [ADR-0001](adr/0001-toolchain-and-quality-gates.md)): definition of done now requires 100 % line and branch coverage with reviewed exclusions, no surviving mutants, spec traceability and no untracked debt; CI gates in §0.5 extended; new tasks P0.QA.5–9.
- 2026-12-16 · v0.5 · no specific launch city or named partner institutions: tasks refer to "the launch city", chosen by the criteria in PLAN §16.4, and to review partners by expertise.
- 2026-12-16 · v0.6 · cryptography after the NSA advisory ([ADR-0002](adr/0002-crypto-agility-and-post-quantum.md), PLAN v0.7): P0.SEC.4 settles the ADR; SPK.2 adds a transparent hash-based candidate and post-quantum soundness; composite signatures and hybrid key exchange in DATA.2, ID.1, ID.3, ID.4, ID.8, NET.1, MSG.4; issuer disclosure, finality and delayed binding in ZK.2–ZK.5; SFrame and RLN TURN credentials in MSG.9; new padding buckets (MSG.1) and stub-sync ceiling (DISC.5); new tasks DATA.7 (algorithm registry), ZK.12 (periodic re-proof) and DISC.11 (stub-size measurement).
- 2026-12-19 · v0.7 · web testnet MVP: new tasks P0.SPK.9 (browser to an Umbrel anchor), P1.SPEC.2 (testnet-only browser sign-up), P1.OPS.5 (OCI image and Umbrel app for testnet anchors, moved up from P3.OPS.4–5) and P1.APP.1 (web testnet client); §7 names the MVP path; §8.1 counts the new tasks.
- 2026-12-20 · v0.8 · Separate the Web testnet exit from full Phase 1 integration, add SAFE.1 and QA.5 in Phase 1, reconcile dependencies and recount capacity.
- 2026-12-23 · v0.9 · lessons from Anthropic's crypto-notes, [note 000001](https://github.com/anthropics/crypto-notes/tree/main/notes/000001-threshold-ml-dsa) (threshold ML-DSA): v1 approvals stay lists of composite signatures, never a threshold ML-DSA scheme (ADR-0002 addendum); new tasks P1.DATA.8 (blank-key refusal), P1.DATA.9 (constant-time and residue checks), P1.DATA.10 (SSBD, DIT and stack wiping) and P1.SPEC.3 (approvals bound to key and signer set); keyholder replacement is a full rotation of K_m and item keys (P1.DISC.8, LP-41); capacity recounted.
- 2027-01-01 · v0.10 · registry finality: new task P1.ZK.14 (proposer-based BFT votes per epoch, ADR first), decided after #474 and its security reviews showed that leaderless agreement on each epoch's set leaves late reveals (#479) and withheld registrations (#484) open; ZK.5 now needs ZK.14; the MVP path in §7.1 runs ZK.4 → ZK.14 → ZK.5; capacity recounted.
