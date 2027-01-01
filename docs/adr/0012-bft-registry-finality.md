# ADR-0012: A proposer per epoch and BFT votes for registry finality

- **Status:** proposed
- **Date:** 2027-01-01
- **Rules or plan sections it backs:** [LP-31](https://github.com/selfsovereigndating-project/love/blob/main/spec/LP-31.md) §3 (registry, carriage between anchors), [LP-33](https://github.com/selfsovereigndating-project/love/blob/main/spec/LP-33.md)-R26 (anchor set), [ADR-0005](0005-rust-core.md), [ADR-0007](0007-wire-format.md), [ADR-0009](0009-transport-stack.md), issues #480, #479, #484, #477, #434, #401, #164

This is a design note for the maintainer to decide on. It proposes replacing LP-31's leaderless finality with one Tendermint-style agreement per registry epoch. If it is accepted, LP-31 §3 is rewritten and implemented in the pull requests listed under *Migration and tests*. The public testnet (#164) stays blocked until that implementation lands and passes its Shadow scenarios.

## Context

**How LP-31 finalises roots today.** Each anchor holds the registrations it has verified. It reconciles them with the other anchors, signs its own root of each epoch half an epoch after the epoch starts, and counts the roots the others signed. A root is final once ⌊2n/3⌋ + 1 anchors of the set have signed the same root, state digest, count, reference state and base (LP-31-R28). Nothing fixes the set of registrations before anchors sign. If two honest anchors hold different sets at signing, their roots differ and the epoch may miss finality. #474 and PR #475 made that survivable:

- each tree builds on the last final root (`base`, LP-31-R40);
- an epoch that misses finality is dropped, and its registrations count in the next final root;
- epochs stay open and keep reconciling until a later root is final;
- an anchor that differs from a final root catches up to it from a signer's record of what it held when it signed (`as-of`, LP-31-R41), at most 64 epochs back;
- a state digest (LP-31-R42) and finality certificates (LP-31-R28) make the result checkable and stable.

**What the review rounds found.** Twelve security reviews of PR #475 each found a gap; six were blocking. Each gap came from the same cause: the input to an epoch is not agreed before anchors vote on its output. What is still open after the merge:

- **#479:** one faulty anchor can reveal a held-back registration to some anchors just before they sign. Their roots then differ, and finality stalls every epoch it repeats this.
- **#484:** while finality stalls, an anchor can reveal an old registration for an open epoch. It then displaces the holder's newer commitment for the 90-day cooldown. The twelfth review added that such a registration is checked as of its own epoch, after later revocations.
- **#480:** after more than 64 epochs without a final root, an anchor that differs in an older epoch can never catch up.
- **Smaller costs:**
  - as-of serving and signing records (#481, #485);
  - polling over every open epoch (#482);
  - certificates kept only for the window (#482);
  - the stale base (#487).

**The established answer.** Partially synchronous Byzantine agreement protocols such as PBFT, Tendermint and HotStuff solve exactly this: agree on one value per height before committing it, safely under f < n/3 faulty processes, and live once the network behaves. LP-31 already has their quorum size (⌊2n/3⌋ + 1) and their certificate (PR #475). It lacks the agreed input.

**Constraints the design must keep.**

- Records are dCBOR and COSE, signed by the composite ML-DSA-65 + P-384 node key (ADR-0007, ADR-0002). A signature is about 3.4 KB and cannot be aggregated.
- The anchor set is the genesis `anchors.keys` (1 to 128 keys, LP-33-R26) until a signed anchor-set policy replaces it (#401).
- The transport is iroh QUIC, with one stream per request and a protocol-ID frame (ADR-0009, LP-20-R10). The registry protocol is sans-IO in `love-zk` (`Anchor::handle`, `Anchor::poll`), driven by `love-net`.
- Epochs are hourly on mainnet (at least 3600 s, LP-33-R20). Test networks use a few seconds.
- Quality rules (docs/quality.md):
  - 100 % coverage and no surviving mutants on our code;
  - cargo-deny, with permissive licences only;
  - cargo-vet, with every dependency audited or exempted on the record;
  - a written reason for every new dependency;
  - no new cryptographic primitives.

## Decision

We will decide each registry epoch by one instance of the Tendermint algorithm, as published by Buchman, Kwon and Milosevic in "The latest gossip on BFT consensus" (2018), Algorithm 1. This document calls it *the paper*. Epoch k is height k. The anchor set in force for epoch k (LP-31-R27) are its validators, each with one vote. We write our own implementation in `love-zk`; see *Build or use* below.

### 1. The protocol

**Quorum and fault bound.** Let n be the size of epoch k's anchor set and q = ⌊2n/3⌋ + 1, the quorum LP-31-R28 already uses. The protocol is safe while fewer than n/3 anchors are faulty:

- **Safety:** any two quorums share at least 2q − n ≥ ⌊(n−1)/3⌋ + 1 keys, so they share an honest anchor.
- **Liveness:** q ≤ n − ⌊(n−1)/3⌋, so the honest anchors alone form a quorum.

| n | q | faulty anchors tolerated |
|---|---|---|
| 1 | 1 | 0 |
| 3 | 3 | 0 |
| 4 | 3 | 1 |
| 20 | 14 | 6 |
| 100 | 67 | 33 |

**The value: an epoch header.** Each height decides one header. The hash of its dCBOR encoding, domain-separated, is its **value ID**. The header holds:

- `epoch`: k;
- `prev`: the value ID of the header decided for epoch k − 1, or absent for the network's first epoch. This makes history a single hash chain.
- `history`: the root of a Merkle mountain range over the value IDs of all earlier headers. This lets a proof refer back to any older epoch (see *Proofs* below).
- `trust`: the sequence number of epoch k's reference state (LP-31-R9, R25).
- `set`: the digest of the sorted list of registration IDs the epoch takes, and `taken`: how many there are;
- `root` and `count`: the tree root and leaf count of epoch k after taking them (LP-31-R20, R21);
- `state`: the state digest of epoch k (LP-31-R42).

**The proposal.** The proposer of (k, r) sends a signed proposal naming the height, round, `valid-round` (the paper's vr, or −1) and the header. The list of registration IDs behind `set` is sent in parts: a proposal must fit in one 262144-byte request (LP-31-R31), and 8192 IDs already take 256 KiB. Each part is fetched with a new `parts` request. An anchor that lacks some of the listed registrations fetches them, with the existing fetch, from the proposer or from any anchor that prevoted the value. That anchor must hold them, since it had to verify them to prevote.

**Validity: the paper's valid(v).** An anchor treats a header as valid for epoch k only if all of the following hold:

1. `prev` is the value ID of the header it holds as decided for k − 1.
2. `trust` is epoch k's reference state.
3. It holds, and has verified as of the start of epoch k (LP-31-R16), every registration the list names.
4. Every listed registration names epoch k.
5. No two listed registrations give the same entry (LP-31-R32).
6. The list is sorted and within the per-height limits: at most 4096 registrations and 32 MiB of registrations, both tuned in Shadow.
7. `set`, `taken`, `root`, `count`, `state` and `history` are what it computes from the decided state of k − 1 plus those entries.

If it cannot obtain or verify the listed registrations before its prevote timeout, it treats the header as not valid in that round. It then prevotes nil, exactly as the paper does for an invalid proposal.

**What the proposer includes.** An honest proposer lists every registration naming epoch k that it holds and has verified, up to the limits. For two registrations of one entry, it lists the one with the lower ID. What it lists is its own choice: validity does not require including anything.

**Votes.** A prevote and a precommit each name (network, epoch, round, value ID or nil). They are signed by the anchor's node key as LP-10-R10 requires and sent to every anchor of the set. The rounds follow the paper line by line:

- `propose`: the proposer of (k, r) proposes `validValue` if it has one, otherwise a new header;
- `prevote`, on a valid proposal, following the locking rule below, otherwise nil;
- `precommit`, once it holds q prevotes for a value in the round (a *polka*), otherwise nil;
- `decide`: on a proposal with q precommits for its value ID in any round.

**Locking and unlocking (the paper's rules for proposals and polkas).**

- **Locking.** An anchor that precommits a value locks on it: it sets `lockedValue` and `lockedRound`.
- **Prevoting a new proposal (vr = −1).** It prevotes the value only if it is not locked, or is locked on that same value.
- **Prevoting a re-proposal (vr ≥ 0).** It prevotes a value proposed with a polka from round vr only if `lockedRound` ≤ vr or it is locked on that value. A polka in a later round is what releases an older lock; nothing else does.
- **`validValue`.** On every polka it sees, it records `validValue` and `validRound`. Its own later proposals re-propose that value.
- **Across restarts.** `lockedValue`, `lockedRound`, `validValue`, `validRound` and every vote it has signed are written to durable storage before the vote is sent. After a restart it never signs a second prevote or precommit for the same (k, r), nor breaks its lock. This replaces LP-31-R35's durable record of signed roots.

**Timeouts.** Each round has three timeouts: propose, prevote and precommit, with defaults of 10 s, 5 s and 5 s. Each grows by half its initial value per round (T(r) = T₀ + r·T₀/2), as the paper's liveness proof requires.

- The prevote and precommit timeouts start only once q votes of any kind have been seen, as in the paper.
- An anchor that sees f + 1 messages from a later round jumps to that round, as in the paper.

The defaults are tuned in Shadow. Per height they cost milliseconds to seconds in the common case, against an hourly epoch.

**When a height starts.** Height k starts at the later of two times:

- once epoch k − 1 is decided;
- min(E/2, 60 s) after epoch k starts, where E is the epoch length.

The wait keeps the idea of LP-31-R35's half epoch: registrations that clients submitted before epoch k started have time to spread between anchors, so proposals rarely need fetches. Heights are decided in order. If agreement falls behind wall-clock epochs during a long partition, the heights left behind are decided one after another once it heals.

**Proposer rotation.** The proposer of (k, r) is A[(h(k) + r) mod n], where:

- A is epoch k's anchor set, sorted by key hash;
- h(k) is BLAKE3(`love/v1/proposer` ‖ network ID ‖ k) read as a big-endian integer.

Every anchor is proposer once in any n consecutive rounds, which is the fairness the liveness proof uses. The starting point moves unpredictably from height to height, so faulty anchors cannot arrange to propose consecutive heights.

**Gossip.** The paper's liveness needs every message an honest anchor receives to reach every honest anchor eventually.

- We send proposals and votes directly to every anchor of the set.
- A new `votes` request returns the votes an anchor holds for (k, r), and `decided` returns a height's header and certificate.
- Each anchor asks a rotating peer for the current height and round on every poll, so a dropped message is eventually pulled.

This replaces the roots requests of LP-31-R36.

**What "final" means.** Epoch k is final at an anchor once it holds the epoch's **certificate**: q precommits from epoch k's anchor set for one value ID, in one round, with the header they name.

- Under f < n/3, no two certificates for one epoch name different headers. Each header names its predecessor, so a final epoch fixes all history before it.
- Nothing is ever dropped, superseded or rebased. Every height decides a header, which may list no registrations.
- A verifier checks a certificate against the anchor set of its epoch only. Anchors keep the certificate rules PR #475 built: records that do not verify are ignored, and so are records that come from outside the set or name another network. A certificate, once held, stands.

**Equivocation and accountability.**

- **Evidence.** An anchor that signs two different prevotes or two different precommits for the same (k, r) has equivocated. Both signed votes are the evidence. Anchors keep it, count only the first vote they received from that anchor in that round, and serve the evidence in a new `evidence` request so operators can remove the key (#401).
- **Under f < n/3,** equivocation cannot break safety.
- **Beyond that bound,** two certificates for one epoch with different headers prove the bound was broken: at least 2q − n ≥ n/3 keys signed both. Each of them double-signed in one round or broke its lock across rounds. Telling which takes the prevotes of the rounds in between, as in Tendermint's fork-accountability analysis.
- **Response.** An anchor that sees conflicting certificates stops deciding, keeps both, and raises an alert. It does not choose between them.

**The safety and liveness claim.** The safety claim is the paper's agreement proof, and the liveness claim its termination proof after GST. They hold for this design under these conditions:

- n ≥ 3f + 1, with the quorum q above (shown in the table);
- signatures cannot be forged (ML-DSA-65 and P-384 together, ADR-0002);
- an honest anchor follows the state machine exactly, including durable locks and votes across restarts;
- valid(v) is eventually true at every honest anchor for an honest proposer's value. After GST, the listed registrations can be fetched from the proposer within the growing prevote timeout;
- the gossip property holds, as provided above;
- every anchor is proposer infinitely often, as provided by the rotation.

No claim is made here beyond the paper's. The model-based tests listed under *Migration and tests* check that our state machine is that algorithm.

### 2. The registration lifecycle

**The pool.** Registrations naming an undecided epoch make up the **pool**.

- A client submits a registration naming the next epoch to start, as LP-31-R9 and R33 already require.
- Anchors verify it as of the start of that epoch (LP-31-R16) and reconcile the pool between them by ID ranges, with the existing sum and fetch (LP-31-R34). They do this only for epochs that are not yet decided.
- Once epoch k is decided, anchors refuse every registration naming k or an earlier epoch, from clients and from anchors alike. The pool of epoch k is then discarded.

**In the epoch it names, or refused.** A registration either is in the decided header of the epoch it names, or it is refused for good. It never moves to a later epoch, and no epoch is ever dropped. The client checks the decided epoch with a membership proof (LP-31-R38). If its registration is missing, it submits a new one naming the next epoch to start, through the same relay path, with bounded and spaced retries (#477). #477 becomes a MUST on clients.

**Cooldown (LP-31-R19).** The rule is unchanged: the first registration is active, and a later one replaces it only if its epoch starts at least 90 days after the active one's epoch. It now runs over decided epochs only, so the active entry of every document is fixed once its epoch is decided, identically at every anchor. A resubmission counts its cooldown from the epoch that took it.

**Revocation and the reference state (LP-31-R23 to R25).** Also unchanged:

- The header's `trust` pins epoch k's reference state, and validity checks it.
- A registration is verified against its own epoch's reference state.
- A revocation removes an issuer's entries from the trees of every epoch whose reference state holds it. The entry stays active and keeps its cooldown.

If agreement on height k is late, a registration naming k is still judged as of the start of k. Revocations in later reference states still remove it from the trees of the epochs they bind, so the backdated entry the twelfth review described gets past no revocation: at worst it enters the tree of its own epoch, where it was valid.

**#479, late reveal stalling finality: gone.** The proposal fixes an epoch's registrations before anyone votes on its root. An anchor that reveals a held-back registration to some anchors can no longer make honest roots differ:

- if the proposer does not list it, it is refused;
- if the proposer lists it, the others fetch it from the proposer.

**What remains of #479.** A faulty proposer can list registrations only it holds and serve them slowly, or propose nothing. Either costs one round's timeout. Rotation makes the next proposer a different anchor. After GST, once timeouts exceed the network's delay, each height is decided within at most f + 1 rounds.

**#484, late reveal of an old registration: gone.**

- A registration can enter only the epoch it names, and only before that epoch is decided.
- The holder resubmits only after the decision that left the first registration out, so a withheld registration can never compete with the newer commitment.
- If the proposer of epoch e lists a registration for e that it had withheld from the others, the holder's own registration for e is taken, as the holder intended. Two registrations of one document naming the same epoch are ordered by the same-epoch rule of LP-31-R19, as today.

**What remains: censorship by a proposer.** A faulty proposer may leave out any registration. The cost is a resubmission for the next epoch.

- With the rotation above, a registration is left out of m consecutive heights only when m consecutive deciding proposers are faulty. That happens with probability about (f/n)^m, below (1/3)^m.
- An inclusion rule that makes honest anchors prevote nil on a proposal that omits registrations they hold was rejected: validity would then depend on what each anchor happened to receive, and one faulty client could stall heights. It is listed under *Revisit when*.

### 3. Catch-up and state sync

**Catch-up by heights.** An anchor whose latest decided epoch is j learns a certificate for a later epoch k, or a `decided` answer. It then fetches, for every epoch from j + 1 to k in order:

- the header;
- the registration ID list, with `parts`;
- the registrations it lacks, with a fetch by ID range from any anchor that holds the epoch as decided.

It verifies each registration as of its epoch's start, applies it, and checks that `set`, `root`, `state` and `history` match the header. The headers' `prev` chain authenticates epochs j + 1 to k from k's certificate alone: the anchor needs certificates only for epochs whose anchor set changed, plus the latest.

**What the per-catch-up limits become.** The limits of LP-31-R29 turn into the per-height limits of validity, applied one height at a time. There is no window and no batch budget.

**As-of records and serving.** A decided epoch is immutable, so what an anchor holds for it is exactly its list. Any anchor that has applied it can serve it, not only its signers. The signing records of LP-31-R41 (`snapshots`, `actives`, `added`, `gone`) and the `as-of` field are no longer needed.

**State sync for a new anchor (#434).** A new anchor starts from a recent checkpoint epoch c:

1. It fetches c's header and certificate.
2. It fetches the active entries of epoch c, with the registrations behind them. These are exactly what the state digest commits to (LP-31-R42).
3. It verifies every registration itself (LP-31-R32).
4. It checks the state digest, root and count against the header.
5. It continues height by height.

Older epochs' registrations are only needed to serve proofs about those epochs, and it MAY backfill them later.

**This replaces #480's batched catch-up.**

- The 64-epoch window existed because open epochs could stay unfinalised for ever and a catch-up had to reach back to the base. Neither exists here.
- A long partition leaves the minority side unable to decide, not on a different history. When it heals, the minority catches up by heights like any anchor that was away.
- An anchor away for more than 64 epochs catches up the same way.

**Proofs and certificate storage (LP-31-R38).** A quorum of composite signatures is about 67 × 3.6 KB ≈ 240 KB at n = 100. Keeping one for every hourly epoch would cost about 2 GB a year per anchor, so anchors keep:

- every header (about 300 bytes each, under 3 MB a year);
- certificates for the latest decided epoch, for every 24th epoch (a daily checkpoint), and for epochs where the anchor set changes: about 90 MB a year.

A prove answer for epoch j carries:

- the certificate of the latest epoch c ≥ j whose certificate the anchor keeps, with c's header;
- the header of epoch j, with a Merkle mountain range proof that its value ID is in c's `history`;
- the tree proof for the key, as today.

A client checks the certificate under epoch c's anchor set, then the history proof, then the tree proof.

### 4. What of #474 and #475 goes away, and what stays

**Goes away:**

- **Epochs that miss finality:** the dropping, supersession and rebasing of LP-31-R40, the `base` field and the base chain, and "the first final root that builds past it" in LP-31-R9.
- **Open epochs:** carrying registrations over across open epochs; reconciling every open epoch, with `OPEN_EPOCHS` and rotating older ones (LP-31-R34); asking for missing bases and unknown roots (LP-31-R36).
- **Catch-up limits:** the 64-epoch window (`CATCH_UP_EPOCHS`) and the batched catch-up #480 asked for.
- **As-of serving:** fetches with `as-of`, the signing records and the signer-only catch-up source of LP-31-R37 and R41.
- **Epoch-root signing:** signing at half an epoch without an agreed set (LP-31-R35), and epoch-root records as the unit of finality.

**Stays:**

- **Certificates:** the certificate as PR #475 defined it (⌊2n/3⌋ + 1 agreeing records from the epoch's set, once held it stands), now made of precommits.
- **Tree and state:** the state digest (LP-31-R42), now in every header; the sparse Merkle tree and its proofs (LP-31-R20 to R22); the cooldown and active-entry rules (R19); issuers, revocation and the reference state (R23 to R25).
- **Registrations and carriage:**
  - one registration per entry, the one with the lower ID (R32);
  - submits naming the next epoch (R33);
  - ID-range reconciliation, now for the pool only (R34);
  - stream framing (R31), with new operations;
  - rate limits (R39), extended to the new operations;
  - durable storage of what an anchor signed, extended to its locks.

**LP-31 rules that change:**

| Rule | Change |
|---|---|
| R9 | A registration is in the decided epoch it names or refused. The text on dropped and superseded epochs goes. |
| R26 | Replaced: proposal, prevote and precommit records, and the epoch header. |
| R28 | Rewritten: a certificate is q precommits for one value ID in one round. Covers equivocation evidence and conflicting certificates. |
| R29 | Replaced: pool acceptance, with registrations naming decided epochs refused. |
| R30 | Simplified: drop inactive entries of decided epochs. Keeping them for proofs stays a choice. |
| R31 | New operations (`propose`, `parts`, `prevote`, `precommit`, `votes`, `decided`, `evidence`). `as-of` and `roots` go. |
| R34 | Reconciliation only for the pools of undecided epochs. |
| R35 | Replaced: when heights start, rounds, timeouts, locking, durable state. |
| R36 | Replaced by `votes` and `decided`. |
| R37 | Replaced: catch-up by heights, and state sync. |
| R38 | Prove answers carry a kept certificate, the header and a history proof. |
| R40, R41 | Deleted. |

**New rules:** the header and value ID; validity; proposer selection; locking and unlocking; timeouts; gossip; the certificate and evidence; the history range; checkpoints; state sync. The `registry` protocol becomes major version 2 (LP-20-R10).

### 5. Build or use

We compared writing the state machine ourselves with the Rust libraries that implement it.

| | Malachite | Commonware | tendermint-rs | Our own |
|---|---|---|---|---|
| **Algorithm** | Tendermint | Simplex and related protocols | none (CometBFT light client and types) | Tendermint (the paper's Algorithm 1) |
| **Licence** | Apache-2.0 | MIT or Apache-2.0 | Apache-2.0 | 0BSD (ADR-0008) |
| **Maturity** | README: "alpha software", "not been externally audited"; workspace at 0.9, crates renamed once already (informalsystems → arc); used by Circle's Arc chain | "Stability varies by primitive"; Simplex marked beta in its source | mature, but not a consensus engine | new; our coverage, mutation and review rules |
| **Core** | sans-IO core (types, vote keeper, state machine, driver), but core-consensus depends on tokio, futures, genawaiter, async-recursion, multiaddr, derive-where, tracing, thiserror | own runtime and p2p abstractions; Linux and macOS, "only Linux is recommended for production use" | — | sans-IO, in `love-zk`, no new dependencies |
| **Networking** | libp2p (gossipsub, broadcast) in its engine; ractor actors | its own authenticated p2p | — | our `registry` protocol over iroh (ADR-0009) |
| **Formal model** | Quint spec and model-based tests | not stated | — | the paper, with Malachite's Quint model as test oracle |

**Supply chain.**

- **Malachite.** Of its core's dependencies, tokio, futures, tracing and thiserror are already in our tree. genawaiter, async-recursion, multiaddr (with its multibase, multihash and varint crates) and derive-where are not, nor are the five or six Malachite crates themselves.
  - The audit sets we import (Mozilla, Google, Bytecode Alliance) are unlikely to cover the Malachite crates, and the others need checking. Each uncovered crate needs our own audit or an exemption on the record.
  - Malachite's crates are the critical path: an exemption is not acceptable, and auditing them means reading about as much code as writing our own core.
  - Its 0.x API has changed crate names and interfaces between releases, so audits would go stale at each update.
- **Commonware.** Its runtime and p2p layers would duplicate love-net.

**Targets.**

- **Anchors.** They run the state machine, on servers and home nodes (Linux, FreeBSD; the same targets as today).
- **Clients** (phones, the browser in wasm32) verify certificates, history proofs and tree proofs only. That code lives in `love-zk` whatever we choose.
- **Malachite on wasm.** Not a tested target: its architecture document mentions wasm only as a possibility, and its core depends on tokio.

**Fit with love-net.** love-net routes one stream per request by protocol ID (LP-20-R10) and keeps records in dCBOR and COSE (ADR-0007). With Malachite we would:

- use only its core crates;
- write the host ourselves: networking over our streams, the WAL, sync, and mapping its votes and proposals to our records and composite signatures;
- leave its engine and libp2p networking unused.

That host is most of the work in either case.

**Recommendation: write our own core.** A sans-IO Tendermint state machine in `love-zk`, following the paper's pseudocode line by line: the rounds, the vote keeper and the locking rules, about 1,500 to 2,500 lines with tests. It plugs into the existing `Anchor` and carriage, and keeps our records, signatures, streams and quality gates. We use Malachite as a reference:

- **As a test oracle.** We drive model-based tests from traces of its Quint Tendermint specification. Quint is a tool we run in CI, not a crate we link; its Apache-2.0 specification is read, not vendored into our code.
- **As a second implementation.** We compare its behaviour in the adversarial simulator, where licences allow.

### 6. Interactions

**Anchor-set changes (#401).** Each height's validators are the anchor set in force for that epoch. That set is chosen the way the reference state is (LP-31-R25): the policy with the highest sequence number whose effective epoch is at or before k and whose log timestamp is at least one epoch length before k starts. The header carries the policy's sequence number, and validity checks it. A certificate is checked against its own epoch's set. Certificates are kept for every epoch where the set changes, so the `prev` chain can be followed across set changes.

**The genesis quorum.** q = ⌊2n/3⌋ + 1 stays, with LP-33-R26's guidance unchanged: 3 keys need all three, and a network that wants to survive one absent anchor lists at least 4.

**Devnets with `anchors.any`.** Only listed keys propose and vote, as today. Other nodes take anchor roles (the pool, serving decided epochs and proofs) and follow certificates. A devnet with one key (n = 1) proposes and decides alone in one round with no waiting beyond the height start.

**Epoch length and message cost at 100 anchors.** A signed vote is about 3.6 KB.

- **Per round, per anchor:** it sends a prevote and a precommit to 99 peers and receives the same: about 0.7 MB each way. The proposer also sends the header to 99 peers and serves ID-list parts (32 bytes an ID) and registrations it alone holds.
- **Compared with today:** each anchor sends one epoch-root to each peer, about 0.36 MB per epoch, so the common case roughly doubles.
- **Per day:** at one round an hour, about 17 MB each way per anchor, and about 1.7 GB sent across the network.
- **Faulty proposers** add one such round each.
- **Latency:** the common case needs three message delays (proposal, prevote, precommit), a few seconds at most.
- **Small epochs:** on test networks with E of a few seconds, heights may decide more slowly than epochs pass, and later heights then queue. This is acceptable for tests and is measured in Shadow.

**Threat model items that change.**

- **ANC.3.3** (withhold or serve old roots): rewritten. Finality is by agreement, and its residual risks become censorship by a proposer (above) and delay by faulty proposers (at most f + 1 rounds per height after GST).
- **ANC.8** (capturing the anchor set): more than n/3 faulty keys can still stop finality. It takes at least n/3 keys signing conflicting votes to create conflicting certificates, which are then provable evidence, and anchors stop on it rather than choosing.
- **ANC.9** (carriage abuse): adds proposal-part and vote floods and evidence spam, under the extended rate limits, and drops the as-of and open-epoch costs.
- **New: proposer denial of service.** A faulty proposer lists registrations it serves slowly. Bounded by the per-height limits and one round's timeout.

**Open issues.**

| Issue | What happens to it |
|---|---|
| #477 | Becomes a MUST; simpler, because the decided epoch is the only place to look. |
| #478 (incremental tree upkeep) | Stays, and matters more: validating a proposal means computing its root and state within the prevote timeout. |
| #479 | Closed by the implementation. |
| #480 | Closed: this note is its design note, and heights replace its batched catch-up. |
| #481 | Closed by the rewrite: no as-of serving or signing records. Decided-set serving is linear. |
| #482 | Closed: one current height instead of every open epoch, and checkpoints instead of a window. |
| #483 | Closed by the rewrite of R28. |
| #484 | Closed, with the censorship residual recorded. |
| #485 | Item 1 closed (catch-up rewritten); item 2 rewritten in ANC.8; item 3 replaced: decided epochs are durable by construction, and the new durable state is locks and votes. |
| #487 | Stale base: gone. Proof copies: rework under the new proof format. |
| #434 | Covered by state sync. |
| #401 | Interacts as above. |
| #164 | Stays blocked until the implementation and its Shadow scenarios pass. |

### 7. Migration and tests

**Spec.**

- LP-31 §3 is rewritten with the rule changes above.
- The `registry` protocol moves to major version 2, with no compatibility with version 1. No public network runs version 1. Devnets and the staging testnet start again from a new genesis; mainnet has not launched.
- The threat model items above are updated in the same pull request as the LP.

**Vectors.**

- Header encoding and value ID; the history range and its proofs.
- Proposer selection for given (network, k, r, set).
- Certificate validity: mixed rounds; a vote from outside the set; an equivocating key; q − 1 and q votes.
- Validity failures: a wrong `prev`, a wrong `trust`, a duplicate entry, a registration naming another epoch, too many registrations, a wrong `state`.
- State-machine traces from the paper's examples, and from Quint runs, as (inputs → votes and decisions) sequences.

**Tests** (our usual gates: 100 % coverage, no surviving mutants):

- unit tests per paper line;
- property tests in a deterministic simulator with random Byzantine schedules (equivocation, withholding, delay). These check agreement and validity in every run, and termination after a simulated GST;
- model-based tests against the Quint traces.

**Shadow scenarios,** each with 100 anchors unless stated:

1. **A faulty proposer.** One anchor, whenever it is proposer, proposes nothing, then proposes a header it serves slowly, then equivocates. Every height is decided, in at most f + 1 rounds when the faulty anchors are proposers.
2. **A partition.** A 50/50 split for six epochs decides nothing during the split and everything after it. A 70/30 split keeps deciding on the 70 side, and the 30 side catches up after it heals. No run ever holds two certificates for one epoch.
3. **Late reveals every epoch.** One anchor reveals held-back registrations to a third of the set just before each proposal. Every height is decided, and no reveal is taken outside the epoch it names.
4. **An anchor away for more than 64 epochs.** It catches up by heights, and proves an epoch from before its absence.
5. **Restart.** Restarting anchors mid-round never produces two votes for one round from one key.
6. **Anchor-set change at a given epoch** (with #401). The new set decides from that epoch, and certificates across the change verify.
7. **A new anchor joining through state sync** (#434).

**Order of the implementation pull requests.**

1. This ADR accepted or rejected by the maintainer.
2. LP-31 §3 rewrite, threat model and vectors (spec only).
3. `love-proto`: the new records, regenerated with `tools/cddl_gen.py`; `love-zk`: header, certificate, history and proof verification, pure and wasm-ready.
4. `love-zk`: the sans-IO Tendermint state machine with its vote keeper, simulator, property tests and Quint model-based tests.
5. `love-zk` `Anchor`: the pool, proposals and parts, votes, durable locks, decided epochs. The rebase, base chain, open epochs and as-of code are removed.
6. Catch-up by heights, checkpoints, and state sync (#434).
7. `love-net`: registry protocol version 2; Shadow scenarios 1 to 5 and 7.
8. Client: resubmission (#477) and the new prove answers.
9. Anchor-set policy (#401) and Shadow scenario 6. This can follow the others.

#164 stays blocked until step 7 passes its Shadow scenarios.

## Alternatives considered

- **Keep leaderless finality and patch it.** #480's batched catch-up, inclusion deadlines for #479 and #484, persisted signing records for #485. Each patch is local, but every review round of PR #475 found another gap of the same kind. There is no published protocol whose safety and liveness argument covers the result, so each future change would again be argued from scratch.
- **HotStuff or HotStuff-2.** Linear message complexity through a leader that aggregates votes, and pipelining.
  - The linear cost needs threshold or aggregate signatures. ML-DSA has none, and a certificate of individual composite signatures makes the leader's messages as large as all-to-all votes.
  - At one height an hour, pipelining buys nothing.
  - Tendermint's all-to-all votes are simpler, and it has a published algorithm with a short pseudocode and a Quint model we can test against.
- **Simplex (Commonware).** A simpler protocol with short proofs. It has fewer independent implementations and specifications. The available library brings its own runtime and networking and is beta.
- **Malachite as a library.** See *Build or use*: alpha, unaudited, 0.x, dependencies we would have to vet ourselves, and an engine built on libp2p rather than our transport.
- **CometBFT (Go) with an ABCI application.** Mature and widely deployed, but it is a separate Go process per anchor with its own networking and key handling, against ADR-0005 and ADR-0009.
- **DAG-based protocols** (Narwhal/Bullshark, Mysticeti). Built for high throughput with many blocks per second. Far more machinery than one decision an hour needs.
- **One sequencer run by the foundation.** Simple and fast, but it puts the registry's order in one party's hands, against the plan's design of a registry that no single operator controls.

## Consequences

**Easier.**

- Finality rests on a published algorithm with proofs, a formal model and years of deployment.
- The remaining LP-31 stall and replay issues (#479, #484) go away.
- The catch-up limits (#480) and the window and as-of machinery (#481, #482, #485) disappear instead of growing.
- An epoch's registrations are decided once and are immutable, which simplifies clients (#477), proofs and catch-up.
- Conflicting histories, if the fault bound is ever broken, become provable evidence instead of silent divergence.

**Harder.**

- We write and maintain a consensus state machine, with durable locks and votes, and must get restarts right.
- Message cost per epoch roughly doubles at 100 anchors.
- A faulty proposer can censor registrations for an epoch, so clients must resubmit, and the UI must explain a wait of an epoch or more.
- Headers and checkpoints add storage and a history proof to every prove answer.
- Much of PR #475's code is removed soon after it landed.

**What we owe.**

- The LP-31 §3 rewrite, vectors and threat model updates.
- The implementation pull requests in the order above.
- A Quint model-based test job in CI.
- The Shadow scenarios.
- Tuning the timeouts and per-height limits from Shadow measurements.
- The client resubmission work (#477).
- Keeping #164 blocked until the scenarios pass.

## Revisit when

- Shadow shows heights regularly taking more than a few rounds at 100 anchors, or message cost beyond what anchor operators can carry. HotStuff-style aggregation would then need a post-quantum aggregate signature, which does not yet exist.
- Censorship by proposers is observed in practice. An inclusion-list rule or threshold-encrypted submissions would then be reconsidered.
- Malachite reaches 1.0 with an external audit and a core free of an async runtime, or another audited sans-IO Tendermint crate appears. Using it instead of our own core would then be reconsidered.
- The anchor set grows past about 128 keys (the LP-33-R26 limit), where all-to-all votes stop scaling.
