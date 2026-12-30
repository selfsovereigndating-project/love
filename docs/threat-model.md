# Threat model v1

**Status:** v1 (P0.SEC.1), reviewed by the maintainer; a second human review is open, written before any protocol code exists. It expands PLAN §11.1 into attack trees, one per adversary. The maintainer reviewed it on 2026-12-18 and the interim AI review (ADR-0003) runs on every change to it; the task asks for two people, so it stays open until a second human reviews it (see [Review](#review)).

This document is the reference for design reviews, the formal models (P3.SEC.1) and the external audits (P3.SEC.3, P4.SEC.1). Its job is to make every attack we know of either **mitigated**, with the mechanism named, or **accepted**, with the reason written down.

## How to read the trees

Each adversary gets a goal and a tree of ways to reach it. Children of a node are alternatives (**OR**) unless marked **AND**, where all are needed.

Each leaf has an ID, such as `SCR.2.1`, and ends with one of:

- **→ mitigated:** the mechanism and where it is specified (PLAN section or LP).
- **→ residual:** what still works, stated openly, as PLAN §11.1 promises.
- **→ open:** a gap this review found. Open items are collected in [Open items](#open-items) with the task that must close them.

## Scope

**In scope:** the Love Protocol (LP-10 to LP-70), the reference core and app, anchors and home nodes (`loved`), push gateways, the release and trust-list pipeline, and the people using the app.

**Out of scope:** compromise of the phone's operating system or secure enclave; a user who willingly shares their own data; attacks on standard primitives beyond the cryptanalytic adversary below; the foundation's internal operations, until it exists.

## Assets

| ID | Asset | Why it matters |
|---|---|---|
| A1 | The link between a person (document, name, face) and a profile | exposure can mean outing, stalking, violence, or prosecution where relationships are criminalised |
| A2 | Exact and approximate location | stalking, physical harm |
| A3 | Photos and films | harassment, sextortion, impersonation |
| A4 | Who liked, matched and talks with whom | outing, coercion, social harm |
| A5 | Chat content | the most intimate data in the system |
| A6 | Preferences, filters, swipes, the ranking model | orientation and desires, never meant to leave the phone |
| A7 | Identity keys, device keys, recovery material | whoever holds them is the person, to the network |
| A8 | The one-human-one-card property and the budgets | the basis of safety against bots, scraping and spam |
| A9 | Availability of discovery, mailboxes and push | a dating network nobody can reach protects nobody |
| A10 | Integrity of releases, trust lists and network policy | one bad signature reaches every user |

## Trust boundaries

1. **Phone ↔ network.** Everything leaving the phone is either public by design (stubs), encrypted to a specific recipient, or a zero-knowledge proof. Coordinates, preferences and the ranking model never cross it (PLAN §9.1, §5.2).
2. **Member ↔ visitor.** Visitors read stubs; media keys, likes, chat and reports need a membership proof (PLAN §3.10).
3. **Client ↔ anchor.** Anchors are permissionless and untrusted: they store ciphertext, verify proofs and can withhold, but every record is signed and verified by the client (PLAN §9.1).
4. **Anchor ↔ push gateway ↔ platform push.** The gateway and Apple, Google or the browser vendor see tokens, capabilities and timing only (PLAN §9.6).
5. **Release and policy signers ↔ everyone.** Releases, CSCA trust-list updates and network policy are threshold-signed; this is the most concentrated trust in the system (PLAN §11.3).
6. **Issuing state ↔ registry.** The state could always recognise its own documents; the design keeps it from learning which profile a registration became (PLAN §8.3).
7. **Web client ↔ browser and origin.** The browser, its extensions and the origin serving the bundle can all run code beside the client. Today the client runs whatever the origin serves: the bundle is signed and reproducible with published hashes (PLAN §10.5), but a check by the client itself is open (O10).

## Attack trees

### SCR: scraper or stalker

Goal: build a picture of people in an area (photos, cards, movement), or find one specific person.

- **SCR.1** Harvest cards in bulk
  - SCR.1.1 Run an anchor or visitor client and sync every stub in a shard → **residual:** stubs (area, intent, age range, languages) are public by design to any node; Discreet mode coarsens them (PLAN §9.1, §3.10).
  - SCR.1.2 Unlock media in bulk → **mitigated:** every unlock needs an RLN proof within a per-human daily budget; overspending reveals the secret and suspends the commitment (LP-32, LP-41).
  - SCR.1.3 Use several verified identities to multiply budgets → **residual:** each needs its own chip document and registration; a patient attacker with several documents harvests slowly.
  - SCR.1.4 Screenshot what is shown → **residual:** cannot be prevented (PLAN §9.2).
- **SCR.2** Locate a person
  - SCR.2.1 Trilaterate from distances → **mitigated:** distances are buckets from cell centroids, never computed from coordinates (PLAN §9.1).
  - SCR.2.2 Move a fake location across cells and watch which cells show the card → **residual:** reveals the cell (≈ 36 km², or ≈ 250 km² in Discreet mode), which the stub already states.
  - SCR.2.3 Correlate the time a card is published or refreshed with someone's known routine → **residual:** weekly refresh times leak little; random publication delay helps high-risk users (PLAN §8.3).
  - SCR.2.4 Learn the IP address behind a card **AND** geolocate it → **mitigated:** two-hop publishing and relayed registration keep any single anchor from tying an IP to a card (PLAN §11.1, §8.3). **Residual:** colluding relays on both hops.
  - SCR.2.5 Look up the devices behind a card in the DHT and read their IP addresses → **mitigated:** endpoint records are keyed by node ID and name no identity, and phones and browsers list only their relays, so the DHT holds no address of a leaf (LP-21 §5). **Residual:** whoever links a card to a device's node ID can dial it through its relay and see its address during the upgrade to a direct path (as OBS.2), and the times it publishes show when it is online.
- **SCR.3** Re-identify a person from their photos with face search on the open web → **residual:** locked media and budgets limit how many photos can be gathered; Discreet mode sends face photos only to matches (PLAN §9.2).

### VIS: anonymous visitor

Goal: get something a member gets, or overload the network, without verifying.

- **VIS.1** Unlock media, like, chat or report → **mitigated:** each needs an RLN proof only registered members can produce (PLAN §3.10, LP-32).
- **VIS.2** Contact a member or be contacted → **mitigated:** visitors have no mailbox and no card (PLAN §3.10).
- **VIS.3** Flood anchors with anonymous sync → **mitigated:** per-IP limits, QUIC retry tokens, proof-of-work under load, priority for member requests (PLAN §3.10). **Residual:** a botnet with many addresses degrades anonymous sync, not member traffic.
- **VIS.4** Learn who a visitor is → **residual:** an anchor sees the visitor's IP and which shard they sync; this reveals interest in an area, not a profile (visitors have none).

### BOT: bot or scam farm

Goal: run many profiles, or run convincing scams.

- **BOT.1** Register fake people
  - BOT.1.1 Without documents → **mitigated:** registration needs a ZK proof over a chip document chaining to a CSCA (LP-31).
  - BOT.1.2 With bought, stolen or borrowed documents → **residual:** each document yields one card at a time, with a 90-day cooldown between registrations; a farm needs one real document per card.
  - BOT.1.3 With forged documents or a leaked issuer key → see FRG.
- **BOT.2** Run one human's card from many devices to scale a scam → **residual:** budgets are per human, not per device (LP-32); scale is capped, not prevented.
- **BOT.3** Scams by real, verified people (romance and investment scams, scam compounds) → **residual, the largest one in PLAN §11.1:** the scam copilot, verifiable reports, labelers and video dates help; nothing fully solves it (PLAN §12).
- **BOT.4** Evade a ban by re-registering → **residual:** bans last at least 90 days, not forever; lifetime bans would need the linkability we refuse (PLAN §8.3).

### ANC: malicious anchor or relay

Goal: read, change, drop or correlate what passes through.

- **ANC.1** Read content → **mitigated:** media, likes, mailboxes and chat are end-to-end encrypted (LP-41, LP-50, LP-51, LP-52).
- **ANC.2** Forge or alter a record → **mitigated:** every record is signed and checked against its key event log by the client (LP-10, LP-30).
- **ANC.3** Withhold records (censor a card, drop mail)
  - ANC.3.1 Drop stubs in a shard → **mitigated:** clients sync from at least two anchors and compare set fingerprints (PLAN §9.1). **Residual:** every anchor of a small shard colluding.
  - ANC.3.2 Drop mailbox envelopes → **mitigated:** a sender stores each envelope on three anchors ranked by rendezvous hashing over the shard's providers, walking down the ranking past anchors that fail or refuse, and only a receipt naming the envelope's ID counts; the owner fetches from the first five, so an envelope survives two of its anchors leaving and two new providers ranking above it; a home node can be added (LP-51 §1, PLAN §9.4). **Residual:** placement is public and node IDs cost nothing, so an attacker running anchors in a shard can grind node IDs until three of them rank first for a known address, such as an intro inbox's, and drop everything sent there; withholding is not detected. Spreading copies beyond the ranking, or a placement salt that cannot be ground in advance, is [#411](https://github.com/selfsovereigndating-project/love/issues/411).
  - ANC.3.3 Serve an old registry root or withhold new ones to block fresh bindings → **mitigated:** an epoch root is final once ⌊2n/3⌋ + 1 distinct keys of the network's anchor set sign the same root, count and trust state, and a client accepts only final roots and their signatures (LP-31-R26 to R28). Each epoch's tree builds on the last final root, and an epoch that misses finality is dropped, its registrations carried into the next (LP-31-R40), so a split of the anchors heals in the next epoch. **Residual:** an eclipsed client (see NET); anchors holding a third of the set's keys (⌈n/3⌉) can withhold finality for as long as they act together (ANC.8). An anchor that withholds its vote to make an epoch miss finality delays registrations by one epoch per attempt and cannot change a final root (LP-31-R40).
- **ANC.4** Correlate metadata
  - ANC.4.1 Link a card to an IP address → **mitigated:** two-hop publishing (PLAN §11.1).
  - ANC.4.2 Link the two sides of a conversation → **mitigated:** rotating mailbox addresses, sealed sender, padding to size buckets (PLAN §9.4). **Residual:** IP and timing at the first hop; a mixnet is v2.
  - ANC.4.3 Learn who unlocks whom → **mitigated:** unlock requests carry an RLN proof, not an identity (LP-41). **Residual:** in the slow-phone fallback, keyholder anchors learn who unlocked whom, and the user is told (PLAN §8.4).
  - ANC.4.4 Profile an inbox from its anchors → **mitigated:** requests carry no identity; an inbox key is fresh per inbox, the connections carrying requests run under throwaway LP-20 identities, fresh per stored envelope and per fetched inbox, never the node's own keys (LP-51-R18), and only the inbox's address and signature reach the anchors; bodies are padded inside the encryption to four buckets (LP-51-R1, R6). **Residual:** an inbox's anchors see how many envelopes arrive, their buckets and times, the addresses that store and fetch, and can link every fetch of a fixed address, such as the intro inbox's; owners that do not fetch through a relay show their IP address to five anchors. The lookups of anchors' endpoint records run under the requester's own node ID; looking up the whole shard's providers at once keeps them from naming an inbox, but an anchor on the lookup path can relate a lookup to a throwaway connection from the same IP address (#427).
- **ANC.5** Collude as keyholders to release a media key without a budget proof
  - ANC.5.1 Three of the seven keyholders of a profile pool their shares → **open (O1):** this releases K_m to anyone the colluders choose, bypassing the budget. LP-41 proposes that the owner's client picks keyholders from at least four operators, never its witnesses, and stores shares under per-keyholder random handles, so colluders must first find each other's shares for the same profile. As drafted, that defence does not hold: `key-share` names the owner's AID and every field of `key-request` is common to the keyholders asked, so colluders can match their shares directly; P1.SPEC.3 removes these links or records them as residual. That is still a proposal, and three colluding operators remain enough.
- **ANC.6** Run many anchors to become most of a shard's keyholders, mailboxes or relays (Sybil) → see NET.1.
- **ANC.7** Replay mailbox traffic: store an acknowledged envelope again so the owner sees it twice or it outlives its time, or reuse an owner's signed fetch or ack → **mitigated:** envelopes carry an absolute expiry of at most 30 days; anchors remember the IDs they deleted on an ack until that expiry and do not store them again; recipients process an ID once until its expiry, whichever anchor returns it; an authorization names one anchor's node ID and holds for 300 seconds either way, so an anchor cannot fetch or ack with it elsewhere (LP-51-R5, R10, R14, R17). **Residual:** an authorization signs the anchor, the time and the inbox key, not the operation or the IDs, so within those 300 seconds the anchor named can reuse a fetch's authorization as an ack for any envelope of that inbox it holds; it could drop those envelopes anyway.
- **ANC.8** Capture the anchor set that finalises registry roots → **mitigated:** only the node keys listed in the genesis (1 to 128) sign roots, so running more anchors buys no votes (LP-33-R26); a root is final at ⌊2n/3⌋ + 1 distinct listed keys, so forging one needs more than two thirds of the keys, and since any two quorums share more than n/3 keys, two final roots for one epoch need more than a third of them to sign both; a key that signs two roots for one epoch counts for neither (LP-31-R28). **Residual:** ⌈n/3⌉ keys can stall finality, so a set of 3k keys tolerates no more absent anchors than one of 3k − 1 (3 keys need all three; anchor sets should list 3k + 1), ⌊2n/3⌋ + 1 can finalise any root, and a verifier that sees only one of an equivocating anchor's roots counts it; until the signed anchor-set policy record lands (#401), a stolen or lost anchor key can only be dropped by a new genesis; on devnets with open anchor roles the creator's key is the only one (n = 1) and finalises alone, which suits devnets and nothing else.
- **ANC.9** Abuse the carriage between anchors (LP-31-R31 to R39): flood an anchor with submits, sums or fetches; withhold registrations from other anchors; replay old registrations or votes; send a catching-up anchor registrations that do not make the final root → **mitigated:** every request and response has a size cap and exactly the fields of its operation, checked by the anchor itself, else the stream is reset or the answer counts as that anchor's failure (R31); an anchor takes only registrations whose proofs it verified itself, for the next epoch on a submit and an unsealed epoch on a fetch, at most 262000 bytes each (R32 to R34); a registration is stored once by its ID, so a replay is a no-op, and only the one with the lowest ID of each entry is held, so proofs made again with other bytes neither multiply nor keep anchors apart (R32); and a vote counts once per anchor and only for an epoch that has started and is at most 64 epochs old, so votes take bounded memory (R28, R36); a client submits to three anchors and each anchor passes a new registration to three more (R33), and every anchor reconciles with others before it signs, so one withholding anchor cannot keep a registration out; a fetched page out of order, before `after`, or with a registration outside the request is refused, and only a page that all verifies leads to the next, so a peer cannot page an anchor through endless junk (R34); a catch-up takes pages only from the signer it asked, verifies each page as it comes and stops at one that does not verify, stops past the catch-up limit, takes only what the final root needs, judged against the anchor's own state, and fails as a whole otherwise, then starts again from another signer (R29, R37); an anchor that missed an epoch's signing or votes still asks for the roots of the last ended epoch and fetches every unsettled epoch up to it (R36, R37); anchors MAY answer busy above 64 requests a second per prefix group (R39). **Residual:** reconciliation costs a sum per range level, so an anchor that holds many registrations the others lack makes them fetch, and they can do no better than verify each proof; a peer that lies about its counts can make a requester split ranges down to single IDs, a sum request per level and branch, each a scan of the requester's own IDs of that epoch, bounded only by the rate limits (R39); a catch-up fetches at most the 64 latest epochs and one catch-up limit of registrations, so a new anchor of a long-running network, or one away for longer, needs a snapshot to join (#434); registrations that reach no honest anchor before half the epoch has passed miss that epoch's root and must be submitted again for a later one, unless the epoch misses finality and they carry into the next (R40); a catch-up fetch with `as-of` serves what the signer held when it signed, kept only in memory, so a signer that restarted refuses it and the catch-up moves to another signer (R41); the request rate limits are SHOULDs until the anchor serves the protocol over QUIC (#417), and until then a prove request rebuilds an epoch's tree (#442), a catch-up buffers up to its limit of verified registrations and retries without backoff (#446), and a roots answer is not yet held to the response cap when many anchors equivocate (#446).

### OBS: network observer or ISP

Goal: learn that someone uses Love, and with whom they talk.


- **OBS.1** Detect use → **residual:** traffic is QUIC/TLS on 443 to anchor addresses that can be listed; pluggable transports come later.
- **OBS.2** Link two people by timing of direct QUIC sessions → **residual:** when both are online, chat goes directly peer to peer and reveals both IPs to each other and to observers of both paths. LP-53 proposes an opt-in "always relay" for calls, and LP-21 proposes the same for chat; both are still proposals, so this stays **open (O2)**.
- **OBS.3** Detect use on the local network through port mapping → **residual:** by default a native node asks the router for a mapping of its QUIC port with PCP, NAT-PMP or UPnP IGD (LP-20-R6). Anyone who can open the router's admin page sees the mapping, the host and the port (UPnP entries are labelled `iroh-portmap`, not Love), and anyone on the LAN sees the requests. A person who controls the home network (IPV) learns that some peer-to-peer app runs on the device. Port mapping can be turned off, at the cost of more relayed connections.
- **OBS.4** Detect use through bootstrap lookups → **residual:** a node that asks its DNS seeds tells its resolver, and whoever watches the resolver's traffic, that it is starting Love; a Mainline lookup of the rendezvous list says the same to the Mainline nodes on its path. A node asks them only while fewer than 3 entries of its genesis list, address book and invite have answered (LP-21-R49), so a node that has been online before, or whose genesis anchors answer, rarely does.

### STA: state actor

Goal: link a document to a profile, find users of a group, compel devices or stores.

- **STA.1** Link a citizen's document to their profile
  - STA.1.1 Compute N_doc for its documents and find the registration → **residual by design:** the state learns that someone registered, not which profile (PLAN §8.3).
  - STA.1.2 Link registration to binding by timing → **mitigated:** epoch batching, delayed binding (at least three epochs), optional random delay up to 72 h. **Residual:** small anonymity sets in sparse regions or early in a network's life.
  - STA.1.3 Learn nationality from the registry → **mitigated:** issuer disclosed only above K active entries per certificate, otherwise "other" (PLAN §8.3, ADR-0002).
  - STA.1.4 Run or compel anchors and relays to catch the registration submission's IP → **mitigated:** relayed submission: a client submits from a throwaway node that binds no IP socket, so every connection goes through the anchor's relays and can never move to a direct path: an anchor sees the relay's address and not the client's (`love_net::registry::submit` refuses any other listener off a development network, LP-31-R33). **Residual:** colluding relay and anchor; an anchor that lists no relay is dialled directly only on a development network, and otherwise not at all; no test yet runs a relay, so the relayed path is checked by construction (#455).
  - STA.1.5 Tell from which chain path a registration took whether its document signer certificate was in the published snapshot, which narrows the issuer and hints that the document was issued recently → **residual:** clients wait for the next snapshot by default, so the unknown path is mostly used for issuers outside the ICAO PKD, and a sticky cover bit, drawn from the CSPRNG, sends a share of known certificates down the same path, and a registration keeps its path across re-proofs (LP-31-R10). A recursive wrapper with one verification key would remove the signal and is an open question in LP-31. Users never submit certificates (LP-31-R3), so no submission or timing reveals a batch.
- **STA.2** Find users of a stigmatised group in an area by syncing stubs → **residual:** stubs show seeking and intent to anyone; Discreet mode coarsens area and age; Love cannot be safe to use openly where the law punishes relationships, and the app says so. Hiding the seeking field from non-members is **open (O3)**.
- **STA.3** Compel a device → **mitigated:** biometric app lock, panic wipe, disguised icon (PLAN §11.1). **Residual:** physical coercion.
- **STA.4** Force removal from app stores → **mitigated:** sideloading, F-Droid, alternative marketplaces, the web client (PLAN §11.3).
- **STA.5** Compel the foundation → **residual:** the foundation holds no user data; it can be compelled to sign a malicious release or trust-list update, which threshold signing and reproducible builds make detectable but not impossible (see SUP).

### MOD: modified client

Goal: break rules that only the official client enforces.

- **MOD.1** See pending likes → **mitigated in 1.0 by blind matching**, if it passes its gate (spike P0.SPK.8, proof sketch, formal model, audit): a like opens only on a mutual match, even for a modified client (PLAN §9.3, LP-50); what the committee or the parties learn instead is in BLM. **Residual if it misses the gate:** 1.0 ships sealed likes, which the target's modified client can read early, and says so. Decided in the human review of 2026-12-18.
- **MOD.2** Ignore a block to keep seeing a card or unlock media → **residual:** the block filter hides the card only in the official client; ZK non-membership proofs in key requests come in 1.x (PLAN §12.1). Chat and capabilities are revoked by the protocol.
- **MOD.3** Exceed budgets → **mitigated:** RLN is enforced by anchors and keyholders, not the client (LP-32).
- **MOD.4** Fake the on-device liveness check → **residual:** liveness is attested by the client, so it is a signal, not a proof (PLAN §8.3).
- **MOD.5** Keep content after a match is undone → **residual:** cannot be prevented.

### HAR: harasser (a match)

Goal: abuse, stalk, threaten or expose someone they matched with.

- **HAR.1** Keep contacting after a block → **mitigated:** removal from the MLS group, capability revocation, media key rotation (PLAN §12.1). A removed harasser cannot add a fresh device back: a commit or Welcome adding a leaf is refused unless that leaf checks out against its owner's KEL (LP-52-R8), and a third person's device is never accepted.
- **HAR.2** Come back with a new identity → **residual:** possible after the 90-day cooldown, and only with a document (PLAN §8.3).
- **HAR.3** Expose screenshots → **residual:** cannot be prevented; verifiable reports let the victim prove what was said (PLAN §12.2).
- **HAR.4** Learn the victim's IP from a direct connection or a call → **open (O2):** as OBS.2. For calls LP-53 proposes "always relay" as an opt-in; whether the first calls with a new match should relay by default is undecided.
- **HAR.5** Fabricate a report against the victim → **mitigated:** reports carry signed MLS plaintexts, so invented messages fail (PLAN §12.2).

### MIN: minor

Goal: join while under 18.

- **MIN.1** Use their own document → **mitigated:** the registration proof includes age ≥ 18 today (LP-31).
- **MIN.2** Use an adult's document → **residual:** on-device face match against the chip photo and "suspected underage" labels help (PLAN §8.3, §12.4).

### NET: Sybil, eclipse or denial of service against the overlay

Goal: isolate a node, take over a region of the DHT, or make the network unusable.

- **NET.1** Sybil: run many cheap nodes → **mitigated:** contacts enter routing tables only after answering over a direct connection, at the address they answered from; at most 2 per /24 (/48) and 5 per ASN in a bucket, 10 per /24 in a table; S/Kademlia disjoint lookup paths, each asking at most 2 candidates of one ASN at a time (LP-21 §2). In Shadow, with real QUIC nodes, 48 Sybils from one /16 ground next to a target did not hide it from any of 162 lookups. **Residual:** anchors are permissionless, so a well-funded attacker with real addresses in many ASNs can be a large share of a shard's anchors and poison lookup paths; until nodes carry an IP-to-ASN table, the ASN limit falls back to /16 prefixes (#343).
- **NET.2** Eclipse a client → **mitigated:** multiple bootstrap sources, persistent address books, Mainline DHT fallback (PLAN §6.6, §11.3). A node bootstraps from its genesis list first, then its address book, then an invite while fewer than 3 entries have answered, so the servers the genesis names that answer enter its routing table before any other source and stay while they answer (LP-21-R49). Its address book keeps only servers that answered it at a direct address, at most 2 per prefix group and 4 per ASN group, replaced only by servers seen later (LP-21-R51, R52), and every entry is authenticated by the LP-20 binding when dialed (LP-21-R48). Servers publish a copy of their endpoint record on BitTorrent's Mainline DHT, signed by their endpoint key, so a client cut off from the Love DHT can still reach a server whose endpoint key it holds; the binding authenticates the node it dials (LP-21 §5.4). **Residual:** an invite is not signed, so whoever hands a new user a forged one can add servers of their choice beside the genesis anchors in their routing table and address book, bounded by the diversity limits; an attacker with addresses in many networks can still dominate lookups (as NET.1). Pinging the genesis list on every start shows those anchors when each node starts. Mainline nodes can withhold copies, and they see which target a resolver seeks and from which address. Each lookup uses its own node ID and transaction IDs, so they can link a resolver's lookups only by its address and source port.
- **NET.3** Flood expensive operations → **mitigated:** RLN on expensive operations, retry tokens, per-IP limits. A DHT server binds clients it has no pin for, so any peer can make it verify a composite signature per connection; it serves at most 256 connections at once and 16 from one /24 (/48), counting relayed connections and non-global addresses as one group, ends a connection after 10 seconds idle, 64 streams or 60 seconds in all, checks back at most 32 nodes of one /24 (or of the relayed and non-global group) an hour (LP-21-R21) and caps every message (LP-20-R10, R11; LP-21-R20). A put of an endpoint record costs one composite signature verification, within the same connection limits (LP-21-R37). **Residual:** an attacker with addresses in many networks still degrades service locally; limits on costly requests come with #352.
- **NET.4** Flood a member's intro mailbox with valid likes → **mitigated:** each like costs the sender budget (12 a day); a mailbox can be flooded only by many verified humans.
- **NET.5** Reach an anchor's WebTransport endpoint, which answers anyone before any authentication, to exploit its HTTP/3 parser or use up its session setups → **mitigated:** the anchor speaks only the HTTP/3 a browser needs, in memory-safe code: one request of at most 4096 bytes decoded without a QPACK dynamic table, at most five streams, 512 KiB of receive window and no datagrams per connection; a QUIC Retry validates the address before a connection takes a slot, which it holds until its inner session authenticates or it ends, at most 64 in all and 8 per IPv4 /24 or IPv6 /48, and setups run concurrently with a deadline; nothing reaches application code before the inner TLS session and binding succeed (LP-20-R24–R26). **Residual:** an attacker with many real addresses fills the setup slots, so browsers are refused while it lasts (NET.3).
- **NET.6** Aim a node at its own host or LAN with addresses in DHT responses, endpoint records or Mainline answers, to reach local services → **mitigated:** addresses that are not globally routed, and IPv6 addresses that the network may carry to such an IPv4 address (NAT64, 6to4, Teredo, ISATAP, IPv4-compatible and -translated forms, LP-21-R45), are dialed in a lookup only when a server asked at an exempt address listed them, refused in records outside devnets, and never followed by the Mainline client (LP-21-R14, R33, §5.4). Anyone can form an ISATAP address, so a server asked at one gains no right to list local contacts. Relay names that resolve to such addresses are dropped each time they are resolved (LP-21-R46). **Residual:** a provider's 6rd prefix cannot be recognised.
- **NET.7** Fill the provider keys of a shard (LP-40 §3) with Sybil records, so phones and mailbox placement find only the attacker's anchors or none → **mitigated:** provider records are signed by the node key they carry and checked in full by every DHT server, so nobody can claim a shard for an anchor, replace its record or keep it alive; anchors that published first keep their slots by republishing every 30 minutes, and a lookup collects records from every server on its paths. **Open:** node IDs cost nothing and a server keeps at most 20 providers per shard, first come first served, so one host with 20 node keys can fill a shard's free slots and keep new honest anchors out; per-group limits on puts under one key are #390 (O11). Beyond that, the residual of NET.1.
- **NET.8** Exhaust mailbox storage: fill an anchor, or one inbox, with junk envelopes → **mitigated:** an anchor holds at most 256 envelopes and 16 MiB of bodies per inbox and what its operator allows in all, counting 64 bytes for each ID it remembers after an ack so that store-and-ack loops cannot grow its memory, accepts at most 64 MiB of bodies an hour from one prefix group (relayed connections and exempt addresses counted as one), refuses rather than evicts, and drops everything after at most 30 days (LP-51-R15, R16); it visits only what expired, and checks an authorization's anchor and time before its signature. Mailbox streams share the DHT server's connection slots, per-prefix limits and stream caps, and a node answers them only in server mode while it provides a shard (LP-51-R8). **Open (O12):** until the intro inbox (P1.MSG.2) and conversation inboxes (P1.MSG.5) bring their admission rules, anyone who knows an address can fill its 256 places, and an attacker with addresses in many networks can fill an anchor's capacity.
- **NET.9** Poison a cold start through the DNS seeds or the rendezvous list → **mitigated:** DNS answers are not authenticated, so whoever controls a seed's name or the path to the resolver chooses its entries, at most 16 per seed (LP-21-R53); the rendezvous list is signed by the genesis's rendezvous key and lasts at most 30 days, so Mainline nodes can withhold it but not forge it (LP-21-R55). Entries authenticate nothing but cannot impersonate a server (LP-21-R48), and a node asks these sources only after its genesis list, book and invite gave fewer than 3 answers (LP-21-R49), so the genesis anchors that answer sit in its routing table and book first. **Residual:** a node whose genesis anchors are all unreachable and that has no book or invite trusts the seeds or the list until it reaches honest servers; whoever holds or steals the rendezvous key can list servers of its own for up to 30 days. **Operational:** the key holder must sign a new list at least every 7 days (LP-21-R55); the mainnet genesis names no seeds and no key until the foundation chooses them.
- **NET.10** Run fake anchors: nodes that claim the role without being reachable or up, to collect clients and then drop their traffic → **mitigated:** nobody takes a node's word for its role, uptime, link or caps (LP-21-R73); a node enters routing tables and address books only after answering at a direct address (LP-21-R4, R51), and a client skips an anchor it cannot reach. A node's own promotion rests on what it measured: unsolicited direct connections from at least 3 ASN groups in the last hour, from addresses it had not contacted in the 10 minutes before, so a NAT or firewall that admits only answers cannot pass (LP-21-R64), and its uptime over 7 days, kept across restarts (LP-21-R63). Margins and hold-downs keep honest nodes near a threshold from flapping (LP-21-R69, R70). **Residual:** a node that does serve can still drop what it serves, as ANC.3; an attacker with addresses in 3 ASNs can make a node it targets count itself reachable, which only makes that node try to serve; until nodes carry an IP-to-ASN table, ASN groups fall back to /16 prefixes (#343). A dial-back protocol (#345) adds evidence that needs no third party's traffic.
- **NET.11** Turn someone's phone or metered link into an anchor, to spend their battery and data or draw abuse complaints to their address → **mitigated:** the role needs the operator's explicit consent, off by default, and mains power over a link the system reports or the operator declares unmetered; a node on battery, on a cellular or metered link, or that cannot tell, leaves the role at once (LP-21-R61, R62). Only a devnet whose genesis sets `anchors.any` lets phones serve, still with consent and caps, and mainnet and testnet genesis records cannot set it (LP-21-R72, LP-33-R20, R21). **Residual:** an operator who declares a metered link unmetered pays for it.
- **NET.12** Exhaust an anchor or its operator's budget: fill its storage, saturate its uplink, or use up its month through relaying → **mitigated:** the operator sets caps for storage, rate and monthly traffic; an anchor refuses data beyond its storage and never evicts what it accepted, keeps service traffic within its rate over 10 seconds, spends at most half its month on relayed bytes and then refuses new relay traffic while its other services go on, and leaves the role until the month ends once the month is full, so it never spends more than its operator allowed (LP-21-R68). The connection limits of NET.3 bound what one network can ask for. **Residual:** an attacker with many addresses can still use up an anchor's month early and take it out of service until the next one; the swarm then has fewer anchors, which is why capacity planning keeps reserve anchors (P3.OPS.1).

### IPV: intimate partner with access to the phone

Goal: read chats or follow activity on a phone they can pick up.

- **IPV.1** Open the app → **mitigated:** biometric app lock (PLAN §11.1).
- **IPV.2** Read notifications → **mitigated:** content-free notifications are available.
- **IPV.3** Notice the app → **mitigated:** disguised icon.
- **IPV.4** Demand the phone unlocked → **residual:** an unlocked phone handed over under pressure; panic wipe helps only beforehand.
- **IPV.5** Restore a backup or add a device without the owner knowing → **mitigated:** adding a device needs a scan from an existing device; every device can be revoked from any other (PLAN §8.2). Showing the device list prominently and notifying on device addition is **open (O4)**.

### SUP: supply chain

Goal: ship a backdoor to users.

- **SUP.1** Compromise a dependency → **mitigated:** cargo-vet, cargo-deny, a minimal dependency set, pinned toolchains (docs/quality.md §4). **Residual:** a compromised upstream that passes audit.
- **SUP.2** Compromise the build → **mitigated:** reproducible builds, SBOMs (P2.OPS.1).
- **SUP.3** Steal a release key → **mitigated:** threshold signing (2-of-3), transparency log, in-app "Is this the real app?" check (P2.OPS.1).
- **SUP.4** Serve a malicious web bundle to one user → **residual:** the weakest link on the web; signed reproducible bundles with published hashes help only users who check; high-risk users are pointed to native apps (PLAN §10.5).
- **SUP.5** Merge malicious code through review → **mitigated:** two reviews for security-sensitive paths. **Residual:** while there is one maintainer, the second review is an AI (ADR-0003).
- **SUP.6** Ship a malicious CSCA trust-list update or network policy that admits fake issuers → **mitigated:** threshold-signed by maintainers (PLAN §8.3). The signer set, threshold and transparency log for trust-list updates are **open (O5)**.

### CRY: cryptanalytic break

Goal: forge signatures, decrypt recorded traffic or forge proofs, classically or with a quantum computer.

- **CRY.1** Decrypt recorded traffic later → **mitigated:** P-384 + ML-KEM-1024 hybrid key exchange everywhere, including an inner TLS session inside the browser transports, whose own outer key exchange (X25519MLKEM768, classical DTLS) protects nothing Love relies on (ADR-0002, LP-20). **Residual:** the outer layers reveal addresses, timing and sizes, as any carrier does; if their classical exchange is broken, also the inner TLS ClientHello, whose ALPN names Love, the network and the protocol (LP-20). On WebTransport the outer certificate key is derived from public data so that anchors need no domain or CA (LP-20-R20, ADR-0011): an active attacker on the path can end the outer session in the anchor's place and read that ClientHello today, and drop or delay traffic as a relay can. Node keys and everything after the handshake stay protected by the inner hybrid session.
- **CRY.2** Forge identity signatures → **mitigated:** composite signatures, pre-rotation to committed keys (LP-30, ADR-0002). **Residual:** a simultaneous break of both halves.
- **CRY.3** Forge registration or binding proofs → **residual until spike P0.SPK.2 decides:** a transparent hash-based system is the default (ADR-0002), and if it meets the phone budgets this becomes mitigated. The document-signer snapshot (LP-31 §5) adds circuits whose soundness matters the same way: the commitment binding the chain and document sub-proofs, the snapshot Merkle path, revocation non-membership and the suspension checks. They get negative tests and are in scope for the external audit (P3.SEC.3). If a pairing-based system is used for 1.0, a break of its curve forges proofs (past proofs stay zero-knowledge) until the planned migration.
- **CRY.4** Exploit an implementation flaw rather than the mathematics → **mitigated:** audited libraries only, no new primitives, formal models for the handshake, capabilities, KEL rotation and key release (P3.SEC.1), external audits (P3.SEC.3). Planned: differential tests of the ML-DSA implementation against an independent one (P1.DATA.9).
- **CRY.5** Strip the post-quantum half of a composite key or hybrid KEM with a *blank* key (an ML-DSA key of all 0x00 or 0xFF bytes, which anyone can sign under, or an ML-KEM key of zeros, which anyone can decapsulate), placed in a signer, witness or keyholder list or published as a recipient key, usually through a bug that zeroes a key → **residual until P1.DATA.8 lands:** blank keys will be refused wherever a key is listed or encapsulated to, and key generation will draw again (P1.DATA.8, an LP-10 proposal until it becomes a requirement); meanwhile the classical half still has to verify, so a blank key strips post-quantum protection but allows no forgery. **Residual:** the check catches slips only; a corrupt signer can choose a weak key of another form, and its place then counts as corrupt.
- **CRY.6** Read secrets through timing or speculation on a shared host: anchors and home nodes sign with node and witness keys, often on shared virtual machines → **residual until P1.DATA.9 and P1.DATA.10 land:** constant-time and residue checks of `love-crypto` (P1.DATA.9); `loved` will disable speculative store bypass for itself, and signing will run with data-independent timing on AArch64 and wipe its stack (P1.DATA.10); no LP specifies these yet and `love-crypto`'s current calls are unchecked. **Residual:** the checks cover the classes, cores and builds tried; Anthropic's crypto-notes ([note 000001, timing tests](https://github.com/anthropics/crypto-notes/blob/main/notes/000001-threshold-ml-dsa/bench/ct/README.md)) found small differences on AMD cores even under SSBD, and a neighbour probing caches, ports or power is not covered.

### FRG: forged documents or a leaked issuer key

Goal: register fake adults in bulk.

- **FRG.1** Use a leaked or broken document-signer key → **mitigated:** the trust list records each issuer certificate and curve; a threshold-signed update suspends the issuer or curve for new registrations and revokes the leaked DSC key, and registry entries under that key expire precisely (PLAN §8.3). Suspending an issuer or class does not by itself remove existing entries; revoking the key does: each entry keeps its document signer's key hash, and the tree of every epoch whose reference state revokes that key drops exactly its entries (LP-31-R23 to R25). **Residual:** fakes register until the leak is known, they stay in the tree for up to about two epochs after the revocation is logged (LP-31-R9), and entries grouped as "other" carry no key hash, so only periodic re-proof removes them (FRG.2).
- **FRG.2** Forge entries under a small issuer hidden in "other" → **mitigated:** periodic re-proof against the current trust list (PLAN §8.3).
- **FRG.3** Exploit weak issuer cryptography chosen by a state → **residual:** issuer algorithms are chosen by states and documents last up to ten years.
- **FRG.4** Get a certificate whose key the attacker holds into the document-signer snapshot, through a compromised build tool or signer, or keep using a revoked one → **mitigated:** every leaf carries its full certificate, and every client and anchor rebuilds the snapshot root and checks each leaf against the threshold-signed master list, so a bad leaf is a fraud proof (LP-31-R4, LP-33-R4); both chain paths check the revocation set, and both paths also check the current suspension list, revocation and suspension roots must be those of the registry epoch's reference trust-list state, which every anchor agrees on, and the grace period for older snapshot or master-list roots ends at once when a state removes anything, so a revocation, suspension or removal binds from the first registry epoch whose reference state includes it, the same for every anchor (LP-31-R7 to R9, LP-33-R3, LP-33-R5); revocation is keyed on the signer's public key, in one canonical, length-prefixed encoding (LP-31-R12), suspension covers the issuer and both keys' classes (curve, or RSA size; the leaf records the CSCA's), in sorted trees with strict non-membership proofs, neither path may use a CSCA still inside its addition delay, and revocations of DSC keys never lapse (LP-33-R1, R3, R5, R7). Soundness rests on the trust list, as without the snapshot. **Residual:** a leaked key stays usable for registrations of every epoch whose reference state predates the revocation: epochs k and k + 1 for a revocation logged in epoch k, or k + 2 too if its effective time is set an hour late (LP-31-R9) (LP-31-R9, LP-33-R2), and the CSCA addition delay relies on the trust-list log's timestamps (O5).

### KEY: account takeover

Goal: become someone else on the network. (Not listed in PLAN §11.1; added by this review.)

- **KEY.1** Steal an unlocked device → **mitigated:** revoke it from another device (PLAN §8.2). The other person's client then refuses to write into a conversation until the revoked device's leaf is removed, and refuses every message from that leaf meanwhile (LP-52-R9), and refuses that device's leaf in any later Welcome or commit (LP-52-R7, R8). **Residual:** until the other client learns of the revocation, the thief reads what is sent, and keeps whatever the device held.
- **KEY.5** Slip a device into a conversation: a key that is not in the person's KEL, a third person's device, or a forged leaf in a Welcome → **mitigated:** every leaf's credential is an `mls-device` record signed by a device of its owner's KEL, checked for every member of a Welcome before the group is kept and for every leaf a commit adds or updates before it is merged, and a group never names more than two AIDs (LP-52-R6 to R8). The MLS leaf key is separate from both halves of the device key, so signatures made in MLS cannot be replayed as composite ones (LP-52-R4). **Residual:** a client that holds a stale copy of the other person's KEL accepts a device revoked since; how KELs are fetched and kept fresh is the identity layer's.
- **KEY.6** Use a move to a new code point to slip a device in, or to split a conversation: a forged `love-moved` pointing at a group with a third person, or a second move → **mitigated:** a client follows a move only into the group and suite its `love-moved` names, only if that group's members check out and are the old group's people, rejects a second move, a Welcome to a moved group or any other group context extension, processes nothing more in a group once it has moved, so a member cannot keep half of the conversation in the old group, and merges its own move only once the delivery service has accepted it, so two moves at once end in the one that won (LP-52-R11 to R14). **Residual:** a member can still move the conversation to a group without the other person's other devices; they see the old group stop and can ask to be added.
- **KEY.2** Brute-force an encrypted backup → **mitigated** for passkey-derived keys. **Residual** for passphrases: a weak passphrase falls to offline guessing by the storage provider. The key-derivation function and its cost parameters are **open (O6)**.
- **KEY.3** Photograph the printed recovery card → **residual:** it holds the pre-rotation key, so whoever has it can rotate the identity; the app should say to store it like a passport.
- **KEY.4** Re-verify with the victim's document to replace their registration → **residual:** needs the physical document (NFC read of the chip); the 90-day cooldown and a notice to the old identity's devices limit it. The notice is **open (O4)**. Two registrations for one document in the same epoch keep the smaller commitment (LP-31-R19), so someone holding the document who registers in the holder's own epoch can win by choosing their commitment; that still needs the document, and the cooldown counts in seconds, so fast test-network epochs do not shorten it. A registration naming an epoch before the holder's would displace them without waiting for the cooldown; anchors refuse records for epochs that have started (LP-31-R9) and, once an epoch is sealed or final, entries for it except those needed to reach its final root (LP-31-R29), and a final root settles each epoch's registrations (LP-31-R28).

### LAB: moderation abuse

Goal: silence or harm people through labels and reports. (Not listed in PLAN §11.1; added by this review.)

- **LAB.1** Brigade reports against someone → **mitigated:** reports cost RLN budget (10 a day) and must carry signed messages (PLAN §12.2).
- **LAB.2** Run a malicious labeler that labels a group → **mitigated:** labelers are opt-in per user and plural; labels carry reasons, expiry and an appeal policy (PLAN §12.3). **Residual:** a captured default labeler affects everyone who keeps the defaults; how defaults are chosen and changed is **open (O7)**.

### BLM: blind-matching committee and two-party computation

Goal: learn who liked whom from the machinery that hides non-mutual likes. (Added with blind matching in 1.0; the proof sketch of spike P0.SPK.8 must answer each leaf before the design ships.)

- **BLM.1** Committee members collude up to the threshold and open likes → **residual:** a threshold of colluding members learns the pairs they test; the committee is drawn from independent operators, like keyholders (O1), and the threshold is set in LP-50. Whether a lattice-based scheme can replace a classical threshold one is part of the spike (ADR question below).
- **BLM.2** A committee member learns that a test ran on a pair pseudonym, how often, and whether it matched → **open (O9):** in the committee design members do learn that tests happen and their results for pseudonyms; whether pseudonyms are fresh per test, so that tests cannot be linked to each other, is for LP-50 and the proof sketch.
- **BLM.3** Link a submission to the submitter's address or timing → **mitigated:** submissions travel through a relay like other budgeted actions (LP-21) and carry RLN proofs, not identities. **Residual:** timing at the first hop.
- **BLM.4** In the two-party design, learn that the other person ran the protocol, which itself hints at interest → **open (O9):** the spike must show the two-party flow runs for every candidate pair or with cover runs, or reject that design.
- **BLM.5** A modified client probes for likes by submitting tests it did not mean as likes → **mitigated:** every test is a real like, spent from the RLN budget, and a mutual result becomes a match the other person sees too (LP-32, LP-50).

### PSH: push platforms and push gateways

Goal: learn who talks with whom, or when, from the wake-ups that deliver messages. (Added in the human review.)

- **PSH.1** The push gateway links a device to a mailbox → **mitigated:** the gateway sees a push token, an opaque capability and timing, never an identity or content; mailbox anchors hold only the encrypted capability (PLAN §9.6, LP-51). **Residual:** a gateway colluding with a mailbox anchor links that mailbox to a device token.
- **PSH.2** Apple or Google correlate wake-ups across devices: when Alice writes, Bob's phone wakes, and when he replies, hers does → **mitigated:** content-free wakes, batching and cover pushes (PLAN §9.6); desktops, home nodes and UnifiedPush need no platform push. **Residual:** a platform that sees both phones can still correlate timing over many exchanges; cover traffic raises the cost but does not remove it.
- **PSH.3** Learn the platform account behind a device → **residual:** APNs and FCM tie tokens to the platform account by design; Love adds no identity to the wake, and de-Googled phones can use a foreground service instead (PLAN §9.6).
- **PSH.4** Drop or delay wakes to make Love unreliable → **mitigated:** several gateways, polling on next open, and direct connections when both are online. **Residual:** a platform can degrade delivery on its phones.

### TEL: telemetry aggregators

Goal: learn individual people's telemetry, or skew the published numbers. (Added in the human review.)

- **TEL.1** The two aggregators collude to read individual reports → **mitigated:** DAP with Prio3 keeps each report private unless both aggregators collude; the proposal is that independent organisations in different countries run them, and nothing is collected without two (LP-70). **Residual:** if both collude, they see individual opt-in reports and the address each came from. Routing uploads through a relay is **open (O8)**.
- **TEL.2** Skew results with forged or out-of-range reports → **mitigated:** Prio3 validity proofs reject out-of-range values; happy-exit beacons carry RLN proofs, one per person (LP-70, P1.MSG.10).
- **TEL.3** Single someone out with a tiny batch → **mitigated:** a minimum batch of 1,000 reports per aggregate (LP-70).
- **TEL.4** Telemetry turned on by default or by a dark pattern → **mitigated:** opt-in only, by the charter (PLAN §1.3, §15).

### WEB: attacks on the web client

Goal: read keys, chats or matches, or act as the user, through the browser the web client runs in. The Web testnet MVP is browser-only (PLAN §3.11, P1.APP.1), so this is the first client most testers use. Compromise of the operating system stays out of scope; the browser, its extensions and the origin that serves the client are in scope.

- **WEB.1** Run script in the client's origin through injected content (a profile text, name, label or message rendered as markup) → **open (O10):** the core runs in a Web Worker (PLAN §10.5), but no task yet requires that network-supplied text never reaches an HTML sink (no HTML-embedding widgets, whatever the Flutter renderer), a strict Content Security Policy without inline script, Trusted Types or `frame-ancestors 'none'`. **Residual** even once closed: script that does run in the origin cannot export the non-extractable P-256 half of a device key, but can sign with it while the page is open; and because the ML-DSA half is decrypted into memory to sign, it can copy that half out for good. Forgery still needs the P-256 half, but that device key's post-quantum protection then rests on P-256 alone until it is rotated (KEY).
  - **WEB.1.1** Frame the client to trick a click (clickjacking) → **open (O10)** until `frame-ancestors 'none'` is set; cross-origin isolation (COOP/COEP), which the WASM build needs, keeps other origins out of the client's process but does not stop framing on its own.
- **WEB.2** A malicious or compromised browser extension with access to the client's site reads the page or injects script → **residual:** Love cannot see or block extensions; anything WEB.1 allows, such an extension can do. High-risk users are pointed to the native apps (PLAN §10.5); the proposal is that the first-run warning also advises a browser profile without extensions (O10).
- **WEB.3** Steal key material from browser storage (OPFS, IndexedDB), from a copied profile, a synced profile or a forensic image → the classical half of each device key is a non-extractable WebCrypto key (PLAN §10.5) → **mitigated** for that half. The ML-DSA half → **open (O10):** PLAN §10.5 says it is encrypted under the P-256 signing key, but a WebCrypto ECDSA key cannot encrypt or wrap, and ADR-0002 says only "a hardware-bound key"; the key that protects it at rest is unspecified until O10 closes. **Residual:** non-extractability is the browser's promise, rarely backed by hardware on desktops; whoever opens the unlocked browser profile can use the session (see IPV).
  - **WEB.3.1** Lose the keys when the browser evicts storage or the user clears site data → **mitigated:** linking from a phone on mainnet and encrypted backups (PLAN §8.2, §10.5); asking the browser for persistent storage is part of O10. **Residual:** a testnet identity with neither is lost, which the TEST markings and first-run warning say.
- **WEB.4** Compromise the origin that serves the bundle (web host, DNS, TLS certificate, or the Umbrel box behind `app_proxy`) to serve modified code → **residual,** as SUP.4: signed reproducible bundles with published hashes help only users who check (PLAN §10.5, P2.OPS.1).
  - **WEB.4.1** Install a service worker during a short compromise that keeps serving modified code after the origin is fixed → **open (O10):** the service-worker update policy, and whether the client checks its own bundle hash against the release-hash registry before running.
- **WEB.5** Tie a browser to a person through the transports it uses (WebTransport certificate hashes, WebRTC candidates, Web Push endpoints) → WebTransport certificate hashes are derived from the anchor's endpoint key and the week (LP-20-R20, R21), so they name the anchor a browser dials, never the browser, which presents no certificate → **mitigated** for the hashes. **Residual:** anchors and WebRTC peers see the browser's address as for any client (OBS); relaying chat and calls by default is open (O2), and Web Push is covered by PSH.
- **WEB.6** Register bots straight from a browser, without a phone → on mainnet **mitigated:** browser sign-up is a genesis flag (`browser-signup`) that a mainnet genesis must not set and that needs mock registration, so clients refuse a mainnet genesis that allows it, and browsers link from a verified phone (LP-33-R20, R24, R25; PLAN §8.5, §10.5). On test networks that set it **residual:** a browser makes its own identity from a synthetic document whose key is public, so anyone can script sign-ups; testnets have no Sybil resistance by design; per-IP and per-epoch throttles and proof of work under load only keep the registry small and raise the cost, and synthetic data limits what bots can harm (PLAN §3.11, §8.5; P1.SPEC.2). The flag is in the signed genesis, so it changes the network ID and cannot be switched on for an existing network.

## Open items

Gaps this review found that the plan does not yet close. Each must be closed in the named task, or moved to a residual risk with a reason, before that task is done.

| ID | Gap | Close in |
|---|---|---|
| O1 | Decide keyholder selection and diversity for media-key shares (LP-41 has a proposal), and state the residual: three colluding operators can release K_m without a budget proof | LP-41 before last-call |
| O2 | An "always relay" mode for chat as well as calls (LP-53 proposes it for calls only), and whether early calls with a new match relay by default | LP-21 and LP-53 before last-call (proposals in both) |
| O3 | Whether the seeking field should be hidden from visitors and non-matching members, at the cost of local filtering | LP-40 before last-call (proposal there) |
| O4 | Notifying every device when a device is added, a backup is restored or a registration is replaced | LP-30, LP-31 before last-call (proposals in both); app identity tasks |
| O5 | Signer set, threshold and transparency log for CSCA trust-list and network-policy updates | LP-33 before last-call (proposal there), applied to the trust list of LP-31; P2.OPS.1 |
| O6 | Key-derivation function and cost parameters for passphrase backups | LP-30 before last-call (proposal there) |
| O7 | How default labelers are chosen and replaced | LP-60 before last-call (proposal there); governance |
| O8 | Routing telemetry uploads through a relay, so colluding aggregators cannot tie a report to an address | LP-70 before last-call |
| O9 | What the blind-matching committee or the two parties learn (that a test ran, its result, linkable pseudonyms), shown in the proof sketch | P0.SPK.8; LP-50 before last-call |
| O10 | Web-client hardening: no network-supplied text reaching an HTML sink, a strict Content Security Policy without inline script, Trusted Types, `frame-ancestors 'none'`, the service-worker update policy, a persistent-storage request, first-run advice on extensions, a wrapping key for the ML-DSA half separate from the signing key, and a bundle-hash check against the release-hash registry | P1.APP.1 for the testnet client; P2.OPS.1 for the hash check |
| O11 | Limit how many values one network can put under one DHT key, so Sybil shard providers cannot keep honest anchors out of a shard (NET.7) | #390, before the public testnet (milestone 6) |
| O12 | Admission rules for every inbox kind, so that only budget-proven likes or capability holders can fill an inbox (NET.8) | P1.MSG.2 and P1.MSG.5, before the public testnet (milestone 6) |

## Review

| Reviewer | Kind | Date | Result |
|---|---|---|---|
| Interim AI security review (ADR-0003) | AI, compartmentalised, a required check rather than a reviewer | on every pull request that changes this file | the report posted on each pull request |
| Maintainer (`@selfsovereigndating-project`) | human | 2026-12-18 | accepted, with changes: blind matching moved into 1.0 (MOD.1); trees added for push platforms (PSH) and telemetry aggregators (TEL); the other residual risks accepted as stated; compromise of the phone's operating system or secure enclave stays out of scope |
| Additional reviewer (anonymous) | human; recorded as input, **not counted** toward P0.SEC.1 until signed and attested under ADR-0010, proposed in [#300](https://github.com/selfsovereigndating-project/love/pull/300); if that ADR is not accepted, this row stays input | 2026-12-21 | accepted v1 including the WEB tree (#298): compromise of the phone's operating system or secure enclave stays out of scope; accepted as residual SUP.4 and WEB.4 (a malicious web bundle served to one user), SUP.5 (an AI second code review while there is one maintainer), PSH.2 (push timing correlation), WEB.2 (browser extensions) and WEB.6 on testnets (no Sybil resistance by design); the other residual risks accepted as stated; open items O1–O10 stay open in their named tasks |

P0.SEC.1 asks for two people. The AI review is weaker than a second person and ADR-0003 does not count it as one, so the task stays open until a second human reviews this document in a way that counts (the anonymous review above does not, yet), and in any case before the first external audit (P3.SEC.3). Reviews are welcome from anyone, especially people with security or safety experience in dating, LGBTQ+ or domestic-violence contexts: open an issue or a pull request.

## Keeping it current

- A pull request that adds or changes a protocol mechanism updates the trees it touches, or says in its description why none apply.
- Every LP's "Security and privacy considerations" section names the tree IDs it addresses.
- The model is re-reviewed before each external audit (P3.SEC.3, P4.SEC.1) and when the app reaches the public beta (Phase 2 exit).
