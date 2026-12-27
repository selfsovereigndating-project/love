# Love: a sovereign dating protocol and app

> **Name:** **Love** (the app) and **Love Protocol** (the protocol), decided 2026-12-13. Both are ordinary words that nobody can own (§18.1). Formerly *Aynil*: **A**ll **Y**ou **N**eed **I**s **L**ove.
> **Status:** plan v0.8, 2026-12-20, Web testnet MVP gates (§16.1). v0.7, 2026-12-16: cryptography revised after the NSA advisory of 2 December 2026 (ADR-0002, accepted 2026-12-18 after reading the advisory): composite post-quantum signatures, hybrid key exchange everywhere, issuer disclosure under safeguards (§7, §8.3, §11.1). v0.6, 2026-12-16: no specific launch city or named partner institutions; the first city is chosen by the criteria in §16.4. v0.5, 2026-12-15: testnet mode with synthetic identities (§3.11, §8.5). v0.4, 2026-12-13: named Love; decisions recorded (§18). Public domain (see §13).
> **One line:** a dating network with no company in the middle. You hold your identity, your data and your algorithm. Its only goal is for you to meet someone who fits, and then leave.

---

## 0. TL;DR

**What it is.** Each person is one cryptographic identity. Their phone runs a small node. Nodes find each other over an open, permissionless protocol. Nobody can read your data, sell it, or hold it hostage. No company runs the servers. Version 1.0 does three things very well:

1. **Join and sign in with self-sovereign identity.** Your account is created on your phone. It is verified as a *real, unique adult* with a zero-knowledge proof from your passport or ID-card chip. Nobody sees the document. There is no verification company and no login server. **Anyone can look around first, with no ID:** blurred previews and local stats. Verifying unlocks faces, likes, chat and being seen. **Testers and developers** get a separate test network where the app makes up a synthetic person on the fly, so two or more apps work end to end with no ID document (§3.11).
2. **Swipe through photos and short films** (≤ 15 s), looking for a partner, several partners or new friends. Left means pass, right means like. Big buttons do the same for anyone who doesn't swipe.
3. **Chat and video-date when you match.** Chats and calls are end-to-end encrypted and work across your devices. Messages arrive even while the other phone is asleep. A short video date before meeting is the strongest catfish filter there is.

**The eight decisions that shape everything**

| # | Decision | Why |
|---|---|---|
| D1 | **Sovereignty means keys and exit, not uptime.** Phones are *leaves*. Always-on work goes to your own optional *home node* or to *anchors* (auto-promoted volunteer nodes that only ever hold ciphertext). | A phone cannot be a 24/7 server. Skype's P2P design died from this mismatch. |
| D2 | **Spec first, Rust reference core.** The wire format is CBOR + COSE + CDDL. Bindings reach every major language through UniFFI, a C ABI and WASM. A conformance suite lets anyone build a compatible implementation. | This is what "platform generic" and "SDKs everywhere" take. |
| D3 | **QUIC with a Skype-style connectivity ladder:** LAN, then IPv6, then hole punching, then relay. Built on rust-libp2p, checked against iroh in a two-week spike. | Every pair of nodes must be able to connect, with no configuration. |
| D4 | **Self-certifying identity** with key pre-rotation (KERI-style), multiple devices and encrypted backup. **Personhood comes from your ID chip through a ZK proof**, bound to your profile so that *not even the issuing state can link the document to the profile*. | Sybil resistance without surveillance. |
| D5 | **Discovery uses coarse hex cells.** Profile stubs sync openly. Photos and films are *locked*: each unlock is a rate-limited, anonymous key request (RLN). | Scraping becomes expensive, stalking becomes hard, and trilateration is impossible by construction. |
| D6 | **Chat on MLS (RFC 9420)** with a post-quantum hybrid ciphersuite, delivered through capability-based mailboxes and content-free push. **Video dates over WebRTC**, peer to peer or relayed by anchors. | Proven cryptography, multi-device, verifiable abuse reports, and a face-to-face check before anyone meets. |
| D7 | **Matching runs on your device** and is open, explainable and tunable. It is intent-first, with daily budgets and scarce "roses". **The north star is relationships both people confirm, and the happy exits that follow.** Dark patterns are banned by charter. | The incentive points at success, not at retention. |
| D8 | **One city first, then one city at a time,** with density thresholds. Public domain (CC0 spec, 0BSD code). **Volunteer-first**, stewarded by a small non-profit foundation, funded by milestone grants, donations and optional "it worked" tips. | Chip IDs are near-universal in the EU, and a dating network is useless until it is dense. |

---

## 1. Mission and principles

### 1.1 Mission
**Help people who fit well together meet, so they never need to come back.**

Mainstream dating apps run on subscriptions and engagement. Whether or not anyone tunes matches to be "slightly bad", the incentive is broken: **a subscription business loses a customer every time it succeeds.** The Love app removes that incentive. There is no company, no revenue from attention and no data to sell. The numbers we celebrate are relationships both people confirm (romantic or friendship, with one partner or several) and how many people then leave *together*.

### 1.2 Product principles
1. **Grandma-first, nerd-proud.** Every screen must be usable by a 70-year-old on the first try. Every claim must hold up when a cryptographer reads the spec. Complexity lives under the hood, and the hood opens for anyone curious (§3.7).
2. **Honest by construction.** No fake notifications, no fake scarcity, no paywalls, no dark patterns. Where the protocol *cannot* enforce something, such as block-hiding against a modified client, we say so plainly.
3. **Safety is structural, not a department.** With no Trust & Safety team, safety has to come from the protocol: verified adults only, budgets, locked media, verifiable reports, pluggable moderation and an on-device safety copilot.
4. **Your algorithm is yours.** Ranking runs locally, explains itself ("why this card?"), and can be tuned or replaced.
5. **Credible exit.** You can export everything, move to another client, or delete yourself, and the network forgets you within 7 days.
6. **Boring in the core, bold at the edges.** Version 1.0 uses audited, standard building blocks. Novel cryptography goes behind spikes, audits and fallbacks, and the most ambitious swarm computation is v2 research (§16.3).
7. **Describe the mechanism, never the person.** Copy states what the protocol checks, never a verdict on people or outcomes. "Every account is a verified adult with one profile" is a mechanism; "everyone here is real", "no one here is a catfish" and "you are safe here" are claims about people and outcomes that the protocol cannot make. Overstated trust makes people drop caution they should keep, and in a product where strangers meet that is how people get hurt. Adapted from the copy rule in Ly's *Aura-Gated Anonymous Mate-Selection* (2026, §8.1).

### 1.3 The anti-engagement charter (binding, written into the foundation bylaws)
- North star: **confirmed relationships** (both people tap "We're together" or "We're friends"), with **happy exits** as the headline for everyone who then leaves. Anti-metrics we never optimize: DAU, session length, swipes per day.
- **Never:** infinite feeds, streaks, activity badges, "someone liked you, pay to see" teasers, boosts, paid visibility, ads, data sales, tokens, re-engagement spam, or a hard-to-find delete button.
- **Always:** a finite daily deck that ends with *"That's everyone for today."*; notifications only for real events (a match, a message); deletion in two taps; a celebration when you leave in love.

---

## 2. Sharpening the idea: twelve hard truths

This is the most important section. Each truth is a way the original idea would fail as stated, followed by the answer this plan adopts.

| # | Hard truth | What we do about it |
|---|---|---|
| T1 | **A phone can't be a 24/7 node.** iOS and Android suspend background apps, block inbound connections, sit behind carrier-grade NAT and drain the battery. If "one identity = one node" lives only on the phone, your profile disappears whenever the screen goes dark. | Separate **identity** from **availability**. Identity stays sovereign: the keys are on your devices and only you can sign. Availability is delegated to your optional **home node** (old laptop, NAS, Raspberry Pi, router) or to **anchors**, swarm nodes that store and relay *ciphertext only* and can be swapped at will (§6). |
| T2 | **Skype's P2P design died of mobile, not NAT.** Its supernode network was brilliant on desktops. It could not carry phones, push, multi-device sync or message history, so Microsoft moved the supernodes into data centres (2012) and later to the cloud. | **Mobile-first from day one.** Phones are leaves and never supernodes. Multi-device identity is native. Push gateways and home nodes cover sleep. The full list of Skype lessons is in §6.4. |
| T3 | **Push on iOS can't be decentralized.** Waking an iPhone requires APNs, and APNs requires a server holding the app's Apple key. Android leans on FCM. | Pushes carry **no content**: just "wake up". The gateway is **stateless**, run by several operators, and anyone can run their own for their own build. Android supports UnifiedPush; desktops and home nodes need no push. Every unavoidable centralization point is **published in an audit table** (§11.3). |
| T4 | **A permissionless discovery index is a stalker's dream.** Anyone could crawl "every 34-year-old woman near X", scrape every photo, and trilaterate exact locations, as was done to Tinder and Grindr. | **Coarse cells only** (≈6 km hexes, never finer). Distances are **shown in buckets** (< 10 km, < 25 km and so on), which makes trilateration impossible by construction. **Photos and films are locked**, and every unlock spends an anonymous daily budget held by a verified human (RLN). **Discreet mode** shows your face only after a match. **Cards expire after 7 days**, so there are no zombie profiles (§9). |
| T5 | **No company means no Trust & Safety team.** Bots, catfish, romance scams and harassers will come. | Safety by construction: **only verified unique adults can publish a card, unlock media, like or chat.** Unverified visitors may look around but can never act or be seen (§3.10). Abuse is bounded by **RLN budgets**. **Reports are verifiable**, because MLS signs every message. Moderation is **pluggable**: labelers you subscribe to, AT Protocol-style. An **on-device scam copilot** warns about money requests and similar patterns, and incoming nudity is **blurred by default**. Users are nudged toward a **video check before meeting** (§12). |
| T6 | **"Verified" can mean "trackable".** A naive passport nullifier lets the issuing state compute who is behind which profile. For LGBTQ+ users in hostile countries, that can be lethal. | **Unlinkable binding.** The registry stores *(document nullifier → anonymous membership commitment)*. A profile proves in zero knowledge that it belongs to *some* registered human, with its own separate nullifier. A state can learn that a citizen registered, but *not which profile* is theirs. The cost is that a ban survives re-registration for at least 90 days instead of forever. We accept that and say so (§8.3). |
| T7 | **Compatibility can't be computed from profiles.** Research on initial attraction and on relationship quality finds that *partner-specific* fit is not predictable from self-reported traits beforehand (Joel, Eastwick & Finkel 2017; Joel et al. 2020). Fit emerges through interaction. | Don't sell "97 % match" scores. **Optimize for meeting the right people quickly and in good conditions:** intent first, real dealbreakers, short films that show voice and warmth, nudges toward a video call and a date, and **local learning from your own outcomes** (§5). |
| T8 | **Engagement metrics are the disease.** Optimize for time in the app and you rebuild the slot machine, whatever your intentions. | Make it constitutional: the north star is **confirmed relationships and happy exits**, with a written list of anti-metrics. Daily budgets limit compulsive swiping, and the **Focus** cap on open conversations limits ghosting (§1.3, §5). |
| T9 | **A dating network is worthless until it is dense, and balanced.** A tech-heavy launch skews male, which ruins the experience for everyone. | Launch in **one city**, then **city by city**, with honest waitlists ("We'll open when 500 people near you are ready"). Lead with **women-first safety features**. Partner with **balanced communities** and offline events. **Events mode** works offline at meetups over Bluetooth or LAN (§16.4). |
| T10 | **Public domain doesn't mean nobody is responsible.** Someone has to sign releases, run push gateways, ship default safety settings, talk to app stores and stop malicious clones. | A **small non-profit foundation** with a charter (§13). With a generic name there is no trademark to lean on, so clones are countered with threshold-signed reproducible releases, verified store accounts and an in-app authenticity check. It is funded only in ways aligned with success: grants, donations and voluntary "it worked" tips. |
| T11 | **App stores can kill you.** Apple's guideline 4.3(b) explicitly lists dating among *saturated* categories that are rejected unless the app is unique and high quality. Apps with user-generated content must offer filtering, reporting and blocking. | Bring a strong uniqueness case (P2P, ZK verification, no business model), full UGC compliance, and **alternative distribution from day one**: F-Droid, direct APK, EU alternative marketplaces, PWA and desktop (§10.4). |
| T12 | **"Computed by the swarm" must be cheap and boring in v1.** Multi-party computation is exciting and fragile. | In v1 the swarm only **replicates, relays, witnesses and releases threshold key shares**, with one gated exception: **blind matching** is in 1.0 (moved up by the threat-model review, 2026-12-18), behind a spike, a proof sketch, a formal model and the audit, with today's sealed likes as the fallback if it misses its gate (§9.3). Issuer-hiding registration and private federated learning stay **v2 research tracks** (§16.3). |

---

## 3. Product scope 1.0 and UX blueprint

### 3.1 Who we design for
| Persona | Needs | Breaks if |
|---|---|---|
| **Rosa, 68**, widowed, first smartphone dating app | Big text, plain words, no setup, feels safe | She sees "key", "node", "sync error", or has to choose a server |
| **Amira, 31**, quit mainstream apps after bots and harassment | Real people, control over who sees her, fast block | Unsolicited nudes, fake profiles, being findable by an ex |
| **Jonas, 27**, privacy nerd, runs a home server | Inspectable protocol, self-hosting, open source | Hidden servers, telemetry, hand-waved crypto |
| **Kemal, 35**, gay, lives somewhere hostile | Discretion, no link between ID and profile, a disguised icon | Any path from his passport, IP or photos to his identity |
| **Lena, 22**, international student, new in town | Friends first, maybe more; an English UI | Being pushed into dating when she wants friends |
| **Sam and Noor, 38**, ethically non-monogamous | Honest ENM profiles, a visible partner link | Being treated as cheaters, or silently filtered out |

### 3.2 Scope
**Must (1.0)**
- Account created on the device, multi-device by QR, encrypted backup with Face ID or a passkey.
- "Verified real adult" through an NFC passport or chip ID card, as an on-device ZK proof (§8.3). Required before publishing a card, unlocking media, liking or chatting. **No proof, no profile.**
- **Look-around mode** (browse-only, no ID): a blurred deck, local area stats and a private profile draft. Verify at any time to unlock faces, likes, chat and visibility (§3.10).
- Profile with up to 6 photos and up to 2 **short films** (≤ 15 s), prompts, intent, and a coarse area (§4).
- Daily deck: swipe or tap Like / Pass, **Undo**, **Rose** (scarce), filters, and "Why this card?".
- Locked media and **Discreet mode** (face visible only after a match).
- Match, then end-to-end encrypted chat: text, emoji reactions and photos. Unmatch, block and report in two taps.
- **Video dates**, peer to peer (WebRTC): cameras start off and each person turns theirs on when ready; optional 10-minute timer; end and block in one tap (§9.7).
- **Modes and styles:** looking for a *partner*, *friends* or both; relationship style *monogamous*, *ethically non-monogamous* or *polyamorous*, with an optional co-signed partner link (§4, §5.5).
- Safety: scam copilot, blurring of unsolicited nudity, sharing your date plan, default labelers.
- **Graduation:** "We're together" pauses both profiles and sends a happy-exit beacon. Account deletion in two taps.
- Push wake-ups on iOS, Android and UnifiedPush. Home-node mode on desktop. Anchor opt-in with caps.
- Platforms: iOS, Android, macOS, Windows, Linux and Web (PWA). Headless daemon and CLI, including FreeBSD, OpenBSD and NetBSD.

**Should (1.1)**: voice notes, **vouches** ("we met, they're real"), **events mode** (offline over Bluetooth or LAN), verified age brackets, EUDI wallet and mDL credentials, partner introductions (small group chats), live captions in video dates, Tier 2 SDKs.

**Won't (1.0)**: group chats, a public feed or followers, "who viewed you", payments, ads, tokens, AI-generated profiles, an ethnicity field or filter, location finer than about 6 km.

### 3.3 Onboarding: look around in ≤ 60 s; full verified onboarding median ≤ 4 minutes; ≥ 90 % complete it unaided (60+ cohort included)
```
1 Welcome      "Dating without a company in the middle."           [Get started]   [Just look around →]
2 Face ID      creates keys in the Secure Enclave / StrongBox       (user sees: "Lock with Face ID")
3 Verify       camera reads the ID's MRZ → "Hold your ID to the back of your phone"
               → selfie → ✓ "Verified real person, 18+. We never see or keep your ID."
               (the ZK proof is generated IN THE BACKGROUND while steps 4–5 run)
4 You          first name · photos · short film with guided capture ("more light", "look here")
5 Looking for  partner / friends / both · intent · relationship style · who · age range · distance
6 Safety net   "Back up with Face ID" (recommended) · print a recovery card · later
               "Who sees your face?"  Everyone verified · Only my matches (Discreet mode)
7 Ready        "Your area has 1,240 people. Your first deck is ready."   (or an honest waitlist)

Look-around path: 1 → 5 → a blurred deck in under 60 s. No ID, no biometrics, nothing published.
Verifying later resumes at step 2 and keeps everything already set (§3.10).
```
Rules: one decision per screen; back works everywhere; nothing technical is ever shown; every skip has a gentle reminder later, never a nag loop.

### 3.4 The deck
- A finite **daily deck** (20–30 cards). It ends with *"That's everyone for today. Go outside."*
- A card opens on its short film (muted, with auto-captions; tap for sound) followed by photos. Tap the left or right edge to move through media. The prompts sit below.
- **Swipe right** = like, **left** = pass, **up** = rose. Large ♥ / ✕ / 🌹 buttons always visible (motor-impaired users, grandma). **Undo** the last card at any time, free.
- "**Why this card?**" gives a short, local explanation: *"Same intent (long-term), 12 km, you both speak Italian, she liked your films."*
- Prefetching keeps the next card ready within 100 ms (§3.9).

### 3.5 Match and chat
- The match moment is warm and short, with no confetti slot machine. Two buttons: "Say hi" and "Later".
- The chat looks familiar: bubbles, reactions, photos, optional read receipts (off by default), and a lock icon meaning "Private".
- **Focus:** at most 7 open conversations per mode by default (dating and friends count separately). New matches wait until you close one, by meeting, unmatching or "not for me". This cuts ghosting and choice overload.
- After about 5 days of active chat, a gentle nudge: *"Want to meet? Try a video date first."*
- **Video date** from any chat: it rings the other person's devices like a normal call. Cameras start off; turning yours on is a deliberate tap. There is no recording feature.

### 3.6 Safety UX
- Block or report: two taps from the chat or the card. Blocking is instant and silent.
- **Discreet mode** (offered to everyone during onboarding, off unless chosen) hides your face until a match. Because stubs are readable by any node, look-around visitors included, it also blanks your blurred preview, coarsens your area to ≈ 250 km² and widens the age range shown. The app lock uses biometrics. Notifications can hide all content. A disguised app icon is optional.
- **Share my date:** sends the place, time and the match's first name and photo to a friend through the system share sheet. There is also an optional check-in timer.
- **Calls:** camera off at the start, one tap to end and block, a private "How did that feel?" check afterwards, and signed call records, so a report can prove that a call happened (never what was said or shown).
- Scam copilot banners are calm and specific: *"Heads up: never send money or crypto to someone you haven't met."*
- Honest limits are stated where it matters: *"Unmatching removes the chat from both phones. Screenshots can't be prevented."*

### 3.7 "Under the hood" (where the nerds say wow)
Hidden in Settings, a beautiful and optional view of your node:
- A live, animated map of the peers, anchors, relays and home node you are connected to. Each link is marked direct or relayed, with NAT type, RTT and protocol version.
- Identity: your AID, key event log, device keys, pre-rotation commitment and witnesses.
- Your verification proof: the circuit, the public inputs and a one-tap re-verify. Your budget counters (RLN epochs).
- Ranking: the weights of your local model, sliders, and "reset to default". Your **labeler subscriptions**. Export everything as CBOR or JSON.
- **Help the network:** anchor mode with storage and bandwidth caps and live stats ("you relayed 2.1 GB for 340 people this month").

### 3.8 Accessibility and inclusion
WCAG 2.2 AA; Dynamic Type and font scaling to 200 %; VoiceOver and TalkBack on every element; buttons that replace every gesture; reduced motion; captions on every film (generated on device); high-contrast theme; right-to-left layouts and full i18n from day one. Gender and orientation are **open sets** with common presets. Modes: *partner*, *friends*, or both. Dating intents: *life partner, long-term, short-term, figuring it out*. Relationship styles: *monogamous, ethically non-monogamous, polyamorous, open to discuss*.

### 3.9 Performance and resource budgets (release gates)
| Metric | Budget |
|---|---|
| Cold app start | ≤ 1.5 s (mid-range 2022 phone) |
| Next card (prefetched) | ≤ 100 ms p95 |
| Card on a cold 4G connection | ≤ 1.5 s p95 to first frame |
| Message, both online | p50 < 1 s |
| Match notification, phone asleep | p95 < 30 s |
| Video date: tap to ringing, both online | ≤ 3 s p95; audio-only fallback on weak links |
| Background battery | ≤ 2 % per day |
| Mobile data on cellular | ≤ 30 MB per day typical; heavy syncs on Wi-Fi only |
| Crash-free sessions | ≥ 99.8 % |

### 3.10 Look-around mode (browse-only, no ID)
*Decided 2026-12-13.* Anyone can look around before verifying. Taking part still requires verification.

| | Visitor (no ID) | Verified member |
|---|---|---|
| See who is nearby: counts, intent mix, waitlist progress | ✓ | ✓ |
| Deck of blurred previews with intent, age range, distance bucket and languages | ✓ | ✓ |
| Unlock photos, films and prompts | ✗ | ✓ (budgeted) |
| Like, send a rose, chat, video-date, report | ✗ | ✓ |
| Publish a card, be seen, count toward local density | ✗ | ✓ |
| Draft a profile and set preferences (kept on the device) | ✓ | ✓ |
| Run a home node or help the network as an anchor | ✓ | ✓ |

- **Why it costs no safety.** Stubs were already readable by any node, because anchors are permissionless. Locked media, likes and chat still need an RLN proof that only verified members can make. Visitors are invisible, so nobody can contact them, and they cannot contact anyone.
- **Why it helps.** People can check "is anyone like me here?" before handing over anything. That matters most for high-risk users like Kemal and for anyone wary of scanning an ID on day one. Rosa sees the real app in under a minute.
- **Honest upgrade prompt.** *"Faces and films are shown only to verified people. That is how everyone here stays safe. Verify in about 2 minutes."* It appears only when a visitor taps a locked card or reaches the end of the deck. No timers, no teasers, and no "someone liked you": visitors cannot be liked, by design.
- **Seamless upgrade.** The keys, preferences and profile draft a visitor already has carry straight into verification. Nothing is typed twice.
- **Load protection.** Anonymous stub sync is best-effort. Anchors rate-limit it per IP and can require QUIC retry tokens or a small proof-of-work under load. Requests carrying a membership proof get priority.
- **The pitch writes itself:** every card a visitor sees belongs to a verified adult.

### 3.11 Testnet mode (no ID document; synthetic people)
*Decided 2026-12-15.* Every build of the app, and `loved` and `lovectl`, can switch to **testnet**: a separate Love network where personhood comes from a **synthetic identity generated on the fly** instead of an ID chip. Two or more apps can find each other, match, chat and video-date end to end, and nobody needs a passport, an NFC phone or a selfie. It is for developers, CI, the device lab, grandma tests, app-store reviewers (who cannot scan an ID), community testers and pilot organisers who want to show Love to their town.

**First release (Web testnet MVP).** Two fresh browsers can sign up without a phone on the mock network only, publish, match and chat. Before public access, testers see the first-run warning, generated read-only names and TEST markings, can block and unmatch immediately, report selected messages to a staffed labeler and receive signed labels that hide flagged cards. Anchors throttle registrations per IP and epoch and require proof of work under load. The public gate in §16.1 applies before the full testnet experience below. Calls, locked media, push and native clients follow the MVP.

**How it works for the tester**
- **Switch on:** *Under the hood → Testnet*, or `--testnet` on the command line. The app restarts into a **separate store**. Mainnet keys, matches and chats are untouched and invisible while testnet is on, and come back when you switch off. A testnet identity can never be carried into mainnet, and a mainnet identity never appears on a testnet.
- **A synthetic identity in about a second:** the app creates a fresh identity and a synthetic ID document for it (§8.5). No camera, no NFC, no selfie. The only question is which *name style* fits: feminine, masculine or neutral.
- **Name and last name are fixed.** Both are derived from the identity key, out of bundled, deliberately mixed name lists from many languages and regions (§8.5). They **cannot be edited**: every app recomputes them from the identity, so no field to change exists anywhere. A name on a test card therefore always means "synthetic"; nobody can pose as a real or famous person, and a short tag from the key tells apart two people who drew the same name: *"Mila Verhoeven · K7Q"*. Want another name? *Start over as someone new* deletes the identity and makes a new one.
- **Everything else is yours to set:**

  | Setting | On testnet |
  |---|---|
  | Name and last name | generated, read-only |
  | Age | any birth date that makes you 18 or older; it goes on the synthetic document, and the real circuit checks 18+ when enabled. Mock mode checks the supplied date only |
  | Location | any place: pick it on a map or type a city, so testers in one room can simulate two cities on different continents at once |
  | Gender, seeking, mode, intent, relationship style, languages, prompts, dealbreakers, Discreet mode, partner links | as on mainnet |
  | Photos and films | in-app camera as usual, or one tap for generated avatars and sample films, so no real face is needed |
  | Budgets (likes, unlocks, roses, Focus) | the testnet's own values from its genesis (§8.5), shown in *Under the hood*; the public testnet uses the mainnet defaults (§5.3) |

- **Impossible to mistake for the real thing:** a striped **TEST NETWORK** band on every screen, a **TEST** stamp on every card and chat header, an icon badge where the platform allows alternate icons, and notifications that say *"Love Test"*.
- **Private test networks (devnets):** *Start a private test network* creates a new network and shows a QR invite. Two phones on the same Wi-Fi need nothing else: LAN discovery connects them, and in a devnet any node, phones included, may take anchor jobs (registry, mailboxes, key shares). A laptop running `loved --devnet <invite>` keeps the network alive while the phones sleep.
- **The public testnet** is run by volunteers like mainnet, starts over from a new genesis every 90 days (announced in the app 7 days ahead), and never counts toward mainnet density, metrics or votes.

**Why it is not a back door around verification**
- Generated names, the TEST band and the 90-day resets make it useless as a place to date for real. The onboarding and store listings never point to it, and it lives in *Under the hood* only. The website and the User's Guide describe it as a way to try and test Love, never as a way to date.
- The app says so plainly the first time: *"Everything on the test network is public test data and is wiped every 90 days. Don't share real names, real meeting plans, or photos you wouldn't post publicly."*
- The full testnet supports mainnet blocking, reporting and labelers. The MVP covers text chat and card labels as described above. Public-testnet anchors throttle new synthetic registrations per IP and per epoch, with proof-of-work under load.
- Networks are cryptographically separate (§8.5): nothing signed on a testnet verifies on mainnet, so a test identity, proof or message cannot leak across.

---

## 4. Profiles and short films

**Card contents.** First name; verified "18+" (optionally a verified age bracket, 1.1); up to 6 photos; up to 2 short films; 3 prompts; mode (partner, friends or both); intent; relationship style; languages; optional dealbreakers (kids, smoking, religion); coarse area.

**Partner link (ENM and polyamory).** A partnered person can show *"Partnered with Sam"* only if Sam's identity co-signs the link, and either can revoke it at any time. It turns "are they cheating?" into a verifiable answer, and it is never required.

**Capture pipeline (fully on device)**
- Photos: in-app camera or library, then crop, then **all EXIF/GPS stripped**, then AVIF ≤ 1440 px (about 200 KB), a ThumbHash placeholder of about 25 bytes, and per-item encryption.
- Short films: ≤ 15 s, recorded or imported, trimmed in-app, H.264 High 720p (about 2 MB, decoded in hardware everywhere). Captions are transcribed on device (platform speech APIs, or whisper.cpp on desktop) to WebVTT. AV1 renditions come later.
- **"Captured in-app"** badge: the media is signed by the device key with a timestamp, using C2PA-style content credentials. *This is a signal, not proof;* a modified client can forge it. The real catfish defences are verification, reports and video dates.
- Content-addressed storage: chunks are hashed with BLAKE3 for verified streaming, so a film can start playing before it has fully downloaded.

**Freshness.** A card expires 7 days after it is published. The app renews it silently while you use it. Stop using the app and you vanish within a week, so the deck never fills with zombie profiles.

---

## 5. Matching and anti-engagement design

### 5.1 What the science lets us claim (and what it doesn't)
- **Partner-specific attraction is not predictable from profiles beforehand.** Machine learning on rich self-reports predicted how much people like *others in general* and how liked they are, but not unique dyadic chemistry (Joel, Eastwick & Finkel, *Psychological Science*, 2017).
- **Relationship quality is driven by relationship-specific factors** such as perceived partner commitment, appreciation and conflict, far more than by either partner's traits (Joel et al., *PNAS*, 2020, 43 longitudinal datasets).
- **Matching algorithms built on similarity or complementarity lack good evidence** (Finkel et al., *Psychological Science in the Public Interest*, 2012).
- **Scarce, costly signals work.** In a field experiment, proposals that carried a limited "virtual rose" were accepted more often (Lee & Niederle, *Experimental Economics*, 2015).

**Design consequence:** the Love app does not promise soulmate scores. It removes noise (fakes, dead profiles, mismatched intent), enforces real dealbreakers, makes people *visible as people* (voice, movement, warmth), and moves good pairs **quickly from swipe to video to date**. It then learns from *your own* outcomes.

### 5.2 The ranking pipeline (entirely on device)
```
synced stubs (your cells)                               ── nothing about you leaves the phone
  → hard mutual filters   mode · gender/seeking both ways · age prefs both ways · intent and relationship-style fit
                          · distance within BOTH people's max · dealbreakers · blocks · labeler hides
  → score                 intent fit · mutual-preference fit · shared languages · prompt overlap
                          · freshness · "already liked you" boost · attention-fairness penalty
                          · your learned weights (from your swipes and your dates)
  → diversify             ~15 % exploration so the model doesn't narrow you into a bubble
  → daily deck (20–30)    → prefetch locked media for the next 5 cards
```
- **Mutuality first.** A card is shown only when *both* people's stated preferences fit. Nobody gets buried in profiles they would never match with.
- **Attention fairness.** Stubs carry a coarse "inbound pressure" bucket (unseen likes). Overloaded profiles are shown a little less, which spreads attention and fights winner-takes-all popularity rankings.
- **"Already liked you" boost.** If someone's sealed like is already in your mailbox (§9.3), their card ranks higher. It is not revealed and not paywalled; it simply produces more mutual matches.
- **Local learning.** A small, inspectable model (logistic regression or gradient-boosted trees over transparent features) updates from your likes, passes, conversations and post-date feedback. It never leaves your device. Reset it any time.
- **No ethnicity field, no "attractiveness score",** and no global desirability ranking of any kind.

### 5.3 Budgets (defaults, changed only by a protocol vote of verified people, §13.5; enforced by the protocol through RLN, §8.4)
| Budget | Default | Purpose |
|---|---|---|
| Profile unlocks | 40 / day | anti-scraping, deliberate browsing |
| Likes | 12 / day | likes mean something |
| Roses | 1 / week | costly signal (Lee & Niederle) |
| Open conversations ("Focus") | 7 per mode | less ghosting, more depth |
| Reports | 10 / day | anti-brigading |
| "Together" and "Friends" beacons | 1 each per 90 days | an honest success counter |

### 5.4 From match to meeting
- At match time, a single icebreaker drawn from both people's prompts. No AI-written messages.
- **Momentum nudges:** after about 5 days of active chat, suggest a video date and then "Let's meet" (a public place and time, never live location).
- **Post-date check-in** (private, optional): *"Did you meet?"*, then *"Would you see them again?"*. This is the most valuable training signal there is, and it stays on your phone.

### 5.5 Graduation: a happy exit, for every kind of relationship
1. Two people tap **"We're together"** (or **"We're friends"** in friendship mode). Then each person decides what happens to their own profile:
   - **Pause** (the default for monogamous profiles): the card stops renewing and disappears within 7 days. The chat stays.
   - **Keep looking** (offered to ENM and polyamorous profiles): the card stays live, and the partner link can show the new relationship if both agree.
   - A friendship never pauses anything. Making a friend is no reason to leave.
2. Each client sends an anonymous **beacon**: an RLN proof, at most one "together" and one "friends" beacon per person per 90 days, so the counter can't be spammed. People are counted, not pairs, so lives with several partners are neither double-counted nor hidden.
3. Every client's home screen shows: **"38,412 people found someone here. 21,907 of them left together."**
4. An optional, one-time **"It worked" tip** goes to the foundation. This is the only money the project ever asks for, and only after success.
5. Anyone who paused can delete the app in one tap, with a chat export. Coming back later is shame-free: "Welcome back."

### 5.6 How we will know it works
Measured only through opt-in, privacy-preserving aggregates (§15): the rate of mutual matches per like, matches that reach 10 or more messages, matches that turn into dates, "would see again", the median time from signup to a first date, and **confirmed relationships and happy exits per 1,000 users per quarter**.

---

## 6. Architecture

### 6.1 Node roles: one protocol, different jobs
| Role | Runs on | Does | Never |
|---|---|---|---|
| **Leaf** | phones, browsers | holds the keys, UI, ranking, all crypto; connects *outward* | relays for others by default, or runs on battery in the background |
| **Home node** *(optional, yours)* | old laptop, desktop, NAS, Raspberry Pi, router, an old phone on a charger | your "sovereign twin": hosts your media and mailbox, releases your media keys, stays reachable while your phone sleeps | holds your root key (it gets a delegated device key you can revoke) |
| **Anchor** *(auto-promoted, opt-in)* | any node with public reachability, good uptime, unmetered power and bandwidth | DHT server, rendezvous for hole punching, relay, shard index replica, mailbox host, media seeder, key-event witness, threshold keyholder | sees plaintext; it holds signed or encrypted data only |
| **Push gateway** | a few independent operators | turns "wake device X" into APNs, FCM or UnifiedPush calls | sees content, identity or social graph |

The skeptic's question: *"Isn't an anchor just a server?"* Yes, and on purpose. The difference is that anyone can run one without permission, they are interchangeable, they only ever see ciphertext, clients verify everything they serve, and no anchor is special. That is the Skype supernode idea with the lessons applied (§6.4).

### 6.2 Big picture
```mermaid
flowchart LR
  subgraph You
    P["Phone · leaf<br/>keys · UI · ranking · crypto"]
    H["Home node (optional)<br/>laptop · NAS · Pi · router"]
  end
  subgraph Swarm["Swarm: anyone can join"]
    A1[Anchor] --- A2[Anchor] --- A3[Anchor]
  end
  PG["Push gateway<br/>stateless · content-free"]
  O["Other people's leaves<br/>and home nodes"]
  P <-->|QUIC · E2E| H
  P <-->|hole-punched QUIC or relay| A1
  H <--> A2
  A2 <--> O
  A3 -. "wake" .-> PG -. "APNs / FCM / UnifiedPush" .-> P
```

### 6.3 Data placement and capacity math
- **Placement.** For each identity, *k* anchors in its region are chosen by rendezvous (HRW) hashing over the anchors serving that shard. The result is deterministic, so anyone can find them, and spread out, so it is hard to capture. The owner may add a home node. Each node signs an **endpoint record** (§7) that says how to reach it now, and a server also puts a compact copy, signed by its endpoint key, on the Mainline DHT for peers that cannot reach the Love DHT (LP-21 §5.4); it names no identity, so the mailbox anchors and keyholders of a person are found through their own records (LP-41, LP-51), not through the DHT entry of a device.
- **Defaults.** Media is seeded by the owner and 5 anchors. The mailbox lives on 3–5 anchors. Media keys are held 3-of-7 by threshold keyholders (§9.2).

**Back-of-envelope at 1 M weekly active users**
| Item | Estimate |
|---|---|
| Media per profile | 6 × ~200 KB photos + 2 × ~2 MB films ≈ **5 MB** |
| Stored network-wide (×6 replication) | ≈ 30 MB × 1 M ≈ **30 TB** |
| Contributors (3 % run a home node or anchor) | 30,000 nodes, about **1 GB each** |
| Daily viewing | 40 unlocks × ~1.5 MB (progressive; films stream only if watched) ≈ 60 MB per user per day, or **≈ 5.6 Gbit/s network-wide** |
| Per contributor | **≈ 185 kbit/s average** (about 0.5 Mbit/s at a 3× peak), easy for home broadband |
| Stub sync (≤ 4 KB each with post-quantum signatures, ADR-0002) | a metro with 50 k active profiles is up to ≈ **200 MB once** (Wi-Fi), then ≈ 25–30 MB per day of deltas. This is the ceiling; the real figure is measured after spike ② (LP-40), and a smaller signature or proof would lower it |
| Video dates | ~1.5 Mbit/s each way; if ~30 % need a relay, 1,000 concurrent relayed dates ≈ **3 Gbit/s** across call-capable anchors |

Conclusion: **the swarm can carry this without any cloud.** Relayed video is the heaviest load, so relaying calls is a separate opt-in for anchors, with its own caps. The real constraint is the *supply of anchors*, not bandwidth (risk R7, §17).

### 6.4 What Skype teaches (2003–2012 P2P era)
| Skype did | What happened | Love Protocol's rule |
|---|---|---|
| Auto-promoted well-connected clients to **supernodes** | Reached tens of millions of users on almost no infrastructure | Auto-promote capable nodes to **anchors**, but only **with consent, with caps, never on battery or metered links** |
| Supernodes acted as **rendezvous for NAT traversal** (STUN- and ICE-like), with peer **relays** as fallback | Calls connected through almost any NAT | Use the same ladder (§6.5) and **measure** the direct and relayed rates continuously |
| Relayed traffic **without users really knowing** | Universities and companies banned Skype; trust eroded | A visible "Help the network" toggle with live usage stats |
| **Aug 2007:** a worldwide reboot wave after Windows Update caused a login storm and a roughly two-day outage | Self-organizing networks die of **thundering herds** | Jittered exponential backoff everywhere, admission control, load shedding |
| **Dec 2010:** a bug in one client version crashed a large fraction of supernodes and the overlay collapsed. Skype recovered by deploying dedicated "mega-supernodes" | **Monoculture and no reserve capacity** | Staged rollouts, several implementations over time, reserve community anchors, graceful degradation (mailboxes before discovery), and a **chaos test of exactly this scenario** before launch |
| A proprietary, obfuscated protocol | Reverse-engineered anyway (Biondi & Desclaux, 2006); audits were impossible | Open spec, open code, formal models, public audits |
| Desktop-era assumptions | Mobile, push, multi-device and history didn't fit, so supernodes moved into Microsoft data centres (2012) | **Mobile-first:** phones are leaves, push gateways, multi-device identity, home nodes (§2 T1–T3) |
| Central login servers | One point of control and failure | Self-certifying identity: **there is no login server** |

### 6.5 The connectivity ladder (no user ever configures a port)
1. **Same LAN:** mDNS, plus Bluetooth LE or Wi-Fi Aware in events mode (1.1). Works with no internet at all.
2. **Port mapping:** UPnP-IGD, NAT-PMP or PCP (RFC 6887) on home routers, so home nodes become directly reachable.
3. **IPv6 direct**, preferred whenever both sides have it (most mobile networks do now).
4. **QUIC hole punching:** reachability via AutoNAT, observed addresses via anchors (STUN-like), and coordinated simultaneous open via a rendezvous anchor (in the style of libp2p's DCUtR).
5. **Hard-NAT tricks** (birthday-paradox port probing, as described by Tailscale), opportunistic and bounded in time and packets.
6. **Relay through an anchor:** a blind relay of end-to-end-encrypted QUIC streams, over UDP 443 first, then TCP/TLS 443 or WebSocket for hostile networks. Browsers use WebTransport (certificate-hash pinning, with the certificate derived from the anchor's endpoint key, so anchors need no domain or CA; ADR-0011) and WebRTC.

Targets: **100 % reachability** including relay; **≥ 85 % direct** on home and desktop networks; **≥ 65 % direct** on mobile. For reference, a large libp2p measurement campaign found hole punching succeeding in about 70 % of attempts.

### 6.6 Bootstrap: how the very first connection happens
A compiled-in list of about 20 anchors from at least 8 independent operators in at least 5 countries; DNS TXT seeds on several domains; a well-known rendezvous key on BitTorrent's Mainline DHT (pkarr-style signed records) as a fallback that nobody can switch off; LAN discovery; and **invite links or QR codes** that carry the inviter's anchors ("a friend bootstraps you"). After the first contact, a node keeps a persistent and diverse address book and never needs a bootstrap again. Each network has its own bootstrap list in its genesis; a devnet can bootstrap from the LAN and an invite alone (§8.5).

---

## 7. Protocol stack (platform-generic by spec)

The **spec is canonical**. The Rust core is only the reference implementation. Each layer is a numbered **LP** document (a *Love Proposal*, yes, on purpose) with test vectors.

| Layer | Spec | Contents | Built on |
|---|---|---|---|
| L0 Transport | LP-20 | QUIC + TLS 1.3 with hybrid post-quantum key exchange (SecP384r1MLKEM1024, RFC 10024; tunnelled inside the browser transports) and raw public keys bound to node keys; WebTransport and WebRTC for browsers; TCP/TLS and WebSocket fallback on 443 | RFC 9000/9001, RFC 7250 |
| L1 Overlay | LP-21 | node IDs, Kademlia DHT (S/Kademlia disjoint lookups, IP/ASN diversity limits), AutoNAT, hole punching, relays, endpoint records | rust-libp2p modules |
| L2 Identity | LP-30/31/32/33 | AIDs, key event logs, devices, backup (§8.1–8.2); personhood registry and binding (§8.3); RLN budgets (§8.4); networks, genesis and synthetic testnet identities (§8.5) | KERI ideas, Semaphore and RLN |
| L3 Data | LP-10 | signed records, content-addressed blobs, encryption envelopes, expiry and tombstones | dCBOR (RFC 8949 §4.2), COSE (RFC 9052), CDDL (RFC 8610), HPKE (RFC 9180), BLAKE3 |
| L4 Discovery | LP-40/41 | cells and shards, stubs, set-reconciliation sync, locked media (§9.1–9.2) | H3, range-based set reconciliation (Negentropy-style) |
| L5 Interaction | LP-50/51/52/53 | sealed likes and match, mailboxes and push, chat, video-date signalling (§9.3–9.7) | MLS (RFC 9420) |
| L6 Safety | LP-60/70 | blocks, verifiable reports, labelers, private telemetry and happy-exit beacons (§12, §15) | AT Protocol-style labels, RLN |

**Cryptography inventory (v1, revised by [ADR-0002](adr/0002-crypto-agility-and-post-quantum.md)).** On 2 December 2026 the NSA asked operators to flag elliptic curves other than P-384 and P-521, EdDSA and pairing-based cryptography, and to move to CNSA 2.0 (ML-KEM-1024, ML-DSA-87). The advisory publishes no attack, but 256-bit curves may be weaker than thought, so v1 is built to survive that:
- **Agility first.** Every algorithm is named by an identifier (COSE `alg`, HPKE suite, MLS ciphersuite, TLS group, proof-system ID), and each network's genesis lists the algorithms it accepts, with sunset dates (§8.5). Retiring one is a policy update plus a versioned change, never a flag day.
- **Signatures: composite ML-DSA + P-384**, valid only if both verify: ML-DSA-65 for identity, rotation, device and node keys, witness receipts, labels and records; ML-DSA-87 for release signing, trust-list and network-policy signers and genesis. Device keys live in secure hardware: fully where the platform holds ML-DSA (iOS 26 and later, Android 17 and later on supported hardware), otherwise the classical half stays in hardware (P-256 where that is all it offers) and the ML-DSA half is a software key encrypted under a hardware-bound key. Clients show which mode a device uses.
- **Threshold approvals are lists** of separate composite signatures (release signing, trust-list and policy updates, witness receipts, tally roots), never a threshold ML-DSA scheme, which would cost far more bytes or extra trust assumptions (ADR-0002, addendum).
- **Key exchange: post-quantum hybrid everywhere**, with no classical-only path. Every hybrid pairs ML-KEM-1024 with P-384: HPKE uses a P-384 + ML-KEM-1024 KEM; TLS uses SecP384r1MLKEM1024, which the web client runs inside its WebTransport and WebRTC carriers because browsers choose their own outer key exchange; MLS uses a hybrid suite only (§9.5); video adds SFrame keyed from MLS (§9.7).
- **Unchanged:** AEAD (ChaCha20-Poly1305 or AES-256-GCM), BLAKE3 for content, Poseidon inside circuits, Argon2id for passphrases.
- **ZK proofs:** a transparent hash-based system is the default, because the advisory flags pairing-based cryptography; the spike (②) measures it against Groth16 and a universal-setup system, and a pairing-based system is used only if the hash-based one misses the phone budgets. Groth16 is pairing-based and needs a trusted-setup ceremony per circuit; a transparent system needs none. Every proof carries its system ID (LP-31).
- **Pre-rotation is the escape hatch.** Next-key commitments are digests, which no signature break affects, so when an algorithm falls, identities rotate to keys committed in advance (§8.1).

*No home-made primitives.*

**Networks.** Mainnet, the public testnet and private devnets run the same protocol, separated by a network ID that every signature, proof and protocol ID commits to (§8.5).

**Versioning.** Protocol IDs look like `/love/<name>/<major>`. Unknown fields must be ignored unless they are marked critical. Capabilities are negotiated per connection. Implementations must support two consecutive majors for at least 12 months.

**Two records, to make it concrete** (CDDL excerpt):
```cddl
endpoint-record = {           ; "how to reach this node now", in the DHT under its node ID, TTL ≤ 1 h
  hdr:    header,             ; seq, exp
  key:    composite-key,      ; the node key; the record is signed by it (cose-sign1)
  ep:     bstr,               ; transport endpoint key
  relays: [* tstr],           ; relays it keeps a connection to
  quic:   [* sock-addr],      ; direct addresses: servers only, never a phone's
  wt:     [* sock-addr],      ; WebTransport for browsers: anchors only
}

card-stub = {                 ; synced openly within a shard, ≤ 4 KB compressed (LP-40)
  v: 1, aid: bstr,
  cell: uint,                 ; H3 index, resolution ≤ 6 (≈ 36 km² hexes), user may go coarser
  modes: [+ uint],            ; partner and/or friends
  intent: uint, style: uint,  ; dating intent · relationship style
  gender: tstr, seeking: [* tstr],
  partners: [* partner-link], ; optional, co-signed by each partner (§4)
  age: [uint, uint],          ; self-declared range (verified bracket in 1.1)
  langs: [* tstr], prefs: prefs-digest,   ; what THEY are looking for (mutual filtering)
  thumbhash: bstr,            ; ~25 B blurred preview (blank in discreet mode)
  media-root: bstr,           ; BLAKE3 root of the locked media manifest
  pressure: uint,             ; coarse inbound-likes bucket (attention fairness)
  block-filter: bstr,         ; pairwise-blinded block filter (§12.1)
  bind: personhood-binding,   ; binding nullifier + proof reference; anchors verify π_bind on ingest (§8.3, LP-40)
  exp: uint,                  ; ≤ 7 days after publication
  sig: cose-sign1
}
```

---

## 8. Identity, SSI and personhood

### 8.1 Self-certifying identity (AID) and key event log
- **AID** = the hash of an *inception event*. The event contains the current identity key and a **commitment to the next key** (pre-rotation, as in KERI). The identifier proves itself, so no registry, chain or company is needed.
- **Key event log (KEL):** inception, rotations, device additions and revocations, and deletion. Each event is signed by the right key and **receipted by witnesses** (several anchors), which makes forks (duplicity) detectable.
- **Compromise recovery:** a stolen current key cannot rotate, because only the pre-committed next key can. Rotation takes over the identity again.
- **Keys and commitments:** identity, rotation and device keys are composite ML-DSA-65 + P-384 (§7). The next-key commitment is a weighted threshold over digests of composite keys, each tagged with its algorithm, so guardians (1.x) and future algorithms need no format change, and a broken signature algorithm cannot forge a commitment. Witnesses: five chosen by the client from at least three operators, threshold three, never also the person's keyholders (LP-30).
- **SSI interop:** each AID resolves as a DID (`did:love:<aid>`, resolver spec in LP-30). Credentials come in through OpenID4VP, SD-JWT VC and mdoc (1.1), so Love Protocol fits the EUDI wallet world instead of inventing a parallel one.

### 8.2 Devices, "login" and recovery
- **There is no login server.** "Logging in" means unlocking your keys on your device with Face ID, a fingerprint or a PIN.
- **Add a device:** scan a QR code from a device you already have. That device signs a *delegation* event. Each device has its own key, and any device can be revoked from any other.
- **Recovery ladder:**
  1. Another linked device.
  2. An encrypted backup, sealed with a key derived from a passkey (WebAuthn PRF) or a passphrase, stored anywhere: iCloud Drive, Google Drive, a USB stick or a home node. The provider only ever sees ciphertext.
  3. A printed recovery card holding the pre-rotation key as words or a QR code.
  4. Last resort: **re-verify with your ID** to create a fresh identity that replaces the old registration (90-day cooldown). Matches are lost; your media can be re-published from the phone.
  
  Social recovery with guardians comes in 1.x.

### 8.3 Personhood and age: "verified real adult", unlinkable even by the issuer
**Two tiers.** *Visitors* have no registration and can only look around (§3.10). *Members* are registered and bound, and can publish, unlock, like and chat. Test networks register synthetic members instead (§3.11, §8.5).

**Registration** (once, on device, about 30 s of background proving):
1. The camera reads the MRZ, or the user types the CAN. The phone then reads the chip over NFC (PACE/BAC), getting SOD, DG1 and DG2.
2. The app builds a ZK proof **π_reg** of the following: the SOD is signed by a document signer that chains to a **public CSCA master list** (for most documents through the **document-signer snapshot**, a public list of signer certificates checked once in the open, so the phone verifies only one signature; LP-31 §5); DG1 matches; the holder is **≥ 18 today**; the document has not expired; **N_doc** = H(document-bound secret material, `"love/v1"`) is computed correctly; and the proof is bound to a fresh commitment **C = H(s)**, where *s* is a secret that never leaves the device.
3. The app publishes only `(N_doc, C, π_reg)` and, under the safeguards below, the **issuing certificate**. No name, no number and no photo. The submission travels through a relay, so no anchor sees both the network address and the entry.
4. **Liveness:** the selfie is matched against the chip photo *on device*. The result is attested by the client, so it is a signal rather than proof (§11.1).

**Personhood registry.** A CRDT set replicated by anchors. One active commitment per `N_doc`; the latest registration wins, with a 90-day cooldown. A **sparse Merkle tree** over active commitments gives the *same root regardless of arrival order*, which matters in a leaderless network. Roots are finalized per epoch (hourly on mainnet, see §8.5 for mock networks) once at least two thirds of the anchors listed in the network's genesis or policy have signed the same root (LP-31).

**Binding to a profile.** Every card carries **π_bind**: "I know an *s* with H(s) in root_E", with **N_bind** = H(s, `"bind"`) and the signal set to the card's AID. There is one N_bind per human, so **one human has one active card**. Binding always proves membership in the **whole** registry, never a per-country subset, and only against a root at least three epochs newer than the registration (delayed binding), so a new card hides among every registration in that window.

**Why this is unlinkable.** A state can compute `N_doc` for its citizens' documents and find `C`. That tells it someone registered. It **cannot compute N_bind** without *s*, so it cannot tell which profile is theirs. Residual risks: timing correlation and small anonymity sets in sparse regions. Mitigations: registrations are batched per epoch, binding is delayed by at least three epochs, and high-risk users can delay their first publication at random by up to 72 h.

**Issuer disclosure, and the goals it must meet** (ADR-0002). Registry entries carry the issuing certificate, so a leaked or broken issuer key can be revoked precisely: a network expires exactly the affected entries. The goals, stated precisely:
1. **Unlinkability:** nobody, the issuing state included, can link a profile to a document or to a nationality.
2. **Registry disclosure:** an entry may carry its issuing certificate (and so its country) only if it cannot be linked to a profile (binding proves membership in the whole registry), to a network address (relayed submission), to a small group (below at least K active entries for that certificate, for example K = 1,000, the circuit reveals only "other") or by timing (delayed binding).
3. **Aggregates:** registration counts per issuer may be published. This is a deliberate choice, because such counts can be politically sensitive; the threshold K limits it.

Entries grouped as "other" are covered by periodic re-proof against the current trust list instead. The issuing state learns nothing new, since it could already recognize its citizens' entries.

**The honest trade-off.** Labelers ban by `N_bind`. Someone who re-registers gets a new *s*, but only after the 90-day cooldown, so **bans last at least 90 days, not forever.** Lifetime bans would need exactly the linkability we refuse to build.

**Coverage and engineering**
- ICAO 9303 e-passports, which most countries issue, and **chip ID cards** (every EU ID card since August 2021 under Regulation 2019/1157). EUDI wallets, mDL and other national eIDs come in 1.1.
- Reuse audited open-source passport circuits where the license fits (prior art: zkPassport, Self/OpenPassport). Proving happens **on device only**; delegated proving would leak the document. Target: ≤ 30 s on a mid-range phone, hidden behind onboarding steps 4–5.
- CSCA master lists and the document-signer snapshot ship with releases and trust-list updates (LP-33 §7). Users never submit certificates; a document whose signer is not yet in the snapshot is proven against the master list directly, after waiting a few weeks for the next snapshot by default (LP-31-R10).
- CSCA master lists ship with releases. Updates must be **threshold-signed by maintainers**. The trust list records each issuer certificate's algorithm and curve, so a network can suspend a curve or an issuer through the same threshold-signed update (ADR-0002).

### 8.4 Budgets with RLN (rate-limiting nullifiers)
- In RLN mode every budgeted action carries an RLN proof: *"I am a registered human, this is my message #i of N in this scope and epoch."* It reveals nothing else.
- **Overspending mathematically reveals the secret** (two Shamir points on the same line). Anchors then suspend that commitment for 30 days. Abuse costs your verified slot, not a captcha.
- Scopes and defaults are in §5.3. Budget indices are **partitioned across devices**, so a phone and a laptop can never double-spend by accident.
- Cost: about 1 s of proving on a phone. Proofs are precomputed while charging or idle, and batched.
- **Fallback** if proving is too slow on low-end phones: budgets signed per identity and enforced by keyholder anchors. The privacy cost is that those anchors learn who unlocked whom, and the user is told.

### 8.5 Networks and testnet identities (LP-33)
**Network ID.** Every Love network starts from a signed **genesis record**: name, trust list for documents, proving keys, budgets, anchor rules, reset date, bootstrap list, accepted algorithms with sunset dates (§7) and the epoch offset from UTC (LP-32). `network-id = BLAKE3(genesis)`. Mainnet's genesis is compiled into every release. The network ID goes into protocol IDs and ALPN (`/love/<name>/<major>` on mainnet, `/love-<net>/<name>/<major>` elsewhere), DHT keys, the COSE protected header of every record, the personhood registry and every nullifier and RLN scope. A record, proof or message from one network fails verification on every other. Mainnet clients refuse test trust lists and development proving keys (IMPLEMENTATION P1.ZK.10).

**Synthetic documents.** A testnet genesis contains a **test CSCA whose private key is published** in the genesis and the repository: anyone can issue test documents, which is the point. The app issues itself one: a random document number, the birth date the tester chose, expiry in 5 years, the generated name, and an SOD signed by a document signer that chains to the test CSCA. In full proof mode the **real pipeline runs unchanged**: π_reg (chaining to the genesis trust list instead of the ICAO master list), N_doc, commitment, registry, π_bind and RLN (§8.3–8.4). Testnet therefore exercises the same circuits and code as mainnet; only the trust anchor differs. The selfie match is skipped and marked "not checked". Real and synthetic chains are accepted only on their respective networks.

**Mock network policy (MVP).** A signed testnet or devnet genesis selects `registration: mock`, 15-second registry epochs and signed budgets. Only registration proof generation and verification are mocked. Binding still requires a final root at least three epochs newer, with the same two-thirds quorum. Short epochs reduce anonymity, so use synthetic data only. Mainnet rejects mock registration, direct browser sign-up and shortened registry epochs. Registry speed never changes budget windows, cooldowns or expiry.

Anchors enforce signed per-identity allowances for likes and roses (§8.4) without an RLN dependency. Show the privacy cost before use. The genesis fixes the budget mode for the network. Missing, replayed, overspent or wrong-mode authorizations fail closed. Clients cannot select a weaker mode. Full RLN and real-circuit interoperability remain Phase 1 gates.

**Name derivation.** `seed = BLAKE3(AID ‖ "love/testnet/name/v1")`. The first name is picked from the list for the chosen style (feminine, masculine or neutral) by seed bytes 0–7, the last name from the surname list by bytes 8–15, each as an unsigned integer modulo the list length, and the tag is the first 3 base32 characters of the seed. The style is fixed at creation and stored in the inception event. **The name is never transmitted:** every client computes it from the AID and the style, and shows nothing else. The lists are CC0, versioned by hash in the genesis, hold at least 2,000 first names per style and 5,000 surnames from many regions, and are screened to drop well-known public figures.

**No Sybil resistance, by design.** Anyone can mint as many testnet identities as they like. The configured budget mode still limits each identity. To keep the registry small, public-testnet anchors throttle registrations per IP and epoch and ask for proof-of-work under load.

**Devnets.** A genesis may set `anchors: any`, which lets every node, phones included, take anchor roles without the §6.1 checks, and `bootstrap: lan+invite`, which needs no internet at all. Mainnet and the public testnet keep the normal rules.

---

## 9. Discovery, locked media, matching and chat

### 9.1 Discovery: cells, shards and private-by-download sync
- **Location never leaves the phone as coordinates.** The device turns the OS's *approximate* location into an H3 cell, at resolution 6 (≈ 36 km²) by default or coarser if the user chooses. The OS's coarse-location permission is enough. Travel mode lets you set an area by hand.
- **Shards** are H3 resolution-4 regions (≈ 1,770 km², roughly a metro area). Anchors volunteer to replicate shards near them, at most 7 at a time, and advertise this in the DHT with signed shard provider records under a key derived from the shard (LP-40 §3).
- **Ingest.** Anchors accept a stub only if its signature, KEL, π_bind (against a recent root), expiry and **N_bind uniqueness** all check out. Valid stubs replicate between the shard's anchors through gossip and range-based set reconciliation.
- **Private by download.** Leaves sync *every* stub in the cells within their maximum distance, **unfiltered**. Anchors learn only your area, which is in your own card anyway, and **never your preferences or orientation**. All filtering and ranking is local (§5.2).
- **Trust-minimized.** Clients verify every stub themselves and sync from at least 2 anchors, comparing set fingerprints. An anchor can withhold a stub but cannot forge one.
- **Visitors** (look-around mode, §3.10) sync stubs the same way. Anonymous sync is best-effort and rate-limited per IP; requests carrying a membership proof get priority under load.
- **Extreme density** (100 k or more active profiles nearby): an opt-in *filtered sync* that tells the anchor your filter, which the user is told. Private information retrieval is on the research list.
- Distances are shown in buckets computed from cell centroids: *< 10 km, < 25 km, < 50 km, < 100 km, farther*.

### 9.2 Locked media: every look is a budgeted, anonymous key request
- Each photo or film is encrypted with its own key. The item keys sit in a *manifest*, which is encrypted under the profile's **media key K_m**. Seeders (the owner plus 5 anchors) hold ciphertext only.
- **K_m is released** by the owner's phone or home node when online. Otherwise it comes from **3-of-7 keyholder anchors**, each holding one Shamir share that is HPKE-encrypted to it. Fewer than 3 keyholders learn nothing.
- **Release conditions:** (1) a valid RLN *unlock* proof (§8.4), which only verified members can produce, so look-around visitors never receive media keys; (2) the owner's policy (verified viewers only); (3) the requester is not a blocked AID, where the protocol can tell (§12.1). The response is HPKE-encrypted to the viewer's ephemeral key.
- **Discreet mode:** face-bearing media goes into a second manifest whose key is sent only to matches, inside the chat.
- **Rotation:** a profile edit or a block creates a new K_m and re-wraps the manifest, which is cheap.
- **Honest limit:** anything shown can be screenshotted. Budgets cap *bulk* harvesting per verified human; they cannot stop a single look.

### 9.3 Likes and the match handshake
- **A like is a sealed envelope.** It is HPKE-encrypted to the target and holds the liker's AID, a reference to the stub, an MLS KeyPackage for the future chat, and an optional rose flag. On the outside it carries only an **RLN proof** (like or rose scope). It goes into the target's intro mailbox, so **anchors learn neither who liked nor whom.**
- **Mutual detection happens on the device.** When Bob likes Alice and her like is already waiting, his client sends a *match-confirm* (MLS Welcome) to Alice's mailbox and both see "It's a match".
- **Blind matching (1.0).** A sealed like still lets the target's *modified* client read it early, much like the paid "who likes you" features elsewhere. Blind matching removes that: likes become encrypted values that reveal only a mutual match, through a plaintext-equality test by a threshold committee of anchors on *pair pseudonyms* or a two-party computation between the pair, so **non-mutual likes are invisible even to modified clients**, and the committee doesn't know who the pair is. It is built from established primitives, and any primitive not yet in ADR-0002's inventory (such as threshold or homomorphic encryption, or oblivious transfer) needs its own ADR, preferring post-quantum constructions; it ships only after spike ⑧, a proof sketch reviewed by a cryptographer, a formal model and the audit, adding at most 2 s to a match. If it misses that gate, 1.0 ships the sealed likes above and says plainly that a modified client can see pending likes. With sealed likes, no anchor, gateway or network observer learns about any like. With blind matching, the people stay hidden but the committee learns that tests run on pair pseudonyms and their results, or in the two-party design each side learns that the other took part; the proof sketch states exactly what leaks (threat model BLM).

```mermaid
sequenceDiagram
  autonumber
  participant A as Alice (phone)
  participant MB as Bob's mailbox anchors
  participant B as Bob (phone)
  participant MA as Alice's mailbox anchors
  A->>MB: sealed like (HPKE→Bob) + RLN proof
  Note over MB: sees ciphertext + a valid budget proof, nothing else
  MB-->>B: content-free push → fetch → like stored, not shown
  B->>B: Bob swipes right on Alice → mutual detected locally
  B->>MA: match-confirm (MLS Welcome), HPKE→Alice
  MA-->>A: push → fetch → "It's a match!"
  A-)B: chat over direct QUIC when both are online, else via mailboxes
```

### 9.4 Mailboxes: store and forward without a server
- Each identity has a mailbox on 3–5 anchors, plus its home node if it has one.
- The **intro inbox** accepts only sealed likes and roses carrying valid RLN proofs. It is spam-proof without knowing the sender.
- **Conversation inboxes** use *rotating addresses* derived from the MLS exporter secret each epoch, and they are **capability-based**: only your match holds the write token. Unmatching revokes it.
- Envelopes are padded to size buckets (2, 8, 32 and 128 KB, sized for post-quantum envelopes), kept for 30 days, and deleted after acknowledgement. When both people are online, messages go directly over QUIC and skip the mailbox.

### 9.5 Chat
- Built on **MLS (RFC 9420)** via OpenMLS. Every match is an MLS group whose members are **both people's devices**, so multi-device sync comes for free.
- Ciphersuite: a post-quantum hybrid suite only (ML-KEM-1024 + P-384 key exchange, ML-DSA-65 signatures), with **no classical fallback** (ADR-0002). Until the IETF assigns its codepoint, a private-use codepoint is announced in genesis; groups are re-created when the official one is final (LP-52). Signatures add about 3.3 KB per message, which is measured and, if needed, offset by compression outside MLS.
- **MLS messages are signed**, so an abuse report can prove who said what (§12.2). This deliberately trades deniability for verifiable safety, which is the right call in a dating context.
- Attachments are encrypted, content-addressed blobs pinned by mailbox anchors for up to 30 days, with the key carried in the message.
- **Unmatch** removes the MLS group members, sends a tombstone and revokes the write capability. Official clients delete the history on both sides.

### 9.6 Push, done safely
1. The device registers its APNs or FCM token (or a UnifiedPush endpoint) with one or more gateways and receives an **opaque push capability**.
2. It gives that capability, encrypted, to its mailbox anchors.
3. When a new envelope arrives, an anchor sends the gateway a **"wake"** carrying only the capability.
4. On iOS, the Notification Service Extension fetches and decrypts on the phone, then shows *"New message from Luca"*. On Android, a data message does the same. De-Googled phones can run a foreground service instead.

The gateway sees a token, a capability and timing. It sees no identity and no content. Batching and cover pushes blunt timing analysis. Risk: the iOS extension's tight memory limit. Mitigation: a slim Rust path for fetch plus MLS decrypt, tested in a Phase 0 spike.

### 9.7 Video dates (1.0)
- **Media:** WebRTC (DTLS-SRTP), so browsers interoperate, plus **SFrame** (RFC 9605) end-to-end encryption keyed from the MLS group, because DTLS's key exchange is classical: a recorded call stays protected by the chat's post-quantum hybrid keys, even through a relay. Calls go peer to peer where possible. Otherwise they are relayed by call-capable anchors acting as TURN servers, which only ever forward encrypted packets. Weak links fall back to audio only.
- **Signalling** (offer, answer, ICE candidates) travels inside the MLS chat, so only the two matched people can start a call.
- **Ringing a sleeping phone:** on iOS, a PushKit VoIP push, which Apple requires to show a CallKit call immediately, so it is used only for real call invites. On Android, a high-priority data message and a full-screen call notification (ConnectionService). Desktops and browsers ring directly.
- **Safety:** cameras start off and each person turns theirs on deliberately; an optional 10-minute "first date" timer; no recording feature; Android blocks screenshots of the call window, while iOS can only detect them; one tap ends the call and blocks. Both clients sign the call setup, so a report can prove a call took place, never what was said or shown.
- **Implementation:** the `flutter_webrtc` plugin in the app, a Rust WebRTC stack in the core for SDK users (str0m or webrtc-rs, chosen in spike ⑦), and TURN support in `loved`.

---

## 10. SDKs and platforms

### 10.1 One core, every language
```
love-core/               Rust, memory-safe; unsafe code only behind FFI
├─ love-proto            CDDL schemas → generated types; dCBOR / COSE
├─ love-crypto           thin wrappers over audited primitives (no new ones)
├─ love-identity         AID, KEL, devices, backup
├─ love-zk               registration, binding, RLN (mobile-friendly provers)
├─ love-net              QUIC, DHT, NAT traversal, relay (rust-libp2p)
├─ love-store            encrypted local store (SQLite + SQLCipher) and blob store
├─ love-discovery        shards, stub sync, ranking hooks
├─ love-media            chunking, BLAKE3, locked media, key release
├─ love-mailbox          store-and-forward, capabilities, push hooks
├─ love-chat             MLS (OpenMLS)
├─ love-call             WebRTC (str0m or webrtc-rs), call signalling inside MLS
├─ love-node             composes everything: the node, event bus, config
└─ love-ffi              UniFFI · C ABI (cbindgen) · wasm-bindgen · napi-rs
loved                    daemon for home node / anchor, plus the `lovectl` CLI
app/                     reference app (Flutter), via flutter_rust_bridge
```

### 10.2 Language tiers
| Tier | Languages | Mechanism | Promise |
|---|---|---|---|
| **1** (1.0) | Rust, Swift, Kotlin, Dart, TypeScript/JS (browser + Node/Deno/Bun), Python, C/C++ | native · UniFFI · flutter_rust_bridge · wasm-bindgen + napi-rs · UniFFI/PyO3 · cbindgen | first-party, CI on every commit, semver |
| **2** (1.1) | C#/.NET, Go, Java, Ruby | uniffi-bindgen-cs · uniffi-bindgen-go or cgo · Kotlin/JVM · UniFFI | first-party, tested at every release |
| **3** | Zig, Elixir (Rustler), PHP, Lua, Nim, OCaml, Haskell… | C ABI | community, conformance suite available |
| **Independent** | e.g. native Go and TypeScript implementations | the spec | encouraged. **A second implementation before 2.0** guards against Skype-2010 monoculture |

Packages are published under the `loveprotocol` namespace wherever plain `love` is taken (§18.1).

**Same API shape everywhere** (TypeScript shown):
```ts
import { Love } from "@loveprotocol/sdk";

const node = await Love.open({ storage: "./love-data" });
await node.identity.create();                       // keys + KEL, on device
await node.verify.withDocument(nfcSession);         // ZK proof; the document never leaves
await node.profile.publish({ firstName: "Rosa", media, intent: "long-term" });

for await (const card of node.deck.today()) {       // finite, ranked locally
  (await iLike(card)) ? await node.like(card)       // sealed like + RLN proof
                      : await node.pass(card);
}
node.matches.on("match", (m) => node.chat(m.id).send("Ciao! 👋"));   // MLS, E2E
```

### 10.3 Platform matrix
| Platform | Targets | Form | Notes |
|---|---|---|---|
| iOS 16+ | arm64 | app | NFC document reading (Core NFC ISO 7816 entitlement); push via Notification Service Extension |
| Android 8+ | arm64-v8a, armeabi-v7a, x86_64 | app | StrongBox keys; FCM or UnifiedPush; foreground-service mode on de-Googled phones |
| macOS 12+ | arm64, x86_64 | app + home node | notarized DMG, Homebrew |
| Windows 10/11 | x86_64, arm64 | app + home node | MSIX, winget; TPM-backed device keys |
| Linux | x86_64, aarch64 (glibc + musl); riscv64 best effort | app + daemon | Flatpak, AppImage, deb/rpm, Nix; systemd unit; OCI image |
| FreeBSD, OpenBSD, NetBSD | x86_64, aarch64 | daemon, CLI, SDK; GUI through the web client talking to the local daemon | ports and pkgsrc; CI on Cirrus CI (FreeBSD) and sourcehut or QEMU (OpenBSD, NetBSD) |
| Web | evergreen browsers | PWA | WASM core in a Web Worker (§10.5) |
| Home-server ecosystems | — | home node / anchor | Umbrel, Start9, YunoHost, an OpenWrt package for routers, a NixOS module |

**UI decision (confirmed 2026-12-13): Flutter for the reference app.** One codebase covers iOS, Android, macOS, Windows, Linux and Web. The Impeller renderer handles 120 Hz swipes and video, and flutter_rust_bridge is mature. Because every bit of logic lives in the Rust core, anyone can build native SwiftUI or Compose clients from the Tier 1 SDKs. Alternatives considered: fully native UIs (best feel, about three times the cost), Compose Multiplatform (strong, weaker on web), React Native (bridge overhead for media), and Tauri (excellent on desktop, younger on mobile).

### 10.4 Distribution
Listed as **"Love – open dating"** (§18.1) on the App Store (plus EU alternative marketplaces), Google Play, **F-Droid** (reproducible), direct APK, desktop installers and the PWA. **Reproducible builds** and **threshold-signed releases** apply everywhere. App Store readiness: a uniqueness case for guideline 4.3(b); user-generated-content compliance (filtering, reporting, blocking, published contact; guideline 1.2); and in-app account deletion (guideline 5.1.1(v)).

**Umbrel App Store.** The home node and the web client also ship as one Umbrel app (`love`): a `loved` service and the signed web-client bundle behind Umbrel's `app_proxy`, so a one-click install gives a home node, an optional anchor and a browser UI on the same box. Umbrel's rules fit the design: prebuilt multi-arch images (amd64, arm64) pinned by digest, all state under `${APP_DATA_DIR}` (keys and media never excluded from backups), Umbrel auth left on, no Docker socket and no privileged mode, and the inbound QUIC/UDP port mapped explicitly because `app_proxy` carries only HTTP. Images come from the same reproducible, threshold-signed release set as every other channel. Umbrel accepts apps that are established, maintained and open, so the path is a **community app store** for testnet anchors in Phase 1, expanded by the foundation during beta, then a PR to the official `getumbrel/umbrel-apps` once 1.0 is out. Umbrel reviews the official listing; the community store is unreviewed, so the in-app authenticity check covers it.

### 10.5 Web: honest constraints
Browsers cannot accept inbound connections, cannot open raw UDP and do not run in the background. The web client therefore uses WebTransport (to anchors) and WebRTC (to peers), stores data in OPFS and IndexedDB, keeps the classical half of device keys non-extractable in WebCrypto (P-256) with the ML-DSA half encrypted under it (§7), alongside passkeys, and wakes through Web Push. **Code delivery is the weakest link** on the web, so the bundle is signed and reproducible with published hashes, and high-risk users are pointed to the native apps. Mainnet browsers link from a verified phone. Only the mock networks in §8.5 allow direct browser registration. The web client can also attach to *your own* home node.

### 10.6 Conformance
Every LP ships test vectors. A nightly **interop matrix** runs implementations × platforms × emulated NAT types in containers with network namespaces. Fuzz corpora are shared. Implementations that pass publish a signed conformance report. A false compatibility claim is plain misrepresentation, so no trademark is needed (§13).

---

## 11. Security and privacy

### 11.1 Threat model
The table below is the summary; [threat-model.md](threat-model.md) expands each row into an attack tree, adds account takeover and moderation abuse, and lists the gaps still open.

| Adversary | Can try to | Mitigations | Residual risk (stated openly) |
|---|---|---|---|
| **Scraper or stalker** | crawl stubs, harvest photos, locate people | coarse cells, distance buckets (no trilateration), locked media behind RLN budgets, discreet mode, weekly expiry | a patient attacker holding several verified identities can harvest slowly; screenshots |
| **Anonymous visitor** (look-around mode) | sync stubs, flood anchors | nothing new is exposed, since stubs were already readable by any node; media, likes and chat need membership; per-IP limits, retry tokens, proof-of-work under load | stub details (area, intent, age range) are visible to anyone; Discreet mode coarsens them |
| **Bot or scam farm** | mass fake profiles | one verified chip document per active card, RLN, labelers, scam copilot | **scam compounds that use real, verified people.** Copilot, reports, video dates and education help; nothing fully solves it |
| **Malicious anchor** | read, alter, drop or correlate | E2E encryption everywhere, signed records, replication, verification on the client, sealed sender, rotating addresses, padding, 2-hop publishing (below) | IP and timing metadata at the first hop (mixnet transport is v2) |
| **Network observer or ISP** | see that you use the Love app | standard QUIC/TLS on 443 | usage can be detected; pluggable transports come later |
| **State actor** | link document to profile, compel devices, force store removal | unlinkable binding (§8.3), app lock, panic wipe, disguised icon, sideloading and web | registration-timing correlation; physical coercion |
| **Modified client** | reveal hidden likes, ignore blocks, scrape | enforced by the *protocol* wherever possible (RLN, capabilities, locked media) | block-hiding is enforced only by the client in v1, and hidden likes too unless blind matching passes its gate for 1.0 (§9.3); this is said openly |
| **Harasser (a match)** | abuse, stalk, screenshot | instant block, capability revocation, key rotation, verifiable reports, ≥ 90-day bans; calls start camera-off with one-tap end-and-block | screenshots of the chat |
| **Minor** | join | mandatory ZK proof of being 18 or older from a government chip | a borrowed adult document (on-device face match and reports help) |
| **Sybil, eclipse or DoS against the overlay** | isolate or flood nodes | S/Kademlia disjoint paths, IP/ASN diversity, multiple bootstrap sources, QUIC retry tokens, per-IP limits, RLN on expensive operations | a large, well-resourced attacker can degrade service locally |
| **Intimate partner with access to the phone** | read chats, watch activity | biometric app lock, content-free notifications, disguised icon, panic wipe | an unlocked phone handed over under pressure |
| **Supply chain** | backdoor a build | reproducible builds, threshold signing, cargo-vet and cargo-deny, a minimal dependency set, SBOMs | a compromised upstream dependency |
| **Cryptanalytic break** (classical or quantum) | forge signatures, decrypt recorded traffic, forge ZK proofs | P-384 + ML-KEM-1024 hybrid key exchange everywhere; composite ML-DSA + P-384 signatures; pre-rotation to committed keys; algorithm IDs and sunsets; a hash-based proof system by default (ADR-0002) | browsers' outer layers (X25519MLKEM768, classical DTLS) are carriers for an inner post-quantum TLS session and reveal addresses, timing and sizes, plus the inner ClientHello's network and protocol names if their own exchange is broken or, on WebTransport, whose derived certificate key is public, to an active attacker on the path; if the ZK spike forces a pairing-based system, forged proofs on a broken curve (past proofs stay zero-knowledge) until migration; a simultaneous break of both halves of a composite |
| **Forged documents or a leaked issuer key** | register fake adults in bulk | trust list records each issuer's curve; suspension by threshold-signed update; issuer certificate on registry entries for precise revocation; periodic re-proof for small issuers (§8.3) | **issuer signatures are chosen by states and last up to ten years**; fakes register until a break or leak is known |

**Two-hop publishing.** Stubs are published and synced through a two-hop relay path by default, so no single anchor can tie your IP address to your card.

### 11.2 Who learns what
| Data | Your match | Verified users | Visitors (no ID) | Anchors | Push gateway | Issuing state |
|---|---|---|---|---|---|---|
| Exact location | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ |
| Area (≈ 6 km cell), gender, seeking, intent, age range | ✓ | ✓ (shard) | ✓ (shard) | ✓ (pseudonymous, not tied to your IP) | ✗ | ✗ |
| Photos and films | ✓ | one budgeted unlock at a time | ✗ | ✗ (ciphertext, shares) | ✗ | ✗ |
| Whom you liked | — | only the person you liked (hidden by their client until mutual) | ✗ | ✗ | ✗ | ✗ |
| Chat content | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ |
| Whom you chat with | ✓ | ✗ | ✗ | rotating addresses only | wake timing only | ✗ |
| Your ID document | ✗ | ✗ | ✗ | ✗ | ✗ | that you registered, **not which profile** |
| Your swipes, filters and model | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ |

In Discreet mode the area widens to ≈ 250 km², the age range widens and the preview is blank.

### 11.3 Centralization surface audit (published, kept current)
| Surface | Why it exists | Who controls it | How we shrink it |
|---|---|---|---|
| App stores | mobile distribution | Apple, Google | F-Droid, APK, EU alternative marketplaces, PWA, reproducible builds |
| APNs, FCM, Web Push | waking phones and browsers | Apple, Google, browser vendors | content-free wakes, UnifiedPush; desktops and home nodes need none |
| Push gateway | APNs needs the app's key | the publisher of each build | stateless, open source, several operators, cover traffic |
| Bootstrap anchors and DNS seeds | first contact | diverse independent operators | Mainline DHT fallback, invite links, LAN, persistent address books |
| CSCA master lists | verifying documents | states, ICAO | public lists; updates threshold-signed by maintainers; per-curve and per-issuer suspension |
| Release signing | code integrity | maintainers | threshold signatures, reproducible builds, transparency log |
| Default labelers | moderation defaults | foundation plus community organizations | plural defaults, replaceable by every user |

### 11.4 Engineering security
- Memory-safe Rust core; `unsafe` only in FFI shims, with each use reviewed.
- **Formal models** (ProVerif or Tamarin) for the like/match handshake, mailbox capabilities, KEL rotation and threshold key release. MLS itself is already well analyzed.
- **External audits** before the public beta and before 1.0, covering cryptography, the implementation and the app. Bug bounty, `security.txt`, 90-day coordinated disclosure.
- **Reuse over invention:** OpenMLS, rust-libp2p, audited ZK circuits and libraries. Every novel construction (binding, locked media, RLN scopes) gets a written proof sketch and its own review.

---

## 12. Trust and safety without a company

### 12.1 Blocking
Blocking hides the person locally at once, removes them from the MLS group, revokes their write capability and rotates the media key. The stub also carries a **pairwise-blinded block filter**: a Bloom filter of `H(DH(you, blocked))`. Only the blocked person's client can test it, because only they can compute that DH value. Everyone else learns at most a count, and the official client then hides your card from them. In 1.x, ZK non-membership proofs in key requests will stop *modified* clients from unlocking your media too.

### 12.2 Verifiable reports
The reporter selects messages. The client packages the **signed MLS plaintexts**, so authorship can be verified and fabricated reports fail, together with a reference to the card, and sends them with an anonymous **RLN report proof** (anti-brigading) to the labelers the reporter subscribes to.

### 12.3 Labelers: pluggable, plural moderation
A labeler is an identity that publishes signed labels about cards or `N_bind` values (scam, spam, harassment, impersonation, suspected underage, profile nudity). Each label has a reason, an expiry and the labeler's published appeal policy. **Clients subscribe** to labelers. The defaults are the foundation's community labeler plus regional and community labelers, such as LGBTQ+ organizations, women's safety groups and local groups. Every user can add or remove labelers. Prior art: AT Protocol's labelers.

### 12.4 On-device protection
- **Scam copilot:** rules plus a small on-device classifier for money, crypto or gift-card requests, investment pitches, manufactured urgency and early pushes to move to other messengers. It shows calm banners, never reports anything automatically, and never sends data off the device.
- **Nudity shield:** incoming images are blurred by default by an on-device classifier (prior art: Bumble's open-sourced Private Detector). Tap to reveal.
- **Underage signals:** a "suspected underage" label hides the card until it is re-verified.

### 12.5 Legal and regulatory (counsel required; not legal advice)
- **GDPR:** sexual orientation is special-category data (Art. 9). Needs a DPIA and minimization by design. The status of encrypted blobs held by anchors needs a legal opinion.
- **Seat of the foundation:** the data protection authority of the country where the foundation has its seat supervises whatever the foundation itself processes (push gateways, its labeler).
- **EU DSA:** clarify the foundation's role. It publishes software and runs push gateways and a default labeler, but it hosts no profiles.
- **Age assurance:** UK Online Safety Act, EU guidance and US state laws. ZK age proofs match the privacy-preserving approach regulators now favour.
- **App stores:** guidelines 1.2 (user-generated content), 4.3(b) (saturated categories) and 5.1.1(v) (account deletion).
- **Export:** encryption notices for open-source software and app-store export-compliance answers.
- **Law-enforcement requests:** the foundation holds no user data. It will publish a transparency report anyway, because "we have nothing to give" is a property worth documenting.

---

## 13. Governance, license and funding

### 13.1 License: public domain that works in court
- **Spec, docs and design assets:** CC0 1.0. It includes a fallback license for jurisdictions that don't recognize public-domain dedication.
- **Code:** 0BSD, which is OSI-approved and public-domain-equivalent. CC0 is avoided for code because it explicitly withholds patent rights.
- **Patents:** every contributor signs a simple patent non-assertion pledge (in the spirit of the OWFa) when contributing.
- **Dependencies:** permissive only (MIT, Apache-2.0, BSD, ISC, zlib, CC0). No copyleft in the core, so anyone can embed it anywhere.

### 13.2 Foundation: a non-profit steward, not an owner
- **Form (decided):** a non-profit foundation, registered in an EU member state. It has a board but no members or shareholders, and it cannot pay out profits. The plan is to apply for **public-benefit (charitable) status** where it is registered, so that donations are tax-deductible. The foundation is also the legal entity Apple and Google require for organization developer accounts.
- **Its duties:** edit the spec (open LP process, rough consensus), threshold-sign releases, maintain CSCA list updates, run *one of several* push gateways and bootstrap anchors, run a default labeler, handle legal questions and publish a transparency report.
- **No trademark,** provided the chosen name is a generic word (§18.1). Nobody can own the name, the foundation included. Impersonating clones are countered by threshold-signed reproducible releases, verified publisher accounts, a public registry of official release hashes, and an in-app "Is this the real app?" check.
- **Constitutional clauses in the statutes:** the anti-engagement charter (§1.3); no ads, no data sales, no tokens, no venture capital, no paid visibility. Any change needs a supermajority and public notice.

### 13.3 Funding: volunteer-first, cash only where it must be
| Source | Use |
|---|---|
| **Volunteers** | the core: protocol, apps, SDKs, docs, translations, community anchors |
| Milestone grants (NLnet / NGI Zero and similar) | small grants paid to individual contributors per milestone; NGI Zero projects can also get support services such as security audits and accessibility reviews |
| Universities in the launch city | thesis and student projects (NAT measurements, ZK benchmarks, usability studies) and anchors on campus networks |
| Academic institutions and research organizations with relevant expertise in applied cryptography, zero-knowledge proofs and protocol security | review of the novel cryptographic constructions |
| Donations (Open Collective, Liberapay), tax-deductible once public-benefit status is granted | infrastructure, test devices, events |
| **"It worked" tips** at graduation (§5.5) | the only user money, and only after success |

### 13.4 People and cash to 1.0
- **Core maintainers:** 4–6 regular volunteers at about 10 hours a week, covering Rust and protocol, cryptography, Flutter, design and research, trust and safety, and docs and SDKs. Every security-critical crate has **two maintainers**, and cryptographic code is reviewed by someone with that expertise before it merges.
- **Contributor funnel:** good first issues, a mentored "first PR within a week" path, monthly demo calls, a yearly hack weekend in the launch city, and visible credit (release notes, an about screen).
- **Cash that can't be volunteered** (rough, to 1.0): security audits €100–200k (partly covered by grant support programmes), legal €30–60k (or pro bono through digital-rights groups and university law clinics), a device lab €5k, usability-test incentives €5k, and push gateways, bootstrap anchors and developer accounts at about €5k a year. **Roughly €150–300k in total**, raised through milestone grants and donations, instead of a €1.3–1.6 M salaried team.
- **Honest trade-off:** a volunteer project moves more slowly and less predictably (§16.1). Release gates never bend to the calendar.


### 13.5 Limit governance: one verified person, one vote
The budgets in §5.3 are not the foundation's to set. They belong to the people who live with them. The protocol itself runs a small, slow, predictable vote on them. The foundation has no vote and no veto: clients read the result from the network and apply it.

**What can be voted on (and nothing else).** Five numbers, each its own *category*: likes (12 / day), profile unlocks (40 / day), roses (1 / week), open conversations (7 per mode) and reports (10 / day). The charter (§1.3), the cryptography, area thresholds and every other rule stay out of reach. Governance can make a limit larger or smaller; it can never put a price on it.

| Rule | Value |
|---|---|
| Who votes | every verified identity in the registry snapshot taken when the period opens; **1 identity = 1 vote** per category |
| Delegation | **none**: there is no delegation primitive in the protocol; a ballot needs the identity's own secret |
| Proposals | **deterministic**: generated by the protocol, not submitted (see below) |
| Step size | at most **±5 %** of the current value per period |
| Periods | **6 a year**, opening 1 Jan, 1 Mar, 1 May, 1 Jul, 1 Sep and 1 Nov at 00:00 UTC |
| Ballot | approval: in one category you may approve **several** proposals, including "keep" |
| Quorum | a category changes only if ballots on it come from **at least 60 %** of eligible identities |
| Effect | from the start of the next period |

**Deterministic proposals.** For every category, every period, the ballot holds exactly eleven options: *keep*, and the current value changed by −5, −4, −3, −2, −1, +1, +2, +3, +4 or +5 %. A proposal is the canonical CBOR tuple `[period, category, step]`, and its id is the BLAKE3 hash of that tuple. Nobody submits, words, times or bundles proposals, so there is no agenda-setting power to capture, no proposal spam and nothing for a client to interpret: every node can enumerate and validate the whole ballot by itself.

**Exact arithmetic.** Each limit is stored in thousandths (likes: 12 000). A step computes `new = round_half_even(current × (100 + step) / 100)` in integers, compounding from the stored value. The *applied* limit is the stored value rounded to the nearest whole number (halves round up), and **never below 1**: abolishing likes or roses is a spec change, not a parameter vote. Example: likes 12.000 → +5 % → 12.600 → applied as 13. Roses need many periods to move: 1.000 → 1.500 (applied 2) takes 9 consecutive +5 % votes, about a year and a half. The most a limit can move in a year is ×1.34 up or ×0.74 down.

**Ballots are anonymous.** A ballot for one category carries the approved options as a bitmap, a Semaphore-style proof of membership in the period's registry snapshot (§8.3) and a nullifier `H(identity secret, "gov", period, category)`. The nullifier makes a second ballot in the same category detectable and invalid, while revealing nothing about who cast it. Ballots are final, gossiped like stubs (§9.1) and stored by anchors.

**Deciding.** When voting closes, every node computes the same result from the ballot set:
1. Turnout per category = valid ballots ÷ identities in the snapshot. Under 60 %: no change.
2. Otherwise the option with the most approvals wins.
3. Ties go to the smaller change: *keep* beats any change, ±1 % beats ±2 %, and a tie between +k and −k is *keep*.

**Calendar of a period.** Weeks 1–6: ballot open. Week 7: grace for late gossip; anchors reconcile ballot sets, and a threshold of witnesses (§8) signs the tally root. The new values apply when the next period opens. Phones don't download every ballot: they check the witness signatures and spot-check a random sample of ballots and proofs. Anyone running a home node can recompute the whole tally.

**Honest limits.** 60 % turnout across a whole network is a high bar, chosen on purpose: limits only move when most people care. Expect many periods with no change. The app asks once per period, in the deck and with one content-free notification you can turn off, never with reminders that nag. Anonymity can't stop someone voting under pressure from a person standing next to them. The stakes, a few percent on a daily limit, are deliberately too small to be worth buying.

---

## 14. Testing and quality

- **Deterministic simulation:** run the *real* binaries in the Shadow network simulator at 10 k nodes (Phase 1) and 100 k nodes (Phase 3), covering churn, NAT mixes, partitions and eclipse attempts.
- **Skype regression suite:** (a) kill 30 % of anchors at once, and (b) reconnect 50 % of nodes within 60 s. **Gate:** less than 5 % delivery degradation and no cascade.
- **Real-world NAT matrix:** at least 20 networks, including home routers, 4 mobile carriers (CGNAT, IPv6-only with 464XLAT), hotel, corporate and university Wi-Fi, and captive portals. Direct and relayed rates are tracked per release.
- **Fuzzing and property tests** on every parser, state machine and crypto envelope (cargo-fuzz, proptest). There are interop tests for every LP.
- **Device lab:** reference low-end phones (around €150 Android), an iPhone that is 4 years old, and a Raspberry Pi 4 as home node. Battery, memory and proving time are tested in CI.
- **Testnet everywhere:** CI, Shadow runs, the device lab, user studies and app-store review use test networks with synthetic identities (§3.11), so no test ever needs a real ID document. Separate gates still cover real NFC reading and proving on real documents in the device lab.
- **Accessibility audit and grandma tests:** moderated sessions with people aged 60 and older, plus screen-reader users, every phase. **Gate:** at least 90 % complete onboarding unaided, and a SUS score of at least 80.

---

## 15. Metrics (privacy-preserving, opt-in)

Aggregates are collected only through privacy-preserving protocols: Prio/DAP-style aggregation split across independent aggregators, or local differential privacy. RLN prevents stuffing. **No raw events ever leave a device.**

| Kind | Metric | 1.0 target |
|---|---|---|
| **North star** | confirmed relationships (together or friends) and happy exits, per 1,000 users per quarter | baseline in beta, then grow it |
| Outcome | mutual-match rate per like · matches reaching ≥ 10 messages · matches leading to a date · "would see again" | set in beta |
| Outcome | median days from signup to first date | ↓ |
| Safety | reports per 1,000 users · confirmed scam labels · harassment blocks | ↓ |
| UX | unaided onboarding completion (60+ cohort included) | ≥ 90 % |
| UX | SUS score | ≥ 80 |
| UX | time to look around (visitor path) | ≤ 60 s |
| UX | visitors who go on to verify | watched for friction only, never pushed with dark patterns |
| Network | reachability · direct-connection rate (home / mobile) | 100 % · ≥ 85 % / ≥ 65 % |
| Network | messages delivered within 24 h | ≥ 99.9 % |
| Network | video date setup p95 · share of calls relayed | ≤ 3 s · tracked |
| Quality | crash-free sessions | ≥ 99.8 % |
| **Anti-metrics** | DAU, session length, swipes per day | **never optimized** |

---

## 16. Roadmap

### 16.1 Path to 1.0 (volunteer pace: about 24–30 months, phases overlap)
The timeline assumes 4–6 core maintainers plus grant-funded contributors and thesis students, about 10–14 people active at once during Phases 1–2 (capacity check in IMPLEMENTATION_PLAN.md §8.1); a funded team could roughly halve it. Every phase ends in a **demo anyone can run**, which keeps volunteers motivated and makes grant milestones concrete.

| Phase | When | Deliverables | Demo and exit gate |
|---|---|---|---|
| **0 · Foundations and spikes** | M0–M3 | foundation, bank account and public-benefit application; repo, LP process, code of conduct, contributor guide; threat model; decision records. **Spikes:** ① rust-libp2p vs iroh on the NAT matrix, including networks in the launch city (campus eduroam, the major mobile carriers); ② ZK proofs from ID cards and passports of at least two EU member states, covering brainpool, RSA and NIST-curve issuers, plus RLN, on 3 reference phones, starting from a transparent hash-based system and measuring Groth16 and a universal-setup system against it (ADR-0002); ③ OpenMLS inside the iOS push extension's memory limit; ④ 15 s film: capture → encrypt → seed → play from 2 seeders in < 1 s; ⑤ Flutter Web + Rust WASM shell for the testnet MVP (native targets, phone timing and FreeBSD runtime follow in P2.APP.19); ⑥ content-free push to local notification in < 5 s; ⑦ **video date** via WebRTC through an anchor TURN relay on mobile networks, with CallKit and PushKit compliance; ⑧ **blind matching**: a proof sketch and prototype of mutual-only like detection, adding ≤ 2 s to a match. ⑨ **Browser to Umbrel** on amd64 and arm64 across at least 10 home networks. 20 interviews in the launch city (6 aged 60+, international students, LGBTQ+ and ENM people, women who left mainstream apps). | numbers for every spike; a go or a fallback recorded for each |
| **1 · Protocol core and SDK alpha** | M3–M12 | identity, overlay and NAT ladder, records and blobs, registry and binding, RLN, mailboxes, sealed likes, MLS chat, call signalling, `loved` and `lovectl`, Tier 1 bindings; a testnet in the launch city with about 20 anchors (campus, home nodes, local hackers) | **Demo:** two laptops find each other, verify, match, chat and call, with no server anywhere. Shadow at 10 k nodes passes |
| **2 · App alpha** | M9–M18 | Flutter app: onboarding (ZK verification, look-around, the Discreet choice), capture, deck, modes and relationship styles, partner links, match, chat, **video dates**, block and report, push and VoIP push, home-node mode, anchor opt-in, labelers, copilot, nudity shield; UI in English and the launch region's languages; **closed alpha in the launch city** | **Demo:** a real first date arranged and video-called through the app. Performance budgets (§3.9) met; grandma test ≥ 80 % unaided |
| **3 · Beta and hardening** | M18–M26 | external audits; formal models; Shadow at 100 k nodes; Skype regression suite; accessibility audit; private metrics; graduation flows; **public beta in the launch city** once the density thresholds are met | no open critical or high audit findings; all §15 targets met; legal sign-off |
| **4 · 1.0** | ~M26–M30 | stores, F-Droid, desktop and PWA; SDK 1.0 (Tier 1); **spec 1.0** with a frozen wire format; first transparency report; the next city chosen by the §16.4 criteria | — |

**Web testnet MVP exit (M12, milestone 6).** Before opening registration, demonstrate the §3.11 safeguards and network isolation on throwaway networks. On the public testnet, two fresh browsers must go from first launch to a mutual match and an exchanged chat message within three minutes, including registration and binding. Use only community-app Umbrel anchors on the normal path. If spike 9 documents that home networks cannot serve browsers reliably, publish the decision and repeat the same test with hosted anchors and Umbrel home nodes. Record the path used. Require about 20 anchors and ≥ 99% aggregate availability over 30 days. The official store listing follows 1.0. This gate is separate from the full Phase 1 demo, which still requires real proofs, RLN and calls.

### 16.2 1.x (after 1.0)
Voice notes · vouches · events mode (Bluetooth LE / LAN, offline) · verified age brackets · EUDI wallet and mDL credentials · partner introductions (small group chats) · live captions in video dates · Tier 2 SDKs · ZK non-membership proofs for blocks · social recovery · new cities whenever density thresholds are met.

### 16.3 2.0 research tracks (start whenever contributors are available, e.g. as theses; each has a go/no-go gate)
Blind matching was a track here until the threat-model review moved it into 1.0 (§9.3).

| Track | Idea | Gate to ship |
|---|---|---|
| **Issuer-hiding registration** | a threshold OPRF across anchors hides even *that* you registered | client proving ≤ 60 s on a mid-range phone |
| **Mixnet transport** | Loopix-style cover traffic for metadata privacy | battery cost ≤ +1 % per day |
| **Private federated learning** | improve the default ranking with secure aggregation and differential privacy | measurable lift in "would see again" and ε ≤ 1 per user per year |

Post-quantum signatures were a research track until v0.7; ADR-0002 moved them into 1.0.

### 16.4 Launch playbook: one city first, density first
- **How the first city is chosen:** a large student population, which brings people who are new in town and open to meeting others; a compact area, so 500 verified people within 25 km is reachable quickly; a visible LGBTQ+ community and strong non-tech communities in sports, music and culture; identity cards with chips in common use; and universities willing to host anchors on campus networks and take on thesis projects.
- **Known risks:** a student-heavy, under-30 skew and a large turnover every summer. Countermeasures: recruit beyond campus from day one (sports clubs, choirs, cultural associations, and the surrounding region for older singles), friendship mode for newcomers, and tracking of the age and gender mix per cell.
- **Languages at launch:** the local language, English (for international students) and any neighbouring language spoken by many residents.
- **Seeding calendar, with no growth hacks:** the student introduction week for friendship mode, the city's large cultural festivals, student and sports associations, local LGBTQ+ groups, and university research partnerships. Events mode joins these in 1.1.
- **Anchors from day one:** campus networks (with the universities' IT departments on board), community home nodes and foundation reserve anchors.
- **Honest waitlist:** the client counts verified stubs nearby, so no server is needed. Discovery opens in an area once there are **at least 500 verified people within 25 km and no seeking pool is more than 2:1 out of balance.** Until then: *"312 of 500 people near you. Invite a friend to open your area sooner."* Invite links carry no rewards; referral bonuses distort who joins.
- **Next cities:** chosen by the same criteria. Nearby university cities let word of mouth carry across.

---

## 17. Risk register
| # | Risk | L | I | Mitigation |
|---|---|---|---|---|
| R1 | Cold start: not enough people nearby | H | H | city by city, density thresholds, events, community partners (§16.4) |
| R2 | Gender or intent imbalance | H | H | women-first safety, balanced partners, intent-first matching, waitlist balancing |
| R3 | App Store rejection (4.3(b), user-generated content) | M | H | uniqueness case, full UGC compliance, alternative distribution and PWA from day one |
| R4 | iOS background and push limits | M | H | slim extension path (spikes ③ ⑥), home nodes, gateway redundancy |
| R5 | ZK proving too slow on low-end phones | M | M | background proving during onboarding, alternative proof systems, signed-budget fallback (§8.4); never delegated proving |
| R6 | Document coverage gaps (e.g. low passport ownership in some countries) | M | M | EU first; EUDI wallet, mDL and national eIDs in 1.1 |
| R7 | Too few anchors | M | H | opt-in at desktop install, institutional operators, home-server bundles, reserve anchors; track the anchor-to-user ratio |
| R8 | Scam compounds using real verified people | H | M | copilot, labelers, video dates, education, fast verifiable reports |
| R9 | Legal exposure (GDPR Art. 9, DSA, age laws, publisher liability) | M | H | counsel from Phase 0, DPIA, non-profit foundation, transparency reports |
| R10 | Bugs in new cryptographic constructions | M | H | reuse audited parts, formal models, audits, staged rollout behind local feature flags |
| R11 | Malicious clones impersonating the app (there is no trademark if the name is generic) | M | M | threshold-signed reproducible builds, verified publisher accounts, a public registry of release hashes, an in-app authenticity check, user education |
| R12 | Cash for audits and legal never arrives | M | H | milestone grants and their audit support, academic review partners, donations; no launch without audits |
| R13 | Monoculture cascade (Skype 2010) | L | H | staged rollouts, a second implementation before 2.0, chaos gates (§14) |
| R14 | Over-ambition and scope creep | H | H | **frozen 1.0 scope (§3.2)**, gated research tracks (§16.3), decision records |
| R15 | Look-around mode used for anonymous sync floods or lurking | M | L | nothing beyond already-public stubs is exposed; per-IP limits, retry tokens, proof-of-work under load; Discreet mode for high-risk members |
| R16 | Video relays overload anchors; iOS rejects misuse of VoIP pushes | M | M | separate opt-in and caps for call relays, audio-only fallback, campus anchors; VoIP pushes only for real call invites (spike ⑦) |
| R17 | Volunteer velocity, burnout, bus factor | H | H | demo-sized milestones, two maintainers per critical crate, milestone grants, academic partners, release gates that never bend to the calendar |
| R18 | A student-heavy launch city skews young and turns over every summer | H | M | recruit beyond campus from day one, friendship mode for newcomers, per-cell age and gender mix tracking |
| R19 | ENM profiles used to cover cheating; friendship mode used for unwanted advances | M | M | co-signed partner links, mode-mismatch reports, labelers |
| R20 | Testnet used to date without verification, or test data mistaken for real people | M | M | generated read-only names, TEST band and stamps, 90-day resets, never linked from onboarding or store listings, described on the website only as a way to try and test, registration throttling, networks cryptographically separate (§3.11, §8.5) |
| R21 | A cryptographic primitive falls (256-bit curves, pairings, or ML-DSA itself) | M | H | algorithm agility and sunsets, composite signatures, hybrid key exchange, pre-rotation, issuer revocation (ADR-0002) |

---

## 18. Decisions

### 18.1 The name: Love (decided 2026-12-13)
- **App:** Love. **Protocol:** Love Protocol. **Specs:** LP-n, "Love Proposals". **Daemon and CLI:** `loved` and `lovectl`. **DID method:** `did:love`.
- **Why:** everyone understands it, nobody can own it (an ordinary word can't be registered as a trademark for a dating service), and it says what the project is for. Nerds get `systemctl start loved`.
- **Practicalities:**
  - App Store names must be unique, so the store listing reads **"Love – open dating"**. Google Play, F-Droid and the web use the same name.
  - Packages are namespaced as `loveprotocol` wherever plain `love` is taken (for example `@loveprotocol/sdk` on npm). The CLI is `lovectl`, not `love`, because Linux distributions already ship the LÖVE game engine as `love`.
  - Search is the weak spot. Public material always says "Love Protocol" or "Love – open dating" so people can find it.
  - A clearance search for conflicting registered marks is still needed before launch, even for a generic word.
- **Considered:** Lief and Amor. **Rejected:** *Swipe* (trademarked by Tinder's owner), *Match*, *Spark*, *Cupid* and *Pairs* (used by large dating companies), *Rendezvous* (TIBCO's mark is why Apple renamed its Rendezvous networking to Bonjour), *Together* (Together AI), *Philia* (unfortunate associations) and *Soulmate* (contradicts §5.1).

### 18.2 Decided (2026-12-13)
| Topic | Decision | Where |
|---|---|---|
| Name | **Love** (app) · **Love Protocol** (protocol) | §18.1 |
| First city | **chosen by the criteria in §16.4** | §16.4 |
| Verification | required to be seen, unlock media, like, chat or call; unverified visitors may look around | §3.10 |
| Video dates | **in 1.0** | §9.7 |
| UI stack | **Flutter** | §10.3 |
| Foundation | **Non-profit foundation**, public-benefit application | §13.2 |
| Trademark | **none**, provided the name is a generic word | §13.2 |
| Build model | **volunteer-first**, with milestone grants for what can't be volunteered | §13.3, §13.4 |
| Inclusion in 1.0 | **friendship mode and ENM/polyamory support** | §3.2, §4, §5.5 |
| Discreet mode | **offered to everyone during onboarding** | §3.3, §3.6 |
| Limit governance | **protocol vote, 1 verified identity = 1 vote**, ±5 % per period, 6 periods a year, 60 % quorum, approval ballots, no delegation | §13.5 |
| Blind matching (2026-12-18) | **in 1.0**, gated by spike ⑧, a proof sketch, a formal model and the audit; sealed likes are the fallback | §9.3 |
| Testnet mode (2026-12-15) | **in every build**, behind *Under the hood*: synthetic identities generated on the fly, name and last name generated and read-only, everything else configurable; public testnet reset every 90 days; private devnets by QR | §3.11, §8.5 |
| Cryptography (2026-12-16, accepted 2026-12-18) | **composite ML-DSA + P-384 signatures, P-384 + ML-KEM-1024 hybrid key exchange everywhere (tunnelled inside browser transports), no classical fallbacks, hash-based ZK proofs by default; issuer certificate on registry entries under safeguards** | §7, §8.3, [ADR-0002](adr/0002-crypto-agility-and-post-quantum.md) |

---

## Appendix A: Prior art, what we take and what we avoid
| Project | Take | Avoid |
|---|---|---|
| Skype (P2P era) | supernodes, NAT-traversal ladder, invisible complexity | desktop-only assumptions, opacity, relaying without consent |
| Briar and Briar Mailbox | an always-on companion device (our home node) | Android-only reach |
| Secure Scuttlebutt | identity-centric data, "pubs" | one identity per device, invite friction |
| Holochain | agent-centric architecture | heavy conceptual load |
| AT Protocol (Bluesky) | credible exit, labelers, PDS as "home" | heavy relay and AppView centralization |
| Nostr | signed events, dumb relays, Negentropy sync | weak metadata privacy in early DMs |
| Matrix | MLS migration lessons | metadata spread across federation |
| Signal | sealed sender, content-free push, post-quantum handshakes | phone numbers, a central server |
| SimpleX | capability-based queues, no global user IDs | — |
| Session (Oxen) | onion routing, storage swarms | staking token |
| Keet / Holepunch | P2P video on mobile, DHT hole punching, blind peers | — |
| Tailscale, iroh | NAT-traversal know-how, relay design | — |
| libp2p | DCUtR, AutoNAT, relay v2, Kademlia, WebTransport certhashes | its complexity, contained by using modules |
| Waku, Semaphore | RLN, anonymous membership with nullifiers | — |
| zkPassport, Self, Anon Aadhaar | ZK proofs from government IDs | issuer-linkable nullifiers (we add binding) |
| KERI | pre-rotation, witnesses | specification weight |
| Privacy Pass, Prio/DAP | anonymous tokens, private telemetry | — |
| Hinge, Coffee Meets Bagel | curated, limited decks; "designed to be deleted" | the engagement business model behind them |

## Appendix B: Glossary, nerd ↔ grandma
| Under the hood | What Rosa sees |
|---|---|
| Self-certifying identifier + key event log | "Your account lives on your phone. Only you hold the key." |
| Device delegation | "Add your tablet": scan a code |
| ZK document proof + unlinkable binding | "Verified real person, 18+ ✓. We never see your ID." |
| RLN budget | "Today's likes: 7 left" |
| Locked media + threshold key release | "Your photos are only for verified people" |
| Discreet mode | "Show my face only after we match" |
| Co-signed partner link | "Partnered with Sam ✓" |
| WebRTC through an anchor TURN relay | "Video date" |
| MLS with a PQ-hybrid ciphersuite | "Private chat 🔒" |
| Anchor | "Help the network: uses spare internet while charging" |
| Home node | "Keep me reachable when my phone sleeps" |
| Labeler subscriptions | "Safety filters" |
| Card expiry | "Profiles stay fresh. Inactive people disappear after a week." |
| Visitor node syncing open stubs, no membership | "Just look around first" |
| Testnet with synthetic identities | "Test network: practice with made-up people" |
| "Together" and "Friends" beacons | "We're together 💞" · "We're friends" |

## Appendix C: Key references
- **Standards:** QUIC (RFC 9000/9001); TLS raw public keys (RFC 7250); ICE, STUN, TURN (RFC 8445, 8489, 8656); PCP (RFC 6887); MLS (RFC 9420); HPKE (RFC 9180); CBOR (RFC 8949); COSE (RFC 9052); CDDL (RFC 8610); hybrid KEMs for HPKE (IETF drafts); ML-KEM (FIPS 203); ML-DSA (FIPS 204); hybrid key agreement for TLS 1.3 (RFC 10024); CNSA 2.0 (CNSS Policy 15); MLS ciphersuites with ML-KEM (IETF draft); SFrame (RFC 9605); DAP (IETF draft); ICAO Doc 9303; EU Regulation 2019/1157 (ID cards); eIDAS 2.0, Regulation (EU) 2024/1183; ISO/IEC 18013-5 (mDL).
- **P2P and NAT:** Baset & Schulzrinne, *An Analysis of the Skype Peer-to-Peer Internet Telephony Protocol* (INFOCOM 2006); Biondi & Desclaux, *Silver Needle in the Skype* (Black Hat EU 2006); Skype's public post-mortems of the August 2007 and December 2010 outages; Ford, Srisuresh & Kegel, *Peer-to-Peer Communication Across Network Address Translators* (USENIX ATC 2005); Tailscale, *How NAT Traversal Works* (2020); the libp2p/ProbeLab large-scale hole-punching measurement campaign; Maymounkov & Mazières, *Kademlia* (2002); Baumgart & Mies, *S/Kademlia* (2007); Jansen & Hopper, *Shadow* (NDSS 2012).
- **Identity and ZK:** Smith, *Key Event Receipt Infrastructure (KERI)*; the Semaphore protocol; the Rate-Limiting Nullifier (RLN) specs; zkPassport and Self/OpenPassport documentation; Uber's H3 grid system.
- **Relationship science:** Joel, Eastwick & Finkel, *Is Romantic Desire Predictable?* (Psychological Science, 2017); Joel et al., *Machine learning uncovers the most robust self-report predictors of relationship quality across 43 longitudinal couples datasets* (PNAS, 2020); Finkel et al., *Online Dating: A Critical Analysis From the Perspective of Psychological Science* (PSPI, 2012); Lee & Niederle, *Propose with a rose? Signaling in internet dating markets* (Experimental Economics, 2015).
- **Platform rules:** Apple App Review Guidelines 1.2, 4.3(b) and 5.1.1(v).

---

*Next step: settle the open decisions in §18, then start the Phase 0 spikes. Every number in this plan is a hypothesis until a spike measures it.*
