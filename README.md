# Love

A dating network with no company in the middle. You hold your identity, your data and your algorithm.

Dating apps hold some of the most personal things people share: their faces, who they love, how they like to love, and roughly where they live. They are also run by businesses that lose a paying customer every time two people find each other and leave. Love is built the other way round.

- **No one in the middle.** Your account lives on your phone. Small volunteer computers pass messages along and keep copies for when your phone is asleep, but everything they hold is locked, so they cannot read any of it.
- **Verified adults, one profile each.** Anyone can look around, but only verified adults can be seen, like or chat, with one profile each. You prove it once by holding your passport or ID card to your phone. The phone checks the chip and sends only the answer, "a real adult", never the document. Not even the country that issued it can tell which profile is yours.
- **Hard to stalk, hard to scrape.** Distances are shown only roughly, never to the street. Photos and films open one at a time, and everyone gets a small daily allowance of looks, so harvesting profiles takes real people, not scripts.
- **Your choices stay yours.** Likes are sealed, so nobody sees who you liked unless it's mutual, and the phone decides who to show you. Chats and video dates are end-to-end encrypted and use cryptography designed to stay safe against future quantum computers.
- **Success means leaving.** There are no ads, subscriptions or paid boosts. The goal is for you to meet someone who fits, and then leave.

The ideas, the design and the first measurements are described in the preprint [*Love: A Sovereign, Sybil-Resistant Peer-to-Peer Protocol for Online Dating*](paper/love.pdf).

This is the monorepo for the Love Protocol and the Love app: the protocol specification, the Rust reference core, the `loved` daemon, the push gateway, language bindings, the Flutter app, and the network simulator.

| Folder | What lives there |
|---|---|
| `spec/` | LP-n documents (Markdown + CDDL) and test vectors (JSON + CBOR hex) |
| `core/` | Rust workspace: love-proto, love-crypto, love-identity, love-zk, love-net, love-store, love-discovery, love-media, love-mailbox, love-chat, love-call, love-safety, love-node, love-ffi |
| `daemon/` | `loved` (home node and anchor) and `lovectl` (command line) |
| `gateway/` | Stateless push gateway: APNs, FCM, UnifiedPush |
| `bindings/` | Generated and hand-written idiomatic layers per language: Swift, Kotlin, Dart, TypeScript, Python, C/C++ |
| `app/` | Flutter app over the Rust core (flutter_rust_bridge), for iOS, Android, macOS, Windows, Linux and the web |
| `sim/` | Shadow network simulator configs, scenario scripts and the NAT lab (netns) |
| `docs/` | Contributor guide, architecture and decision records (`docs/adr/NNNN-*.md`) |
| `tools/` | Release, signing and reproducibility checks |
| `design/` | Mockups of every screen, phone and web, in light, dark and night |

- Website: <https://selfsovereigndating.com>
- Plan: [docs/PLAN.md](docs/PLAN.md) · implementation plan: [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md).
- Preprint: [paper/love.pdf](paper/love.pdf) ([LaTeX source](paper/love.tex)).

## Getting started

    nix develop        # or open in the devcontainer
    just check         # fast checks: format, lints, tests, docs, debt
    just ci            # everything a pull request must pass

The rules are in [docs/quality.md](docs/quality.md). To contribute, read [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md); everyone follows the [code of conduct](docs/CODE_OF_CONDUCT.md), and [docs/governance.md](docs/governance.md) says who decides what.

## Licence
- Code: [0BSD](LICENSE).
- Specification (`spec/`): [CC0 1.0](spec/LICENSE).
