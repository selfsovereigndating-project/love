# Love

A dating network with no company in the middle. You hold your identity, your data and your algorithm.

This is the monorepo for the Love Protocol and the Love app: the protocol specification, the Rust reference core, the `loved` daemon, the push gateway, language bindings, the Flutter app, and the network simulator.

| Folder | What lives there |
|---|---|
| `spec/` | LP-n documents (Markdown + CDDL) and test vectors (JSON + CBOR hex) |
| `core/` | Rust workspace: love-proto, love-crypto, love-identity, love-zk, love-net, love-store, love-discovery, love-media, love-mailbox, love-chat, love-call, love-node, love-ffi |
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
- Preprint: [Love: A Sovereign, Sybil-Resistant Peer-to-Peer Protocol for Online Dating](paper/love.pdf) ([LaTeX source](paper/love.tex)).

## Getting started

    nix develop        # or open in the devcontainer
    just check         # fast checks: format, lints, tests, docs, debt
    just ci            # everything a pull request must pass

The rules are in [docs/quality.md](docs/quality.md). To contribute, read [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md); everyone follows the [code of conduct](docs/CODE_OF_CONDUCT.md), and [docs/governance.md](docs/governance.md) says who decides what.

## Licence
- Code: [0BSD](LICENSE).
- Specification (`spec/`): [CC0 1.0](spec/LICENSE).
