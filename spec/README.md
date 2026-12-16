# spec/

LP-n documents (Markdown + CDDL) and test vectors (JSON + CBOR hex). The spec is canonical; the Rust core is the reference implementation. Licence: CC0 (see LICENSE in this folder).

The process, numbering and statuses are defined in [LP-1](LP-1.md); new LPs start from [LP-TEMPLATE.md](LP-TEMPLATE.md).

## Index

Every LP is listed here, including withdrawn and superseded ones; numbers are never reused (LP-1). CI checks that this table matches the files.

| LP | Title | Type | Status |
|---|---|---|---|
| [LP-1](LP-1.md) | The LP process | process | draft |
| [LP-2](LP-2.md) | Test vectors | standards | draft |
| [LP-10](LP-10.md) | Records, blobs and envelopes | standards | draft |
| [LP-20](LP-20.md) | Transport | standards | draft |
| [LP-21](LP-21.md) | Overlay: DHT, reachability and relays | standards | draft |
| [LP-30](LP-30.md) | Identity: AIDs, key event logs and devices | standards | draft |
| [LP-31](LP-31.md) | Personhood registry and profile binding | standards | draft |
| [LP-32](LP-32.md) | Budgets, rate-limiting nullifiers and the limit vote | standards | draft |
| [LP-33](LP-33.md) | Networks, genesis and synthetic identities | standards | draft |
| [LP-40](LP-40.md) | Discovery: cells, shards and stub sync | standards | draft |
| [LP-41](LP-41.md) | Locked media | standards | draft |
| [LP-50](LP-50.md) | Sealed likes and the match handshake | standards | draft |
| [LP-51](LP-51.md) | Mailboxes and push | standards | draft |
| [LP-52](LP-52.md) | Chat | standards | draft |
| [LP-53](LP-53.md) | Video-date signalling | standards | draft |
| [LP-60](LP-60.md) | Blocks, reports and labelers | standards | draft |
| [LP-70](LP-70.md) | Private telemetry and happy-exit beacons | standards | draft |

## Requirement IDs

Every normative statement (MUST, MUST NOT, SHOULD, SHOULD NOT) starts with an ID like `[LP-30-R12]`; see [LP-TEMPLATE.md](LP-TEMPLATE.md). Tests name the IDs they check with a comment such as `// spec: LP-30-R12`, and vectors with a `"spec"` array. `just trace` writes the traceability report; it fails on an untested MUST or MUST NOT in any LP past `draft`, on a normative keyword without an ID, and on a test that names an ID that doesn't exist ([docs/quality.md §2.4](../docs/quality.md#24-spec-traceability)).
