# ADR-0007: Deterministic CBOR, COSE and CDDL for the wire format

- **Status:** accepted
- **Date:** 2026-12-18
- **Plan sections it backs:** PLAN D2, §7 (layer L3), [LP-10](https://github.com/selfsovereigndating-project/love/blob/main/spec/LP-10.md)

## Context

Every record in Love is signed, many are hashed into identifiers, and anyone must be able to build a compatible implementation from the specification. That needs an encoding with exactly one byte representation per value, so that signatures and hashes are reproducible, a standard signature container that carries algorithm identifiers for cryptographic agility (ADR-0002), and a schema language the specification can use normatively and code generators can read.

## Decision

- **Encoding:** deterministic CBOR (RFC 8949 §4.2), with the canonical checks a decoder applies listed in LP-10. Decoders reject non-canonical input.
- **Signatures and encryption headers:** COSE (RFC 9052), COSE_Sign1 with a domain-separation label per record type, so a signature for one record type never verifies as another. Algorithms are named by COSE `alg` identifiers.
- **Schemas:** CDDL (RFC 8610) in the LPs is normative; Rust types in `love-proto` are generated from it.
- **Test vectors** are published as JSON with CBOR in hex, and every LP that defines a structure ships them.

## Alternatives considered

- **Protocol Buffers.** Mature tooling, but no canonical encoding, so signing needs a separate canonicalisation step; and no standard signature container.
- **JSON with JCS (RFC 8785) and JOSE.** Readable, but larger on the wire, binary data needs base64, and number canonicalisation is a known source of interoperability bugs.
- **A custom binary format.** Smallest, but every implementer would write and audit their own parser, and there is no standard schema language.
- **MessagePack.** Compact, but no deterministic profile or signature standard of the same maturity.

## Consequences

- Signatures and content addresses are reproducible across implementations; the vectors prove it.
- CBOR decoders are attack surface: every decoder gets a fuzz target and property tests (docs/quality.md §2), and the canonical checks are part of conformance.
- Fewer developers know CBOR and CDDL than JSON or protobuf; `lovectl` and the docs need a readable diagnostic view.
- New algorithms, including post-quantum composites, plug in through COSE identifiers instead of format changes.

## Revisit when

A COSE registration needed for a chosen algorithm stalls at the IETF, or CDDL code generation proves unreliable enough to make hand-written types safer.
