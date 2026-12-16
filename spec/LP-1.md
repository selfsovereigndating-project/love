# LP-1: The LP process

| Field | Value |
|---|---|
| Status | draft |
| Type | process |
| Editors | Dr Strangelove |
| Created | 2026-12-16 |
| Requires | — |

## Abstract

The Love protocol is defined by numbered documents called LPs (Love Proposals). The spec is canonical: the Rust core is only the reference implementation, and anyone may build a compatible one from the LPs and their test vectors alone. This LP defines what an LP is, how it is numbered and written, how it moves from draft to final, and how disagreements are decided.

## Conventions

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals.

Requirements marked *(checked)* below are enforced by `just trace` (tools/spec_trace.py) in CI. The others are followed by people and enforced by review.

## Specification

### Types

There are three types of LP:

- **standards:** wire formats, protocol behaviour and anything an implementation must do to interoperate. These carry test vectors.
- **process:** how the project and the spec are run, like this LP.
- **informational:** background, rationale, guidance and design notes. They define nothing an implementation must do.

[LP-1-R1] Every LP MUST declare exactly one type, `standards`, `process` or `informational`, in its header table. *(checked)*

[LP-1-R2] An informational LP MUST NOT contain requirement IDs. *(checked)*

### Numbering

Numbers are grouped by layer, so related LPs sit together:

| Range | Area |
|---|---|
| 1–9 | process and meta |
| 10–19 | data: records, encodings, envelopes |
| 20–29 | transport and overlay |
| 30–39 | identity, personhood, budgets, networks |
| 40–49 | discovery and media |
| 50–59 | interaction: likes, mailboxes, chat, calls |
| 60–79 | safety, moderation, telemetry |
| 80–99 | reserved |
| 100 and up | extensions and optional features |

[LP-1-R3] An LP MUST live in `spec/LP-<number>.md`, and its title line MUST be `# LP-<number>: <title>` with the same number. *(checked)*

[LP-1-R4] Every LP MUST be listed in the index in `spec/README.md`, and every entry in the index MUST have its file. *(checked)*

[LP-1-R5] A number MUST NOT be reused. A withdrawn or superseded LP keeps its file and its index entry, with its final status. *(checked: the index and the files must match, so deleting a file fails CI)*

[LP-1-R6] Editors SHOULD assign the lowest free number in the matching range when an LP is first merged as a draft.

### Document format

[LP-1-R7] Every LP MUST start with a header table holding at least `Status`, `Type`, `Editors` and `Created` (a date as YYYY-MM-DD). *(checked)*

[LP-1-R8] A standards LP MUST include the Conventions paragraph citing BCP 14, and the sections Abstract, Specification, Security and privacy considerations, and Test vectors. *(checked)*

[LP-1-R9] Each normative statement MUST be its own paragraph or list item starting with a requirement ID in square brackets, `[LP-<number>-R<n>]`, where the number is the LP's own. A normative keyword in all capitals outside such a statement is an error. *(checked)*

[LP-1-R10] Requirement IDs MUST NOT be reused or renumbered within an LP. A requirement that is removed keeps its ID and is replaced by its ID followed by "(withdrawn)". *(checked: an ID defined twice fails CI)*

Spec documents are written in plain English, for readers who may not be native speakers: short sentences, defined terms, and examples next to rules. Wire structures are given in CDDL (RFC 8610) next to the prose.

### Status

An LP has one of five statuses:

| Status | Meaning |
|---|---|
| draft | open for change; may be implemented behind a flag |
| last-call | believed complete; a fixed review window is running |
| final | stable; implementations rely on it |
| withdrawn | abandoned before or after final; kept for the record |
| superseded | replaced by a later LP, named in the header |

[LP-1-R11] The `Status` field MUST be one of `draft`, `last-call`, `final`, `withdrawn` or `superseded`, and a superseded LP MUST name its replacement in a `Superseded-by` field. *(checked)*

[LP-1-R12] An LP MUST move only along these paths: draft to last-call, last-call back to draft or on to final, final to superseded, and any status to withdrawn.

[LP-1-R13] Moving a standards LP to last-call MUST make every MUST and MUST NOT in it covered by a test or a test vector. CI blocks the change otherwise. *(checked)*

[LP-1-R14] A last call MUST be announced in the project's public channels and last at least 14 days. Every objection raised in that window MUST get a written answer before the LP moves to final.

[LP-1-R15] Once final, a standards LP MUST NOT change normatively. Editorial fixes (typos, clearer wording, broken links) are allowed; any change in behaviour needs a new LP that supersedes or extends it.

Wire compatibility follows PLAN §7 (Versioning): protocol IDs carry a major version, unknown fields are ignored unless marked critical, and implementations support two consecutive majors for at least 12 months. A new major version of a protocol is a new LP.

### Editors and decisions

[LP-1-R16] Every LP MUST name at least one editor. Editors may be pseudonymous; a contributor's real identity is never required.

[LP-1-R17] Editors decide by rough consensus: an LP advances when objections have been answered, not when everyone agrees. The editor who calls consensus MUST record the decision and the main objections in the pull request that changes the status.

[LP-1-R18] Anyone MAY appeal a status decision by opening an issue within 14 days. Appeals go to the spec editors as a group, and finally to the foundation board, which decides on process grounds only and never on technical merit.

[LP-1-R19] Cryptographic constructions in a standards LP MUST be reviewed by someone with cryptographic expertise other than the author before the LP enters last-call.

## Security and privacy considerations

A spec change can weaken every implementation at once. The last-call window, the written answers to objections and the cryptographic review in R19 exist so that weakening changes are seen before they become final. Editors may be pseudonymous so that people can contribute without exposing themselves.

## Open questions

- Who are the first spec editors, and how are editors added or removed? To be settled in the governance document (P0.GOV.5).
- Should last call for an LP that touches cryptography last longer than 14 days?
