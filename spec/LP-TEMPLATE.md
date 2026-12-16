# LP-NN: Title

| Field | Value |
|---|---|
| Status | draft |
| Type | standards |
| Editors | name |
| Created | YYYY-MM-DD |
| Requires | LP-1 |

Status is one of `draft`, `last-call`, `final`, `withdrawn`, `superseded`;
Type is `standards`, `process` or `informational` (LP-1). Add the LP to the
index in `spec/README.md`. The traceability check reports untested
requirements in a `draft` LP and fails on them from `last-call` on.

## Abstract

One paragraph: what this LP specifies and why.

## Conventions

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals.

## Specification

Each normative statement is one paragraph or list item that starts with its
requirement ID in square brackets. IDs are `LP-<number>-R<n>`, assigned in
order and never reused or renumbered; a removed requirement keeps its ID,
followed by "(withdrawn)" in place of its text.

[LP-NN-R1] A sender MUST encode every record in deterministic CBOR.

[LP-NN-R2] A receiver MUST NOT accept a record whose encoding is not canonical.

[LP-NN-R3] A client SHOULD retry a failed upload with exponential backoff.

## Security and privacy considerations

## Test vectors

Vectors live in `spec/vectors/LP-NN/`. Each JSON file lists the requirement IDs
it checks in a `"spec"` array.

## Open questions
