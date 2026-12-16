# LP-2: Test vectors

| Field | Value |
|---|---|
| Status | draft |
| Type | standards |
| Editors | Dr Strangelove |
| Created | 2026-12-16 |
| Requires | LP-1 |

## Abstract

Every standards LP ships test vectors: concrete inputs with the outcome a conforming implementation must produce. This LP defines the file format for those vectors and what a vector runner must do with them, so that any implementation, in any language, can check itself against the same files.

## Conventions

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals.

## Specification

### Files

A vector file is a JSON document (RFC 8259) holding the vectors for one LP. Several files per LP are fine; group them by topic.

```json
{
  "format": "love-vector/1",
  "lp": 10,
  "vectors": [
    {
      "id": "LP-10/record-minimal",
      "description": "Smallest valid signed record",
      "spec": ["LP-10-R3"],
      "operation": "record.decode",
      "input": { "cbor_hex": "a2…" },
      "expected": { "outcome": "accept", "output": { "kind": "profile" } }
    },
    {
      "id": "LP-10/record-non-canonical",
      "spec": ["LP-10-R4"],
      "operation": "record.decode",
      "input": { "cbor_hex": "b9000…" },
      "expected": { "outcome": "reject", "error": "non-canonical" }
    }
  ]
}
```

[LP-2-R1] A vector file MUST be UTF-8 JSON stored as `spec/vectors/LP-<number>/<topic>.json`, and its top-level object MUST contain `"format": "love-vector/1"`, an `"lp"` number equal to the folder's number, and a non-empty `"vectors"` array.

[LP-2-R2] Each vector MUST be an object with a string `id`, a string `operation`, an `input`, an `expected` object, and a `spec` array naming at least one requirement ID that it checks.

[LP-2-R3] A vector `id` MUST be unique across all vector files and MUST start with `LP-<number>/`, using the number of the LP whose folder holds it.

[LP-2-R4] Binary data MUST be written as lowercase hexadecimal strings, in fields whose names end in `_hex`.

[LP-2-R5] The `expected` object MUST have an `outcome` of either `accept` or `reject`. An accepted vector MUST give the result in `output`; a rejected vector MUST give an `error` code, written in lowercase words joined by hyphens.

An `operation` names one function of an implementation, such as `record.decode` or `match.seal`, and its `input` and `output` shapes are defined by the LP that defines the operation. Error codes are defined by the same LP. A vector can also carry a `description`, and fields that this LP does not define are ignored, so that later versions can add fields.

### Runners

A runner reads every vector file, runs each vector's operation in the implementation under test, and compares the result with `expected`.

[LP-2-R6] A runner MUST report a vector as passed only when the implementation accepts and its output equals `expected.output` as JSON values (object member order does not matter), or when `expected.outcome` is `reject` and the implementation rejects.

[LP-2-R7] When a vector expects rejection, a runner MUST report a different error code from the implementation as a mismatch, without failing the vector.

[LP-2-R8] A runner MUST report a vector whose operation the implementation does not provide as skipped, and MUST NOT count it as passed.

[LP-2-R9] A runner MUST fail on a vector file that breaks R1–R5, naming the file and the problem.

[LP-2-R10] A runner MUST exit with a non-zero status when any vector fails or any file is invalid, and SHOULD offer a mode in which skipped vectors also make it fail, for implementations that claim complete conformance.

A signed conformance report (PLAN §10.6) lists, per LP, the vectors passed, failed and skipped. Its format is left to a later LP.

## Security and privacy considerations

Vectors are public and must never contain real personal data: identities in vectors are synthetic (PLAN §3.11), and keys in them are test keys that protect nothing. Rejection vectors are as important as acceptance vectors: most interoperability and security bugs are inputs that should have been refused.

## Test vectors

`spec/vectors/LP-2/` holds sample vectors for the `hex.decode` operation, which every runner provides so that the runner itself can be tested: its input is `{ "data_hex": "…" }`, its output `{ "length": <bytes> }`; it rejects with `invalid-hex` when `data_hex` has an odd number of digits or a character outside 0–9 and a–f, and with `invalid-input` when `data_hex` is missing or not a string. The reference runner is the `love-vectors` crate (`just vectors`).

## Open questions

- Should vector files be signed or hashed in a manifest, so that conformance reports can name the exact vector set they ran?
- Do we need a field for vectors that only apply to some networks (mainnet, testnet, devnet)?
