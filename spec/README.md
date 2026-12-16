# spec/

LP-n documents (Markdown + CDDL) and test vectors (JSON + CBOR hex). The spec is canonical; the Rust core is the reference implementation. Licence: CC0 (see LICENSE in this folder).

## Requirement IDs

Every normative statement (MUST, MUST NOT, SHOULD, SHOULD NOT) starts with an ID like `[LP-30-R12]`; see [LP-TEMPLATE.md](LP-TEMPLATE.md). Tests name the IDs they check with a comment such as `// spec: LP-30-R12`, and vectors with a `"spec"` array. `just trace` writes the traceability report; it fails on an untested MUST or MUST NOT in any LP past `draft`, on a normative keyword without an ID, and on a test that names an ID that doesn't exist ([docs/quality.md §2.4](../docs/quality.md#24-spec-traceability)).
