# spec/vectors/

Test vectors, one folder per LP (`LP-2/`, `LP-30/`), in the format defined by [LP-2](../LP-2.md). Each vector names the requirement IDs it checks in a `"spec"` array, which the traceability report reads.

Run them with the reference runner:

    just vectors                 # all vectors; skipped operations are allowed
    cargo run -p love-vectors -- spec/vectors --require-all
