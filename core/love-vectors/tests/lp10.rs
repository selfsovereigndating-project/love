//! The LP-10 operations: every vector in `spec/vectors/LP-10` passes, and
//! malformed inputs are rejected as `invalid-input`.

use std::path::Path;

use love_vectors::{Registry, Verdict, load_dir, lp10, run_vector};
use serde_json::{Value, json};

#[cfg(test)]
fn registry() -> Registry {
    let mut r = Registry::new();
    lp10::register(&mut r);
    r
}

#[cfg(test)]
fn run(op: &str, input: &Value) -> Result<Value, String> {
    registry().get(op).unwrap()(input)
}

#[test]
fn every_lp10_vector_passes() {
    // spec: LP-10-R14, LP-10-R15, LP-10-R16, LP-10-R17, LP-10-R18
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/LP-10");
    let (vectors, problems) = load_dir(&dir);
    assert!(problems.is_empty(), "{problems:?}");
    assert!(vectors.len() >= 20);
    let reg = registry();
    for v in &vectors {
        assert_eq!(run_vector(&reg, v), Verdict::Passed, "{}", v.id);
    }
}

#[test]
fn malformed_inputs_are_invalid() {
    let digest = "00".repeat(32);
    for (op, input) in [
        ("record.expiry", json!({"now": 1})),
        ("record.expiry", json!({"type": "card-stub"})),
        ("record.expiry", json!({"type": "card-stub", "now": "x"})),
        (
            "record.expiry",
            json!({"type": "card-stub", "now": 1, "exp": "x"}),
        ),
        ("tombstone.check", json!({"type": "card-stub", "now": "x"})),
        (
            "record.replace",
            json!({"incoming_seq": "x", "incoming_digest_hex": "00"}),
        ),
        ("tombstone.check", json!({"type": 1, "now": 1})),
        (
            "tombstone.check",
            json!({"type": "card-stub", "now": 1, "exp": -1}),
        ),
        ("tombstone.check", json!({"type": "card-stub"})),
        ("record.replace", json!({"incoming_digest_hex": digest})),
        ("record.replace", json!({"incoming_seq": 1})),
        (
            "record.replace",
            json!({"incoming_seq": 1, "incoming_digest_hex": "zz".repeat(32)}),
        ),
        (
            "record.replace",
            json!({"incoming_seq": 1, "incoming_digest_hex": "0"}),
        ),
        (
            "record.replace",
            json!({"incoming_seq": 1, "incoming_digest_hex": digest, "current_seq": 1}),
        ),
        (
            "record.replace",
            json!({"incoming_seq": 1, "incoming_digest_hex": digest, "current_seq": -1}),
        ),
        (
            "record.replace",
            json!({"incoming_seq": 1, "incoming_digest_hex": digest, "deleted_up_to": "x"}),
        ),
    ] {
        assert_eq!(
            run(op, &input),
            Err("invalid-input".to_owned()),
            "{op} {input}"
        );
    }
}
