//! The LP-40 operations: every vector in `spec/vectors/LP-40` passes, and
//! malformed inputs are rejected as `invalid-input`.

use std::path::Path;

use love_vectors::{Registry, Verdict, load_dir, lp40, run_vector};
use serde_json::{Value, json};

#[cfg(test)]
fn registry() -> Registry {
    let mut r = Registry::new();
    lp40::register(&mut r);
    r
}

#[test]
fn every_lp40_vector_passes() {
    // spec: LP-40-R1, LP-40-R2, LP-40-R3, LP-40-R4, LP-40-R5
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/LP-40");
    let (vectors, problems) = load_dir(&dir);
    assert!(problems.is_empty(), "{problems:?}");
    assert!(vectors.len() >= 15);
    let reg = registry();
    for v in &vectors {
        assert_eq!(run_vector(&reg, v), Verdict::Passed, "{}", v.id);
    }
}

#[test]
fn malformed_inputs_are_invalid() {
    let cell = "861fb4667ffffff";
    let reg = registry();
    for (op, input) in [
        ("cell.check", json!({"cell": cell})),
        ("cell.check", json!({"cell": cell, "mode": "other"})),
        ("cell.check", json!({"cell": "xyz", "mode": "normal"})),
        ("cell.check", json!({"cell": 5, "mode": "normal"})),
        ("cell.locate", json!({"lng": 0.0, "mode": "normal"})),
        ("cell.locate", json!({"lat": 0.0, "mode": "normal"})),
        ("cell.locate", json!({"lat": 0.0, "lng": 0.0})),
        ("cell.distance", json!({"b": cell})),
        ("cell.distance", json!({"a": cell})),
    ] {
        let out: Result<Value, String> = reg.get(op).unwrap()(&input);
        assert_eq!(out, Err("invalid-input".to_owned()), "{op} {input}");
    }
    for bad in [json!({"a": cell, "b": "0"}), json!({"a": "0", "b": cell})] {
        assert_eq!(
            reg.get("cell.distance").unwrap()(&bad),
            Err("invalid-cell".to_owned())
        );
    }
}
