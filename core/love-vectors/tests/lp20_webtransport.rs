//! LP-20 WebTransport certificate vectors. `LOVE_WRITE_VECTORS=1`
//! regenerates `spec/vectors/LP-20/webtransport.json`; every input is fixed,
//! so the file is the same on each run.
use love_proto::webtransport::{LAST_WINDOW, PERIOD};
use love_vectors::{Registry, Verdict, load_dir, lp20, run_vector};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

const OP: &str = "transport.webtransport-certificate";
const RFC8032: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

#[cfg(test)]
fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/LP-20")
}

#[cfg(test)]
fn run(input: &Value) -> Result<Value, String> {
    let mut registry = Registry::new();
    lp20::register(&mut registry);
    registry.get(OP).unwrap()(input)
}

#[cfg(test)]
fn vector(id: &str, spec: &[&str], input: &Value) -> Value {
    let expected = match run(input) {
        Ok(out) => json!({"outcome": "accept", "output": out}),
        Err(err) => json!({"outcome": "reject", "error": err}),
    };
    json!({"id": format!("LP-20/{id}"), "spec": spec, "operation": OP, "input": input, "expected": expected})
}

#[cfg(test)]
fn vectors() -> Vec<Value> {
    let r = ["LP-20-R20", "LP-20-R21"];
    let zero = hex::encode([0; 32]);
    let ff = hex::encode([0xff; 32]);
    [
        // 2026-12-24T12:00:00Z.
        ("webtransport/2026", RFC8032, 1_798_113_600),
        ("webtransport/other-endpoint", zero.as_str(), 1_798_113_600),
        ("webtransport/window-start", RFC8032, 2939 * PERIOD),
        ("webtransport/window-end", RFC8032, 2940 * PERIOD - 1),
        ("webtransport/first-window", ff.as_str(), PERIOD),
        // The certificate of the week of 2050-01-01 starts in UTCTime and ends
        // in GeneralizedTime.
        ("webtransport/2050", RFC8032, 2_524_608_000),
        ("webtransport/2100-february", RFC8032, 4_107_542_399),
        ("webtransport/last-window", RFC8032, LAST_WINDOW * PERIOD),
        ("webtransport/window-zero", RFC8032, PERIOD - 1),
        (
            "webtransport/after-last",
            RFC8032,
            (LAST_WINDOW + 1) * PERIOD,
        ),
    ]
    .into_iter()
    .map(|(id, endpoint, time)| vector(id, &r, &json!({"endpoint_hex": endpoint, "time": time})))
    .chain([
        vector(
            "webtransport/short-endpoint",
            &r,
            &json!({"endpoint_hex": "d75a", "time": 1_798_113_600}),
        ),
        vector(
            "webtransport/negative-time",
            &r,
            &json!({"endpoint_hex": RFC8032, "time": -1}),
        ),
    ])
    .collect()
}

#[test]
fn every_webtransport_vector_passes() {
    // spec: LP-20-R20, LP-20-R21
    let file = json!({"format": "love-vector/1", "lp": 20, "vectors": vectors()});
    let mut text = serde_json::to_string_pretty(&file).unwrap();
    text.push('\n');
    let path = dir().join("webtransport.json");
    if std::env::var_os("LOVE_WRITE_VECTORS").is_some() {
        std::fs::write(&path, &text).unwrap();
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    let (vectors, problems) = load_dir(&dir());
    assert!(problems.is_empty(), "{problems:?}");
    let registry = Registry::reference();
    for v in vectors.iter().filter(|v| v.operation == OP) {
        assert_eq!(run_vector(&registry, v), Verdict::Passed, "{}", v.id);
    }
}

#[test]
fn malformed_inputs_are_invalid() {
    for input in [
        json!({}),
        json!({"endpoint_hex": "zz", "time": 1}),
        json!({"endpoint_hex": RFC8032}),
        json!({"endpoint_hex": RFC8032, "time": "1"}),
    ] {
        assert_eq!(run(&input), Err("invalid-input".to_owned()));
    }
    assert_eq!(
        run(&json!({"endpoint_hex": RFC8032, "time": 0})),
        Err("no-certificate".to_owned())
    );
}
