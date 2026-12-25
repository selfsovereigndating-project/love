//! LP-20 WebTransport session request vectors. `LOVE_WRITE_VECTORS=1`
//! regenerates `spec/vectors/LP-20/webtransport-request.json`; every input
//! is fixed, so the file is the same on each run.
use love_vectors::{Registry, Verdict, load_dir, lp20, run_vector};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

const OP: &str = "transport.webtransport-request";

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

/// The fields of a request without Huffman coding: `:method` (static entry
/// 15, CONNECT, unless replaced), `:protocol` as a literal, `:scheme`
/// (static entry 23, https), `:authority` 127.0.0.1 and then `path`.
#[cfg(test)]
const LITERAL: &str = "27023a70726f746f636f6c0c7765627472616e73706f7274d750093132372e302e302e31";
#[cfg(test)]
const LOVE_1: &str = "51072f6c6f76652f31";

/// The request a headless Chromium 159 sent, as captured: `:scheme`,
/// `:method`, `:authority`, `:path`, `:protocol`, then
/// `sec-webtransport-http3-draft02` and `origin`, Huffman-coded.
#[cfg(test)]
const CHROMIUM: &str = "0000d7cf508b089d5c0b8170dc0bcd380f51856283f72b012f00b95d8749c87a3f89f058d360ea4567b13f2f0e4148b782c69b07522b3d895a74a6b65692c1ca900b01315f4b909d29aee30c044eae05c0b86e05e69d07";

#[cfg(test)]
fn vectors() -> Vec<Value> {
    let r = ["LP-20-R24", "LP-20-R25"];
    let fields =
        |prefix: &str, method: &str, rest: &str| format!("{prefix}{method}{LITERAL}{rest}");
    [
        ("chromium-159", CHROMIUM.to_owned()),
        ("literal", fields("0000", "cf", LOVE_1)),
        ("other-path", fields("0000", "cf", "51072f6c6f76652f32")),
        ("root-path", fields("0000", "cf", "c1")),
        ("get", fields("0000", "d1", LOVE_1)),
        // `:method` named by static entry 17 (GET), with the value CONNECT.
        ("method-by-name", fields("0000", "5f0207434f4e4e454354", LOVE_1)),
        ("dynamic-table", fields("0100", "cf", LOVE_1)),
        ("duplicate-path", fields("0000", "cf", &format!("{LOVE_1}{LOVE_1}"))),
        ("pseudo-after-regular", fields("00005f4b026162", "cf", LOVE_1)),
        (
            "bad-huffman",
            format!("0000cf2f00b95d8749c87a3f89{}d750093132372e302e302e31{LOVE_1}", "00".repeat(9)),
        ),
        ("truncated", CHROMIUM[..CHROMIUM.len() - 2].to_owned()),
    ]
    .into_iter()
    .map(|(id, section)| {
        let input = json!({"section_hex": section});
        let expected = match run(&input) {
            Ok(out) => json!({"outcome": "accept", "output": out}),
            Err(err) => json!({"outcome": "reject", "error": err}),
        };
        json!({"id": format!("LP-20/webtransport-request/{id}"), "spec": r, "operation": OP, "input": input, "expected": expected})
    })
    .collect()
}

#[test]
fn every_webtransport_request_vector_passes() {
    // spec: LP-20-R24, LP-20-R25
    let file = json!({"format": "love-vector/1", "lp": 20, "vectors": vectors()});
    let mut text = serde_json::to_string_pretty(&file).unwrap();
    text.push('\n');
    let path = dir().join("webtransport-request.json");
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
    // What a real browser sends is a session; the rest are refused.
    assert_eq!(
        run(&json!({"section_hex": CHROMIUM})),
        Ok(json!({"session": true}))
    );
}

#[test]
fn malformed_inputs_are_invalid() {
    for input in [
        json!({}),
        json!({"section_hex": 1}),
        json!({"section_hex": "0"}),
    ] {
        assert_eq!(run(&input), Err("invalid-input".to_owned()));
    }
    assert_eq!(
        run(&json!({"section_hex": ""})),
        Ok(json!({"session": false}))
    );
}
