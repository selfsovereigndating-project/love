//! Tests for the vector runner, named by the LP-2 requirements they check.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use love_vectors::{
    Expected, FORMAT, Registry, Summary, Vector, Verdict, cli, hex_decode, load_dir, parse_file,
    report, run_vector,
};
use serde_json::{Value, json};

/// Test helpers. Kept under `cfg(test)` so clippy's test exemptions apply
/// to them as they do to `#[test]` functions (quality.md §1.1).
#[cfg(test)]
mod support {
    use super::*;

    /// A fresh empty folder under the system temp dir.
    pub fn temp_dir() -> PathBuf {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "love-vectors-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    pub fn write(dir: &Path, rel: &str, text: &str) -> PathBuf {
        let path = dir.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        path
    }

    pub fn file(vectors: &Value) -> String {
        json!({ "format": FORMAT, "lp": 2, "vectors": vectors }).to_string()
    }

    pub fn accept(id: &str, hex: &str, length: u64) -> Value {
        json!({ "id": id, "spec": ["LP-2-R6"], "operation": "hex.decode",
                "input": { "data_hex": hex },
                "expected": { "outcome": "accept", "output": { "length": length } } })
    }

    pub fn reject(id: &str, hex: &str, error: &str) -> Value {
        json!({ "id": id, "spec": ["LP-2-R6"], "operation": "hex.decode",
                "input": { "data_hex": hex },
                "expected": { "outcome": "reject", "error": error } })
    }

    pub fn parse(text: &str) -> Result<Vec<Vector>, Vec<String>> {
        parse_file(Path::new("spec/vectors/LP-2/x.json"), text)
    }

    pub fn errors(text: &str) -> Vec<String> {
        parse(text).unwrap_err()
    }

    pub fn run_cli(args: &[&str]) -> (u8, String) {
        let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
        let mut out = Vec::new();
        let code = cli(&args, &Registry::with_builtins(), &mut out);
        (code, String::from_utf8(out).unwrap())
    }
}

use support::{accept, errors, file, parse, reject, run_cli, temp_dir, write};

// --- hex.decode ---------------------------------------------------------

#[test]
fn hex_decode_counts_bytes_and_rejects_bad_input() {
    assert_eq!(
        hex_decode(&json!({"data_hex": ""})),
        Ok(json!({"length": 0}))
    );
    assert_eq!(
        hex_decode(&json!({"data_hex": "09af"})),
        Ok(json!({"length": 2}))
    );
    assert_eq!(
        hex_decode(&json!({"data_hex": "abc"})),
        Err("invalid-hex".into())
    );
    assert_eq!(
        hex_decode(&json!({"data_hex": "0g"})),
        Err("invalid-hex".into())
    );
    assert_eq!(
        hex_decode(&json!({"data_hex": "AB"})),
        Err("invalid-hex".into())
    );
    assert_eq!(
        hex_decode(&json!({"data_hex": "/:"})),
        Err("invalid-hex".into())
    );
    assert_eq!(
        hex_decode(&json!({"data_hex": 7})),
        Err("invalid-input".into())
    );
    assert_eq!(hex_decode(&json!({})), Err("invalid-input".into()));
}

#[test]
fn registry_holds_builtins_and_registered_operations() {
    assert!(Registry::new().get("hex.decode").is_none());
    let mut reg = Registry::with_builtins();
    assert!(reg.get("hex.decode").is_some());
    reg.register("echo", |v| Ok(v.clone()));
    assert_eq!(reg.get("echo").unwrap()(&json!(1)), Ok(json!(1)));
}

// --- file format --------------------------------------------------------

// spec: LP-2-R1
#[test]
fn r1_file_needs_format_lp_folder_and_vectors() {
    assert_eq!(
        parse(&file(&json!([accept("LP-2/a", "00", 1)])))
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        parse_file(Path::new("spec/vectors/x.json"), "{}").unwrap_err(),
        vec!["file must be in a folder named LP-<number>"]
    );
    assert_eq!(
        parse_file(Path::new("spec/vectors/LP-x/a.json"), "{}")
            .unwrap_err()
            .len(),
        1
    );
    assert!(errors("{").first().unwrap().starts_with("invalid JSON"));
    assert_eq!(errors("[]"), vec!["top level must be a JSON object"]);
    let e = errors(&json!({"format": "other", "lp": 3, "vectors": []}).to_string());
    assert_eq!(
        e,
        vec![
            "\"format\" must be \"love-vector/1\"",
            "\"lp\" must be 2, the number of its folder",
            "\"vectors\" must be a non-empty array",
        ]
    );
    assert_eq!(
        errors(&json!({"format": FORMAT, "lp": 2}).to_string()).len(),
        1
    );
}

// spec: LP-2-R2
#[test]
fn r2_vector_needs_id_operation_input_expected_and_spec() {
    let e = errors(&file(&json!([{}])));
    assert_eq!(
        e,
        vec![
            "vector 1: \"id\" must be a non-empty string",
            "vector 1: \"operation\" must be a non-empty string",
            "vector 1: \"spec\" must be a non-empty array of requirement IDs",
            "vector 1: \"input\" is missing",
            "vector 1: \"expected\" must be an object",
        ]
    );
    assert_eq!(
        errors(&file(&json!([7]))),
        vec!["vector 1: must be an object"]
    );
    let mut v = accept("LP-2/a", "00", 1);
    v["spec"] = json!(["LP-2-R6", 3]);
    assert_eq!(errors(&file(&json!([v]))).len(), 1);
    v["spec"] = json!([]);
    assert_eq!(errors(&file(&json!([v]))).len(), 1);
    v["spec"] = json!("LP-2-R6");
    assert_eq!(errors(&file(&json!([v]))).len(), 1);
    v["spec"] = json!(["LP-2-R6"]);
    v["id"] = json!("");
    assert_eq!(errors(&file(&json!([v]))).len(), 1);
}

#[test]
fn parsed_vector_keeps_its_fields() {
    let vs = parse(&file(&json!([
        accept("LP-2/a", "00", 1),
        reject("LP-2/b", "0", "invalid-hex")
    ])))
    .unwrap();
    assert_eq!(vs[0].id, "LP-2/a");
    assert_eq!(vs[0].file, PathBuf::from("spec/vectors/LP-2/x.json"));
    assert_eq!(vs[0].spec, vec!["LP-2-R6"]);
    assert_eq!(vs[0].operation, "hex.decode");
    assert_eq!(vs[0].input, json!({"data_hex": "00"}));
    assert_eq!(vs[0].expected, Expected::Accept(json!({"length": 1})));
    assert_eq!(vs[1].expected, Expected::Reject("invalid-hex".into()));
}

// spec: LP-2-R3
#[test]
fn r3_id_prefix_and_uniqueness() {
    assert_eq!(
        errors(&file(&json!([accept("LP-3/a", "00", 1)]))),
        vec!["vector 1: id \"LP-3/a\" must start with \"LP-2/\""]
    );
    let dir = temp_dir();
    write(
        &dir,
        "LP-2/a.json",
        &file(&json!([accept("LP-2/a", "00", 1)])),
    );
    write(
        &dir,
        "LP-2/b.json",
        &file(&json!([accept("LP-2/a", "0000", 2)])),
    );
    let (vectors, problems) = load_dir(&dir);
    assert_eq!(vectors.len(), 1);
    assert_eq!(problems.len(), 1);
    assert!(
        problems[0]
            .message
            .contains("\"LP-2/a\" is used more than once")
    );
    assert!(problems[0].file.ends_with("LP-2/b.json"));
}

// spec: LP-2-R4
#[test]
fn r4_hex_fields_are_lowercase_hex_everywhere() {
    let mut v = accept("LP-2/a", "00", 1);
    v["input"] = json!({"data_hex": "AB", "nested": [{"key_hex": 5}], "plain": "AB"});
    v["expected"]["output"] = json!({"sig_hex": "0x"});
    assert_eq!(
        errors(&file(&json!([v]))),
        vec![
            "vector 1: input.data_hex must be a lowercase hex string",
            "vector 1: input.nested[0].key_hex must be a lowercase hex string",
            "vector 1: expected.output.sig_hex must be a lowercase hex string",
        ]
    );
    assert!(parse(&file(&json!([reject("LP-2/odd", "abc", "invalid-hex")]))).is_ok());
}

// spec: LP-2-R5
#[test]
fn r5_expected_outcome_output_and_error_code() {
    let with = |expected: Value| {
        let mut v = accept("LP-2/a", "00", 1);
        v["expected"] = expected;
        errors(&file(&json!([v])))
    };
    assert_eq!(
        with(json!({"outcome": "maybe"})),
        vec!["vector 1: \"expected.outcome\" must be \"accept\" or \"reject\""]
    );
    assert_eq!(
        with(json!({"outcome": "accept"})),
        vec!["vector 1: an accepted vector must give \"output\""]
    );
    for bad in [
        json!("Invalid-Hex"),
        json!("invalid_hex"),
        json!(""),
        json!("a--b"),
        json!("-a"),
        json!(4),
    ] {
        assert_eq!(with(json!({"outcome": "reject", "error": bad})).len(), 1);
    }
    assert!(parse(&file(&json!([reject("LP-2/a", "0", "e2e-fail")]))).is_ok());
    assert_eq!(
        with(json!("accept")),
        vec!["vector 1: \"expected\" must be an object"]
    );
}

// --- running ------------------------------------------------------------

fn vector(expected: Expected, operation: &str) -> Vector {
    Vector {
        id: "LP-2/t".into(),
        file: PathBuf::new(),
        spec: vec![],
        operation: operation.into(),
        input: json!({"data_hex": "abc"}),
        expected,
    }
}

// spec: LP-2-R6
#[test]
fn r6_pass_only_on_matching_outcome() {
    let mut reg = Registry::new();
    reg.register("ok", |_| Ok(json!({"a": 1, "b": [1, 2]})));
    reg.register("no", |_| Err("bad".into()));
    let want = Expected::Accept(serde_json::from_str(r#"{"b": [1, 2], "a": 1}"#).unwrap());
    assert_eq!(run_vector(&reg, &vector(want, "ok")), Verdict::Passed);
    assert_eq!(
        run_vector(&reg, &vector(Expected::Accept(json!({"a": 2})), "ok")),
        Verdict::Failed(r#"expected output {"a":2}, got {"a":1,"b":[1,2]}"#.into())
    );
    assert_eq!(
        run_vector(&reg, &vector(Expected::Reject("bad".into()), "ok")),
        Verdict::Failed(
            r#"expected rejection with bad, but it accepted with {"a":1,"b":[1,2]}"#.into()
        )
    );
    assert_eq!(
        run_vector(&reg, &vector(Expected::Reject("bad".into()), "no")),
        Verdict::Passed
    );
    assert_eq!(
        run_vector(&reg, &vector(Expected::Accept(json!(1)), "no")),
        Verdict::Failed("expected acceptance, but it rejected with bad".into())
    );
}

// spec: LP-2-R7
#[test]
fn r7_other_error_code_is_a_mismatch_not_a_failure() {
    let reg = Registry::with_builtins();
    let v = vector(Expected::Reject("too-short".into()), "hex.decode");
    assert_eq!(
        run_vector(&reg, &v),
        Verdict::Mismatch {
            expected: "too-short".into(),
            got: "invalid-hex".into()
        }
    );
    let dir = temp_dir();
    write(
        &dir,
        "LP-2/a.json",
        &file(&json!([reject("LP-2/a", "abc", "too-short")])),
    );
    let (code, out) = run_cli(&[dir.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert!(
        out.contains("MISMATCH LP-2/a: expected error too-short, got invalid-hex"),
        "{out}"
    );
    assert!(
        out.contains("1 passed (1 with a different error code), 0 failed"),
        "{out}"
    );
}

// spec: LP-2-R8
#[test]
fn r8_missing_operation_is_skipped_not_passed() {
    assert_eq!(
        run_vector(
            &Registry::new(),
            &vector(Expected::Accept(json!(1)), "nope")
        ),
        Verdict::Skipped
    );
    let dir = temp_dir();
    let mut v = accept("LP-2/a", "00", 1);
    v["operation"] = json!("record.decode");
    write(&dir, "LP-2/a.json", &file(&json!([v])));
    let (code, out) = run_cli(&[dir.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert!(
        out.contains("SKIP     LP-2/a (operation record.decode not provided)"),
        "{out}"
    );
    assert!(
        out.contains("0 passed (0 with a different error code), 0 failed, 1 skipped"),
        "{out}"
    );
}

// spec: LP-2-R9
#[test]
fn r9_invalid_files_are_reported_by_name() {
    let dir = temp_dir();
    write(&dir, "LP-2/bad.json", "{");
    write(&dir, "LP-2/notes.md", "ignored");
    write(
        &dir,
        "LP-2/good.json",
        &file(&json!([accept("LP-2/a", "00", 1)])),
    );
    std::fs::write(dir.join("LP-2/binary.json"), [0xff, 0xfe]).unwrap();
    let (vectors, problems) = load_dir(&dir);
    assert_eq!(vectors.len(), 1);
    assert_eq!(problems.len(), 2);
    assert!(
        problems
            .iter()
            .any(|p| p.message.starts_with("invalid JSON"))
    );
    assert!(
        problems
            .iter()
            .any(|p| p.message.starts_with("cannot read:"))
    );
    let shown = problems[0].to_string();
    assert!(shown.contains("LP-2") && shown.contains(": "), "{shown}");
    let (_, problems) = load_dir(&dir.join("missing"));
    assert!(problems[0].message.starts_with("cannot read folder"));
    let (code, out) = run_cli(&[dir.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(out.contains("INVALID  "), "{out}");
}

// spec: LP-2-R10
#[test]
fn r10_exit_status() {
    let s = Summary::default();
    assert!(s.ok(false) && s.ok(true));
    assert!(!Summary { failed: 1, ..s }.ok(false));
    assert!(!Summary { problems: 1, ..s }.ok(false));
    assert!(Summary { skipped: 1, ..s }.ok(false));
    assert!(!Summary { skipped: 1, ..s }.ok(true));

    let dir = temp_dir();
    write(
        &dir,
        "LP-2/a.json",
        &file(&json!([accept("LP-2/a", "00", 2)])),
    );
    let (code, out) = run_cli(&[dir.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(out.contains("FAIL     LP-2/a: expected output"), "{out}");

    let dir = temp_dir();
    let mut v = accept("LP-2/a", "00", 1);
    v["operation"] = json!("record.decode");
    write(
        &dir,
        "LP-2/a.json",
        &file(&json!([v, accept("LP-2/b", "00", 1)])),
    );
    let d = dir.to_str().unwrap();
    assert_eq!(run_cli(&[d]).0, 0);
    assert_eq!(run_cli(&[d, "--require-all"]).0, 1);
    assert_eq!(run_cli(&["--require-all", d]).0, 1);
}

#[test]
fn cli_usage_errors_and_default_folder() {
    assert_eq!(
        run_cli(&["--bogus"]),
        (2, "usage: love-vectors [DIR] [--require-all]\n".into())
    );
    assert_eq!(run_cli(&["a", "b"]).0, 2);
    // Run from the crate folder, where spec/vectors does not exist.
    let (code, out) = run_cli(&[]);
    assert_eq!(code, 1);
    assert!(out.contains("spec/vectors: cannot read folder"), "{out}");
}

struct Broken;

impl Write for Broken {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("closed"))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn output_errors_exit_with_two() {
    let dir = temp_dir();
    write(
        &dir,
        "LP-2/a.json",
        &file(&json!([accept("LP-2/a", "00", 1)])),
    );
    let args = vec![dir.to_str().unwrap().to_owned()];
    assert_eq!(cli(&args, &Registry::with_builtins(), &mut Broken), 2);
    assert_eq!(cli(&["-x".to_owned()], &Registry::new(), &mut Broken), 2);
    assert!(Broken.flush().is_ok());
}

#[test]
fn sample_vectors_in_the_repository_pass() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors");
    let args = vec![dir.to_str().unwrap().to_owned(), "--require-all".to_owned()];
    let mut out = Vec::new();
    let code = cli(&args, &Registry::reference(), &mut out);
    let out = String::from_utf8(out).unwrap();
    assert_eq!(code, 0, "{out}");
}

#[test]
fn report_counts_every_kind_of_result() {
    let dir = temp_dir();
    let mut skipped = accept("LP-2/skip", "00", 1);
    skipped["operation"] = json!("record.decode");
    let vectors = json!([
        accept("LP-2/pass-1", "00", 1),
        accept("LP-2/pass-2", "0000", 2),
        reject("LP-2/mismatch", "abc", "too-short"),
        accept("LP-2/fail", "00", 9),
        skipped,
    ]);
    write(&dir, "LP-2/a.json", &file(&vectors));
    write(&dir, "LP-2/bad.json", "{");
    let (summary, text) = report(&dir, &Registry::with_builtins());
    assert_eq!(
        summary,
        Summary {
            passed: 3,
            mismatched: 1,
            failed: 1,
            skipped: 1,
            problems: 1
        }
    );
    assert!(text.ends_with(
        "5 vectors: 3 passed (1 with a different error code), 1 failed, 1 skipped; 1 invalid\n"
    ));
}

#[test]
fn binary_exits_non_zero_on_failure() {
    let dir = temp_dir();
    write(
        &dir,
        "LP-2/a.json",
        &file(&json!([accept("LP-2/a", "00", 9)])),
    );
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_love-vectors"))
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("FAIL     LP-2/a"));
}

#[test]
fn binary_runs_the_samples() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_love-vectors"))
        .arg(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}
