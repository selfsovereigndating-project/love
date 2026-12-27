//! Reference runner for the spec's test vectors (LP-2).
//!
//! Vector files live in `spec/vectors/LP-<n>/*.json`. The runner loads and
//! validates them ([`load_dir`]), runs each vector's operation from a
//! [`Registry`] ([`run_vector`]), and reports passes, error-code mismatches,
//! failures and skipped vectors ([`cli`]). Crates add their own operations to
//! the registry as they implement LPs; until then those vectors are skipped.

pub mod lp10;
pub mod lp20;
pub mod lp21;
pub mod lp30;
pub mod lp31;
pub mod lp33;
pub mod lp40;
pub mod lp51;
pub mod lp52;
pub mod lp60;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

/// The `format` value every vector file must declare (LP-2-R1).
pub const FORMAT: &str = "love-vector/1";

/// An operation under test: takes the vector's `input` and returns the
/// output, or an error code when it rejects the input.
pub type Operation = fn(&Value) -> Result<Value, String>;

/// Operations an implementation provides, by name.
#[derive(Debug, Clone, Default)]
pub struct Registry {
    ops: BTreeMap<String, Operation>,
}

impl Registry {
    /// A registry with no operations.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A registry holding the operations every runner provides: `hex.decode`.
    #[must_use]
    pub fn with_builtins() -> Self {
        let mut registry = Self::new();
        registry.register("hex.decode", hex_decode);
        registry
    }

    /// The reference registry: the built-ins and every operation this
    /// repository implements (LP-10, LP-20, LP-21, LP-30, LP-31, LP-33, LP-40, LP-51, LP-52, LP-60).
    #[must_use]
    pub fn reference() -> Self {
        let mut registry = Self::with_builtins();
        lp10::register(&mut registry);
        lp20::register(&mut registry);
        lp21::register(&mut registry);
        lp30::register(&mut registry);
        lp31::register(&mut registry);
        lp33::register(&mut registry);
        lp40::register(&mut registry);
        lp51::register(&mut registry);
        lp52::register(&mut registry);
        lp60::register(&mut registry);
        registry
    }

    /// Adds or replaces the operation called `name`.
    pub fn register(&mut self, name: &str, op: Operation) {
        self.ops.insert(name.to_owned(), op);
    }

    /// The operation called `name`, if provided.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<Operation> {
        self.ops.get(name).copied()
    }
}

/// The built-in `hex.decode` operation (LP-2, Test vectors).
///
/// Input `{"data_hex": "..."}`, output `{"length": <bytes>}`.
///
/// # Errors
///
/// `invalid-input` when `data_hex` is missing or not a string; `invalid-hex`
/// when it has an odd number of digits or a character outside `0-9a-f`.
///
/// # Examples
///
/// ```
/// use serde_json::json;
/// let out = love_vectors::hex_decode(&json!({"data_hex": "00ff"}));
/// assert_eq!(out, Ok(json!({"length": 2})));
/// ```
pub fn hex_decode(input: &Value) -> Result<Value, String> {
    let hex = input
        .get("data_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| "invalid-input".to_owned())?;
    if hex.len() % 2 != 0 || !is_lower_hex(hex) {
        return Err("invalid-hex".to_owned());
    }
    Ok(json!({ "length": hex.len() / 2 }))
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// What a vector expects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expected {
    /// The implementation accepts and returns this output.
    Accept(Value),
    /// The implementation rejects with this error code.
    Reject(String),
}

/// One test vector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vector {
    /// Unique ID, `LP-<n>/<name>`.
    pub id: String,
    /// File the vector came from.
    pub file: PathBuf,
    /// Requirement IDs the vector checks.
    pub spec: Vec<String>,
    /// Name of the operation to run.
    pub operation: String,
    /// Input passed to the operation.
    pub input: Value,
    /// Expected outcome.
    pub expected: Expected,
}

/// The result of running one vector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The outcome matched.
    Passed,
    /// Rejected as expected, but with a different error code (LP-2-R7).
    Mismatch {
        /// The error code the vector expects.
        expected: String,
        /// The error code the implementation gave.
        got: String,
    },
    /// The outcome did not match; the text says how.
    Failed(String),
    /// The implementation does not provide the operation (LP-2-R8).
    Skipped,
}

/// Runs one vector against the registry (LP-2-R6 to R8).
#[must_use]
pub fn run_vector(registry: &Registry, vector: &Vector) -> Verdict {
    let Some(op) = registry.get(&vector.operation) else {
        return Verdict::Skipped;
    };
    match (op(&vector.input), &vector.expected) {
        (Ok(got), Expected::Accept(want)) if got == *want => Verdict::Passed,
        (Ok(got), Expected::Accept(want)) => {
            Verdict::Failed(format!("expected output {want}, got {got}"))
        }
        (Ok(got), Expected::Reject(code)) => Verdict::Failed(format!(
            "expected rejection with {code}, but it accepted with {got}"
        )),
        (Err(got), Expected::Reject(code)) if got == *code => Verdict::Passed,
        (Err(got), Expected::Reject(code)) => Verdict::Mismatch {
            expected: code.clone(),
            got,
        },
        (Err(got), Expected::Accept(_)) => {
            Verdict::Failed(format!("expected acceptance, but it rejected with {got}"))
        }
    }
}

/// A problem with a vector file (LP-2-R9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileProblem {
    /// The file.
    pub file: PathBuf,
    /// What is wrong with it.
    pub message: String,
}

impl fmt::Display for FileProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.file.display(), self.message)
    }
}

/// Parses and validates one vector file (LP-2-R1 to R5).
///
/// `path` must be `.../LP-<n>/<topic>.json`; its folder gives the LP number.
///
/// # Errors
///
/// Every rule the file breaks, as messages.
pub fn parse_file(path: &Path, text: &str) -> Result<Vec<Vector>, Vec<String>> {
    let folder_lp = path
        .parent()
        .and_then(Path::file_name)
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_prefix("LP-"))
        .and_then(|n| n.parse::<u64>().ok());
    let Some(folder_lp) = folder_lp else {
        return Err(vec![
            "file must be in a folder named LP-<number>".to_owned(),
        ]);
    };
    let root: Value = serde_json::from_str(text).map_err(|e| vec![format!("invalid JSON: {e}")])?;
    let Some(root) = root.as_object() else {
        return Err(vec!["top level must be a JSON object".to_owned()]);
    };
    let mut errors = Vec::new();
    if root.get("format").and_then(Value::as_str) != Some(FORMAT) {
        errors.push(format!("\"format\" must be \"{FORMAT}\""));
    }
    if root.get("lp").and_then(Value::as_u64) != Some(folder_lp) {
        errors.push(format!(
            "\"lp\" must be {folder_lp}, the number of its folder"
        ));
    }
    let items = match root.get("vectors").and_then(Value::as_array) {
        Some(items) if !items.is_empty() => items.as_slice(),
        _ => {
            errors.push("\"vectors\" must be a non-empty array".to_owned());
            &[]
        }
    };
    let mut vectors = Vec::new();
    for (i, item) in items.iter().enumerate() {
        match parse_vector(item, folder_lp) {
            Ok((id, spec, operation, input, expected)) => vectors.push(Vector {
                id,
                file: path.to_owned(),
                spec,
                operation,
                input,
                expected,
            }),
            Err(e) => errors.extend(e.into_iter().map(|m| format!("vector {}: {m}", i + 1))),
        }
    }
    if errors.is_empty() {
        Ok(vectors)
    } else {
        Err(errors)
    }
}

type Parts = (String, Vec<String>, String, Value, Expected);

fn parse_vector(item: &Value, lp: u64) -> Result<Parts, Vec<String>> {
    let Some(obj) = item.as_object() else {
        return Err(vec!["must be an object".to_owned()]);
    };
    let mut errors = Vec::new();
    let id = string_field(obj, "id", &mut errors);
    if !id.is_empty() && !id.starts_with(&format!("LP-{lp}/")) {
        errors.push(format!("id {id:?} must start with \"LP-{lp}/\""));
    }
    let operation = string_field(obj, "operation", &mut errors);
    let spec: Vec<String> = obj
        .get("spec")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let spec_len = obj
        .get("spec")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    if spec.is_empty() || spec.len() != spec_len {
        errors.push("\"spec\" must be a non-empty array of requirement IDs".to_owned());
    }
    let input = obj.get("input").cloned().unwrap_or_else(|| {
        errors.push("\"input\" is missing".to_owned());
        Value::Null
    });
    check_hex_fields(&input, "input", &mut errors);
    let expected = parse_expected(obj.get("expected"), &mut errors);
    if let Some(Expected::Accept(output)) = &expected {
        check_hex_fields(output, "expected.output", &mut errors);
    }
    match expected {
        Some(expected) if errors.is_empty() => Ok((id, spec, operation, input, expected)),
        _ => Err(errors),
    }
}

fn string_field(obj: &Map<String, Value>, name: &str, errors: &mut Vec<String>) -> String {
    match obj.get(name).and_then(Value::as_str) {
        Some(s) if !s.is_empty() => s.to_owned(),
        _ => {
            errors.push(format!("\"{name}\" must be a non-empty string"));
            String::new()
        }
    }
}

fn parse_expected(value: Option<&Value>, errors: &mut Vec<String>) -> Option<Expected> {
    let Some(obj) = value.and_then(Value::as_object) else {
        errors.push("\"expected\" must be an object".to_owned());
        return None;
    };
    match obj.get("outcome").and_then(Value::as_str) {
        Some("accept") => {
            if let Some(output) = obj.get("output") {
                Some(Expected::Accept(output.clone()))
            } else {
                errors.push("an accepted vector must give \"output\"".to_owned());
                None
            }
        }
        Some("reject") => match obj.get("error").and_then(Value::as_str) {
            Some(code) if is_error_code(code) => Some(Expected::Reject(code.to_owned())),
            _ => {
                errors.push(
                    "a rejected vector must give an \"error\" code in lowercase words joined by hyphens"
                        .to_owned(),
                );
                None
            }
        },
        _ => {
            errors.push("\"expected.outcome\" must be \"accept\" or \"reject\"".to_owned());
            None
        }
    }
}

fn is_error_code(code: &str) -> bool {
    !code.is_empty()
        && code.split('-').all(|w| {
            !w.is_empty()
                && w.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}

/// Binary data must be lowercase hex in `*_hex` fields (LP-2-R4). Only the
/// characters are checked, so rejection vectors can use odd-length strings.
fn check_hex_fields(value: &Value, at: &str, errors: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, v) in map {
                let here = format!("{at}.{key}");
                if key.ends_with("_hex") {
                    match v.as_str() {
                        Some(s) if is_lower_hex(s) => {}
                        _ => errors.push(format!("{here} must be a lowercase hex string")),
                    }
                } else {
                    check_hex_fields(v, &here, errors);
                }
            }
        }
        Value::Array(items) => {
            for (i, v) in items.iter().enumerate() {
                check_hex_fields(v, &format!("{at}[{i}]"), errors);
            }
        }
        _ => {}
    }
}

/// Loads every `*.json` file under `dir`, recursively and in path order.
///
/// Returns the valid vectors and the problems found: invalid files and
/// duplicate IDs (LP-2-R3, R9).
#[must_use]
pub fn load_dir(dir: &Path) -> (Vec<Vector>, Vec<FileProblem>) {
    let mut files = Vec::new();
    let mut problems = Vec::new();
    collect_json(dir, &mut files, &mut problems);
    files.sort();
    let mut vectors: Vec<Vector> = Vec::new();
    let mut seen = BTreeSet::new();
    for file in files {
        let parsed = std::fs::read_to_string(&file)
            .map_err(|e| vec![format!("cannot read: {e}")])
            .and_then(|text| parse_file(&file, &text));
        match parsed {
            Ok(found) => {
                for v in found {
                    if seen.insert(v.id.clone()) {
                        vectors.push(v);
                    } else {
                        problems.push(FileProblem {
                            file: v.file.clone(),
                            message: format!("vector id {:?} is used more than once", v.id),
                        });
                    }
                }
            }
            Err(messages) => problems.extend(messages.into_iter().map(|message| FileProblem {
                file: file.clone(),
                message,
            })),
        }
    }
    (vectors, problems)
}

fn collect_json(dir: &Path, files: &mut Vec<PathBuf>, problems: &mut Vec<FileProblem>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            problems.push(FileProblem {
                file: dir.to_owned(),
                message: format!("cannot read folder: {e}"),
            });
            return;
        }
    };
    for path in entries.filter_map(Result::ok).map(|e| e.path()) {
        if path.is_dir() {
            collect_json(&path, files, problems);
        } else if path.extension().is_some_and(|e| e == "json") {
            files.push(path);
        }
    }
}

/// Totals of one run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Summary {
    /// Vectors whose outcome matched, error-code mismatches included.
    pub passed: usize,
    /// Rejections with a different error code than expected.
    pub mismatched: usize,
    /// Vectors whose outcome did not match.
    pub failed: usize,
    /// Vectors whose operation is not provided.
    pub skipped: usize,
    /// Invalid files and duplicate IDs.
    pub problems: usize,
}

impl Summary {
    /// Whether the run succeeded (LP-2-R10): no failures and no problems,
    /// and with `require_all` no skipped vectors either.
    #[must_use]
    pub fn ok(&self, require_all: bool) -> bool {
        self.failed == 0 && self.problems == 0 && !(require_all && self.skipped > 0)
    }
}

/// Runs the command line `[DIR] [--require-all]`, writing the report to `out`.
///
/// `DIR` defaults to `spec/vectors`. Returns the exit status: 0 on success,
/// 1 when vectors fail or files are invalid, 2 on a usage or output error.
pub fn cli(args: &[String], registry: &Registry, out: &mut dyn Write) -> u8 {
    let mut require_all = false;
    let mut dir = None;
    for arg in args {
        match arg.as_str() {
            "--require-all" => require_all = true,
            a if a.starts_with('-') || dir.is_some() => {
                // The exit status is 2 whether or not the usage line could be written.
                let _ = writeln!(out, "usage: love-vectors [DIR] [--require-all]");
                return 2;
            }
            a => dir = Some(PathBuf::from(a)),
        }
    }
    let dir = dir.unwrap_or_else(|| PathBuf::from("spec/vectors"));
    let (summary, text) = report(&dir, registry);
    match out.write_all(text.as_bytes()) {
        Err(_) => 2,
        Ok(()) if summary.ok(require_all) => 0,
        Ok(()) => 1,
    }
}

/// Runs every vector under `dir` and returns the totals with the report text.
#[must_use]
pub fn report(dir: &Path, registry: &Registry) -> (Summary, String) {
    let (vectors, problems) = load_dir(dir);
    let mut s = Summary {
        problems: problems.len(),
        ..Summary::default()
    };
    let mut lines: Vec<String> = problems.iter().map(|p| format!("INVALID  {p}")).collect();
    for v in &vectors {
        lines.push(match run_vector(registry, v) {
            Verdict::Passed => {
                s.passed += 1;
                format!("PASS     {}", v.id)
            }
            Verdict::Mismatch { expected, got } => {
                s.passed += 1;
                s.mismatched += 1;
                format!("MISMATCH {}: expected error {expected}, got {got}", v.id)
            }
            Verdict::Failed(why) => {
                s.failed += 1;
                format!("FAIL     {}: {why}", v.id)
            }
            Verdict::Skipped => {
                s.skipped += 1;
                format!("SKIP     {} (operation {} not provided)", v.id, v.operation)
            }
        });
    }
    lines.push(format!(
        "{} vectors: {} passed ({} with a different error code), {} failed, {} skipped; {} invalid",
        vectors.len(),
        s.passed,
        s.mismatched,
        s.failed,
        s.skipped,
        s.problems
    ));
    let mut text = lines.join("\n");
    text.push('\n');
    (s, text)
}
