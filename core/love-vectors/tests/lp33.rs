//! The LP-33 operations: every vector in `spec/vectors/LP-33` passes.
//! `LOVE_WRITE_VECTORS=1` regenerates the name vectors.

use std::path::{Path, PathBuf};

use love_identity::name::{self, Style};
use love_vectors::{Registry, Verdict, load_dir, lp33, run_vector};
use serde_json::{Value, json};

#[cfg(test)]
fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/LP-33")
}

#[cfg(test)]
fn registry() -> Registry {
    let mut r = Registry::new();
    lp33::register(&mut r);
    r
}

#[cfg(test)]
fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

#[cfg(test)]
fn derive_vector(id: &str, spec: &[&str], aid: &[u8; 32], style: u64) -> Value {
    let reg = registry();
    let input = json!({"aid_hex": hex(aid), "style": style});
    let out = reg.get("name.derive").unwrap()(&input).unwrap();
    json!({"id": format!("LP-33/{id}"), "spec": spec, "operation": "name.derive",
           "input": input, "expected": {"outcome": "accept", "output": out}})
}

#[cfg(test)]
fn write_vectors() {
    let reg = registry();
    let lists = reg.get("name.lists").unwrap()(&json!({})).unwrap();
    let mut vs = vec![json!({
        "id": "LP-33/name-lists", "spec": ["LP-33-R11"], "operation": "name.lists",
        "description": "BLAKE3 digests of name lists v1",
        "input": {}, "expected": {"outcome": "accept", "output": lists}
    })];
    for i in 0u8..6 {
        let aid = love_crypto::hash::blake3(&[i]);
        for style in 0..3 {
            vs.push(derive_vector(
                &format!("derive-{i}-style-{style}"),
                &["LP-33-R9"],
                &aid,
                style,
            ));
        }
    }
    let blocked = (0u32..1_000_000)
        .map(|i| love_crypto::hash::blake3(&i.to_le_bytes()))
        .find(|aid| {
            let (f, l) = name::candidates(aid, Style::Masculine)[0];
            name::blocked(&format!("{f} {l}"))
        })
        .unwrap();
    let mut v = derive_vector("derive-skips-blocked", &["LP-33-R10"], &blocked, 1);
    let (f, l) = name::candidates(&blocked, Style::Masculine)[0];
    v["description"] = json!(format!(
        "The first candidate, {f} {l}, is on the block-list"
    ));
    vs.push(v);
    vs.push(json!({
        "id": "LP-33/derive-bad-style", "spec": ["LP-33-R8"], "operation": "name.derive",
        "input": {"aid_hex": hex(&[0; 32]), "style": 3},
        "expected": {"outcome": "reject", "error": "bad-style"}
    }));
    std::fs::create_dir_all(dir()).unwrap();
    let file = json!({"format": "love-vector/1", "lp": 33, "vectors": vs});
    let mut text = serde_json::to_string_pretty(&file).unwrap();
    text.push('\n');
    std::fs::write(dir().join("names.json"), text).unwrap();
}

#[test]
fn every_lp33_vector_passes() {
    // spec: LP-33-R8, LP-33-R9, LP-33-R10, LP-33-R11
    if std::env::var_os("LOVE_WRITE_VECTORS").is_some() {
        write_vectors();
    }
    let (vectors, problems) = load_dir(&dir());
    assert!(problems.is_empty(), "{problems:?}");
    assert!(vectors.len() >= 20);
    let reg = registry();
    for v in &vectors {
        assert_eq!(run_vector(&reg, v), Verdict::Passed, "{}", v.id);
    }
}

#[test]
fn malformed_inputs_are_invalid() {
    let reg = registry();
    let derive = reg.get("name.derive").unwrap();
    for input in [
        json!({"style": 0}),
        json!({"aid_hex": "00", "style": 0}),
        json!({"aid_hex": "zz".repeat(32), "style": 0}),
        json!({"aid_hex": "00".repeat(32)}),
    ] {
        assert_eq!(derive(&input), Err("invalid-input".to_owned()), "{input}");
    }
    assert_eq!(
        reg.get("name.lists").unwrap()(&json!([])),
        Err("invalid-input".to_owned())
    );
}
