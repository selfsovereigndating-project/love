//! LP-33 operations, run against `love-identity`.
//!
//! - `name.derive`: input `{"aid_hex", "style"}`, output `{"first", "last",
//!   "tag"}`.
//! - `name.lists`: input `{}`, output the BLAKE3 digests of the name lists:
//!   `{"feminine_hex", "masculine_hex", "neutral_hex", "surnames_hex",
//!   "blocked_hex"}`.
//!
//! Errors: `bad-style`, `invalid-input` (also when `name.lists` gets a
//! non-object input).

use love_identity::name::{self, NameError, Style};
use serde_json::{Value, json};

use crate::Registry;

/// Adds the LP-33 operations to `registry`.
pub fn register(registry: &mut Registry) {
    registry.register("name.derive", name_derive);
    registry.register("name.lists", name_lists);
}

const INVALID: &str = "invalid-input";

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn aid(input: &Value) -> Result<[u8; 32], String> {
    let hex = input
        .get("aid_hex")
        .and_then(Value::as_str)
        .filter(|h| h.len() == 64)
        .ok_or_else(|| INVALID.to_owned())?;
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = hex
            .get(2 * i..2 * i + 2)
            .and_then(|x| u8::from_str_radix(x, 16).ok())
            .ok_or_else(|| INVALID.to_owned())?;
    }
    Ok(out)
}

fn name_derive(input: &Value) -> Result<Value, String> {
    let aid = aid(input)?;
    let style = input
        .get("style")
        .and_then(Value::as_u64)
        .ok_or_else(|| INVALID.to_owned())?;
    let style = Style::from_u64(style).ok_or_else(|| NameError::BadStyle.code().to_owned())?;
    let n = name::derive(&aid, style);
    Ok(json!({ "first": n.first(), "last": n.last(), "tag": n.tag() }))
}

fn name_lists(input: &Value) -> Result<Value, String> {
    if !input.is_object() {
        return Err(INVALID.to_owned());
    }
    let names = [
        "feminine_hex",
        "masculine_hex",
        "neutral_hex",
        "surnames_hex",
        "blocked_hex",
    ];
    let out = names
        .iter()
        .zip(name::list_digests())
        .map(|(k, d)| ((*k).to_owned(), Value::String(to_hex(&d))))
        .collect::<serde_json::Map<_, _>>();
    Ok(Value::Object(out))
}
