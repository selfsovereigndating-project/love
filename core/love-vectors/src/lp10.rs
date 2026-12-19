//! LP-10 operations, run against `love-proto`.
//!
//! - `record.expiry`: input `{"type", "now", "exp"?}`, output `{}`.
//! - `tombstone.check`: input `{"type", "now", "exp"?}` for a tombstone
//!   deleting a record of `type`, output `{}`.
//! - `record.replace`: input `{"incoming_seq", "incoming_digest_hex",
//!   "current_seq"?, "current_digest_hex"?, "deleted_up_to"?}`, output
//!   `{"decision": "take" | "keep"}`.
//!
//! Errors are the codes of [`LifetimeError::code`], or `invalid-input`.

use love_proto::{
    lifetime::{self, LifetimeError, Replace},
    records::{Header, Tombstone},
};
use serde_json::{Value, json};

use crate::Registry;

/// Adds the LP-10 operations to `registry`.
pub fn register(registry: &mut Registry) {
    registry.register("record.expiry", record_expiry);
    registry.register("tombstone.check", tombstone_check);
    registry.register("record.replace", record_replace);
}

const INVALID: &str = "invalid-input";

fn code(e: LifetimeError) -> String {
    e.code().to_owned()
}

fn uint(input: &Value, name: &str) -> Result<Option<u64>, String> {
    match input.get(name) {
        None => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| INVALID.to_owned()),
    }
}

fn required(v: Option<u64>) -> Result<u64, String> {
    v.ok_or_else(|| INVALID.to_owned())
}

fn text<'a>(input: &'a Value, name: &str) -> Result<&'a str, String> {
    input
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| INVALID.to_owned())
}

fn digest(input: &Value, name: &str) -> Result<[u8; 32], String> {
    let hex = text(input, name)?;
    let bytes: Option<Vec<u8>> = (0..hex.len())
        .step_by(2)
        .map(|i| {
            hex.get(i..i + 2)
                .and_then(|b| u8::from_str_radix(b, 16).ok())
        })
        .collect();
    bytes
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(|| INVALID.to_owned())
}

fn record_expiry(input: &Value) -> Result<Value, String> {
    let name = text(input, "type")?;
    let now = required(uint(input, "now")?)?;
    lifetime::check_expiry(name, uint(input, "exp")?, now)
        .map(|()| json!({}))
        .map_err(code)
}

fn tombstone_check(input: &Value) -> Result<Value, String> {
    let t = Tombstone {
        hdr: Header {
            v: 0,
            net: [0; 32],
            seq: 0,
            exp: uint(input, "exp")?,
        },
        aid: [0; 32],
        r#type: text(input, "type")?.to_owned(),
        target_seq: 0,
    };
    let now = required(uint(input, "now")?)?;
    lifetime::check_tombstone(&t, now)
        .map(|()| json!({}))
        .map_err(code)
}

fn record_replace(input: &Value) -> Result<Value, String> {
    let incoming = (
        required(uint(input, "incoming_seq")?)?,
        digest(input, "incoming_digest_hex")?,
    );
    let current = match uint(input, "current_seq")? {
        None => None,
        Some(seq) => Some((seq, digest(input, "current_digest_hex")?)),
    };
    let decision = lifetime::replace(
        current.as_ref().map(|(s, d)| (*s, d)),
        (incoming.0, &incoming.1),
        uint(input, "deleted_up_to")?,
    )
    .map_err(code)?;
    Ok(json!({ "decision": match decision {
        Replace::Take => "take",
        Replace::Keep => "keep",
    }}))
}
