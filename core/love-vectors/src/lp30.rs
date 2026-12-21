//! LP-30 operations, run against `love-identity`.
//!
//! - `inception.aid`: input `{"event_hex"}`, an encoded inception event;
//!   output `{"aid_hex"}` if the event is valid.
//! - `inception.verify`: input `{"envelope_hex"}`, a signed inception
//!   event; output `{"aid_hex"}`.
//! - `rotation.satisfies`: input `{"next_hex", "revealed": [{"key_hex"}]}`,
//!   an encoded `next-keys` and encoded composite keys; output
//!   `{"satisfied"}`.
//!
//! - `kel.replay`: input `{"events": [{"envelope_hex"}]}`, a signed
//!   log, inception first; output `{"aid_hex", "seq", "devices",
//!   "deleted"}`.
//!
//! Errors are the codes of [`IdError::code`] and [`KelError::code`], or
//! `invalid-input`.

use love_identity::{
    inception::{self, IdError},
    kel::{Kel, KelError},
};
use love_proto::{
    Record,
    records::{CompositeKey, InceptionEvent, NextKeys},
};
use serde_json::{Value, json};

use crate::Registry;

/// Adds the LP-30 operations to `registry`.
pub fn register(registry: &mut Registry) {
    registry.register("inception.aid", inception_aid);
    registry.register("inception.verify", inception_verify);
    registry.register("rotation.satisfies", rotation_satisfies);
    registry.register("kel.replay", kel_replay);
}

const INVALID: &str = "invalid-input";

fn code(e: &IdError) -> String {
    e.code().to_owned()
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| s.get(i..i + 2).and_then(|b| u8::from_str_radix(b, 16).ok()))
        .collect()
}

fn bytes(v: Option<&Value>) -> Result<Vec<u8>, String> {
    v.and_then(Value::as_str)
        .and_then(from_hex)
        .ok_or_else(|| INVALID.to_owned())
}

fn bad_record(e: love_proto::SchemaError) -> String {
    code(&IdError::Schema(e))
}

fn inception_aid(input: &Value) -> Result<Value, String> {
    let ev = InceptionEvent::decode(&bytes(input.get("event_hex"))?).map_err(bad_record)?;
    inception::validate(&ev).map_err(|e| code(&e))?;
    Ok(json!({ "aid_hex": to_hex(&inception::aid(&ev)) }))
}

/// The network a vector runs on: `net_hex`, 32 bytes.
fn net(input: &Value) -> Result<[u8; 32], String> {
    <[u8; 32]>::try_from(bytes(input.get("net_hex"))?).map_err(|_| INVALID.to_owned())
}

fn inception_verify(input: &Value) -> Result<Value, String> {
    let net = net(input)?;
    let (aid, _) =
        inception::verify(&bytes(input.get("envelope_hex"))?, &net).map_err(|e| code(&e))?;
    Ok(json!({ "aid_hex": to_hex(&aid) }))
}

fn rotation_satisfies(input: &Value) -> Result<Value, String> {
    let next = NextKeys::decode(&bytes(input.get("next_hex"))?).map_err(bad_record)?;
    let revealed = input
        .get("revealed")
        .and_then(Value::as_array)
        .ok_or_else(|| INVALID.to_owned())?
        .iter()
        .map(|k| CompositeKey::decode(&bytes(k.get("key_hex"))?).map_err(bad_record))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({ "satisfied": inception::satisfies(&next, &revealed) }))
}

fn kel_replay(input: &Value) -> Result<Value, String> {
    let net = net(input)?;
    let events = input
        .get("events")
        .and_then(Value::as_array)
        .ok_or_else(|| INVALID.to_owned())?
        .iter()
        .map(|e| bytes(e.get("envelope_hex")))
        .collect::<Result<Vec<_>, _>>()?;
    let kel = Kel::replay(&net, events.iter().map(Vec::as_slice))
        .map_err(|e: KelError| e.code().to_owned())?;
    Ok(json!({
        "aid_hex": to_hex(kel.aid()),
        "seq": kel.seq(),
        "devices": kel.devices().len(),
        "deleted": kel.deleted(),
    }))
}
