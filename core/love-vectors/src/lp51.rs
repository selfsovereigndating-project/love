//! LP-51 operations, run against `love-mailbox`.
//!
//! - `mailbox.address`: input `{"net_hex", "key_hex"}`, a `composite-key`;
//!   output `{"inbox_hex"}` (LP-51-R1).
//! - `mailbox.rank`: input `{"net_hex", "inbox_hex", "nodes"}`, node IDs
//!   as hex strings; output `{"ranking", "store", "fetch"}` (LP-51-R2 to
//!   R4).
//! - `mailbox.envelope`: input `{"now", "envelope_hex"}`; output
//!   `{"id_hex"}` for an envelope valid at `now` (LP-51-R5).
//! - `mailbox.auth`: input `{"net_hex", "anchor_hex", "now", "auth_hex"}`;
//!   output `{"inbox_hex"}` for an authorized request (LP-51-R10).
//! - `mailbox.pad`: input `{"message_hex", "overhead"}`; output
//!   `{"len", "blake3_hex"}` of the padded plaintext (LP-51-R6, R7).
//! - `mailbox.unpad`: input `{"plaintext_hex"}`; output `{"message_hex"}`
//!   (LP-51-R7).
//! - `mailbox.request`: input `{"request_hex"}`; output `{"op"}`, `store`,
//!   `fetch` or `ack` (LP-51-R9).
//!
//! Errors are the codes of [`MailboxError::code`], `padding` for an
//! invalid padding, or `invalid-input`.

use love_crypto::hash::blake3;
use love_mailbox::{
    MailboxError, pad,
    place::{fetch_set, rank, replicas},
    wire::{self, Op, Request},
};
use love_proto::{
    Record,
    records::{CompositeKey, MailboxEnvelope},
};
use serde_json::{Value, json};

use crate::Registry;

/// Adds the LP-51 operations to `registry`.
pub fn register(registry: &mut Registry) {
    registry.register("mailbox.address", address);
    registry.register("mailbox.rank", ranking);
    registry.register("mailbox.envelope", envelope);
    registry.register("mailbox.auth", auth);
    registry.register("mailbox.pad", padded);
    registry.register("mailbox.unpad", unpadded);
    registry.register("mailbox.request", request);
}

const INVALID: &str = "invalid-input";

fn code(e: MailboxError) -> String {
    e.code().to_owned()
}

fn bytes(input: &Value, name: &str) -> Result<Vec<u8>, String> {
    input
        .get(name)
        .and_then(Value::as_str)
        .and_then(|s| ::hex::decode(s).ok())
        .ok_or_else(|| INVALID.to_owned())
}

fn digest(input: &Value, name: &str) -> Result<[u8; 32], String> {
    bytes(input, name)?
        .try_into()
        .map_err(|_| INVALID.to_owned())
}

fn number(input: &Value, name: &str) -> Result<u64, String> {
    input
        .get(name)
        .and_then(Value::as_u64)
        .ok_or_else(|| INVALID.to_owned())
}

fn hexes(nodes: &[[u8; 32]]) -> Vec<String> {
    nodes.iter().map(::hex::encode).collect()
}

fn address(input: &Value) -> Result<Value, String> {
    let net = digest(input, "net_hex")?;
    let key = CompositeKey::decode(&bytes(input, "key_hex")?)
        .map_err(|_| code(MailboxError::Malformed))?;
    let inbox = wire::address(&net, &key).map_err(code)?;
    Ok(json!({ "inbox_hex": ::hex::encode(inbox) }))
}

fn ranking(input: &Value) -> Result<Value, String> {
    let (net, inbox) = (digest(input, "net_hex")?, digest(input, "inbox_hex")?);
    let nodes = input
        .get("nodes")
        .and_then(Value::as_array)
        .ok_or_else(|| INVALID.to_owned())?
        .iter()
        .map(|v| {
            v.as_str()
                .and_then(|s| ::hex::decode(s).ok())
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| INVALID.to_owned())
        })
        .collect::<Result<Vec<[u8; 32]>, _>>()?;
    let ranked = rank(&net, &inbox, &nodes);
    Ok(json!({
        "ranking": hexes(&ranked),
        "store": hexes(replicas(&ranked)),
        "fetch": hexes(fetch_set(&ranked)),
    }))
}

fn envelope(input: &Value) -> Result<Value, String> {
    let now = number(input, "now")?;
    let envelope = MailboxEnvelope::decode(&bytes(input, "envelope_hex")?)
        .map_err(|_| code(MailboxError::Malformed))?;
    let id = wire::check_envelope(&envelope, now).map_err(code)?;
    Ok(json!({ "id_hex": ::hex::encode(id) }))
}

fn auth(input: &Value) -> Result<Value, String> {
    let (net, anchor) = (digest(input, "net_hex")?, digest(input, "anchor_hex")?);
    let now = number(input, "now")?;
    let inbox = wire::check_auth(&bytes(input, "auth_hex")?, &net, &anchor, now).map_err(code)?;
    Ok(json!({ "inbox_hex": ::hex::encode(inbox) }))
}

fn padded(input: &Value) -> Result<Value, String> {
    let message = bytes(input, "message_hex")?;
    let overhead = usize::try_from(number(input, "overhead")?).unwrap_or(usize::MAX);
    let plain = pad::pad(&message, overhead).map_err(code)?;
    Ok(json!({ "len": plain.len(), "blake3_hex": ::hex::encode(blake3(&plain)) }))
}

fn unpadded(input: &Value) -> Result<Value, String> {
    let plain = bytes(input, "plaintext_hex")?;
    let message = pad::unpad(&plain).ok_or_else(|| "padding".to_owned())?;
    Ok(json!({ "message_hex": ::hex::encode(message) }))
}

fn request(input: &Value) -> Result<Value, String> {
    let request = Request::decode(&bytes(input, "request_hex")?).map_err(code)?;
    let op = match request.op() {
        Op::Store => "store",
        Op::Fetch => "fetch",
        Op::Ack => "ack",
    };
    Ok(json!({ "op": op }))
}
