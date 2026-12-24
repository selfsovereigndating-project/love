//! LP-60 operations, run against `love-safety`.
//!
//! - `label.view`: input `{"net_hex", "labelers": [{"events":
//!   [{"envelope_hex"}]}], "labels": [{"envelope_hex"}], "now", "aid_hex",
//!   "n_bind_hex"}`: the logs of the labelers subscribed to, signed labels
//!   accepted in order at `now`, and a card's signer and binding
//!   nullifier. Output `{"hidden", "kept", "labels": [{"labeler_hex",
//!   "seq", "exp", "reason", "appeal", "status"}]}`: whether the card is
//!   hidden, how many labels are kept, and the labels that hide it, with
//!   `status` null when no appeal is recorded.
//!
//! Errors are the codes of [`LabelError::code`] and [`KelError::code`], or
//! `invalid-input`.

use love_identity::kel::{Kel, KelError};
use love_safety::label::{Checked, LabelError, Labels, Status};
use serde_json::{Value, json};

use crate::Registry;

/// Adds the LP-60 operations to `registry`.
pub fn register(registry: &mut Registry) {
    registry.register("label.view", label_view);
}

const INVALID: &str = "invalid-input";

fn bytes(v: Option<&Value>) -> Result<Vec<u8>, String> {
    v.and_then(Value::as_str)
        .and_then(|s| hex::decode(s).ok())
        .ok_or_else(|| INVALID.to_owned())
}

fn digest(v: Option<&Value>) -> Result<[u8; 32], String> {
    <[u8; 32]>::try_from(bytes(v)?).map_err(|_| INVALID.to_owned())
}

fn list<'a>(input: &'a Value, name: &str) -> Result<&'a Vec<Value>, String> {
    input
        .get(name)
        .and_then(Value::as_array)
        .ok_or_else(|| INVALID.to_owned())
}

fn envelopes(input: &Value, name: &str) -> Result<Vec<Vec<u8>>, String> {
    list(input, name)?
        .iter()
        .map(|e| bytes(e.get("envelope_hex")))
        .collect()
}

fn code(e: LabelError) -> String {
    e.code().to_owned()
}

fn shown(l: &Checked) -> Value {
    json!({
        "labeler_hex": hex::encode(l.labeler),
        "seq": l.seq,
        "exp": l.exp,
        "reason": l.reason.name(),
        "appeal": l.appeal,
        "status": l.status.map(Status::name),
    })
}

fn label_view(input: &Value) -> Result<Value, String> {
    let net = digest(input.get("net_hex"))?;
    let now = input
        .get("now")
        .and_then(Value::as_u64)
        .ok_or_else(|| INVALID.to_owned())?;
    let (aid, n_bind) = (
        digest(input.get("aid_hex"))?,
        digest(input.get("n_bind_hex"))?,
    );
    let mut labels = Labels::new(net);
    for labeler in list(input, "labelers")? {
        let events = envelopes(labeler, "events")?;
        let kel = Kel::replay(&net, events.iter().map(Vec::as_slice))
            .map_err(|e: KelError| e.code().to_owned())?;
        labels.subscribe(kel).map_err(code)?;
    }
    for envelope in envelopes(input, "labels")? {
        labels.accept(&envelope, now).map_err(code)?;
    }
    let hiding = labels.hiding(&aid, &n_bind, now);
    Ok(json!({
        "hidden": !hiding.is_empty(),
        "kept": labels.len(),
        "labels": hiding.into_iter().map(shown).collect::<Vec<_>>(),
    }))
}
