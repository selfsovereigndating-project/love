//! LP-52 operations, run against `love-chat`.
//!
//! - `mls-device.check`: input `{"net_hex", "kels", "identity_hex",
//!   "signature_key_hex"}`, where `kels` is a list of logs, each
//!   `{"events": [{"envelope_hex"}]}`, inception first; output
//!   `{"aid_hex", "device_hex"}` if the identity of a leaf's credential names
//!   a device of one of those logs for that key (LP-52-R4, R6, R7).
//!
//! Errors are the codes of [`CredentialError::code`], a code of
//! `KelError::code` for a log that does not replay, or `invalid-input`.

use std::collections::BTreeMap;

use love_chat::device::{self, CredentialError};
use love_identity::kel::Kel;
use serde_json::{Value, json};

use crate::Registry;

/// Adds the LP-52 operations to `registry`.
pub fn register(registry: &mut Registry) {
    registry.register("mls-device.check", check);
}

const INVALID: &str = "invalid-input";

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn bytes(v: Option<&Value>) -> Result<Vec<u8>, String> {
    v.and_then(Value::as_str)
        .and_then(|s| hex::decode(s).ok())
        .ok_or_else(|| INVALID.to_owned())
}

fn list(v: Option<&Value>) -> Result<&Vec<Value>, String> {
    v.and_then(Value::as_array)
        .ok_or_else(|| INVALID.to_owned())
}

fn check(input: &Value) -> Result<Value, String> {
    let net = <[u8; 32]>::try_from(bytes(input.get("net_hex"))?).map_err(|_| INVALID.to_owned())?;
    let mut kels = BTreeMap::new();
    for log in list(input.get("kels"))? {
        let events = list(log.get("events"))?
            .iter()
            .map(|e| bytes(e.get("envelope_hex")))
            .collect::<Result<Vec<_>, _>>()?;
        let kel =
            Kel::replay(&net, events.iter().map(Vec::as_slice)).map_err(|e| e.code().to_owned())?;
        kels.insert(*kel.aid(), kel);
    }
    let identity = bytes(input.get("identity_hex"))?;
    let key = bytes(input.get("signature_key_hex"))?;
    let member = device::check(&identity, &key, &net, &kels)
        .map_err(|e: CredentialError| e.code().to_owned())?;
    Ok(json!({
        "aid_hex": to_hex(&member.aid),
        "device_hex": to_hex(&member.device),
    }))
}
