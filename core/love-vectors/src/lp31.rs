//! LP-31 operations, run against `love-zk`.
//!
//! - `registry.root`: input `{"epoch_len", "epoch", "entries": [{"n_doc_hex",
//!   "c_hex", "epoch", "exp"?}]}`; output `{"root_hex", "count",
//!   "state_hex"}`, the root and leaf count of the tree of `epoch` and its
//!   state digest (LP-31-R42).
//! - `registry.state`: input `{"entries"}` as for `registry.root`; output
//!   `{"sum_hex", "state_hex"}`, the lane sum of exactly those entries and
//!   its digest (LP-31-R42).
//! - `registry.prove`: as `registry.root`, plus `key_hex`; output
//!   `{"root_hex", "siblings", "end"}`, with `end` `null` or
//!   `{"key_hex", "value_hex"}`.
//! - `smt.verify`: input `{"root_hex", "key_hex", "siblings", "end"}`;
//!   output `{"member"}`, plus `value_hex` for a member.
//! - `registry.first-epoch`: input `{"epoch_len", "effective", "logged"}`;
//!   output `{"epoch"}`.
//! - `dsc.key-hash`: input `{"point_hex"}`; output `{"key_hash_hex"}`.
//! - `epoch.final`: input `{"net_hex", "anchors": [key_hex], "epoch",
//!   "roots": [envelope_hex]}`, the encoded `composite-key`s of the anchor
//!   set and signed `epoch-root` records in arrival order (records that do
//!   not check are ignored); output `{"final"}`, `null` or `{"root_hex",
//!   "state_hex", "count", "trust", "base"}`, `base` `null` when the root
//!   builds on no final epoch (LP-31-R40).
//! - `registry.id`: input `{"registration_hex"}`, a canonical
//!   `registration`; output `{"id_hex"}`.
//! - `registry.sum`: input `{"ids": [id_hex]}`, a set of registration IDs
//!   in any order; output `{"count", "sum_hex"}`.
//! - `registry.request`: input `{"request_hex"}`; output `{"op"}` for a
//!   valid `registry-request`, else the error `invalid-request`.
//! - `registry.response`: input `{"op", "response_hex"}`; output
//!   `{"status"}` for a well-formed answer to a request of `op`, else the
//!   error `invalid-response`.
//!
//! Entries may carry `issuer_hex`, and `registry.root` and `registry.prove`
//! may carry `revoked`: `[{"issuer_hex", "epoch"}]`.
//!
//! Errors: the codes of [`RegistryError::code`] and [`ProofError::code`],
//! and `invalid-input`.

use love_proto::{
    Record,
    records::{CompositeKey, Registration, RegistryRequest, RegistryResponse},
};
use love_zk::{
    carriage,
    epoch::{AnchorSet, Finality},
    registry::{Entry, NEVER, Registry, RegistryError},
    smt::{End, Proof, ProofError, Tree},
    state::State,
    synthetic,
};
use serde_json::{Value, json};

use crate::Registry as Ops;

/// Adds the LP-31 operations to `registry`.
pub fn register(registry: &mut Ops) {
    registry.register("registry.root", registry_root);
    registry.register("registry.state", registry_state);
    registry.register("registry.prove", registry_prove);
    registry.register("smt.verify", smt_verify);
    registry.register("registry.first-epoch", first_epoch);
    registry.register("dsc.key-hash", dsc_key_hash);
    registry.register("epoch.final", epoch_final);
    registry.register("registry.id", registration_id);
    registry.register("registry.sum", registry_sum);
    registry.register("registry.request", registry_request);
    registry.register("registry.response", registry_response);
}

const INVALID: &str = "invalid-input";

fn invalid() -> String {
    INVALID.to_owned()
}

fn uint(input: &Value, name: &str) -> Result<u64, String> {
    input.get(name).and_then(Value::as_u64).ok_or_else(invalid)
}

fn hex32(v: &Value) -> Result<[u8; 32], String> {
    v.as_str()
        .and_then(|h| hex::decode(h).ok())
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(invalid)
}

fn digest(input: &Value, name: &str) -> Result<[u8; 32], String> {
    input.get(name).ok_or_else(invalid).and_then(hex32)
}

fn entry(v: &Value) -> Result<Entry, String> {
    let exp = match v.get("exp") {
        None => NEVER,
        Some(e) => e.as_u64().ok_or_else(invalid)?,
    };
    let issuer = v.get("issuer_hex").map(hex32).transpose()?;
    Ok(Entry {
        n_doc: digest(v, "n_doc_hex")?,
        c: digest(v, "c_hex")?,
        epoch: uint(v, "epoch")?,
        exp,
        issuer,
    })
}

fn code(e: RegistryError) -> String {
    e.code().to_owned()
}

fn tree(input: &Value) -> Result<Tree, String> {
    registry(input)?.tree(uint(input, "epoch")?).map_err(code)
}

fn registry(input: &Value) -> Result<Registry, String> {
    let mut reg = Registry::new(uint(input, "epoch_len")?).map_err(code)?;
    let entries = input
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?;
    for e in entries {
        reg.insert(entry(e)?).map_err(code)?;
    }
    let revoked = match input.get("revoked") {
        None => &[][..],
        Some(r) => r.as_array().ok_or_else(invalid)?,
    };
    for r in revoked {
        reg.revoke(digest(r, "issuer_hex")?, uint(r, "epoch")?)
            .map_err(code)?;
    }
    Ok(reg)
}

fn registry_root(input: &Value) -> Result<Value, String> {
    let reg = registry(input)?;
    let epoch = uint(input, "epoch")?;
    let t = reg.tree(epoch).map_err(code)?;
    // An epoch with a tree has a start, so it has a state digest too.
    let state = reg.state(epoch).unwrap_or_default();
    Ok(json!({
        "root_hex": hex::encode(t.root()),
        "count": t.len(),
        "state_hex": hex::encode(state),
    }))
}

fn registry_state(input: &Value) -> Result<Value, String> {
    let mut state = State::new();
    for e in input
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?
    {
        state.add(&entry(e)?);
    }
    Ok(json!({
        "sum_hex": hex::encode(state.sum()),
        "state_hex": hex::encode(state.digest()),
    }))
}

fn registry_prove(input: &Value) -> Result<Value, String> {
    let t = tree(input)?;
    let p = t.prove(&digest(input, "key_hex")?);
    let end = match p.end {
        End::Empty => Value::Null,
        End::Leaf { key, value } => {
            json!({ "key_hex": hex::encode(key), "value_hex": hex::encode(value) })
        }
    };
    Ok(json!({
        "root_hex": hex::encode(t.root()),
        "siblings": p.siblings.iter().map(hex::encode).collect::<Vec<_>>(),
        "end": end,
    }))
}

fn smt_verify(input: &Value) -> Result<Value, String> {
    let siblings = input
        .get("siblings")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?
        .iter()
        .map(hex32)
        .collect::<Result<Vec<_>, _>>()?;
    let end = match input.get("end").ok_or_else(invalid)? {
        Value::Null => End::Empty,
        e => End::Leaf {
            key: digest(e, "key_hex")?,
            value: digest(e, "value_hex")?,
        },
    };
    let proof = Proof { siblings, end };
    match proof.verify(&digest(input, "root_hex")?, &digest(input, "key_hex")?) {
        Ok(Some(v)) => Ok(json!({ "member": true, "value_hex": hex::encode(v) })),
        Ok(None) => Ok(json!({ "member": false })),
        Err(e @ ProofError::Invalid) => Err(e.code().to_owned()),
    }
}

fn first_epoch(input: &Value) -> Result<Value, String> {
    let reg = Registry::new(uint(input, "epoch_len")?).map_err(code)?;
    reg.first_epoch(uint(input, "effective")?, uint(input, "logged")?)
        .map(|epoch| json!({ "epoch": epoch }))
        .map_err(code)
}

fn dsc_key_hash(input: &Value) -> Result<Value, String> {
    input
        .get("point_hex")
        .and_then(Value::as_str)
        .and_then(|h| hex::decode(h).ok())
        .and_then(|p| synthetic::dsc_key_hash(&p))
        .map(|h| json!({ "key_hash_hex": hex::encode(h) }))
        .ok_or_else(invalid)
}

fn bytes(v: &Value) -> Result<Vec<u8>, String> {
    v.as_str()
        .and_then(|h| hex::decode(h).ok())
        .ok_or_else(invalid)
}

fn list<'a>(input: &'a Value, name: &str) -> Result<&'a Vec<Value>, String> {
    input
        .get(name)
        .and_then(Value::as_array)
        .ok_or_else(invalid)
}

fn epoch_final(input: &Value) -> Result<Value, String> {
    let keys = list(input, "anchors")?
        .iter()
        .map(|k| bytes(k).and_then(|b| CompositeKey::decode(&b).map_err(|_| invalid())))
        .collect::<Result<Vec<_>, _>>()?;
    let mut f = Finality::new(AnchorSet::new(&keys), digest(input, "net_hex")?);
    let epoch = uint(input, "epoch")?;
    let started = uint(input, "started")?;
    for r in list(input, "roots")? {
        // Records that do not check are ignored (LP-31-R28).
        let _ = f.add(&bytes(r)?, started);
    }
    // Records sent together, as in a roots answer (LP-31-R28, R36).
    if let Some(certs) = input.get("certificates") {
        for cert in certs.as_array().ok_or_else(invalid)? {
            let records = cert
                .as_array()
                .ok_or_else(invalid)?
                .iter()
                .map(bytes)
                .collect::<Result<Vec<_>, _>>()?;
            f.certify(epoch, &records, started);
        }
    }
    let out = f
        .final_root(epoch, uint(input, "trust")?)
        .map_or(Value::Null, |r| {
            json!({
                "root_hex": hex::encode(r.root),
                "state_hex": hex::encode(r.state),
                "count": r.count,
                "trust": r.trust,
                "base": r.base,
            })
        });
    Ok(json!({ "final": out }))
}

fn hex_field(input: &Value, name: &str) -> Result<Vec<u8>, String> {
    input.get(name).ok_or_else(invalid).and_then(bytes)
}

fn registration_id(input: &Value) -> Result<Value, String> {
    let reg =
        Registration::decode(&hex_field(input, "registration_hex")?).map_err(|_| invalid())?;
    Ok(json!({ "id_hex": hex::encode(carriage::registration_id(&reg)) }))
}

fn registry_sum(input: &Value) -> Result<Value, String> {
    let mut ids = list(input, "ids")?
        .iter()
        .map(hex32)
        .collect::<Result<Vec<_>, _>>()?;
    ids.sort_unstable();
    ids.dedup();
    Ok(json!({ "count": ids.len(), "sum_hex": hex::encode(carriage::sum(&ids)) }))
}

fn registry_request(input: &Value) -> Result<Value, String> {
    RegistryRequest::decode(&hex_field(input, "request_hex")?)
        .ok()
        .filter(carriage::valid_request)
        .map(|r| json!({ "op": r.op }))
        .ok_or_else(|| "invalid-request".to_owned())
}

fn registry_response(input: &Value) -> Result<Value, String> {
    let op = uint(input, "op")?;
    RegistryResponse::decode(&hex_field(input, "response_hex")?)
        .ok()
        .filter(|r| carriage::valid_response(op, r))
        .map(|r| json!({ "status": r.status }))
        .ok_or_else(|| "invalid-response".to_owned())
}
