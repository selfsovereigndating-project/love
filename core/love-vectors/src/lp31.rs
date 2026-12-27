//! LP-31 operations, run against `love-zk`.
//!
//! - `registry.root`: input `{"epoch_len", "epoch", "entries": [{"n_doc_hex",
//!   "c_hex", "epoch", "exp"?}]}`; output `{"root_hex", "count"}`, the root
//!   and leaf count of the tree of `epoch`.
//! - `registry.prove`: as `registry.root`, plus `key_hex`; output
//!   `{"root_hex", "siblings", "end"}`, with `end` `null` or
//!   `{"key_hex", "value_hex"}`.
//! - `smt.verify`: input `{"root_hex", "key_hex", "siblings", "end"}`;
//!   output `{"member"}`, plus `value_hex` for a member.
//!
//! Errors: the codes of [`RegistryError::code`] and [`ProofError::code`],
//! and `invalid-input`.

use love_zk::{
    registry::{Entry, NEVER, Registry, RegistryError},
    smt::{End, Proof, ProofError, Tree},
};
use serde_json::{Value, json};

use crate::Registry as Ops;

/// Adds the LP-31 operations to `registry`.
pub fn register(registry: &mut Ops) {
    registry.register("registry.root", registry_root);
    registry.register("registry.prove", registry_prove);
    registry.register("smt.verify", smt_verify);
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
    Ok(Entry {
        n_doc: digest(v, "n_doc_hex")?,
        c: digest(v, "c_hex")?,
        epoch: uint(v, "epoch")?,
        exp,
    })
}

fn code(e: RegistryError) -> String {
    e.code().to_owned()
}

fn tree(input: &Value) -> Result<Tree, String> {
    let mut reg = Registry::new(uint(input, "epoch_len")?).map_err(code)?;
    let entries = input
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?;
    for e in entries {
        reg.insert(entry(e)?).map_err(code)?;
    }
    reg.tree(uint(input, "epoch")?).map_err(code)
}

fn registry_root(input: &Value) -> Result<Value, String> {
    let t = tree(input)?;
    Ok(json!({ "root_hex": hex::encode(t.root()), "count": t.len() }))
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
