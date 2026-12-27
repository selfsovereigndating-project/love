//! LP-40 operations, run against `love-discovery`.
//!
//! H3 indexes are written as lowercase hexadecimal text, as H3 tools print
//! them; `mode` is `normal` or `discreet`.
//!
//! - `cell.check`: input `{"cell", "mode"}`, output `{"res", "shard"}`.
//! - `cell.locate`: input `{"lat", "lng", "mode"}` in degrees, output
//!   `{"cell"}`.
//! - `cell.distance`: input `{"a", "b"}`, output `{"bucket"}`.
//! - `shard.near`: input `{"cell"}`, output `{"shards"}` (LP-40 §3).
//! - `provider.check`: input `{"net_hex", "now", "shard", "record_hex"}`,
//!   output `{"key_hex", "node_hex", "seq", "exp"}` for a record valid for
//!   that shard (LP-40 §3).
//! - `provider.select`: input `{"net_hex", "now", "shard", "values"}`, the
//!   values hex strings; output `{"providers"}`, each `{"node_hex", "seq"}`.
//!
//! Errors are the codes of [`CellError::code`] and [`ProviderError::code`],
//! or `invalid-input`.

use love_discovery::{
    cell::{Bucket, Cell, CellError, Mode},
    provider::{self, ProviderError},
};
use serde_json::{Value, json};

use crate::Registry;

/// Adds the LP-40 operations to `registry`.
pub fn register(registry: &mut Registry) {
    registry.register("cell.check", cell_check);
    registry.register("cell.locate", cell_locate);
    registry.register("cell.distance", cell_distance);
    registry.register("shard.near", shard_near);
    registry.register("provider.check", provider_check);
    registry.register("provider.select", provider_select);
}

const INVALID: &str = "invalid-input";

fn code(e: CellError) -> String {
    e.code().to_owned()
}

fn hex(index: u64) -> String {
    format!("{index:x}")
}

fn mode(input: &Value) -> Result<Mode, String> {
    match input.get("mode").and_then(Value::as_str) {
        Some("normal") => Ok(Mode::Normal),
        Some("discreet") => Ok(Mode::Discreet),
        _ => Err(INVALID.to_owned()),
    }
}

fn index(input: &Value, name: &str) -> Result<u64, String> {
    input
        .get(name)
        .and_then(Value::as_str)
        .and_then(|s| u64::from_str_radix(s, 16).ok())
        .ok_or_else(|| INVALID.to_owned())
}

fn degrees(input: &Value, name: &str) -> Result<f64, String> {
    input
        .get(name)
        .and_then(Value::as_f64)
        .ok_or_else(|| INVALID.to_owned())
}

fn cell_check(input: &Value) -> Result<Value, String> {
    let cell = Cell::from_index(index(input, "cell")?, mode(input)?).map_err(code)?;
    Ok(json!({ "res": cell.resolution(), "shard": hex(cell.shard()) }))
}

fn cell_locate(input: &Value) -> Result<Value, String> {
    let (lat, lng, m) = (degrees(input, "lat")?, degrees(input, "lng")?, mode(input)?);
    let cell = Cell::from_location(lat, lng, m).map_err(code)?;
    Ok(json!({ "cell": hex(cell.index()) }))
}

fn cell_distance(input: &Value) -> Result<Value, String> {
    let a = Cell::from_index(index(input, "a")?, Mode::Normal).map_err(code)?;
    let b = Cell::from_index(index(input, "b")?, Mode::Normal).map_err(code)?;
    Ok(json!({ "bucket": Bucket::between(a, b).name() }))
}

fn shard_near(input: &Value) -> Result<Value, String> {
    let shards = provider::near(index(input, "cell")?).map_err(code)?;
    Ok(json!({ "shards": shards.into_iter().map(hex).collect::<Vec<_>>() }))
}

fn bytes(text: &str) -> Result<Vec<u8>, String> {
    ::hex::decode(text).map_err(|_| INVALID.to_owned())
}

fn net(input: &Value) -> Result<[u8; 32], String> {
    let text = input
        .get("net_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| INVALID.to_owned())?;
    bytes(text)?.try_into().map_err(|_| INVALID.to_owned())
}

fn now(input: &Value) -> Result<u64, String> {
    input
        .get("now")
        .and_then(Value::as_u64)
        .ok_or_else(|| INVALID.to_owned())
}

fn provider_check(input: &Value) -> Result<Value, String> {
    let (net, now, shard) = (net(input)?, now(input)?, index(input, "shard")?);
    let record = input
        .get("record_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| INVALID.to_owned())?;
    let p = provider::check_for(&bytes(record)?, shard, &net, now)
        .map_err(|e: ProviderError| e.code().to_owned())?;
    Ok(json!({
        "key_hex": ::hex::encode(provider::key(&net, shard)),
        "node_hex": ::hex::encode(p.node),
        "seq": p.seq,
        "exp": p.exp,
    }))
}

fn provider_select(input: &Value) -> Result<Value, String> {
    let (net, now, shard) = (net(input)?, now(input)?, index(input, "shard")?);
    let values = input
        .get("values")
        .and_then(Value::as_array)
        .ok_or_else(|| INVALID.to_owned())?
        .iter()
        .map(|v| v.as_str().ok_or_else(|| INVALID.to_owned()).and_then(bytes))
        .collect::<Result<Vec<_>, _>>()?;
    let providers: Vec<Value> = provider::select(&values, shard, &net, now)
        .into_iter()
        .map(|p| json!({ "node_hex": ::hex::encode(p.node), "seq": p.seq }))
        .collect();
    Ok(json!({ "providers": providers }))
}
