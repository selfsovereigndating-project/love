//! LP-40 operations, run against `love-discovery`.
//!
//! H3 indexes are written as lowercase hexadecimal text, as H3 tools print
//! them; `mode` is `normal` or `discreet`.
//!
//! - `cell.check`: input `{"cell", "mode"}`, output `{"res", "shard"}`.
//! - `cell.locate`: input `{"lat", "lng", "mode"}` in degrees, output
//!   `{"cell"}`.
//! - `cell.distance`: input `{"a", "b"}`, output `{"bucket"}`.
//!
//! Errors are the codes of [`CellError::code`], or `invalid-input`.

use love_discovery::cell::{Bucket, Cell, CellError, Mode};
use serde_json::{Value, json};

use crate::Registry;

/// Adds the LP-40 operations to `registry`.
pub fn register(registry: &mut Registry) {
    registry.register("cell.check", cell_check);
    registry.register("cell.locate", cell_locate);
    registry.register("cell.distance", cell_distance);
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
