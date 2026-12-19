//! The CBOR data model Love uses (a subset of RFC 8949).

/// A CBOR value in Love's subset.
///
/// Maps keep their entries in canonical order (by the bytewise order of the
/// encoded keys, RFC 8949 §4.2.1) with no duplicate keys; build them with
/// [`Value::map`], which sorts and checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// Major type 0.
    Uint(u64),
    /// Major type 1: the value is `-1 - n`.
    Nint(u64),
    /// Major type 2.
    Bytes(Vec<u8>),
    /// Major type 3.
    Text(String),
    /// Major type 4.
    Array(Vec<Value>),
    /// Major type 5, in canonical key order.
    Map(Vec<(Value, Value)>),
    /// Simple values 20 and 21.
    Bool(bool),
    /// Simple value 22.
    Null,
}

impl Value {
    /// Builds a map in canonical key order. Returns `None` on a duplicate key.
    #[must_use]
    pub fn map(entries: Vec<(Value, Value)>) -> Option<Value> {
        let keys: Vec<Vec<u8>> = entries
            .iter()
            .map(|(k, _)| crate::codec::encode(k))
            .collect();
        let mut sorted = keys.clone();
        sorted.sort();
        sorted.dedup();
        (sorted.len() == keys.len()).then(|| sorted_map(entries))
    }

    /// A signed integer as a CBOR value.
    #[must_use]
    pub fn int(i: i64) -> Value {
        // `-1 - i` for negative i never overflows: i64::MIN maps to i64::MAX.
        u64::try_from(i).map_or_else(|_| Value::Nint(i.unsigned_abs() - 1), Value::Uint)
    }
}

/// Puts map entries in canonical key order. Duplicate keys are kept; callers
/// that cannot rule them out use [`Value::map`].
#[must_use]
pub fn sorted_map(entries: Vec<(Value, Value)>) -> Value {
    let mut keyed: Vec<(Vec<u8>, (Value, Value))> = entries
        .into_iter()
        .map(|e| (crate::codec::encode(&e.0), e))
        .collect();
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    Value::Map(keyed.into_iter().map(|(_, e)| e).collect())
}
