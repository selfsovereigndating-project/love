//! Conversions between [`Value`] and the generated record types.
//!
//! Generated code is straight-line: each field is read through a
//! [`MapReader`], which remembers the first error and returns a default in
//! its place, and is written through a [`MapWriter`]. Decoding is strict:
//! wrong types, missing fields, unknown fields, values outside an
//! enumeration and empty non-empty arrays are all errors.

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{codec, value::Value};

/// Why a value does not match a schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaError {
    /// The bytes are not canonical CBOR.
    Decode(codec::DecodeError),
    /// A value has the wrong CBOR type.
    Type,
    /// A required field is missing.
    Missing(&'static str),
    /// A field the schema does not define (or a non-text key).
    Unknown,
    /// A value outside the field's enumeration.
    NotAllowed(&'static str),
    /// A `[+ T]` array is empty.
    Empty(&'static str),
    /// A byte string has the wrong length, or an array the wrong arity.
    Length,
    /// An integer out of range for its Rust type.
    Range,
}

impl core::fmt::Display for SchemaError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for SchemaError {}

/// Conversion from a CBOR value.
pub trait FromValue: Sized + Default {
    /// Reads `Self` from `v`.
    ///
    /// # Errors
    /// [`SchemaError`] if `v` does not match.
    fn from_value(v: &Value) -> Result<Self, SchemaError>;
}

/// Conversion to a CBOR value.
pub trait ToValue {
    /// The value, in canonical form.
    fn to_value(&self) -> Value;
}

/// A top-level record: a type with a CDDL rule of its own.
pub trait Record: FromValue + ToValue {
    /// The CDDL rule name.
    const NAME: &'static str;

    /// Canonical encoding.
    fn encode(&self) -> Vec<u8> {
        codec::encode(&self.to_value())
    }

    /// Strict decoding: canonical CBOR that matches the schema.
    ///
    /// # Errors
    /// [`SchemaError::Decode`] for non-canonical bytes, any other variant for
    /// a schema mismatch.
    fn decode(bytes: &[u8]) -> Result<Self, SchemaError> {
        decode_value(bytes).and_then(|v| Self::from_value(&v))
    }

    /// A deterministic sample with every optional field present and every
    /// array holding one element, for round-trip tests and vectors.
    fn sample() -> Self;
}

fn decode_value(bytes: &[u8]) -> Result<Value, SchemaError> {
    codec::decode(bytes).map_err(SchemaError::Decode)
}

/// A byte string (`bstr`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bytes(pub Vec<u8>);

// ------------------------------------------------------------ primitives

impl FromValue for u64 {
    fn from_value(v: &Value) -> Result<Self, SchemaError> {
        match v {
            Value::Uint(n) => Ok(*n),
            _ => Err(SchemaError::Type),
        }
    }
}

impl ToValue for u64 {
    fn to_value(&self) -> Value {
        Value::Uint(*self)
    }
}

impl FromValue for i64 {
    fn from_value(v: &Value) -> Result<Self, SchemaError> {
        match v {
            Value::Uint(n) => i64::try_from(*n).or(Err(SchemaError::Range)),
            // -1 - n fits in i64 exactly when n fits.
            Value::Nint(n) => i64::try_from(*n)
                .map(|n| -1 - n)
                .or(Err(SchemaError::Range)),
            _ => Err(SchemaError::Type),
        }
    }
}

impl ToValue for i64 {
    fn to_value(&self) -> Value {
        Value::int(*self)
    }
}

impl FromValue for bool {
    fn from_value(v: &Value) -> Result<Self, SchemaError> {
        match v {
            Value::Bool(b) => Ok(*b),
            _ => Err(SchemaError::Type),
        }
    }
}

impl ToValue for bool {
    fn to_value(&self) -> Value {
        Value::Bool(*self)
    }
}

impl FromValue for String {
    fn from_value(v: &Value) -> Result<Self, SchemaError> {
        match v {
            Value::Text(t) => Ok(t.clone()),
            _ => Err(SchemaError::Type),
        }
    }
}

impl ToValue for String {
    fn to_value(&self) -> Value {
        Value::Text(self.clone())
    }
}

fn as_bytes(v: &Value) -> Result<&[u8], SchemaError> {
    match v {
        Value::Bytes(b) => Ok(b),
        _ => Err(SchemaError::Type),
    }
}

impl FromValue for Bytes {
    fn from_value(v: &Value) -> Result<Self, SchemaError> {
        as_bytes(v).map(|b| Bytes(b.to_vec()))
    }
}

impl ToValue for Bytes {
    fn to_value(&self) -> Value {
        Value::Bytes(self.0.clone())
    }
}

fn fixed<const N: usize>(b: &[u8]) -> Result<[u8; N], SchemaError> {
    <[u8; N]>::try_from(b).or(Err(SchemaError::Length))
}

impl<const N: usize> FromValue for [u8; N]
where
    [u8; N]: Default,
{
    fn from_value(v: &Value) -> Result<Self, SchemaError> {
        as_bytes(v).and_then(fixed::<N>)
    }
}

impl<const N: usize> ToValue for [u8; N] {
    fn to_value(&self) -> Value {
        Value::Bytes(self.to_vec())
    }
}

/// A 32-byte secret (`secret-key`): zeroized on drop, redacted in `Debug`.
///
/// The [`Value`] built while encoding, and the decoded input, are ordinary
/// memory; callers that hold encodings of secrets wipe those themselves.
#[derive(Clone, Default, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey(pub [u8; 32]);

impl SecretKey {
    /// A fixed sample for tests and vectors.
    #[must_use]
    pub fn sample() -> Self {
        Self([7; 32])
    }
}

/// Compares in time that depends only on the lengths, never on the bytes.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    a.len() == b.len() && diff == 0
}

impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.0, &other.0)
    }
}

impl Eq for SecretKey {}

impl PartialEq for Secret {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.0, &other.0)
    }
}

impl Eq for Secret {}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretKey(..)")
    }
}

impl FromValue for SecretKey {
    fn from_value(v: &Value) -> Result<Self, SchemaError> {
        as_bytes(v).and_then(fixed::<32>).map(SecretKey)
    }
}

impl ToValue for SecretKey {
    fn to_value(&self) -> Value {
        Value::Bytes(self.0.to_vec())
    }
}

/// Secret bytes of any length (`secret`): zeroized on drop, redacted in
/// `Debug`.
#[derive(Clone, Default, Zeroize, ZeroizeOnDrop)]
pub struct Secret(pub Vec<u8>);

impl Secret {
    /// A fixed sample for tests and vectors.
    #[must_use]
    pub fn sample() -> Self {
        Self(vec![9, 9, 9])
    }
}

impl core::fmt::Debug for Secret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Secret(..)")
    }
}

impl FromValue for Secret {
    fn from_value(v: &Value) -> Result<Self, SchemaError> {
        as_bytes(v).map(|b| Secret(b.to_vec()))
    }
}

impl ToValue for Secret {
    fn to_value(&self) -> Value {
        Value::Bytes(self.0.clone())
    }
}

// ------------------------------------------------------------ arrays

fn as_array(v: &Value) -> Result<&[Value], SchemaError> {
    match v {
        Value::Array(items) => Ok(items),
        _ => Err(SchemaError::Type),
    }
}

fn as_tuple(v: &Value, arity: usize) -> Result<&[Value], SchemaError> {
    as_array(v).and_then(|items| {
        if items.len() == arity {
            Ok(items)
        } else {
            Err(SchemaError::Length)
        }
    })
}

fn collect_items<T: FromValue>(items: &[Value]) -> Result<Vec<T>, SchemaError> {
    items.iter().map(T::from_value).collect()
}

impl<T: FromValue> FromValue for Vec<T> {
    fn from_value(v: &Value) -> Result<Self, SchemaError> {
        as_array(v).and_then(collect_items::<T>)
    }
}

impl<T: ToValue> ToValue for Vec<T> {
    fn to_value(&self) -> Value {
        Value::Array(self.iter().map(ToValue::to_value).collect())
    }
}

fn pair<A: FromValue, B: FromValue>(items: &[Value]) -> Result<(A, B), SchemaError> {
    A::from_value(&items[0]).and_then(|a| B::from_value(&items[1]).map(|b| (a, b)))
}

impl<A: FromValue, B: FromValue> FromValue for (A, B) {
    fn from_value(v: &Value) -> Result<Self, SchemaError> {
        as_tuple(v, 2).and_then(pair::<A, B>)
    }
}

impl<A: ToValue, B: ToValue> ToValue for (A, B) {
    fn to_value(&self) -> Value {
        Value::Array(vec![self.0.to_value(), self.1.to_value()])
    }
}

// ------------------------------------------------------------ maps

/// Reads the fields of a map, keeping the first error.
#[derive(Debug)]
pub struct MapReader<'a> {
    entries: &'a [(Value, Value)],
    seen: usize,
    error: Option<SchemaError>,
}

impl<'a> MapReader<'a> {
    /// Starts reading `v`, which must be a map.
    #[must_use]
    pub fn new(v: &'a Value) -> Self {
        match v {
            Value::Map(entries) => Self {
                entries,
                seen: 0,
                error: None,
            },
            _ => Self {
                entries: &[],
                seen: 0,
                error: Some(SchemaError::Type),
            },
        }
    }

    fn note(&mut self, e: Option<&SchemaError>) {
        if self.error.is_none() {
            self.error = e.cloned();
        }
    }

    fn settle<T: Default>(&mut self, r: Result<T, SchemaError>) -> T {
        self.note(r.as_ref().err());
        r.unwrap_or_default()
    }

    fn lookup(&mut self, key: &str) -> Option<&'a Value> {
        let found = self
            .entries
            .iter()
            .find(|(k, _)| matches!(k, Value::Text(t) if t == key))
            .map(|(_, v)| v);
        self.seen += usize::from(found.is_some());
        found
    }

    fn required(&mut self, key: &'static str) -> Result<&'a Value, SchemaError> {
        self.lookup(key).ok_or(SchemaError::Missing(key))
    }

    /// A required field.
    pub fn req<T: FromValue>(&mut self, key: &'static str) -> T {
        let r = self.required(key).and_then(T::from_value);
        self.settle(r)
    }

    /// An optional field (`? key: T`).
    pub fn opt<T: FromValue>(&mut self, key: &'static str) -> Option<T> {
        let r = self.lookup(key).map(T::from_value).transpose();
        self.settle(r)
    }

    fn required_items(&mut self, key: &'static str) -> Result<&'a [Value], SchemaError> {
        self.required(key).and_then(as_array).and_then(|items| {
            if items.is_empty() {
                Err(SchemaError::Empty(key))
            } else {
                Ok(items)
            }
        })
    }

    /// A required `[+ T]` field: an array with at least one element.
    pub fn non_empty<T: FromValue>(&mut self, key: &'static str) -> Vec<T> {
        let r = self.required_items(key).and_then(collect_items::<T>);
        self.settle(r)
    }

    /// An unsigned integer from a fixed set (`key: 0 / 1 / 2`).
    pub fn one_of(&mut self, key: &'static str, allowed: &[u64]) -> u64 {
        let r = self
            .required(key)
            .and_then(u64::from_value)
            .and_then(|got| {
                if allowed.contains(&got) {
                    Ok(got)
                } else {
                    Err(SchemaError::NotAllowed(key))
                }
            });
        self.settle(r)
    }

    /// Finishes: fails on the first error, or on a field nobody asked for.
    ///
    /// # Errors
    /// The first [`SchemaError`] met, or [`SchemaError::Unknown`].
    pub fn finish<T>(self, value: T) -> Result<T, SchemaError> {
        match self.error {
            Some(e) => Err(e),
            None if self.seen == self.entries.len() => Ok(value),
            None => Err(SchemaError::Unknown),
        }
    }
}

/// Writes the fields of a map; [`MapWriter::finish`] puts them in canonical
/// order.
#[derive(Debug, Default)]
pub struct MapWriter {
    entries: Vec<(Value, Value)>,
}

impl MapWriter {
    /// An empty map.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A field.
    #[must_use]
    pub fn field<T: ToValue>(mut self, key: &str, v: &T) -> Self {
        self.entries
            .push((Value::Text(key.to_owned()), v.to_value()));
        self
    }

    /// An optional field, written only when present.
    #[must_use]
    pub fn opt<T: ToValue>(mut self, key: &str, v: Option<&T>) -> Self {
        self.entries
            .extend(v.map(|x| (Value::Text(key.to_owned()), x.to_value())));
        self
    }

    /// The map. Keys are the schema's field names, so they are unique.
    #[must_use]
    pub fn finish(self) -> Value {
        crate::value::sorted_map(self.entries)
    }
}
