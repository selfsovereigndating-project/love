//! Deterministic CBOR (RFC 8949 §4.2) with canonical checks on decode
//! (LP-10 §1).
//!
//! The encoder writes the one canonical form: shortest argument encoding,
//! definite lengths, map keys in bytewise order of their encoding. The
//! decoder accepts only that form, so `encode(decode(b)) == b` for every
//! accepted `b`. It also refuses what Love does not use (floats, tags,
//! simple values other than false, true and null) and bounds nesting depth.

use crate::value::Value;

/// Maximum nesting depth of arrays and maps.
pub const MAX_DEPTH: usize = 32;

/// Why a byte string is not a canonical Love CBOR item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// The input ended inside an item.
    Truncated,
    /// Bytes remain after the item.
    TrailingBytes,
    /// An argument was not encoded in its shortest form.
    NonMinimal,
    /// An indefinite length, a reserved additional-info value, or a break.
    Indefinite,
    /// A tag (major type 6).
    Tag,
    /// A float or a simple value other than false, true and null.
    Simple,
    /// A text string that is not UTF-8.
    InvalidUtf8,
    /// Map keys out of canonical order, or a duplicate key.
    MapOrder,
    /// Arrays and maps nested deeper than [`MAX_DEPTH`].
    TooDeep,
}

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for DecodeError {}

/// Encodes a value in canonical form.
#[must_use]
pub fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    write(&mut out, value);
    out
}

fn head(out: &mut Vec<u8>, major: u8, arg: u64) {
    // The major type fills the top three bits, so `+` never carries.
    let m = major << 5;
    // Each arm is the shortest form for its range (RFC 8949 §4.2.1).
    match arg {
        0..=23 => out.push(m + u8::try_from(arg).unwrap_or(0)),
        24..=0xff => {
            out.push(m + 0x18);
            out.extend_from_slice(&arg.to_be_bytes()[7..]);
        }
        0x100..=0xffff => {
            out.push(m + 0x19);
            out.extend_from_slice(&arg.to_be_bytes()[6..]);
        }
        0x1_0000..=0xffff_ffff => {
            out.push(m + 0x1a);
            out.extend_from_slice(&arg.to_be_bytes()[4..]);
        }
        _ => {
            out.push(m + 0x1b);
            out.extend_from_slice(&arg.to_be_bytes());
        }
    }
}

fn len_arg(len: usize) -> u64 {
    // usize is at most 64 bits on every supported target.
    u64::try_from(len).unwrap_or(u64::MAX)
}

fn write(out: &mut Vec<u8>, value: &Value) {
    match value {
        Value::Uint(n) => head(out, 0, *n),
        Value::Nint(n) => head(out, 1, *n),
        Value::Bytes(b) => {
            head(out, 2, len_arg(b.len()));
            out.extend_from_slice(b);
        }
        Value::Text(t) => {
            head(out, 3, len_arg(t.len()));
            out.extend_from_slice(t.as_bytes());
        }
        Value::Array(items) => {
            head(out, 4, len_arg(items.len()));
            for item in items {
                write(out, item);
            }
        }
        Value::Map(entries) => {
            // Sorted here as well, so a hand-built map still encodes
            // canonically (LP-10-R1). Duplicate keys are the caller's bug:
            // build maps with `Value::map` to rule them out.
            let mut encoded: Vec<(Vec<u8>, &Value)> =
                entries.iter().map(|(k, v)| (encode(k), v)).collect();
            encoded.sort_by(|a, b| a.0.cmp(&b.0));
            head(out, 5, len_arg(entries.len()));
            for (k, v) in encoded {
                out.extend_from_slice(&k);
                write(out, v);
            }
        }
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Null => out.push(0xf6),
    }
}

/// Decodes exactly one canonical item.
///
/// # Errors
/// Any [`DecodeError`]; the input is refused as a whole.
pub fn decode(bytes: &[u8]) -> Result<Value, DecodeError> {
    let mut r = Reader { bytes, pos: 0 };
    let v = r.item(0)?;
    if r.pos == bytes.len() {
        Ok(v)
    } else {
        Err(DecodeError::TrailingBytes)
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], DecodeError> {
        let end = self.pos.checked_add(n).filter(|&e| e <= self.bytes.len());
        let end = end.ok_or(DecodeError::Truncated)?;
        let s = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn remaining(&self) -> usize {
        self.bytes[self.pos..].len()
    }

    /// Reads an argument and checks it is in shortest form.
    fn arg(&mut self, info: u8) -> Result<u64, DecodeError> {
        let (n, min) = match info {
            0..=23 => return Ok(u64::from(info)),
            24 => (1, 24),
            25 => (2, 0x100),
            26 => (4, 0x1_0000),
            27 => (8, 0x1_0000_0000),
            _ => return Err(DecodeError::Indefinite),
        };
        let mut buf = [0u8; 8];
        buf[8 - n..].copy_from_slice(self.take(n)?);
        let v = u64::from_be_bytes(buf);
        if v < min {
            return Err(DecodeError::NonMinimal);
        }
        Ok(v)
    }

    /// A length that cannot exceed what is left, so no allocation is larger
    /// than the input.
    fn len(&mut self, info: u8) -> Result<usize, DecodeError> {
        let n = self.arg(info)?;
        usize::try_from(n)
            .ok()
            .filter(|&n| n <= self.remaining())
            .ok_or(DecodeError::Truncated)
    }

    fn item(&mut self, depth: usize) -> Result<Value, DecodeError> {
        let first = self.take(1)?[0];
        let (major, info) = (first >> 5, first & 0x1f);
        match major {
            0 => self.arg(info).map(Value::Uint),
            1 => self.arg(info).map(Value::Nint),
            2 => {
                let n = self.len(info)?;
                self.take(n).map(|b| Value::Bytes(b.to_vec()))
            }
            3 => {
                let n = self.len(info)?;
                self.take(n).and_then(|b| {
                    core::str::from_utf8(b)
                        .map(|s| Value::Text(s.to_owned()))
                        .or(Err(DecodeError::InvalidUtf8))
                })
            }
            4 => {
                let n = self.nested(info, depth)?;
                (0..n)
                    .map(|_| self.item(depth + 1))
                    .collect::<Result<_, _>>()
                    .map(Value::Array)
            }
            5 => self.map(info, depth),
            6 => Err(DecodeError::Tag),
            _ => match info {
                20 => Ok(Value::Bool(false)),
                21 => Ok(Value::Bool(true)),
                22 => Ok(Value::Null),
                31 => Err(DecodeError::Indefinite),
                _ => Err(DecodeError::Simple),
            },
        }
    }

    fn nested(&mut self, info: u8, depth: usize) -> Result<usize, DecodeError> {
        if depth >= MAX_DEPTH {
            return Err(DecodeError::TooDeep);
        }
        self.len(info)
    }

    fn map(&mut self, info: u8, depth: usize) -> Result<Value, DecodeError> {
        let n = self.nested(info, depth)?;
        // No pre-allocation from the declared count: each level could
        // otherwise reserve many times the input size.
        let mut entries = Vec::new();
        let mut prev: Option<(usize, usize)> = None;
        for _ in 0..n {
            let start = self.pos;
            let k = self.item(depth + 1)?;
            let key = (start, self.pos);
            // Strictly increasing also rules out duplicates.
            if prev.is_some_and(|p| self.bytes[p.0..p.1] >= self.bytes[key.0..key.1]) {
                return Err(DecodeError::MapOrder);
            }
            prev = Some(key);
            let v = self.item(depth + 1)?;
            entries.push((k, v));
        }
        Ok(Value::Map(entries))
    }
}
