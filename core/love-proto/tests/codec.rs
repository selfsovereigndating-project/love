//! Deterministic CBOR: the LP-10 §1 requirements, one test each, plus
//! round-trip properties.

use love_proto::{DecodeError, Value, codec::MAX_DEPTH, decode, encode};
use proptest::prelude::*;

#[cfg(test)]
fn hex(s: &str) -> Vec<u8> {
    let s = s.replace(' ', "");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn encoder_writes_rfc8949_canonical_form() {
    // spec: LP-10-R1
    let cases: &[(Value, &str)] = &[
        (Value::Uint(0), "00"),
        (Value::Uint(23), "17"),
        (Value::Uint(24), "1818"),
        (Value::Uint(255), "18ff"),
        (Value::Uint(256), "190100"),
        (Value::Uint(65_535), "19ffff"),
        (Value::Uint(65_536), "1a00010000"),
        (Value::Uint(u64::from(u32::MAX)), "1affffffff"),
        (Value::Uint(1 << 32), "1b0000000100000000"),
        (Value::Uint(u64::MAX), "1bffffffffffffffff"),
        (Value::int(-1), "20"),
        (Value::int(-500), "3901f3"),
        (Value::int(i64::MIN), "3b7fffffffffffffff"),
        (Value::Bytes(vec![1, 2]), "420102"),
        (Value::Text("a".into()), "6161"),
        (
            Value::Array(vec![Value::Null, Value::Bool(true), Value::Bool(false)]),
            "83f6f5f4",
        ),
    ];
    for (v, h) in cases {
        assert_eq!(encode(v), hex(h), "{v:?}");
        assert_eq!(&decode(&hex(h)).unwrap(), v);
    }
    // Keys sort by their encoding: shorter first, then bytewise.
    let m = Value::map(vec![
        (Value::Text("bb".into()), Value::Uint(1)),
        (Value::Text("a".into()), Value::Uint(2)),
        (Value::Uint(10), Value::Uint(3)),
    ])
    .unwrap();
    assert_eq!(encode(&m), hex("a3 0a03 616102 62626201"));
    // A map built out of order by hand still encodes canonically.
    let unsorted = Value::Map(vec![
        (Value::Text("bb".into()), Value::Uint(1)),
        (Value::Uint(10), Value::Uint(3)),
        (Value::Text("a".into()), Value::Uint(2)),
    ]);
    assert_eq!(encode(&unsorted), encode(&m));
    assert_eq!(
        Value::map(vec![
            (Value::Uint(1), Value::Null),
            (Value::Uint(1), Value::Null)
        ]),
        None
    );
}

#[test]
fn non_minimal_arguments_are_rejected() {
    // spec: LP-10-R2
    for h in [
        "1817",
        "190017",
        "1900ff",
        "1a0000ffff",
        "1b00000000ffffffff",
        "3817",
        "5800",
        "7800",
        "9800",
        "b800",
    ] {
        assert_eq!(decode(&hex(h)), Err(DecodeError::NonMinimal), "{h}");
    }
}

#[test]
fn indefinite_lengths_and_reserved_values_are_rejected() {
    // spec: LP-10-R3
    for h in ["5fff", "7fff", "9fff", "bfff", "ff", "1c", "1d", "1e", "1f"] {
        assert_eq!(decode(&hex(h)), Err(DecodeError::Indefinite), "{h}");
    }
}

#[test]
fn map_keys_out_of_order_or_duplicated_are_rejected() {
    // spec: LP-10-R4
    for h in [
        "a2 0200 0100",
        "a2 616200 616100",
        "a2 0100 0100",
        "a2 616100 186400",
    ] {
        assert_eq!(decode(&hex(h)), Err(DecodeError::MapOrder), "{h}");
    }
    assert!(decode(&hex("a2 0100 0200")).is_ok());
}

#[test]
fn tags_floats_and_other_simple_values_are_rejected() {
    // spec: LP-10-R5
    assert_eq!(decode(&hex("c100")), Err(DecodeError::Tag));
    for h in [
        "f7",
        "f0",
        "f820",
        "f93c00",
        "fa3f800000",
        "fb3ff0000000000000",
    ] {
        assert_eq!(decode(&hex(h)), Err(DecodeError::Simple), "{h}");
    }
}

#[test]
fn invalid_utf8_is_rejected() {
    // spec: LP-10-R6
    assert_eq!(decode(&hex("62c328")), Err(DecodeError::InvalidUtf8));
    assert_eq!(decode(&hex("62c3a9")), Ok(Value::Text("é".into())));
}

#[test]
fn trailing_and_truncated_input_is_rejected() {
    // spec: LP-10-R7
    assert_eq!(decode(&hex("0000")), Err(DecodeError::TrailingBytes));
    for h in [
        "",
        "18",
        "19ff",
        "4201",
        "8201",
        "a101",
        "1bffffffffffffff",
        "5bffffffffffffffff",
    ] {
        assert_eq!(decode(&hex(h)), Err(DecodeError::Truncated), "{h}");
    }
}

#[test]
fn nesting_is_bounded() {
    // spec: LP-10-R8
    let mut ok = vec![0x81; MAX_DEPTH];
    ok.push(0x00);
    assert!(decode(&ok).is_ok());
    let mut deep = vec![0x81; MAX_DEPTH + 1];
    deep.push(0x00);
    assert_eq!(decode(&deep), Err(DecodeError::TooDeep));
    // Depth counts in map keys too.
    let mut key = vec![0xa1];
    key.extend(vec![0x81; MAX_DEPTH]);
    key.extend([0x00, 0x00]);
    assert_eq!(decode(&key), Err(DecodeError::TooDeep));
    let mut maps = [0xa1, 0x00].repeat(MAX_DEPTH + 1);
    maps.push(0x00);
    assert_eq!(decode(&maps), Err(DecodeError::TooDeep));
}

#[test]
fn errors_display() {
    assert_eq!(DecodeError::Tag.to_string(), "Tag");
}

fn value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        any::<u64>().prop_map(Value::Uint),
        any::<u64>().prop_map(Value::Nint),
        proptest::collection::vec(any::<u8>(), 0..40).prop_map(Value::Bytes),
        ".{0,20}".prop_map(Value::Text),
        any::<bool>().prop_map(Value::Bool),
        Just(Value::Null),
    ];
    leaf.prop_recursive(4, 64, 8, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..8).prop_map(Value::Array),
            proptest::collection::vec((inner.clone(), inner), 0..8)
                .prop_map(|kv| love_proto::value::sorted_map(dedup(kv))),
        ]
    })
}

fn dedup(kv: Vec<(Value, Value)>) -> Vec<(Value, Value)> {
    let mut seen = std::collections::HashSet::new();
    kv.into_iter()
        .filter(|(k, _)| seen.insert(encode(k)))
        .collect()
}

proptest! {
    #[test]
    fn encode_then_decode_is_identity(v in value()) {
        // spec: LP-10-R1
        prop_assert_eq!(decode(&encode(&v)), Ok(v));
    }

    #[test]
    fn accepted_bytes_have_one_form(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        // spec: LP-10-R2
        if let Ok(v) = decode(&bytes) {
            prop_assert_eq!(encode(&v), bytes);
        }
    }
}
