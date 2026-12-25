//! Generated record types: round trips and strict decoding (LP-10-R9).

use love_proto::{
    Record, SchemaError, Value,
    codec::DecodeError,
    encode,
    records::{
        CardStub, DelegationEvent, Genesis, Header, Invite, LimitProposal, RECORD_NAMES,
        decode_named, round_trip_samples,
    },
    schema::{Bytes, FromValue, ToValue},
};
use proptest::prelude::*;

#[test]
fn every_record_sample_round_trips() {
    let results = round_trip_samples();
    let names: Vec<&str> = results.iter().map(|r| r.0).collect();
    assert_eq!(names, RECORD_NAMES);
    assert!(results.len() >= 40, "{}", results.len());
    for (name, ok) in results {
        assert!(ok, "{name}");
    }
}

#[test]
fn decode_named_dispatches_every_record() {
    assert_eq!(decode_named("no-such-record", &[0xa0]), None);
    let stub = CardStub::sample().encode();
    assert_eq!(decode_named("card-stub", &stub), Some(Ok(stub.clone())));
    // A DHT response to a ping is an empty map (LP-21-R11).
    assert_eq!(decode_named("dht-response", &[0xa0]), Some(Ok(vec![0xa0])));
    for name in RECORD_NAMES.iter().filter(|&&n| n != "dht-response") {
        // An empty map is no other record: each has a required field.
        assert!(
            matches!(
                decode_named(name, &[0xa0]),
                Some(Err(SchemaError::Missing(_)))
            ),
            "{name}"
        );
    }
}

#[cfg(test)]
fn with_entry(v: &Value, key: &str, new: Option<Value>) -> Value {
    let Value::Map(entries) = v else {
        unreachable!("records are maps")
    };
    let mut e: Vec<(Value, Value)> = entries
        .iter()
        .filter(|(k, _)| *k != Value::Text(key.into()))
        .cloned()
        .collect();
    e.extend(new.map(|n| (Value::Text(key.into()), n)));
    love_proto::value::sorted_map(e)
}

#[test]
fn strict_decoding_rejects_schema_mismatches() {
    // spec: LP-10-R9
    let stub = CardStub::sample().to_value();
    let check = |v: Value, want: SchemaError| {
        assert_eq!(CardStub::decode(&encode(&v)), Err(want));
    };
    check(with_entry(&stub, "aid", None), SchemaError::Missing("aid"));
    check(
        with_entry(&stub, "cell", Some(Value::Text("x".into()))),
        SchemaError::Type,
    );
    check(
        with_entry(&stub, "extra", Some(Value::Uint(1))),
        SchemaError::Unknown,
    );
    check(
        with_entry(&stub, "modes", Some(Value::Array(vec![]))),
        SchemaError::Empty("modes"),
    );
    check(
        with_entry(&stub, "aid", Some(Value::Bytes(vec![1; 31]))),
        SchemaError::Length,
    );
    check(
        with_entry(&stub, "age", Some(Value::Array(vec![Value::Uint(1)]))),
        SchemaError::Length,
    );
    check(
        with_entry(&stub, "age", Some(Value::Uint(1))),
        SchemaError::Type,
    );
    check(
        with_entry(&stub, "modes", Some(Value::Uint(1))),
        SchemaError::Type,
    );
    check(
        with_entry(&stub, "thumbhash", Some(Value::Uint(1))),
        SchemaError::Type,
    );
    check(
        with_entry(&stub, "gender", Some(Value::Uint(1))),
        SchemaError::Type,
    );
    check(Value::Array(vec![]), SchemaError::Type);
    // A non-text key is unknown.
    check(
        love_proto::value::sorted_map(vec![(Value::Uint(1), Value::Null)]),
        SchemaError::Missing("hdr"),
    );
    let Value::Map(mut e) = stub.clone() else {
        unreachable!("records are maps")
    };
    e.insert(0, (Value::Uint(1), Value::Null));
    check(Value::Map(e), SchemaError::Unknown);

    // An optional field of the wrong type.
    let inv = Invite::sample().to_value();
    assert_eq!(
        Invite::decode(&encode(&with_entry(
            &inv,
            "exp",
            Some(Value::Text("x".into()))
        ))),
        Err(SchemaError::Type)
    );
    let mut no_exp = Invite::sample();
    no_exp.exp = None;
    assert_eq!(Invite::decode(&no_exp.encode()), Ok(no_exp));

    // An enumeration.
    let dlg = DelegationEvent::sample().to_value();
    assert_eq!(
        DelegationEvent::decode(&encode(&with_entry(&dlg, "hw", Some(Value::Uint(3))))),
        Err(SchemaError::NotAllowed("hw"))
    );
    assert_eq!(
        DelegationEvent::decode(&encode(&with_entry(&dlg, "hw", Some(Value::Null)))),
        Err(SchemaError::Type)
    );

    // Bool field and nested record.
    let g = Genesis::sample().to_value();
    assert!(Genesis::decode(&encode(&with_entry(&g, "anchors", Some(Value::Null)))).is_err());

    // Non-canonical bytes never reach the schema.
    assert_eq!(
        CardStub::decode(&[0x18, 0x01]),
        Err(SchemaError::Decode(DecodeError::NonMinimal))
    );
}

#[test]
fn signed_integers_and_ranges() {
    assert_eq!(i64::from_value(&Value::int(-2)), Ok(-2));
    assert_eq!(i64::from_value(&Value::Uint(5)), Ok(5));
    assert_eq!(i64::from_value(&Value::int(i64::MIN)), Ok(i64::MIN));
    assert_eq!(
        i64::from_value(&Value::Uint(u64::MAX)),
        Err(SchemaError::Range)
    );
    assert_eq!(
        i64::from_value(&Value::Nint(u64::MAX)),
        Err(SchemaError::Range)
    );
    assert_eq!(i64::from_value(&Value::Null), Err(SchemaError::Type));
    assert_eq!(bool::from_value(&Value::Null), Err(SchemaError::Type));
    assert_eq!(String::from_value(&Value::Null), Err(SchemaError::Type));
    assert_eq!(u64::from_value(&Value::Null), Err(SchemaError::Type));
    assert_eq!(Bytes::from_value(&Value::Null), Err(SchemaError::Type));
    assert_eq!(<Vec<u64>>::from_value(&Value::Null), Err(SchemaError::Type));
    assert_eq!(
        <(u64, u64)>::from_value(&Value::Array(vec![Value::Uint(1), Value::Null])),
        Err(SchemaError::Type)
    );

    let p = LimitProposal {
        period: 1,
        category: 2,
        delta: -30,
    };
    assert_eq!(LimitProposal::decode(&p.encode()), Ok(p));
    assert_eq!(SchemaError::Type.to_string(), "Type");
}

proptest! {
    #[test]
    fn headers_round_trip(v in any::<u64>(), seq in any::<u64>(), exp in proptest::option::of(any::<u64>()), net in any::<[u8; 32]>()) {
        let h = Header { v, net, seq, exp };
        prop_assert_eq!(Header::decode(&h.encode()), Ok(h));
    }

    #[test]
    fn decoding_random_bytes_never_panics_and_accepted_records_re_encode(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        for name in RECORD_NAMES {
            if let Some(Ok(out)) = decode_named(name, &bytes) {
                prop_assert_eq!(&out, &bytes);
            }
        }
    }
}

/// Writes one sample per record type into the fuzz corpus when
/// `LOVE_WRITE_CORPUS` is set; otherwise checks the corpus is current.
#[test]
fn fuzz_corpus_holds_every_sample() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/corpus/decode");
    let write = std::env::var_os("LOVE_WRITE_CORPUS").is_some();
    let samples = love_proto::records::sample_encodings();
    assert_eq!(samples.len(), RECORD_NAMES.len());
    for (name, bytes) in samples {
        let path = dir.join(format!("{name}.cbor"));
        if write {
            std::fs::write(&path, &bytes).unwrap();
        }
        assert_eq!(
            std::fs::read(&path).unwrap(),
            bytes,
            "{name}: run with LOVE_WRITE_CORPUS=1"
        );
    }
}

#[test]
fn secrets_are_redacted_and_checked() {
    use love_proto::{
        records::{Attachment, KeyShare, MediaItem},
        schema::{Secret, SecretKey},
    };
    let item = MediaItem::sample();
    let shown = format!("{item:?}");
    assert!(shown.contains("key: SecretKey(..)"), "{shown}");
    assert!(format!("{:?}", KeyShare::sample()).contains("Secret(..)"));
    assert!(format!("{:?}", Attachment::sample()).contains("SecretKey(..)"));
    assert_eq!(
        SecretKey::from_value(&Value::Bytes(vec![1; 31])),
        Err(SchemaError::Length)
    );
    assert_eq!(SecretKey::from_value(&Value::Null), Err(SchemaError::Type));
    assert_eq!(Secret::from_value(&Value::Null), Err(SchemaError::Type));
    assert_eq!(
        Secret::from_value(&Secret::sample().to_value()),
        Ok(Secret::sample())
    );
    assert_ne!(Secret(vec![9, 9]), Secret::sample());
    assert_ne!(Secret(vec![9, 9, 8]), Secret::sample());
    assert_ne!(SecretKey([8; 32]), SecretKey::sample());
    assert_eq!(SecretKey::sample(), SecretKey::sample());
}
