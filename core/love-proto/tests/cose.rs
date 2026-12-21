//! COSE envelopes: round trips, and cross-record reuse is impossible
//! (P1.DATA.3 done criterion).

use love_crypto::{
    aead::Cipher,
    hpke,
    sig::{CompositeAlg, CompositeSigningKey, MlDsaSigningKey, SoftwareEcdsa},
};
use love_proto::{
    Record, Value,
    codec::{self, DecodeError},
    cose::{self, CoseError},
    records::{CardStub, EndpointRecord, LikeBody, MatchConfirm},
    value::sorted_map,
};

/// The network every envelope in these tests is made for.
const NET: [u8; 32] = [7; 32];
/// Another network.
const OTHER_NET: [u8; 32] = [8; 32];

#[cfg(test)]
fn net_entry(net: &[u8; 32]) -> (Value, Value) {
    (Value::int(cose::LABEL_NET), Value::Bytes(net.to_vec()))
}

#[cfg(test)]
fn key(alg: CompositeAlg) -> CompositeSigningKey<SoftwareEcdsa> {
    CompositeSigningKey::new(
        alg,
        MlDsaSigningKey::generate(alg.level()).unwrap(),
        SoftwareEcdsa::generate(alg.curve()).unwrap(),
    )
    .unwrap()
}

#[cfg(test)]
fn parts(env: &[u8]) -> Vec<Value> {
    match codec::decode(env).unwrap() {
        Value::Array(p) => p,
        other => unreachable!("{other:?}"),
    }
}

#[cfg(test)]
fn rebuild(p: Vec<Value>) -> Vec<u8> {
    codec::encode(&Value::Array(p))
}

#[test]
fn signed_records_round_trip_for_every_algorithm() {
    // spec: LP-10-R10
    for alg in [
        CompositeAlg::MlDsa65P384,
        CompositeAlg::MlDsa87P384,
        CompositeAlg::MlDsa65P256,
    ] {
        let k = key(alg);
        let stub = CardStub::sample();
        let env = cose::sign(&k, &NET, &stub).unwrap();
        assert_eq!(
            cose::verify::<CardStub>(&k.public_key(), &NET, &env),
            Ok(stub)
        );
    }
}

#[test]
fn a_signature_never_verifies_as_another_record_type() {
    // spec: LP-10-R11
    let k = key(CompositeAlg::MlDsa65P384);
    let pk = k.public_key();

    // A signed endpoint record presented as a card stub, or as any other type.
    let env = cose::sign(&k, &NET, &EndpointRecord::sample()).unwrap();
    assert_eq!(
        cose::verify::<CardStub>(&pk, &NET, &env),
        Err(CoseError::WrongType)
    );
    for name in love_proto::records::RECORD_NAMES {
        let r = cose::verify_payload(&pk, &NET, name, &env);
        assert_eq!(r.is_ok(), *name == EndpointRecord::NAME, "{name}");
    }

    // Relabelling the protected header breaks the signature.
    let mut p = parts(&env);
    p[0] = Value::Bytes(codec::encode(&sorted_map(vec![
        (
            Value::Uint(cose::LABEL_ALG),
            Value::int(cose::sig_alg_id(k.alg())),
        ),
        (
            Value::Uint(cose::LABEL_TYP),
            Value::Text(cose::typ(CardStub::NAME)),
        ),
        net_entry(&NET),
    ])));
    assert!(matches!(
        cose::verify::<CardStub>(&pk, &NET, &rebuild(p)),
        Err(CoseError::Crypto(_))
    ));

    // The same payload bytes signed raw (not as a COSE Sig_structure) do not
    // verify as an envelope.
    let payload = EndpointRecord::sample().encode();
    let mut p = parts(&env);
    p[3] = Value::Bytes(k.sign(&payload, cose::SIGN_CTX).unwrap());
    assert!(matches!(
        cose::verify::<EndpointRecord>(&pk, &NET, &rebuild(p)),
        Err(CoseError::Crypto(_))
    ));

    // A payload that is not the named type fails the schema.
    let env =
        cose::sign_payload(&k, &NET, CardStub::NAME, &EndpointRecord::sample().encode()).unwrap();
    assert!(matches!(
        cose::verify::<CardStub>(&pk, &NET, &env),
        Err(CoseError::Schema(_))
    ));
}

#[test]
fn signed_envelopes_reject_wrong_keys_algorithms_and_shapes() {
    // spec: LP-10-R10, LP-10-R11
    let k = key(CompositeAlg::MlDsa65P384);
    let pk = k.public_key();
    let env = cose::sign(&k, &NET, &MatchConfirm::sample()).unwrap();

    // Another key of the same algorithm.
    let other = key(CompositeAlg::MlDsa65P384).public_key();
    assert!(matches!(
        cose::verify::<MatchConfirm>(&other, &NET, &env),
        Err(CoseError::Crypto(_))
    ));
    // A key of another algorithm.
    let k87 = key(CompositeAlg::MlDsa87P384).public_key();
    assert_eq!(
        cose::verify::<MatchConfirm>(&k87, &NET, &env),
        Err(CoseError::WrongAlg)
    );

    let shape = |p: Vec<Value>| cose::verify::<MatchConfirm>(&pk, &NET, &rebuild(p));
    let base = parts(&env);
    let mut p = base.clone();
    p.pop();
    assert_eq!(shape(p), Err(CoseError::Structure));
    let mut p = base.clone();
    p[1] = sorted_map(vec![(Value::Uint(1), Value::Null)]);
    assert_eq!(shape(p), Err(CoseError::Structure));
    for i in [0, 2, 3] {
        let mut p = base.clone();
        p[i] = Value::Null;
        assert_eq!(shape(p), Err(CoseError::Structure), "part {i}");
    }
    // Protected header: not CBOR, not a map, extra or missing label, bad alg.
    let bad_headers = [
        vec![0xff],
        codec::encode(&Value::Array(vec![])),
        codec::encode(&sorted_map(vec![(Value::Uint(1), Value::int(-65_537))])),
        codec::encode(&sorted_map(vec![
            (Value::Uint(1), Value::int(-65_537)),
            (Value::Uint(16), Value::Text("love/match-confirm".into())),
            (Value::Uint(99), Value::Null),
            net_entry(&NET),
        ])),
        // Missing `net`.
        codec::encode(&sorted_map(vec![
            (Value::Uint(1), Value::int(-65_537)),
            (Value::Uint(16), Value::Text("love/match-confirm".into())),
        ])),
        // A third label that is not `net`.
        codec::encode(&sorted_map(vec![
            (Value::Uint(1), Value::int(-65_537)),
            (Value::Uint(16), Value::Text("love/match-confirm".into())),
            (Value::int(-65_702), Value::Bytes(vec![7; 32])),
        ])),
        // `net` of the wrong length, or not bytes.
        codec::encode(&sorted_map(vec![
            (Value::Uint(1), Value::int(-65_537)),
            (Value::Uint(16), Value::Text("love/match-confirm".into())),
            (Value::int(cose::LABEL_NET), Value::Bytes(vec![7; 31])),
        ])),
        codec::encode(&sorted_map(vec![
            (Value::Uint(1), Value::int(-65_537)),
            (Value::Uint(16), Value::Text("love/match-confirm".into())),
            (Value::int(cose::LABEL_NET), Value::Text("net".into())),
        ])),
        codec::encode(&sorted_map(vec![
            (Value::Uint(1), Value::Text("x".into())),
            (Value::Uint(16), Value::Text("love/match-confirm".into())),
            net_entry(&NET),
        ])),
    ];
    for (i, h) in bad_headers.into_iter().enumerate() {
        let mut p = base.clone();
        p[0] = Value::Bytes(h);
        assert!(
            matches!(shape(p), Err(CoseError::Structure | CoseError::Decode(_))),
            "header {i}"
        );
    }
    assert_eq!(
        cose::verify::<MatchConfirm>(&pk, &NET, &[0x18, 0x01]),
        Err(CoseError::Decode(DecodeError::NonMinimal))
    );
    assert_eq!(
        cose::verify::<MatchConfirm>(&pk, &NET, &codec::encode(&Value::Null)),
        Err(CoseError::Structure)
    );
}

#[test]
fn sealed_records_round_trip_and_bind_their_type() {
    // spec: LP-10-R12, LP-10-R13
    for cipher in [Cipher::ChaCha20Poly1305, Cipher::Aes256Gcm] {
        let (sk, pk) = hpke::generate();
        let like = LikeBody::sample();
        let env = cose::seal(cipher, &pk, &NET, &like).unwrap();
        assert_eq!(cose::open::<LikeBody>(cipher, &sk, &NET, &env), Ok(like));

        // Another record type, another suite, another key.
        assert_eq!(
            cose::open::<MatchConfirm>(cipher, &sk, &NET, &env),
            Err(CoseError::WrongType)
        );
        let other_cipher = if cipher == Cipher::Aes256Gcm {
            Cipher::ChaCha20Poly1305
        } else {
            Cipher::Aes256Gcm
        };
        assert_eq!(
            cose::open::<LikeBody>(other_cipher, &sk, &NET, &env),
            Err(CoseError::WrongAlg)
        );
        let (other_sk, _) = hpke::generate();
        assert!(matches!(
            cose::open::<LikeBody>(cipher, &other_sk, &NET, &env),
            Err(CoseError::Crypto(_))
        ));

        // Relabelling the protected header breaks the AEAD.
        let mut p = parts(&env);
        p[0] = Value::Bytes(codec::encode(&sorted_map(vec![
            (
                Value::Uint(cose::LABEL_ALG),
                Value::int(cose::hpke_alg_id(cipher)),
            ),
            (
                Value::Uint(cose::LABEL_TYP),
                Value::Text(cose::typ(MatchConfirm::NAME)),
            ),
            net_entry(&NET),
        ])));
        assert!(matches!(
            cose::open::<MatchConfirm>(cipher, &sk, &NET, &rebuild(p)),
            Err(CoseError::Crypto(_))
        ));

        // Malformed shapes.
        let shape = |p: Vec<Value>| cose::open::<LikeBody>(cipher, &sk, &NET, &rebuild(p));
        let base = parts(&env);
        let mut p = base.clone();
        p.pop();
        assert_eq!(shape(p), Err(CoseError::Structure));
        for bad in [
            Value::Null,
            sorted_map(vec![]),
            sorted_map(vec![(Value::int(-5), Value::Bytes(vec![]))]),
            sorted_map(vec![(Value::int(cose::LABEL_EK), Value::Null)]),
        ] {
            let mut p = base.clone();
            p[1] = bad;
            assert_eq!(shape(p), Err(CoseError::Structure));
        }
        let mut p = base.clone();
        p[0] = Value::Bytes(vec![0xff]);
        assert!(matches!(shape(p), Err(CoseError::Decode(_))));
        for i in [0, 2] {
            let mut p = base.clone();
            p[i] = Value::Null;
            assert_eq!(shape(p), Err(CoseError::Structure), "part {i}");
        }

        // A sealed payload that is not the named type fails the schema.
        let env = cose::seal_payload(cipher, &pk, &NET, LikeBody::NAME, &[0xa0]).unwrap();
        assert!(matches!(
            cose::open::<LikeBody>(cipher, &sk, &NET, &env),
            Err(CoseError::Schema(_))
        ));
    }
}

#[test]
fn signing_failures_surface() {
    // A composite whose classical half refuses (as a locked hardware key).
    struct Refusing(Vec<u8>);
    impl love_crypto::sig::ClassicalSigner for Refusing {
        fn curve(&self) -> love_crypto::sig::Curve {
            love_crypto::sig::Curve::P384
        }
        fn public_key(&self) -> Vec<u8> {
            self.0.clone()
        }
        fn sign(&self, _: &[u8]) -> Result<Vec<u8>, love_crypto::Error> {
            Err(love_crypto::Error::Operation)
        }
    }
    use love_crypto::sig::ClassicalSigner as _;
    let ec = SoftwareEcdsa::generate(love_crypto::sig::Curve::P384).unwrap();
    let k = CompositeSigningKey::new(
        CompositeAlg::MlDsa65P384,
        MlDsaSigningKey::generate(love_crypto::sig::MlDsaLevel::MlDsa65).unwrap(),
        Refusing(ec.public_key()),
    )
    .unwrap();
    assert_eq!(
        cose::sign(&k, &NET, &MatchConfirm::sample()),
        Err(CoseError::Crypto(love_crypto::Error::Operation))
    );
    assert_eq!(CoseError::WrongType.to_string(), "WrongType");
}

#[test]
fn wire_format_is_pinned() {
    // spec: LP-10-R10, LP-10-R12
    // Identifiers from LP-10 §6.
    assert_eq!(cose::sig_alg_id(CompositeAlg::MlDsa65P384), -65_537);
    assert_eq!(cose::sig_alg_id(CompositeAlg::MlDsa87P384), -65_538);
    assert_eq!(cose::sig_alg_id(CompositeAlg::MlDsa65P256), -65_539);
    assert_eq!(cose::hpke_alg_id(Cipher::ChaCha20Poly1305), -65_601);
    assert_eq!(cose::hpke_alg_id(Cipher::Aes256Gcm), -65_602);
    // The `net` header label (LP-10 §6), and where it sits on the wire.
    assert_eq!(cose::LABEL_NET, -65_701);
    let k = key(CompositeAlg::MlDsa65P384);
    let env = cose::sign(&k, &NET, &MatchConfirm::sample()).unwrap();
    let Value::Bytes(prot) = &parts(&env)[0] else {
        unreachable!()
    };
    let Value::Map(h) = codec::decode(prot).unwrap() else {
        unreachable!()
    };
    assert_eq!(h[2], (Value::Nint(65_700), Value::Bytes(NET.to_vec())));

    // A sealed envelope opens with plain HPKE when the AAD is computed here
    // from RFC 9052 §5.3, independently of the library.
    let cipher = Cipher::ChaCha20Poly1305;
    let (sk, pk) = hpke::generate();
    let env = cose::seal(cipher, &pk, &NET, &LikeBody::sample()).unwrap();
    let p = parts(&env);
    let Value::Bytes(prot) = &p[0] else {
        unreachable!()
    };
    let Value::Map(unprot) = &p[1] else {
        unreachable!()
    };
    assert_eq!(unprot[0].0, Value::Nint(3)); // -4 is encoded as -1 - 3
    let Value::Bytes(ek) = &unprot[0].1 else {
        unreachable!()
    };
    let Value::Bytes(ct) = &p[2] else {
        unreachable!()
    };
    let aad = codec::encode(&Value::Array(vec![
        Value::Text("Encrypt0".into()),
        Value::Bytes(prot.clone()),
        Value::Bytes(vec![]),
    ]));
    let pt = hpke::open(cipher, &sk, ek, b"love/like-body", &aad, ct).unwrap();
    assert_eq!(LikeBody::decode(&pt), Ok(LikeBody::sample()));
}

#[test]
fn algorithm_ids_round_trip_and_payloads_peek() {
    // spec: LP-10-R10
    for alg in [
        CompositeAlg::MlDsa65P384,
        CompositeAlg::MlDsa87P384,
        CompositeAlg::MlDsa65P256,
    ] {
        assert_eq!(cose::sig_alg_from_id(cose::sig_alg_id(alg)), Some(alg));
    }
    assert_eq!(cose::sig_alg_from_id(-7), None);
    let k = key(CompositeAlg::MlDsa65P384);
    let env = cose::sign(&k, &NET, &MatchConfirm::sample()).unwrap();
    assert_eq!(
        cose::unverified_payload(&env),
        Ok(MatchConfirm::sample().encode())
    );
    assert_eq!(
        cose::unverified_payload(&codec::encode(&Value::Null)),
        Err(CoseError::Structure)
    );
    let mut p = parts(&env);
    p[2] = Value::Null;
    assert_eq!(
        cose::unverified_payload(&rebuild(p)),
        Err(CoseError::Structure)
    );
}

#[test]
fn envelope_types_peek() {
    let k = key(CompositeAlg::MlDsa65P384);
    let env = cose::sign(&k, &NET, &MatchConfirm::sample()).unwrap();
    assert_eq!(
        cose::unverified_type(&env),
        Ok(MatchConfirm::NAME.to_owned())
    );
    assert_eq!(
        cose::unverified_type(&codec::encode(&Value::Null)),
        Err(CoseError::Structure)
    );
    let mut p = parts(&env);
    p[0] = Value::Bytes(codec::encode(&sorted_map(vec![
        (Value::Uint(cose::LABEL_ALG), Value::int(-65_537)),
        (Value::Uint(cose::LABEL_TYP), Value::Text("other/x".into())),
        net_entry(&NET),
    ])));
    assert_eq!(
        cose::unverified_type(&rebuild(p)),
        Err(CoseError::WrongType)
    );
    let mut p = parts(&env);
    p[0] = Value::Null;
    assert_eq!(
        cose::unverified_type(&rebuild(p)),
        Err(CoseError::Structure)
    );
    let mut p = parts(&env);
    p[0] = Value::Bytes(vec![0xa0]);
    assert_eq!(
        cose::unverified_type(&rebuild(p)),
        Err(CoseError::Structure)
    );
}

#[test]
fn a_record_never_verifies_or_opens_on_another_network() {
    // spec: LP-10-R10, LP-10-R12, LP-33-R17
    let k = key(CompositeAlg::MlDsa65P384);
    let pk = k.public_key();

    // Every record type, signed on one network, fails on another.
    for name in love_proto::records::RECORD_NAMES {
        let env = cose::sign_payload(&k, &NET, name, &[0xa0]).unwrap();
        assert_eq!(
            cose::verify_payload(&pk, &OTHER_NET, name, &env),
            Err(CoseError::WrongNetwork),
            "{name}"
        );
        assert_eq!(cose::verify_payload(&pk, &NET, name, &env), Ok(vec![0xa0]));
        assert_eq!(cose::unverified_network(&env), Ok(NET));
    }

    // Rewriting `net` in the protected header breaks the signature.
    let env = cose::sign(&k, &NET, &MatchConfirm::sample()).unwrap();
    let mut p = parts(&env);
    p[0] = Value::Bytes(codec::encode(&sorted_map(vec![
        (
            Value::Uint(cose::LABEL_ALG),
            Value::int(cose::sig_alg_id(k.alg())),
        ),
        (
            Value::Uint(cose::LABEL_TYP),
            Value::Text(cose::typ(MatchConfirm::NAME)),
        ),
        net_entry(&OTHER_NET),
    ])));
    assert!(matches!(
        cose::verify::<MatchConfirm>(&pk, &OTHER_NET, &rebuild(p)),
        Err(CoseError::Crypto(_))
    ));
    assert_eq!(
        cose::unverified_network(&codec::encode(&Value::Null)),
        Err(CoseError::Structure)
    );
    let mut p = parts(&env);
    p[0] = Value::Null;
    assert_eq!(
        cose::unverified_network(&rebuild(p)),
        Err(CoseError::Structure)
    );

    // Every record type, sealed on one network, does not open on another,
    // and rewriting `net` breaks the AEAD.
    let cipher = Cipher::ChaCha20Poly1305;
    let (sk, hpk) = hpke::generate();
    for name in love_proto::records::RECORD_NAMES {
        let env = cose::seal_payload(cipher, &hpk, &NET, name, &[0xa0]).unwrap();
        assert_eq!(
            cose::open_payload(cipher, &sk, &OTHER_NET, name, &env),
            Err(CoseError::WrongNetwork),
            "{name}"
        );
    }
    let env = cose::seal(cipher, &hpk, &NET, &LikeBody::sample()).unwrap();
    let mut p = parts(&env);
    p[0] = Value::Bytes(codec::encode(&sorted_map(vec![
        (
            Value::Uint(cose::LABEL_ALG),
            Value::int(cose::hpke_alg_id(cipher)),
        ),
        (
            Value::Uint(cose::LABEL_TYP),
            Value::Text(cose::typ(LikeBody::NAME)),
        ),
        net_entry(&OTHER_NET),
    ])));
    assert!(matches!(
        cose::open::<LikeBody>(cipher, &sk, &OTHER_NET, &rebuild(p)),
        Err(CoseError::Crypto(_))
    ));
}
