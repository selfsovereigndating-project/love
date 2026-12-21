//! Inception events (LP-30 §1). The LP-30 vectors run through
//! `love-vectors`; these tests cover the API around them.

use love_crypto::sig::{
    ClassicalSigner, CompositeAlg, CompositeSigningKey, Curve, MlDsaLevel, MlDsaSigningKey,
    SoftwareEcdsa,
};
use love_identity::inception::{self, IdError};
use love_proto::{
    Record,
    cose::{self, CoseError},
    records::{Header, InceptionEvent, NextKeys, WitnessSet},
};

#[cfg(test)]
fn signer(alg: CompositeAlg) -> CompositeSigningKey<SoftwareEcdsa> {
    CompositeSigningKey::new(
        alg,
        MlDsaSigningKey::generate(alg.level()).unwrap(),
        SoftwareEcdsa::generate(alg.curve()).unwrap(),
    )
    .unwrap()
}

#[cfg(test)]
fn event_for(pk: &love_crypto::sig::CompositePublicKey) -> InceptionEvent {
    let next = inception::composite_key(&signer(CompositeAlg::MlDsa65P384).public_key());
    InceptionEvent {
        hdr: Header {
            v: 1,
            net: [1; 32],
            seq: 0,
            exp: None,
        },
        keys: vec![inception::composite_key(pk)],
        th: 1,
        next: NextKeys {
            th: 1,
            keys: vec![inception::commit(&next, 1)],
        },
        wit: WitnessSet {
            th: 1,
            ws: vec![[2; 32]],
        },
        style: None,
    }
}

#[test]
fn incept_and_verify_round_trip() {
    // spec: LP-30-R1, LP-30-R7
    for alg in [
        CompositeAlg::MlDsa65P384,
        CompositeAlg::MlDsa87P384,
        CompositeAlg::MlDsa65P256,
    ] {
        let s = signer(alg);
        let ev = event_for(&s.public_key());
        let (env, aid) = inception::incept(&s, &ev).unwrap();
        assert_eq!(aid, inception::aid(&ev));
        assert_eq!(aid, love_crypto::hash::blake3(&ev.encode()));
        assert_eq!(inception::verify(&env, &[1u8; 32]), Ok((aid, ev.clone())));
        // Stable: decoding and re-encoding gives the same AID.
        let again = InceptionEvent::decode(&ev.encode()).unwrap();
        assert_eq!(inception::aid(&again), aid);
    }
}

#[test]
fn incept_refuses_invalid_events_and_other_signers() {
    // spec: LP-30-R2, LP-30-R7
    let s = signer(CompositeAlg::MlDsa65P384);
    let mut ev = event_for(&s.public_key());
    ev.hdr.seq = 1;
    assert_eq!(inception::incept(&s, &ev), Err(IdError::Header));
    let other = signer(CompositeAlg::MlDsa65P384);
    let ev = event_for(&other.public_key());
    assert_eq!(inception::incept(&s, &ev), Err(IdError::WrongSigner));
}

#[test]
fn verify_rejects_bad_envelopes() {
    // spec: LP-30-R1, LP-30-R7
    let s = signer(CompositeAlg::MlDsa65P384);
    let mut ev = event_for(&s.public_key());
    assert!(matches!(
        inception::verify(&[0xa0], &[1u8; 32]),
        Err(IdError::Cose(CoseError::Structure))
    ));
    // A signed record of another type.
    let env = cose::sign_payload(&s, &[1u8; 32], InceptionEvent::NAME, &[0xa0]).unwrap();
    assert!(matches!(
        inception::verify(&env, &[1u8; 32]),
        Err(IdError::Schema(_))
    ));
    // A signed but invalid event.
    ev.th = 0;
    let env = cose::sign(&s, &[1u8; 32], &ev).unwrap();
    assert_eq!(inception::verify(&env, &[1u8; 32]), Err(IdError::Threshold));

    // A valid event for one network does not verify on another, whether
    // the signer names the other network in the header or in the envelope.
    let ev = event_for(&s.public_key());
    let (env, _) = inception::incept(&s, &ev).unwrap();
    assert_eq!(
        inception::verify(&env, &[2u8; 32]),
        Err(IdError::WrongNetwork)
    );
    let mut moved = ev.clone();
    moved.hdr.net = [2; 32];
    let env = cose::sign(&s, &[1u8; 32], &moved).unwrap();
    assert_eq!(
        inception::verify(&env, &[2u8; 32]),
        Err(IdError::Cose(CoseError::WrongNetwork))
    );
    assert_eq!(IdError::WrongNetwork.code(), "wrong-network");
}

#[test]
fn signing_failures_surface() {
    struct Refusing(Vec<u8>);
    impl ClassicalSigner for Refusing {
        fn curve(&self) -> Curve {
            Curve::P384
        }
        fn public_key(&self) -> Vec<u8> {
            self.0.clone()
        }
        fn sign(&self, _: &[u8]) -> Result<Vec<u8>, love_crypto::Error> {
            Err(love_crypto::Error::Operation)
        }
    }
    let ec = SoftwareEcdsa::generate(Curve::P384).unwrap();
    let k = CompositeSigningKey::new(
        CompositeAlg::MlDsa65P384,
        MlDsaSigningKey::generate(MlDsaLevel::MlDsa65).unwrap(),
        Refusing(ec.public_key()),
    )
    .unwrap();
    let ev = event_for(&k.public_key());
    assert!(matches!(
        inception::incept(&k, &ev),
        Err(IdError::Cose(CoseError::Crypto(_)))
    ));
}

#[test]
fn error_codes() {
    for (e, c) in [
        (IdError::Header, "bad-header"),
        (IdError::BadKey, "bad-key"),
        (IdError::Duplicate, "duplicate"),
        (IdError::Threshold, "bad-threshold"),
        (IdError::Unsupported, "unsupported"),
        (IdError::Cose(CoseError::Structure), "bad-signature"),
        (
            IdError::Schema(love_proto::SchemaError::Empty("x")),
            "bad-record",
        ),
        (IdError::WrongSigner, "wrong-signer"),
        (IdError::BadStyle, "bad-style"),
    ] {
        assert_eq!(e.to_string(), c);
    }
}

#[test]
fn validation_rules() {
    // spec: LP-30-R2, LP-30-R3, LP-30-R4, LP-30-R5, LP-30-R6, LP-30-R9
    let s = signer(CompositeAlg::MlDsa65P384);
    let base = event_for(&s.public_key());
    assert_eq!(inception::validate(&base), Ok(()));
    let check = |f: &dyn Fn(&mut InceptionEvent), want: IdError| {
        let mut e = base.clone();
        f(&mut e);
        assert_eq!(inception::validate(&e), Err(want));
    };
    check(&|e| e.hdr.exp = Some(1), IdError::Header);
    check(&|e| e.keys[0].alg = -7, IdError::BadKey);
    check(&|e| e.keys.push(e.keys[0].clone()), IdError::Unsupported);
    check(&|e| e.th = 0, IdError::Threshold);
    check(&|e| e.th = 2, IdError::Threshold);
    check(&|e| e.next.th = 0, IdError::Threshold);
    check(&|e| e.next.th = 2, IdError::Threshold);
    check(&|e| e.next.keys[0].w = 0, IdError::Threshold);
    check(&|e| e.next.keys[0].alg = -7, IdError::BadKey);
    check(
        &|e| e.next.keys.push(e.next.keys[0].clone()),
        IdError::Duplicate,
    );
    check(&|e| e.wit.th = 0, IdError::Threshold);
    check(&|e| e.wit.th = 2, IdError::Threshold);
    check(&|e| e.wit.ws.push([2; 32]), IdError::Duplicate);
    check(&|e| e.style = Some(3), IdError::BadStyle);
    for st in 0..=2 {
        let mut e = base.clone();
        e.style = Some(st);
        assert_eq!(inception::validate(&e), Ok(()));
    }
    // Two distinct keys with threshold 1 are well formed but unsupported.
    let other = inception::composite_key(&signer(CompositeAlg::MlDsa65P384).public_key());
    check(&|e| e.keys.push(other.clone()), IdError::Unsupported);
    // Thresholds at the top of their range are fine.
    let mut e = base.clone();
    e.next.keys[0].w = 3;
    e.next.th = 3;
    e.wit.ws.push([3; 32]);
    e.wit.th = 2;
    assert_eq!(inception::validate(&e), Ok(()));
}

#[test]
fn weighted_commitments() {
    // spec: LP-30-R8
    let fresh = || inception::composite_key(&signer(CompositeAlg::MlDsa65P384).public_key());
    let (k1, k2, k3, k4) = (fresh(), fresh(), fresh(), fresh());
    assert_ne!(inception::key_digest(&k1), inception::key_digest(&k2));
    assert_eq!(
        inception::key_digest(&k1),
        love_crypto::hash::blake3(&k1.encode())
    );
    let next = NextKeys {
        th: 3,
        keys: vec![
            inception::commit(&k1, 2),
            inception::commit(&k2, 1),
            inception::commit(&k3, 1),
        ],
    };
    assert!(inception::satisfies(&next, &[k1.clone(), k2.clone()]));
    assert!(inception::satisfies(
        &next,
        &[k1.clone(), k2.clone(), k3.clone()]
    ));
    assert!(!inception::satisfies(&next, &[k2.clone(), k3.clone()]));
    assert!(!inception::satisfies(
        &next,
        &[k2.clone(), k2.clone(), k2.clone()]
    ));
    assert!(!inception::satisfies(&next, &[k1.clone(), k4]));
    assert!(!inception::satisfies(&next, &[]));
    // An invalid commitment (weight 0) is never satisfied.
    let mut zero = next.clone();
    zero.keys[1].w = 0;
    zero.th = 2;
    assert!(!inception::satisfies(
        &zero,
        &[k1.clone(), k2.clone(), k3.clone()]
    ));
    // The commitment's algorithm must match the revealed key's.
    let mut wrong_alg = next.clone();
    wrong_alg.keys[0].alg = cose::sig_alg_id(CompositeAlg::MlDsa87P384);
    assert!(!inception::satisfies(&wrong_alg, &[k1, k2]));
}
