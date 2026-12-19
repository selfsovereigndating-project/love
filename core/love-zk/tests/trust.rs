//! Threshold-signed trust-list updates and suspensions (LP-33 §7; P1.ZK.2
//! done criteria: 2-of-3 approvals accepted, 1-of-3 refused; documents on
//! a suspended curve fail registration).

use love_crypto::sig::{CompositeAlg, CompositeSigningKey, MlDsaSigningKey, SoftwareEcdsa};
use love_proto::{
    Record,
    records::{CompositeKey, TrustListUpdate, TrustSigners},
    schema::Bytes,
};
use love_zk::{
    csca::{Csca, KeyClass},
    trust::{self, TrustError, TrustList},
};

type Signer = CompositeSigningKey<SoftwareEcdsa>;

#[cfg(test)]
fn data(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data")
            .join(name),
    )
    .unwrap()
}

#[cfg(test)]
fn signer(seed: u8) -> Signer {
    let alg = CompositeAlg::MlDsa87P384;
    let mut scalar = [seed; 48];
    scalar[0] = 1;
    CompositeSigningKey::new(
        alg,
        MlDsaSigningKey::from_seed(alg.level(), &[seed; 32]),
        SoftwareEcdsa::from_scalar(alg.curve(), &scalar).unwrap(),
    )
    .unwrap()
}

#[cfg(test)]
fn key(s: &Signer) -> CompositeKey {
    CompositeKey {
        alg: love_proto::cose::sig_alg_id(s.alg()),
        pk: Bytes(s.public_key().as_bytes().to_vec()),
    }
}

#[cfg(test)]
fn setup() -> ([Signer; 3], TrustSigners) {
    let s = [signer(1), signer(2), signer(3)];
    let set = TrustSigners {
        th: 2,
        keys: s.iter().map(key).collect(),
    };
    (s, set)
}

#[cfg(test)]
fn update(seq: u64, effective: u64, suspended_classes: Vec<String>) -> Vec<u8> {
    let cscas = ["bp256x.der", "p384.der", "rsa3072.der"]
        .map(|f| trust::entry(&Csca::from_der(&data(f)).unwrap(), 1_000))
        .to_vec();
    TrustListUpdate {
        seq,
        effective,
        cscas,
        suspended_issuers: vec![],
        suspended_classes,
    }
    .encode()
}

#[test]
fn two_of_three_accepted_one_of_three_refused() {
    // spec: LP-33-R12
    let (s, set) = setup();
    let u = update(1, 2_000, vec![]);
    let one = trust::bundle(&u, vec![trust::approve(&s[0], &u).unwrap()]);
    let mut tl = TrustList::default();
    assert_eq!(tl.apply(&set, &one), Err(TrustError::Threshold));
    // The same signer twice still counts once.
    let twice = trust::bundle(
        &u,
        vec![
            trust::approve(&s[0], &u).unwrap(),
            trust::approve(&s[0], &u).unwrap(),
        ],
    );
    assert_eq!(tl.apply(&set, &twice), Err(TrustError::Threshold));
    // An outsider's approval does not count.
    let outsider = trust::bundle(
        &u,
        vec![
            trust::approve(&s[0], &u).unwrap(),
            trust::approve(&signer(9), &u).unwrap(),
        ],
    );
    assert_eq!(tl.apply(&set, &outsider), Err(TrustError::Threshold));
    // An approval of another update does not count.
    let other = update(1, 2_001, vec![]);
    let mixed = trust::bundle(
        &u,
        vec![
            trust::approve(&s[0], &u).unwrap(),
            trust::approve(&s[1], &other).unwrap(),
        ],
    );
    assert_eq!(tl.apply(&set, &mixed), Err(TrustError::Threshold));
    assert_eq!(tl, TrustList::default());

    let two = trust::bundle(
        &u,
        vec![
            trust::approve(&s[0], &u).unwrap(),
            trust::approve(&s[2], &u).unwrap(),
        ],
    );
    tl.apply(&set, &two).unwrap();
    // A threshold equal to the number of signers is allowed.
    let all = TrustSigners {
        th: 3,
        keys: set.keys.clone(),
    };
    let three = trust::bundle(
        &u,
        s.iter().map(|k| trust::approve(k, &u).unwrap()).collect(),
    );
    TrustList::default().apply(&all, &three).unwrap();
    assert_eq!((tl.seq(), tl.effective(), tl.cscas().len()), (1, 2_000, 3));
    assert_eq!(tl.cscas()[0].added, 1_000);
}

#[test]
fn sequence_and_effective_time() {
    // spec: LP-33-R13
    let (s, set) = setup();
    let mut tl = TrustList::default();
    let sign = |u: &[u8]| {
        trust::bundle(
            u,
            vec![
                trust::approve(&s[0], u).unwrap(),
                trust::approve(&s[1], u).unwrap(),
            ],
        )
    };
    assert_eq!(
        tl.apply(&set, &sign(&update(2, 2_000, vec![]))),
        Err(TrustError::Seq)
    );
    tl.apply(&set, &sign(&update(1, 2_000, vec![]))).unwrap();
    assert_eq!(
        tl.apply(&set, &sign(&update(1, 3_000, vec![]))),
        Err(TrustError::Seq)
    );
    assert_eq!(
        tl.apply(&set, &sign(&update(2, 2_000, vec![]))),
        Err(TrustError::Effective)
    );
    tl.apply(&set, &sign(&update(2, 2_001, vec![]))).unwrap();
    assert_eq!(tl.seq(), 2);
}

#[test]
fn documents_on_a_suspended_curve_fail() {
    // spec: LP-33-R15
    let (s, set) = setup();
    let bp256 = Csca::from_der(&data("bp256x.der")).unwrap();
    let p384 = data("p384.der");
    let dsc = KeyClass::Rsa(2048);
    let mut tl = TrustList::default();
    let sign = |u: &[u8]| {
        trust::bundle(
            u,
            vec![
                trust::approve(&s[1], u).unwrap(),
                trust::approve(&s[2], u).unwrap(),
            ],
        )
    };
    tl.apply(&set, &sign(&update(1, 10, vec![]))).unwrap();
    assert_eq!(tl.check_chain(bp256.der(), &dsc), Ok(()));
    assert_eq!(
        tl.check_chain(&data("bp384.der"), &dsc),
        Err(TrustError::UnknownCsca)
    );

    // Suspend brainpoolP256r1: documents under that CSCA fail, others pass.
    tl.apply(&set, &sign(&update(2, 20, vec![bp256.class().to_string()])))
        .unwrap();
    assert!(tl.class_suspended(bp256.class()));
    assert_eq!(
        tl.check_chain(bp256.der(), &dsc),
        Err(TrustError::Suspended)
    );
    assert_eq!(tl.check_chain(&p384, &dsc), Ok(()));
    // A document signer on the suspended curve fails too.
    assert_eq!(
        tl.check_chain(&p384, bp256.class()),
        Err(TrustError::Suspended)
    );

    // Suspend an issuer.
    let mut u = TrustListUpdate::decode(&update(3, 30, vec![])).unwrap();
    u.suspended_issuers = vec!["NLD".to_owned()];
    tl.apply(&set, &sign(&u.encode())).unwrap();
    assert!(tl.issuer_suspended("NLD"));
    assert_eq!(tl.check_chain(&p384, &dsc), Err(TrustError::Suspended));
    assert_eq!(tl.check_chain(bp256.der(), &dsc), Ok(()));
}

#[test]
fn malformed_updates_and_signers() {
    // spec: LP-33-R12, LP-33-R14
    let (s, set) = setup();
    let sign = |u: &[u8]| {
        trust::bundle(
            u,
            vec![
                trust::approve(&s[0], u).unwrap(),
                trust::approve(&s[1], u).unwrap(),
            ],
        )
    };
    let mut tl = TrustList::default();
    assert_eq!(tl.apply(&set, &[0xa0]), Err(TrustError::Encoding));
    let not_update = trust::bundle(&[0xa0], vec![vec![0xa0]]);
    assert_eq!(tl.apply(&set, &not_update), Err(TrustError::Encoding));
    assert_eq!(trust::approve(&s[0], &[0xa0]), Err(TrustError::Encoding));

    let mut u = TrustListUpdate::decode(&update(1, 10, vec![])).unwrap();
    u.cscas[0].issuer = "FRA".to_owned();
    assert_eq!(tl.apply(&set, &sign(&u.encode())), Err(TrustError::Entry));
    let mut u = TrustListUpdate::decode(&update(1, 10, vec![])).unwrap();
    u.cscas[0].class = "rsa:1024".to_owned();
    assert_eq!(tl.apply(&set, &sign(&u.encode())), Err(TrustError::Entry));
    let mut u = TrustListUpdate::decode(&update(1, 10, vec![])).unwrap();
    u.cscas.push(u.cscas[0].clone());
    assert_eq!(tl.apply(&set, &sign(&u.encode())), Err(TrustError::Entry));
    let mut u = TrustListUpdate::decode(&update(1, 10, vec![])).unwrap();
    u.cscas[0].cert = Bytes(vec![0x30, 0x00]);
    assert!(matches!(
        tl.apply(&set, &sign(&u.encode())),
        Err(TrustError::Csca(_))
    ));

    let good = sign(&update(1, 10, vec![]));
    let alg = CompositeAlg::MlDsa65P384;
    let weaker = CompositeSigningKey::new(
        alg,
        MlDsaSigningKey::from_seed(alg.level(), &[7; 32]),
        SoftwareEcdsa::from_scalar(alg.curve(), &[7; 48]).unwrap(),
    )
    .unwrap();
    for bad in [
        TrustSigners {
            th: 0,
            keys: set.keys.clone(),
        },
        TrustSigners {
            th: 4,
            keys: set.keys.clone(),
        },
        TrustSigners {
            th: 1,
            keys: vec![set.keys[0].clone(), set.keys[0].clone()],
        },
        TrustSigners {
            th: 1,
            keys: vec![CompositeKey {
                alg: -7,
                pk: Bytes(vec![]),
            }],
        },
        TrustSigners {
            th: 1,
            keys: vec![key(&weaker)],
        },
    ] {
        assert_eq!(tl.apply(&bad, &good), Err(TrustError::Signers));
    }
    assert_eq!(tl, TrustList::default());
}

#[test]
fn error_codes() {
    for (e, c) in [
        (TrustError::Encoding, "bad-encoding"),
        (TrustError::Signers, "bad-signers"),
        (TrustError::Threshold, "below-threshold"),
        (TrustError::Seq, "bad-seq"),
        (TrustError::Effective, "bad-effective"),
        (TrustError::Csca(love_zk::csca::CscaError::NotCa), "not-ca"),
        (TrustError::Entry, "bad-entry"),
        (TrustError::UnknownCsca, "unknown-csca"),
        (TrustError::Suspended, "suspended"),
    ] {
        assert_eq!(e.to_string(), c);
    }
}
