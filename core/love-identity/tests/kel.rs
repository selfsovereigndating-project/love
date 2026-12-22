//! Key event logs (LP-30 §2): a property test runs random sequences of
//! valid and corrupted events against a model, and the log must accept
//! exactly the valid ones (P1.ID.2 done criterion).

use std::sync::OnceLock;

use love_crypto::sig::{CompositeAlg, CompositeSigningKey, MlDsaSigningKey, SoftwareEcdsa};
use love_identity::{
    inception,
    kel::{Kel, KelError, next_header},
};
use love_proto::{
    cose,
    records::{
        CompositeKey, DelegationEvent, DeletionEvent, Header, InceptionEvent, NextKeys,
        RevocationEvent, RotationEvent, WitnessSet,
    },
};
use proptest::prelude::*;

type Signer = CompositeSigningKey<SoftwareEcdsa>;

const POOL: usize = 8;

#[cfg(test)]
fn pool() -> &'static [Signer] {
    static P: OnceLock<Vec<Signer>> = OnceLock::new();
    P.get_or_init(|| {
        (0..POOL)
            .map(|i| {
                let alg = CompositeAlg::MlDsa65P384;
                let mut scalar = [u8::try_from(i).unwrap() + 1; 48];
                scalar[0] = 1;
                CompositeSigningKey::new(
                    alg,
                    MlDsaSigningKey::from_seed(alg.level(), &[u8::try_from(i).unwrap(); 32]),
                    SoftwareEcdsa::from_scalar(alg.curve(), &scalar).unwrap(),
                )
                .unwrap()
            })
            .collect()
    })
}

#[cfg(test)]
fn key(i: usize) -> CompositeKey {
    inception::composite_key(&pool()[i % POOL].public_key())
}

#[cfg(test)]
fn commit_to(i: usize) -> NextKeys {
    NextKeys {
        th: 1,
        keys: vec![inception::commit(&key(i), 1)],
    }
}

#[cfg(test)]
fn incept() -> (Vec<u8>, Kel) {
    let ev = InceptionEvent {
        hdr: Header {
            v: 1,
            net: [5; 32],
            seq: 0,
            exp: None,
        },
        keys: vec![key(0)],
        th: 1,
        next: commit_to(1),
        wit: WitnessSet {
            th: 1,
            ws: vec![[1; 32]],
        },
        style: None,
    };
    let (env, _) = inception::incept(&pool()[0], &ev).unwrap();
    let kel = Kel::incept(&[5u8; 32], &env).unwrap();
    (env, kel)
}

/// What a step tries to do.
#[derive(Debug, Clone, Copy)]
enum Op {
    Rotate,
    Delegate(usize),
    Revoke(usize),
    Delete,
}

/// How a step is corrupted, if at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    Seq,
    Prior,
    Aid,
    Net,
    Exp,
    Signer,
    Tamper,
    Uncommitted,
}

/// The model: what a valid log looks like after the steps so far.
#[derive(Debug, Clone)]
struct Model {
    current: usize,
    committed: usize,
    devices: Vec<usize>,
    deleted: bool,
}

#[cfg(test)]
fn build(kel: &Kel, m: &Model, op: Op, fault: Fault) -> Vec<u8> {
    let mut hdr = next_header(kel);
    match fault {
        Fault::Seq => hdr.seq += 1,
        Fault::Net => hdr.net = [6; 32],
        Fault::Exp => hdr.exp = Some(1),
        _ => {}
    }
    let aid = if fault == Fault::Aid {
        [0xee; 32]
    } else {
        *kel.aid()
    };
    let prior = if fault == Fault::Prior {
        [0xdd; 32]
    } else {
        *kel.last()
    };
    let signer_idx = |normal: usize| {
        if fault == Fault::Signer {
            (normal + 3) % POOL
        } else {
            normal
        }
    };
    let mut env = match op {
        Op::Rotate => {
            let revealed = if fault == Fault::Uncommitted {
                (m.committed + 2) % POOL
            } else {
                m.committed
            };
            let ev = RotationEvent {
                hdr,
                aid,
                prior,
                keys: vec![key(revealed)],
                th: 1,
                next: commit_to(revealed + 1),
                wit: None,
            };
            cose::sign(&pool()[signer_idx(revealed) % POOL], &[5u8; 32], &ev).unwrap()
        }
        Op::Delegate(d) => {
            let ev = DelegationEvent {
                hdr,
                aid,
                prior,
                device: key(d),
                hw: 0,
            };
            cose::sign(&pool()[signer_idx(m.current)], &[5u8; 32], &ev).unwrap()
        }
        Op::Revoke(d) => {
            let ev = RevocationEvent {
                hdr,
                aid,
                prior,
                device: inception::key_digest(&key(d)),
            };
            cose::sign(&pool()[signer_idx(m.current)], &[5u8; 32], &ev).unwrap()
        }
        Op::Delete => {
            let ev = DeletionEvent { hdr, aid, prior };
            cose::sign(&pool()[signer_idx(m.current)], &[5u8; 32], &ev).unwrap()
        }
    };
    if fault == Fault::Tamper {
        *env.last_mut().unwrap() ^= 1;
    }
    env
}

/// Whether the model accepts the step, and how it changes.
#[cfg(test)]
fn model_step(m: &mut Model, op: Op, fault: Fault) -> bool {
    if m.deleted {
        return false;
    }
    let ok = match op {
        Op::Rotate => fault == Fault::None && !m.devices.contains(&m.committed),
        Op::Delete => fault == Fault::None,
        Op::Delegate(d) => {
            let d = d % POOL;
            fault == Fault::None && !m.devices.contains(&d) && d != m.current
        }
        Op::Revoke(d) => fault == Fault::None && m.devices.contains(&(d % POOL)),
    };
    if ok {
        match op {
            Op::Rotate => {
                m.current = m.committed;
                m.committed = (m.committed + 1) % POOL;
            }
            Op::Delegate(d) => m.devices.push(d % POOL),
            Op::Revoke(d) => m.devices.retain(|x| *x != d % POOL),
            Op::Delete => m.deleted = true,
        }
    }
    ok
}

#[cfg(test)]
fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => Just(Op::Rotate),
        3 => (0..POOL).prop_map(Op::Delegate),
        2 => (0..POOL).prop_map(Op::Revoke),
        1 => Just(Op::Delete),
    ]
}

#[cfg(test)]
fn fault() -> impl Strategy<Value = Fault> {
    prop_oneof![
        8 => Just(Fault::None),
        1 => Just(Fault::Seq),
        1 => Just(Fault::Prior),
        1 => Just(Fault::Aid),
        1 => Just(Fault::Net),
        1 => Just(Fault::Exp),
        1 => Just(Fault::Signer),
        1 => Just(Fault::Tamper),
        1 => Just(Fault::Uncommitted),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

    #[test]
    fn random_sequences_never_accept_an_invalid_kel(
        steps in proptest::collection::vec((op(), fault()), 1..12)
    ) {
        // spec: LP-30-R10, LP-30-R11, LP-30-R12, LP-30-R13, LP-30-R14, LP-30-R15
        let (inc, mut kel) = incept();
        let mut m = Model { current: 0, committed: 1, devices: vec![], deleted: false };
        let mut accepted = vec![inc];
        for (op, fault) in steps {
            // Only rotations reveal keys, so that fault means nothing elsewhere.
            let fault = if fault == Fault::Uncommitted && !matches!(op, Op::Rotate) {
                Fault::None
            } else {
                fault
            };
            let env = build(&kel, &m, op, fault);
            let before = kel.clone();
            let want = model_step(&mut m, op, fault);
            let got = kel.apply(&env);
            prop_assert_eq!(got.is_ok(), want, "{:?} {:?} -> {:?}", op, fault, got);
            if got.is_ok() {
                accepted.push(env);
            } else {
                prop_assert_eq!(&kel, &before);
            }
            prop_assert_eq!(kel.seq(), u64::try_from(accepted.len() - 1).unwrap());
            prop_assert_eq!(kel.deleted(), m.deleted);
            prop_assert_eq!(kel.devices().len(), m.devices.len());
            prop_assert_eq!(kel.keys(), &[key(m.current)][..]);
        }
        // Replaying exactly the accepted events gives the same state.
        let replayed = Kel::replay(&[5u8; 32], accepted.iter().map(Vec::as_slice)).unwrap();
        prop_assert_eq!(replayed, kel);
    }
}

#[test]
fn specific_rejections() {
    // spec: LP-30-R10, LP-30-R11, LP-30-R12, LP-30-R13, LP-30-R14, LP-30-R15
    let (_, mut kel) = incept();
    let m = Model {
        current: 0,
        committed: 1,
        devices: vec![],
        deleted: false,
    };
    for (op, fault, want) in [
        (Op::Rotate, Fault::Seq, KelError::Seq),
        (Op::Rotate, Fault::Prior, KelError::Prior),
        (Op::Rotate, Fault::Aid, KelError::WrongAid),
        (Op::Rotate, Fault::Net, KelError::Header),
        (Op::Rotate, Fault::Exp, KelError::Header),
        (Op::Rotate, Fault::Uncommitted, KelError::Unsatisfied),
        (Op::Revoke(3), Fault::None, KelError::UnknownDevice),
        (Op::Delegate(0), Fault::None, KelError::DeviceExists),
    ] {
        assert_eq!(
            kel.apply(&build(&kel, &m, op, fault)),
            Err(want),
            "{op:?} {fault:?}"
        );
    }
    for (op, fault) in [(Op::Rotate, Fault::Signer), (Op::Delete, Fault::Tamper)] {
        assert!(matches!(
            kel.apply(&build(&kel, &m, op, fault)),
            Err(KelError::Event(_))
        ));
    }
    kel.apply(&build(&kel, &m, Op::Delete, Fault::None))
        .unwrap();
    assert!(kel.deleted());
    assert_eq!(
        kel.apply(&build(&kel, &m, Op::Rotate, Fault::None)),
        Err(KelError::Deleted)
    );
}

#[test]
fn other_envelopes_and_empty_logs() {
    let (inc, mut kel) = incept();
    // An inception event is not a next event.
    assert_eq!(kel.apply(&inc), Err(KelError::NotKeyEvent));
    assert!(matches!(kel.apply(&[0xa0]), Err(KelError::Event(_))));
    assert!(Kel::replay(&[5u8; 32], std::iter::empty()).is_err());
    // A log from another network does not replay here (LP-33-R17).
    assert_eq!(
        Kel::replay(&[6u8; 32], [inc.as_slice()]),
        Err(KelError::Event(
            love_identity::inception::IdError::WrongNetwork
        ))
    );
    assert_eq!(kel.net(), &[5u8; 32]);
    assert_eq!(Kel::replay(&[5u8; 32], [inc.as_slice()]), Ok(kel.clone()));
    assert_eq!(kel.seq(), 0);
    assert_eq!(kel.witnesses().ws.len(), 1);
    assert_eq!(kel.next(), &commit_to(1));
}

#[cfg(test)]
fn sign_raw(signer: usize, name: &str, payload: &[u8]) -> Vec<u8> {
    cose::sign_payload(&pool()[signer], &[5u8; 32], name, payload).unwrap()
}

#[test]
fn malformed_events() {
    // spec: LP-30-R10, LP-30-R11, LP-30-R12, LP-30-R13
    let (_, mut kel) = incept();
    let before = kel.clone();
    // Payloads that are not the type their envelope claims.
    for name in [
        "rotation-event",
        "delegation-event",
        "revocation-event",
        "deletion-event",
    ] {
        assert!(matches!(
            kel.apply(&sign_raw(0, name, &[0xa0])),
            Err(KelError::Event(_))
        ));
    }
    // A payload that is not a byte string.
    let env = sign_raw(0, "deletion-event", &[0xa0]);
    let love_proto::Value::Array(mut p) = love_proto::codec::decode(&env).unwrap() else {
        unreachable!()
    };
    p[2] = love_proto::Value::Null;
    let bad = love_proto::codec::encode(&love_proto::Value::Array(p));
    assert!(matches!(kel.apply(&bad), Err(KelError::Event(_))));

    let hdr = next_header(&kel);
    let (aid, prior) = (*kel.aid(), *kel.last());
    let rot = |keys: Vec<CompositeKey>, th: u64, next: NextKeys, wit: Option<WitnessSet>| {
        cose::sign(
            &pool()[1],
            &[5u8; 32],
            &RotationEvent {
                hdr: hdr.clone(),
                aid,
                prior,
                keys,
                th,
                next,
                wit,
            },
        )
        .unwrap()
    };
    // Rotation rules shared with inception.
    assert!(matches!(
        kel.apply(&rot(vec![key(1)], 0, commit_to(2), None)),
        Err(KelError::Event(_))
    ));
    let mut zero = commit_to(2);
    zero.th = 0;
    assert!(matches!(
        kel.apply(&rot(vec![key(1)], 1, zero, None)),
        Err(KelError::Event(_))
    ));
    let bad_wit = WitnessSet {
        th: 2,
        ws: vec![[1; 32]],
    };
    assert!(matches!(
        kel.apply(&rot(vec![key(1)], 1, commit_to(2), Some(bad_wit))),
        Err(KelError::Event(_))
    ));
    // A delegation of a malformed key.
    let mut dev = key(4);
    dev.pk.0.pop();
    let env = cose::sign(
        &pool()[0],
        &[5u8; 32],
        &DelegationEvent {
            hdr: hdr.clone(),
            aid,
            prior,
            device: dev,
            hw: 0,
        },
    )
    .unwrap();
    assert!(matches!(kel.apply(&env), Err(KelError::Event(_))));
    assert_eq!(kel, before);

    // A rotation that replaces the witness set.
    let wit = WitnessSet {
        th: 1,
        ws: vec![[2; 32], [3; 32]],
    };
    kel.apply(&rot(vec![key(1)], 1, commit_to(2), Some(wit.clone())))
        .unwrap();
    assert_eq!(kel.witnesses(), &wit);
}

#[test]
fn rotation_onto_a_device_key_is_refused() {
    // spec: LP-30-R11
    let mut kel2 = Kel::replay(&[5u8; 32], [incept().0.as_slice()]).unwrap();
    let m0 = Model {
        current: 0,
        committed: 1,
        devices: vec![],
        deleted: false,
    };
    kel2.apply(&build(&kel2, &m0, Op::Delegate(1), Fault::None))
        .unwrap();
    assert_eq!(
        kel2.apply(&build(&kel2, &m0, Op::Rotate, Fault::None)),
        Err(KelError::DeviceExists)
    );
}

#[test]
fn delegating_a_device_twice_is_refused() {
    // spec: LP-30-R12
    let (_, mut kel) = incept();
    let m = Model {
        current: 0,
        committed: 1,
        devices: vec![],
        deleted: false,
    };
    let delegate = |kel: &Kel| build(kel, &m, Op::Delegate(2), Fault::None);
    kel.apply(&delegate(&kel)).unwrap();
    assert_eq!(kel.apply(&delegate(&kel)), Err(KelError::DeviceExists));
    assert_eq!(kel.devices().len(), 1);
}

#[test]
fn revocation_by_a_wrong_key_is_refused() {
    // spec: LP-30-R13
    let (_, mut kel) = incept();
    let hdr = next_header(&kel);
    let (aid, prior) = (*kel.aid(), *kel.last());
    let ev = RotationEvent {
        hdr,
        aid,
        prior,
        keys: vec![key(1)],
        th: 1,
        next: commit_to(2),
        wit: None,
    };
    kel.apply(&cose::sign(&pool()[1], &[5u8; 32], &ev).unwrap())
        .unwrap();
    // A revocation signed by a device-less, wrong key.
    let m = Model {
        current: 1,
        committed: 2,
        devices: vec![],
        deleted: false,
    };
    kel.apply(&build(&kel, &m, Op::Delegate(5), Fault::None))
        .unwrap();
    let mut m = m;
    m.devices.push(5);
    assert!(matches!(
        kel.apply(&build(&kel, &m, Op::Revoke(5), Fault::Signer)),
        Err(KelError::Event(_))
    ));
}

#[test]
fn error_codes() {
    for (e, c) in [
        (KelError::NotKeyEvent, "not-key-event"),
        (KelError::Seq, "bad-seq"),
        (KelError::WrongAid, "wrong-aid"),
        (KelError::Prior, "bad-prior"),
        (KelError::Header, "bad-header"),
        (KelError::Deleted, "deleted"),
        (KelError::Unsatisfied, "unsatisfied"),
        (KelError::DeviceExists, "device-exists"),
        (KelError::UnknownDevice, "unknown-device"),
        (KelError::Event(inception::IdError::BadKey), "bad-key"),
    ] {
        assert_eq!(e.to_string(), c);
    }
}
