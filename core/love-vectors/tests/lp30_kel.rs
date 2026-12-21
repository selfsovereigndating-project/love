//! LP-30 key event log vectors. `LOVE_WRITE_VECTORS=1` regenerates
//! `spec/vectors/LP-30/kel.json` (signatures are randomized, so the
//! envelopes change; the outcomes do not).

use std::path::{Path, PathBuf};

use love_crypto::sig::{CompositeAlg, CompositeSigningKey, MlDsaSigningKey, SoftwareEcdsa};
use love_identity::{
    inception,
    kel::{Kel, next_header},
};
use love_proto::{
    Record, cose,
    records::{
        CompositeKey, DelegationEvent, DeletionEvent, Header, InceptionEvent, NextKeys,
        RevocationEvent, RotationEvent, WitnessSet,
    },
};
use love_vectors::{Registry, Verdict, load_dir, lp30, run_vector};
use serde_json::{Value, json};

#[cfg(test)]
mod support {
    use super::*;

    pub type Signer = CompositeSigningKey<SoftwareEcdsa>;

    pub fn file() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/LP-30/kel.json")
    }

    pub fn signer(seed: u8) -> Signer {
        let alg = CompositeAlg::MlDsa65P384;
        let mut scalar = [seed; 48];
        scalar[0] = 1;
        CompositeSigningKey::new(
            alg,
            MlDsaSigningKey::from_seed(alg.level(), &[seed; 32]),
            SoftwareEcdsa::from_scalar(alg.curve(), &scalar).unwrap(),
        )
        .unwrap()
    }

    pub fn key(s: &Signer) -> CompositeKey {
        inception::composite_key(&s.public_key())
    }

    pub fn commit(s: &Signer) -> NextKeys {
        NextKeys {
            th: 1,
            keys: vec![inception::commit(&key(s), 1)],
        }
    }

    pub fn hex(b: &[u8]) -> String {
        use std::fmt::Write as _;
        b.iter().fold(String::new(), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
    }

    pub fn vector(id: &str, spec: &[&str], events: &[Vec<u8>]) -> Value {
        vector_on(id, spec, events, &[5; 32])
    }

    pub fn vector_on(id: &str, spec: &[&str], events: &[Vec<u8>], net: &[u8; 32]) -> Value {
        let mut r = Registry::new();
        lp30::register(&mut r);
        let input = json!({"net_hex": hex(net), "events": events.iter().map(|e| json!({"envelope_hex": hex(e)})).collect::<Vec<_>>()});
        let expected = match r.get("kel.replay").unwrap()(&input) {
            Ok(out) => json!({"outcome": "accept", "output": out}),
            Err(e) => json!({"outcome": "reject", "error": e}),
        };
        json!({"id": format!("LP-30/{id}"), "spec": spec, "operation": "kel.replay",
               "input": input, "expected": expected})
    }
}

use support::*;

#[cfg(test)]
fn valid_log() -> (Vec<Vec<u8>>, [u8; 32], [Signer; 3]) {
    let (k0, k1, k2, dev) = (signer(10), signer(11), signer(12), signer(13));
    let inc_ev = InceptionEvent {
        hdr: Header {
            v: 1,
            net: [5; 32],
            seq: 0,
            exp: None,
        },
        keys: vec![key(&k0)],
        th: 1,
        next: commit(&k1),
        wit: WitnessSet {
            th: 1,
            ws: vec![[1; 32]],
        },
        style: None,
    };
    let (inc, aid) = inception::incept(&k0, &inc_ev).unwrap();
    let mut kel = Kel::incept(&[5u8; 32], &inc).unwrap();
    let mut log = vec![inc.clone()];
    let push = |kel: &mut Kel, env: Vec<u8>, log: &mut Vec<Vec<u8>>| {
        kel.apply(&env).unwrap();
        log.push(env);
    };
    let delegate = cose::sign(
        &k0,
        &[5u8; 32],
        &DelegationEvent {
            hdr: next_header(&kel),
            aid,
            prior: *kel.last(),
            device: key(&dev),
            hw: 1,
        },
    )
    .unwrap();
    push(&mut kel, delegate, &mut log);
    let rotate = cose::sign(
        &k1,
        &[5u8; 32],
        &RotationEvent {
            hdr: next_header(&kel),
            aid,
            prior: *kel.last(),
            keys: vec![key(&k1)],
            th: 1,
            next: commit(&k2),
            wit: None,
        },
    )
    .unwrap();
    push(&mut kel, rotate, &mut log);
    let revoke = cose::sign(
        &k1,
        &[5u8; 32],
        &RevocationEvent {
            hdr: next_header(&kel),
            aid,
            prior: *kel.last(),
            device: inception::key_digest(&key(&dev)),
        },
    )
    .unwrap();
    push(&mut kel, revoke, &mut log);
    let delete = cose::sign(
        &k1,
        &[5u8; 32],
        &DeletionEvent {
            hdr: next_header(&kel),
            aid,
            prior: *kel.last(),
        },
    )
    .unwrap();
    push(&mut kel, delete, &mut log);

    (log, aid, [k0, k1, k2])
}

#[cfg(test)]
fn write_vectors() {
    let (log, aid, [k0, _, k2]) = valid_log();
    let mut vs = vec![
        vector("kel-inception-only", &["LP-30-R10"], &log[..1]),
        vector("kel-delegate", &["LP-30-R10", "LP-30-R12"], &log[..2]),
        vector("kel-rotate", &["LP-30-R11"], &log[..3]),
        vector("kel-revoke", &["LP-30-R13"], &log[..4]),
        vector("kel-delete", &["LP-30-R14"], &log),
        vector_on("kel-other-network", &["LP-33-R17"], &log[..1], &[6; 32]),
    ];
    // Out of order: rotation before delegation.
    vs.push(vector(
        "kel-out-of-order",
        &["LP-30-R10"],
        &[log[0].clone(), log[2].clone()],
    ));
    // Rotation signed by the old key, with the old key revealed.
    let k0_rot = cose::sign(
        &k0,
        &[5u8; 32],
        &RotationEvent {
            hdr: Header {
                v: 1,
                net: [5; 32],
                seq: 2,
                exp: None,
            },
            aid,
            prior: love_crypto::hash::blake3(
                &DelegationEvent::decode(&cose::unverified_payload(&log[1]).unwrap())
                    .unwrap()
                    .encode(),
            ),
            keys: vec![key(&k0)],
            th: 1,
            next: commit(&k2),
            wit: None,
        },
    )
    .unwrap();
    vs.push(vector(
        "kel-rotate-uncommitted",
        &["LP-30-R11"],
        &[log[0].clone(), log[1].clone(), k0_rot],
    ));
    // After rotation the old key can no longer sign.
    let mut tmp = Kel::replay(&[5u8; 32], log[..3].iter().map(Vec::as_slice)).unwrap();
    let old_signed = cose::sign(
        &k0,
        &[5u8; 32],
        &DeletionEvent {
            hdr: next_header(&tmp),
            aid,
            prior: *tmp.last(),
        },
    )
    .unwrap();
    assert!(tmp.apply(&old_signed).is_err());
    vs.push(vector(
        "kel-old-key-after-rotation",
        &["LP-30-R11", "LP-30-R14"],
        &[log[0].clone(), log[1].clone(), log[2].clone(), old_signed],
    ));
    // Nothing after deletion.
    let mut after = log.clone();
    after.push(log[1].clone());
    vs.push(vector("kel-after-deletion", &["LP-30-R14"], &after));

    let doc = json!({"format": "love-vector/1", "lp": 30, "vectors": vs});
    let mut text = serde_json::to_string_pretty(&doc).unwrap();
    text.push('\n');
    std::fs::write(file(), text).unwrap();
}

#[test]
fn every_kel_vector_passes() {
    // spec: LP-30-R10, LP-30-R11, LP-30-R12, LP-30-R13, LP-30-R14
    if std::env::var_os("LOVE_WRITE_VECTORS").is_some() {
        write_vectors();
    }
    let (vectors, problems) = load_dir(file().parent().unwrap());
    assert!(problems.is_empty(), "{problems:?}");
    let mut r = Registry::new();
    lp30::register(&mut r);
    let kel: Vec<_> = vectors
        .iter()
        .filter(|v| v.operation == "kel.replay")
        .collect();
    assert!(kel.len() >= 9);
    for v in kel {
        assert_eq!(run_vector(&r, v), Verdict::Passed, "{}", v.id);
    }
}

#[test]
fn malformed_kel_inputs() {
    let mut r = Registry::new();
    lp30::register(&mut r);
    let op = r.get("kel.replay").unwrap();
    assert_eq!(op(&json!({})), Err("invalid-input".to_owned()));
    let net = hex(&[5; 32]);
    assert_eq!(
        op(&json!({"net_hex": net, "events": [{"envelope_hex": "0"}]})),
        Err("invalid-input".to_owned())
    );
    assert_eq!(
        op(&json!({"net_hex": net, "events": []})),
        Err("bad-signature".to_owned())
    );
    assert_eq!(op(&json!({"events": []})), Err("invalid-input".to_owned()));
    assert_eq!(
        op(&json!({"net_hex": net})),
        Err("invalid-input".to_owned())
    );
}
