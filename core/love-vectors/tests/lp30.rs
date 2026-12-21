//! The LP-30 operations: every vector in `spec/vectors/LP-30` passes, and
//! malformed inputs are rejected. `LOVE_WRITE_VECTORS=1` regenerates the
//! vector file from fixed seeds (signatures are randomized, so the signed
//! envelopes differ on each run; the AIDs do not).

use std::path::{Path, PathBuf};

use love_crypto::sig::{CompositeAlg, CompositeSigningKey, Curve, MlDsaSigningKey, SoftwareEcdsa};
use love_identity::inception;
use love_proto::{
    Record, Value as Cbor, codec,
    records::{CompositeKey, Header, InceptionEvent, NextKeys, WitnessSet},
};
use love_vectors::{Registry, Verdict, load_dir, lp30, run_vector};
use serde_json::{Value, json};

/// The network the LP-30 vectors' events belong to.
const NET: [u8; 32] = [7; 32];

#[cfg(test)]
mod support {
    use super::*;

    pub fn dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/LP-30")
    }

    pub fn registry() -> Registry {
        let mut r = Registry::new();
        lp30::register(&mut r);
        r
    }

    pub fn hex(b: &[u8]) -> String {
        use std::fmt::Write as _;
        b.iter().fold(String::new(), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
    }

    pub fn signer(alg: CompositeAlg, seed: u8) -> CompositeSigningKey<SoftwareEcdsa> {
        let mut scalar = [seed; 48];
        scalar[0] = 0x01;
        let curve = alg.curve();
        let len = if curve == Curve::P256 { 32 } else { 48 };
        CompositeSigningKey::new(
            alg,
            MlDsaSigningKey::from_seed(alg.level(), &[seed; 32]),
            SoftwareEcdsa::from_scalar(curve, &scalar[..len]).unwrap(),
        )
        .unwrap()
    }

    pub fn key(alg: CompositeAlg, seed: u8) -> CompositeKey {
        inception::composite_key(&signer(alg, seed).public_key())
    }

    pub fn event(k: CompositeKey, next: &[(CompositeKey, u64)], th: u64) -> InceptionEvent {
        InceptionEvent {
            hdr: Header {
                v: 1,
                net: [7; 32],
                seq: 0,
                exp: None,
            },
            keys: vec![k],
            th: 1,
            next: NextKeys {
                th,
                keys: next.iter().map(|(k, w)| inception::commit(k, *w)).collect(),
            },
            wit: WitnessSet {
                th: 1,
                ws: vec![[9; 32]],
            },
            style: None,
        }
    }

    pub fn base() -> InceptionEvent {
        let a = CompositeAlg::MlDsa65P384;
        event(key(a, 1), &[(key(a, 2), 1)], 1)
    }

    pub fn accept(id: &str, spec: &[&str], op: &str, input: &Value, out: &Value) -> Value {
        json!({"id": format!("LP-30/{id}"), "spec": spec, "operation": op, "input": input,
               "expected": {"outcome": "accept", "output": out}})
    }

    pub fn reject(id: &str, spec: &[&str], op: &str, input: &Value, err: &str) -> Value {
        json!({"id": format!("LP-30/{id}"), "spec": spec, "operation": op, "input": input,
               "expected": {"outcome": "reject", "error": err}})
    }

    pub fn aid_vec(id: &str, spec: &[&str], ev: &InceptionEvent) -> Value {
        let input = json!({"event_hex": hex(&ev.encode())});
        match inception::validate(ev) {
            Ok(()) => accept(
                id,
                spec,
                "inception.aid",
                &input,
                &json!({"aid_hex": hex(&inception::aid(ev))}),
            ),
            Err(e) => reject(id, spec, "inception.aid", &input, e.code()),
        }
    }
}

use support::*;

#[test]
fn every_lp30_vector_passes() {
    // spec: LP-30-R1, LP-30-R2, LP-30-R3, LP-30-R4, LP-30-R5, LP-30-R6, LP-30-R7, LP-30-R8, LP-30-R9
    if std::env::var_os("LOVE_WRITE_VECTORS").is_some() {
        write_vectors();
    }
    let (vectors, problems) = load_dir(&dir());
    assert!(problems.is_empty(), "{problems:?}");
    assert!(vectors.len() >= 20);
    let reg = registry();
    for v in &vectors {
        assert_eq!(run_vector(&reg, v), Verdict::Passed, "{}", v.id);
    }
}

#[cfg(test)]
fn valid_vectors() -> Vec<Value> {
    let (a65, a87, a256) = (
        CompositeAlg::MlDsa65P384,
        CompositeAlg::MlDsa87P384,
        CompositeAlg::MlDsa65P256,
    );
    let vs = vec![
        aid_vec("aid-mldsa65-p384", &["LP-30-R1", "LP-30-R3"], &base()),
        aid_vec(
            "aid-mldsa87-p384",
            &["LP-30-R1", "LP-30-R3"],
            &event(key(a87, 3), &[(key(a87, 4), 1)], 1),
        ),
        aid_vec(
            "aid-mldsa65-p256",
            &["LP-30-R1", "LP-30-R3"],
            &event(key(a256, 5), &[(key(a256, 6), 1)], 1),
        ),
        aid_vec(
            "aid-weighted-next",
            &["LP-30-R5"],
            &event(
                key(a65, 1),
                &[(key(a65, 2), 2), (key(a65, 3), 1), (key(a87, 4), 1)],
                3,
            ),
        ),
    ];
    vs
}

#[cfg(test)]
fn invalid_vectors() -> Vec<Value> {
    let (a65, a87) = (CompositeAlg::MlDsa65P384, CompositeAlg::MlDsa87P384);
    let mut vs = Vec::new();
    let mut e = base();
    e.hdr.seq = 1;
    vs.push(aid_vec("seq-not-zero", &["LP-30-R2"], &e));
    let mut e = base();
    e.hdr.exp = Some(1);
    vs.push(aid_vec("has-exp", &["LP-30-R2"], &e));
    let mut e = base();
    e.keys[0].alg = -7;
    vs.push(aid_vec("unknown-alg", &["LP-30-R3"], &e));
    let mut e = base();
    e.keys[0].pk.0.pop();
    vs.push(aid_vec("short-key", &["LP-30-R3"], &e));
    let mut e = base();
    e.keys[0].alg = cose_id(a87);
    vs.push(aid_vec("key-alg-mismatch", &["LP-30-R3"], &e));
    let mut e = base();
    e.th = 0;
    vs.push(aid_vec("threshold-zero", &["LP-30-R4"], &e));
    let mut e = base();
    e.th = 2;
    vs.push(aid_vec("threshold-above-keys", &["LP-30-R4"], &e));
    let mut e = base();
    e.keys.push(key(a65, 7));
    e.th = 1;
    vs.push(aid_vec("two-keys", &["LP-30-R4"], &e));
    let mut e = base();
    e.keys.push(e.keys[0].clone());
    vs.push(aid_vec("duplicate-key", &["LP-30-R3"], &e));
    let mut e = base();
    e.next.th = 2;
    vs.push(aid_vec("next-threshold-above-weight", &["LP-30-R5"], &e));
    let mut e = base();
    e.next.th = 0;
    vs.push(aid_vec("next-threshold-zero", &["LP-30-R5"], &e));
    let mut e = base();
    e.next.keys[0].w = 0;
    vs.push(aid_vec("next-weight-zero", &["LP-30-R5"], &e));
    let mut e = base();
    e.next.keys[0].alg = -7;
    vs.push(aid_vec("next-unknown-alg", &["LP-30-R5"], &e));
    let mut e = base();
    e.next.keys.push(e.next.keys[0].clone());
    vs.push(aid_vec("next-duplicate", &["LP-30-R5"], &e));
    let mut e = base();
    e.style = Some(3);
    vs.push(aid_vec("style-out-of-range", &["LP-30-R9"], &e));
    let mut e = base();
    e.style = Some(2);
    vs.push(aid_vec("style-neutral", &["LP-30-R9"], &e));
    let mut e = base();
    e.wit.th = 2;
    vs.push(aid_vec("witness-threshold", &["LP-30-R6"], &e));
    let mut e = base();
    e.wit.ws.push([9; 32]);
    vs.push(aid_vec("witness-duplicate", &["LP-30-R6"], &e));

    vs
}

#[cfg(test)]
fn signed_vectors() -> Vec<Value> {
    let a65 = CompositeAlg::MlDsa65P384;
    let mut vs = Vec::new();
    // One AID per event: a non-canonical encoding of the same event is
    // refused rather than given a second AID.
    let canon = base().encode();
    let Cbor::Map(entries) = codec::decode(&canon).unwrap() else {
        unreachable!()
    };
    let mut long = vec![0xb9, 0x00, u8::try_from(entries.len()).unwrap()];
    long.extend_from_slice(&canon[1..]);
    vs.push(reject(
        "non-canonical",
        &["LP-30-R1"],
        "inception.aid",
        &json!({"event_hex": hex(&long)}),
        "bad-record",
    ));

    // Signed events.
    let s = signer(a65, 1);
    let ev = base();
    let (env, aid) = inception::incept(&s, &ev).unwrap();
    vs.push(accept(
        "verify-signed",
        &["LP-30-R1", "LP-30-R7"],
        "inception.verify",
        &json!({"envelope_hex": hex(&env), "net_hex": hex(&NET)}),
        &json!({"aid_hex": hex(&aid)}),
    ));
    vs.push(reject(
        "verify-other-network",
        &["LP-33-R17"],
        "inception.verify",
        &json!({"envelope_hex": hex(&env), "net_hex": hex(&[8; 32])}),
        "wrong-network",
    ));
    let mut bad = env.clone();
    *bad.last_mut().unwrap() ^= 1;
    vs.push(reject(
        "verify-tampered",
        &["LP-30-R7"],
        "inception.verify",
        &json!({"envelope_hex": hex(&bad), "net_hex": hex(&NET)}),
        "bad-signature",
    ));
    let other = signer(a65, 8);
    let forged = love_proto::cose::sign(&other, &[7u8; 32], &ev).unwrap();
    vs.push(reject(
        "verify-other-signer",
        &["LP-30-R7"],
        "inception.verify",
        &json!({"envelope_hex": hex(&forged), "net_hex": hex(&NET)}),
        "bad-signature",
    ));

    vs
}

#[cfg(test)]
fn satisfies_vectors() -> Vec<Value> {
    let (a65, a87) = (CompositeAlg::MlDsa65P384, CompositeAlg::MlDsa87P384);
    let mut vs = Vec::new();
    // Pre-rotation: weights 2, 1, 1 with threshold 3.
    let (k2, k3, k4) = (key(a65, 2), key(a65, 3), key(a87, 4));
    let next = event(
        key(a65, 1),
        &[(k2.clone(), 2), (k3.clone(), 1), (k4.clone(), 1)],
        3,
    )
    .next;
    let nh = hex(&next.encode());
    for (id, keys, ok) in [
        ("satisfied-2-1", vec![&k2, &k3], true),
        ("satisfied-all", vec![&k2, &k3, &k4], true),
        ("unsatisfied-1-1", vec![&k3, &k4], false),
        ("unsatisfied-repeat", vec![&k3, &k3, &k3], false),
        ("unsatisfied-unknown", vec![&k2, &key(a65, 9)], false),
    ] {
        let revealed: Vec<Value> = keys
            .iter()
            .map(|k| json!({"key_hex": hex(&k.encode())}))
            .collect();
        vs.push(accept(
            id,
            &["LP-30-R8"],
            "rotation.satisfies",
            &json!({"next_hex": nh, "revealed": revealed}),
            &json!({"satisfied": ok}),
        ));
    }

    vs
}

#[cfg(test)]
fn write_vectors() {
    let mut vs = valid_vectors();
    vs.extend(invalid_vectors());
    vs.extend(signed_vectors());
    vs.extend(satisfies_vectors());
    std::fs::create_dir_all(dir()).unwrap();
    let file = json!({"format": "love-vector/1", "lp": 30, "vectors": vs});
    let mut text = serde_json::to_string_pretty(&file).unwrap();
    text.push('\n');
    std::fs::write(dir().join("inception.json"), text).unwrap();
}

#[cfg(test)]
fn cose_id(alg: CompositeAlg) -> i64 {
    love_proto::cose::sig_alg_id(alg)
}

#[test]
fn malformed_inputs_are_invalid() {
    let reg = registry();
    let next = hex(&base().next.encode());
    for (op, input, err) in [
        ("inception.aid", json!({}), "invalid-input"),
        ("inception.aid", json!({"event_hex": "0"}), "invalid-input"),
        ("inception.aid", json!({"event_hex": "zz"}), "invalid-input"),
        ("inception.aid", json!({"event_hex": "a0"}), "bad-record"),
        (
            "inception.verify",
            json!({"envelope_hex": 1, "net_hex": hex(&NET)}),
            "invalid-input",
        ),
        (
            "inception.verify",
            json!({"envelope_hex": "a0", "net_hex": hex(&NET)}),
            "bad-signature",
        ),
        (
            "inception.verify",
            json!({"envelope_hex": "a0"}),
            "invalid-input",
        ),
        (
            "inception.verify",
            json!({"envelope_hex": "a0", "net_hex": "07"}),
            "invalid-input",
        ),
        (
            "rotation.satisfies",
            json!({"revealed": []}),
            "invalid-input",
        ),
        (
            "rotation.satisfies",
            json!({"next_hex": "a0", "revealed": []}),
            "bad-record",
        ),
        (
            "rotation.satisfies",
            json!({"next_hex": next}),
            "invalid-input",
        ),
        (
            "rotation.satisfies",
            json!({"next_hex": next, "revealed": [{"key_hex": "a0"}]}),
            "bad-record",
        ),
        (
            "rotation.satisfies",
            json!({"next_hex": next, "revealed": [1]}),
            "invalid-input",
        ),
    ] {
        assert_eq!(
            reg.get(op).unwrap()(&input),
            Err(err.to_owned()),
            "{op} {input}"
        );
    }
}
