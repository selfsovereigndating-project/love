//! LP-60 label vectors. `LOVE_WRITE_VECTORS=1` regenerates
//! `spec/vectors/LP-60/labels.json` (signatures are randomized, so the
//! envelopes change; the outcomes do not).

use std::path::{Path, PathBuf};

use love_crypto::sig::{CompositeAlg, CompositeSigningKey, MlDsaSigningKey, SoftwareEcdsa};
use love_identity::{inception, kel::Kel, kel::next_header};
use love_proto::{
    cose,
    records::{
        CompositeKey, DelegationEvent, DeletionEvent, Header, InceptionEvent, Label, NextKeys,
        WitnessSet,
    },
};
use love_vectors::{Registry, Verdict, load_dir, lp60, run_vector};
use serde_json::{Value, json};

type Signer = CompositeSigningKey<SoftwareEcdsa>;

const NET: [u8; 32] = [5; 32];
const NOW: u64 = 1_800_000_000;
const DAY: u64 = 24 * 3600;
const CARD: [u8; 32] = [0xc0; 32];
const NBIND: [u8; 32] = [0xb1; 32];

#[cfg(test)]
fn file() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/LP-60/labels.json")
}

#[cfg(test)]
fn registry() -> Registry {
    let mut r = Registry::new();
    lp60::register(&mut r);
    r
}

#[cfg(test)]
fn signer(seed: u8) -> Signer {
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

#[cfg(test)]
fn key(s: &Signer) -> CompositeKey {
    inception::composite_key(&s.public_key())
}

/// A labeler's log, its AID and its signing key.
#[cfg(test)]
fn labeler(seed: u8) -> (Vec<Vec<u8>>, [u8; 32], Signer) {
    let k = signer(seed);
    let ev = InceptionEvent {
        hdr: Header {
            v: 1,
            net: NET,
            seq: 0,
            exp: None,
        },
        keys: vec![key(&k)],
        th: 1,
        next: NextKeys {
            th: 1,
            keys: vec![inception::commit(&key(&signer(seed + 1)), 1)],
        },
        wit: WitnessSet {
            th: 1,
            ws: vec![[1; 32]],
        },
        style: None,
    };
    let (env, aid) = inception::incept(&k, &ev).unwrap();
    (vec![env], aid, k)
}

#[cfg(test)]
fn label(aid: [u8; 32], seq: u64, exp: Option<u64>) -> Label {
    Label {
        hdr: Header {
            v: 1,
            net: NET,
            seq,
            exp,
        },
        labeler: aid,
        subject: CARD,
        reason: 3,
        appeal: "appeals@labeler.example".to_owned(),
        status: None,
    }
}

#[cfg(test)]
fn sign(key: &Signer, l: &Label) -> Vec<u8> {
    cose::sign(key, &l.hdr.net, l).unwrap()
}

#[cfg(test)]
fn envs(list: &[Vec<u8>]) -> Vec<Value> {
    list.iter()
        .map(|e| json!({"envelope_hex": hex::encode(e)}))
        .collect()
}

#[cfg(test)]
fn vector(id: &str, spec: &[&str], logs: &[&[Vec<u8>]], labels: &[Vec<u8>]) -> Value {
    let input = json!({
        "net_hex": hex::encode(NET),
        "labelers": logs.iter().map(|l| json!({"events": envs(l)})).collect::<Vec<_>>(),
        "labels": envs(labels),
        "now": NOW,
        "aid_hex": hex::encode(CARD),
        "n_bind_hex": hex::encode(NBIND),
    });
    let expected = match registry().get("label.view").unwrap()(&input) {
        Ok(out) => json!({"outcome": "accept", "output": out}),
        Err(e) => json!({"outcome": "reject", "error": e}),
    };
    json!({"id": format!("LP-60/{id}"), "spec": spec, "operation": "label.view",
           "input": input, "expected": expected})
}

/// Vectors with one label from the labeler, changed by a function.
#[cfg(test)]
type Change = (&'static str, &'static [&'static str], fn(&mut Label));

#[cfg(test)]
const ONE_LABEL: [Change; 13] = [
    ("hidden-by-aid", &["LP-60-R1", "LP-60-R8"], |_| {}),
    ("hidden-by-n-bind", &["LP-60-R8"], |l| {
        l.subject = NBIND;
        l.reason = 5;
    }),
    ("other-card-not-hidden", &["LP-60-R8"], |l| {
        l.subject = [0x33; 32];
    }),
    ("other-network", &["LP-60-R1"], |l| l.hdr.net = [6; 32]),
    ("missing-expiry", &["LP-60-R2"], |l| l.hdr.exp = None),
    ("expired", &["LP-60-R2"], |l| l.hdr.exp = Some(NOW - 300)),
    ("max-lifetime", &["LP-60-R2"], |l| {
        l.hdr.exp = Some(NOW + 90 * DAY + 300);
    }),
    ("too-long", &["LP-60-R2"], |l| {
        l.hdr.exp = Some(NOW + 90 * DAY + 301);
    }),
    ("unknown-reason", &["LP-60-R3"], |l| l.reason = 7),
    ("empty-appeal", &["LP-60-R4"], |l| l.appeal = String::new()),
    ("long-appeal", &["LP-60-R4"], |l| l.appeal = "x".repeat(257)),
    ("unknown-status", &["LP-60-R5"], |l| l.status = Some(4)),
    ("max-appeal", &["LP-60-R4"], |l| l.appeal = "x".repeat(256)),
];

/// A copy of `log` with one more event signed by `key`: a delegation of
/// `device`, or a deletion when there is none.
#[cfg(test)]
fn extend(log: &[Vec<u8>], key: &Signer, device: Option<&Signer>) -> Vec<Vec<u8>> {
    let kel = Kel::replay(&NET, log.iter().map(Vec::as_slice)).unwrap();
    let (hdr, aid, prior) = (next_header(&kel), *kel.aid(), *kel.last());
    let event = match device {
        Some(d) => cose::sign(
            key,
            &NET,
            &DelegationEvent {
                hdr,
                aid,
                prior,
                device: love_identity::inception::composite_key(&d.public_key()),
                hw: 0,
            },
        ),
        None => cose::sign(key, &NET, &DeletionEvent { hdr, aid, prior }),
    };
    let mut out = log.to_vec();
    out.push(event.unwrap());
    out
}

/// A vector's id, requirements, labeler logs and labels.
#[cfg(test)]
type Case<'a> = (&'a str, &'a [&'a str], Vec<&'a [Vec<u8>]>, Vec<Vec<u8>>);

#[cfg(test)]
fn write_vectors() {
    let (log, aid, k) = labeler(10);
    let (log_b, aid_b, k_b) = labeler(40);
    let (log_gone, _, k_gone) = labeler(50);
    let log_gone = extend(&log_gone, &k_gone, None);
    let dev = signer(20);
    let log_dev = extend(&log, &k, Some(&dev));
    let base = label(aid, 1, Some(NOW + DAY));
    let from_b = sign(&k_b, &label(aid_b, 1, Some(NOW + DAY)));
    let v1 = sign(&k, &base);
    let version = |seq: u64, status: Option<u64>, reason: u64, exp: u64| {
        let mut l = base.clone();
        (l.hdr.seq, l.status, l.reason, l.hdr.exp) = (seq, status, reason, Some(exp));
        sign(&k, &l)
    };
    let mut vs: Vec<Value> = ONE_LABEL
        .iter()
        .map(|(id, spec, change)| {
            let mut l = base.clone();
            change(&mut l);
            vector(id, spec, &[&log], &[sign(&k, &l)])
        })
        .collect();
    let day = NOW + DAY;
    let more: [Case<'_>; 11] = [
        (
            "signed-by-device",
            &["LP-60-R1"],
            vec![&log_dev],
            vec![sign(&dev, &base)],
        ),
        (
            "stranger-signature",
            &["LP-60-R1"],
            vec![&log],
            vec![sign(&signer(30), &base)],
        ),
        (
            "under-appeal",
            &["LP-60-R5", "LP-60-R7", "LP-60-R8"],
            vec![&log],
            vec![v1.clone(), version(2, Some(1), 3, day)],
        ),
        (
            "upheld",
            &["LP-60-R5", "LP-60-R8"],
            vec![&log],
            vec![v1.clone(), version(2, Some(2), 3, day)],
        ),
        (
            "reversed",
            &["LP-60-R5", "LP-60-R7", "LP-60-R8"],
            vec![&log],
            vec![v1.clone(), version(2, Some(3), 3, day)],
        ),
        (
            "reversed-by-one-labeler-only",
            &["LP-60-R8"],
            vec![&log, &log_b],
            vec![version(2, Some(3), 3, day), from_b.clone()],
        ),
        ("not-subscribed", &["LP-60-R6"], vec![&log], vec![from_b]),
        (
            "deleted-labeler",
            &["LP-60-R6"],
            vec![&log, &log_gone],
            vec![],
        ),
        (
            "stale",
            &["LP-60-R7"],
            vec![&log],
            vec![version(2, Some(1), 3, day), v1.clone()],
        ),
        (
            "conflict",
            &["LP-60-R7"],
            vec![&log],
            vec![v1.clone(), version(1, None, 1, day)],
        ),
        (
            "shortened",
            &["LP-60-R7"],
            vec![&log],
            vec![v1.clone(), version(2, None, 3, day - 1)],
        ),
    ];
    vs.extend(
        more.iter()
            .map(|(id, spec, logs, labels)| vector(id, spec, logs, labels)),
    );
    vs.push(vector(
        "same-version-twice",
        &["LP-60-R7"],
        &[&log],
        &[v1.clone(), v1],
    ));
    write(&vs);
}

#[cfg(test)]
fn write(vs: &[Value]) {
    let doc = json!({"format": "love-vector/1", "lp": 60, "vectors": vs});
    let mut text = serde_json::to_string_pretty(&doc).unwrap();
    text.push('\n');
    std::fs::create_dir_all(file().parent().unwrap()).unwrap();
    std::fs::write(file(), text).unwrap();
}

#[test]
fn every_lp60_vector_passes() {
    // spec: LP-60-R1, LP-60-R2, LP-60-R3, LP-60-R4, LP-60-R5, LP-60-R6, LP-60-R7, LP-60-R8
    if std::env::var_os("LOVE_WRITE_VECTORS").is_some() {
        write_vectors();
    }
    let (vectors, problems) = load_dir(file().parent().unwrap());
    assert!(problems.is_empty(), "{problems:?}");
    assert!(vectors.len() >= 25);
    let r = registry();
    for v in &vectors {
        assert_eq!(run_vector(&r, v), Verdict::Passed, "{}", v.id);
    }
}

#[test]
fn malformed_inputs_are_invalid() {
    let r = registry();
    let op = r.get("label.view").unwrap();
    let d = hex::encode([0u8; 32]);
    let ok = json!({"net_hex": d, "labelers": [], "labels": [], "now": NOW, "aid_hex": d, "n_bind_hex": d});
    assert_eq!(
        op(&ok),
        Ok(json!({"hidden": false, "kept": 0, "labels": []}))
    );
    for field in [
        "net_hex",
        "labelers",
        "labels",
        "now",
        "aid_hex",
        "n_bind_hex",
    ] {
        let mut bad = ok.clone();
        bad.as_object_mut().unwrap().remove(field);
        assert_eq!(op(&bad), Err("invalid-input".to_owned()), "{field}");
    }
    for (field, value) in [
        ("net_hex", json!("00")),
        ("aid_hex", json!("zz")),
        ("labelers", json!([{}])),
        ("labelers", json!([{"events": [{"envelope_hex": 1}]}])),
        ("labels", json!([{}])),
    ] {
        let mut bad = ok.clone();
        bad[field] = value;
        assert_eq!(op(&bad), Err("invalid-input".to_owned()), "{field}");
    }
    let mut bad = ok;
    bad["labelers"] = json!([{"events": []}]);
    // An empty log is refused as LP-30 refuses it.
    assert_eq!(op(&bad), Err("bad-signature".to_owned()));
}

#[test]
fn a_labeler_on_another_network_is_refused() {
    // spec: LP-60-R6
    let (log, _, _) = labeler(10);
    let r = registry();
    let input = json!({"net_hex": hex::encode([6u8; 32]), "labelers": [{"events": envs(&log)}],
        "labels": [], "now": NOW, "aid_hex": hex::encode(CARD), "n_bind_hex": hex::encode(NBIND)});
    let out = r.get("label.view").unwrap()(&input);
    assert_eq!(out, Err("wrong-network".to_owned()));
}
