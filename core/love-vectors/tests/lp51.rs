//! LP-51 mailbox vectors. `LOVE_WRITE_VECTORS=1` regenerates
//! `spec/vectors/LP-51/mailbox.json` (signatures are randomized, so the
//! authorizations change; the outcomes do not).

use std::path::{Path, PathBuf};

use love_crypto::sig::{CompositeAlg, CompositeSigningKey, MlDsaSigningKey, SoftwareEcdsa};
use love_mailbox::wire::{InboxKey, Request, Signer as _};
use love_proto::{
    Record, cose,
    records::{CompositeKey, MailboxAuth, MailboxEnvelope, MailboxRequest},
    schema::Bytes,
};
use love_vectors::{Registry, Verdict, load_dir, lp51, run_vector};
use serde_json::{Value, json};

type Signer = CompositeSigningKey<SoftwareEcdsa>;

const NET: [u8; 32] = [0x4c; 32];
const NOW: u64 = 1_800_000_000;
const ANCHOR: [u8; 32] = [0xa1; 32];

#[cfg(test)]
fn file() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/LP-51/mailbox.json")
}

#[cfg(test)]
fn registry() -> Registry {
    let mut r = Registry::new();
    lp51::register(&mut r);
    r
}

#[cfg(test)]
fn signer(alg: CompositeAlg, seed: u8) -> Signer {
    let mut scalar = vec![seed; (alg.curve().point_len() - 1) / 2];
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
    let pk = s.public_key();
    CompositeKey {
        alg: cose::sig_alg_id(pk.alg()),
        pk: Bytes(pk.as_bytes().to_vec()),
    }
}

#[cfg(test)]
fn vector(id: &str, spec: &[&str], op: &str, input: &Value) -> Value {
    let expected = match registry().get(op).unwrap()(input) {
        Ok(out) => json!({"outcome": "accept", "output": out}),
        Err(err) => json!({"outcome": "reject", "error": err}),
    };
    json!({"id": format!("LP-51/{id}"), "spec": spec, "operation": op, "input": input,
           "expected": expected})
}

#[cfg(test)]
fn inbox() -> [u8; 32] {
    InboxKey::new(NET, signer(CompositeAlg::MlDsa65P384, 1))
        .unwrap()
        .address()
}

#[cfg(test)]
fn envelope(len: usize, exp: u64) -> MailboxEnvelope {
    MailboxEnvelope {
        to: inbox(),
        exp,
        body: Bytes(vec![0x5a; len]),
    }
}

#[cfg(test)]
fn address_vectors() -> Vec<Value> {
    let r1 = &["LP-51-R1"];
    let input = |key_hex: String| json!({"net_hex": hex::encode(NET), "key_hex": key_hex});
    let at = |s: &Signer| hex::encode(key(s).encode());
    vec![
        vector(
            "address",
            r1,
            "mailbox.address",
            &input(at(&signer(CompositeAlg::MlDsa65P384, 1))),
        ),
        vector(
            "address-mldsa87",
            r1,
            "mailbox.address",
            &input(at(&signer(CompositeAlg::MlDsa87P384, 1))),
        ),
        vector(
            "address-junk",
            r1,
            "mailbox.address",
            &input(hex::encode(b"junk")),
        ),
    ]
}

#[cfg(test)]
fn rank_vectors() -> Vec<Value> {
    let nodes = |n: u8| -> Vec<String> { (1..=n).map(|i| hex::encode([i; 32])).collect() };
    let input = |nodes: Vec<String>| json!({"net_hex": hex::encode(NET), "inbox_hex": hex::encode(inbox()), "nodes": nodes});
    let mut twice = nodes(4);
    twice.push(twice[0].clone());
    let spec = &["LP-51-R2", "LP-51-R3", "LP-51-R4"];
    vec![
        vector("rank-12", spec, "mailbox.rank", &input(nodes(12))),
        vector("rank-2", spec, "mailbox.rank", &input(nodes(2))),
        vector("rank-twice", spec, "mailbox.rank", &input(twice)),
        vector("rank-none", spec, "mailbox.rank", &input(Vec::new())),
    ]
}

#[cfg(test)]
fn envelope_vectors() -> Vec<Value> {
    let r5 = &["LP-51-R5"];
    let input = |hex: String| json!({"now": NOW, "envelope_hex": hex});
    let at = |len, exp| input(hex::encode(envelope(len, exp).encode()));
    vec![
        vector("envelope-2k", r5, "mailbox.envelope", &at(2048, NOW + 3600)),
        vector("envelope-8k", r5, "mailbox.envelope", &at(8192, NOW + 1)),
        vector(
            "envelope-30-days",
            r5,
            "mailbox.envelope",
            &at(2048, NOW + 2_592_300),
        ),
        vector(
            "envelope-size",
            r5,
            "mailbox.envelope",
            &at(2000, NOW + 3600),
        ),
        vector("envelope-expired", r5, "mailbox.envelope", &at(2048, NOW)),
        vector(
            "envelope-too-long",
            r5,
            "mailbox.envelope",
            &at(2048, NOW + 2_592_301),
        ),
        vector(
            "envelope-junk",
            r5,
            "mailbox.envelope",
            &input(hex::encode(b"junk")),
        ),
    ]
}

#[cfg(test)]
fn auth_vectors() -> Vec<Value> {
    let r10 = &["LP-51-R10"];
    let ok = signer(CompositeAlg::MlDsa65P384, 1);
    let owner = InboxKey::new(NET, signer(CompositeAlg::MlDsa65P384, 1)).unwrap();
    let input = |auth: Vec<u8>, now: u64| {
        json!({"net_hex": hex::encode(NET), "anchor_hex": hex::encode(ANCHOR), "now": now,
               "auth_hex": hex::encode(auth)})
    };
    let good = owner.auth(&ANCHOR, NOW).unwrap();
    let record = MailboxAuth {
        anchor: ANCHOR,
        time: NOW,
        key: key(&ok),
    };
    let big = signer(CompositeAlg::MlDsa87P384, 1);
    let big_auth = cose::sign(
        &big,
        &NET,
        &MailboxAuth {
            key: key(&big),
            ..record.clone()
        },
    )
    .unwrap();
    let forged = cose::sign(&signer(CompositeAlg::MlDsa65P384, 2), &NET, &record).unwrap();
    vec![
        vector("auth", r10, "mailbox.auth", &input(good.clone(), NOW)),
        vector(
            "auth-skew",
            r10,
            "mailbox.auth",
            &input(good.clone(), NOW + 300),
        ),
        vector(
            "auth-stale",
            r10,
            "mailbox.auth",
            &input(good.clone(), NOW + 301),
        ),
        vector(
            "auth-wrong-anchor",
            r10,
            "mailbox.auth",
            &input(owner.auth(&[0xa2; 32], NOW).unwrap(), NOW),
        ),
        vector(
            "auth-other-network",
            r10,
            "mailbox.auth",
            &input(
                InboxKey::new([1; 32], signer(CompositeAlg::MlDsa65P384, 1))
                    .unwrap()
                    .auth(&ANCHOR, NOW)
                    .unwrap(),
                NOW,
            ),
        ),
        vector("auth-forged", r10, "mailbox.auth", &input(forged, NOW)),
        vector("auth-mldsa87", r10, "mailbox.auth", &input(big_auth, NOW)),
        vector(
            "auth-junk",
            r10,
            "mailbox.auth",
            &input(b"junk".to_vec(), NOW),
        ),
    ]
}

#[cfg(test)]
fn pad_vectors() -> Vec<Value> {
    let spec = &["LP-51-R6", "LP-51-R7"];
    let pad = |message: &[u8], overhead: u64| json!({"message_hex": hex::encode(message), "overhead": overhead});
    let unpad = |plain: &[u8]| json!({"plaintext_hex": hex::encode(plain)});
    vec![
        vector("pad-small", spec, "mailbox.pad", &pad(b"hello", 16)),
        vector("pad-full", spec, "mailbox.pad", &pad(&[1; 2031], 16)),
        vector("pad-next", spec, "mailbox.pad", &pad(&[1; 2032], 16)),
        vector("pad-too-large", spec, "mailbox.pad", &pad(b"x", 131_072)),
        vector("unpad", spec, "mailbox.unpad", &unpad(b"hi\x80\0\0")),
        vector("unpad-zeros", spec, "mailbox.unpad", &unpad(b"\0\x80\0")),
        vector("unpad-missing", spec, "mailbox.unpad", &unpad(b"hi\0\0")),
        vector("unpad-empty", spec, "mailbox.unpad", &unpad(b"")),
    ]
}

#[cfg(test)]
fn request_vectors() -> Vec<Value> {
    let r9 = &["LP-51-R9"];
    let input = |bytes: Vec<u8>| json!({"request_hex": hex::encode(bytes)});
    let auth = vec![0xd2];
    let ack = |ids: Vec<[u8; 32]>| {
        MailboxRequest {
            op: 2,
            auth: Some(Bytes(auth.clone())),
            ids: Some(ids),
            envelope: None,
        }
        .encode()
    };
    let store_with_auth = MailboxRequest {
        op: 0,
        envelope: Some(envelope(2048, NOW + 10)),
        auth: Some(Bytes(auth.clone())),
        ids: None,
    };
    vec![
        vector(
            "request-store",
            r9,
            "mailbox.request",
            &input(Request::Store(envelope(2048, NOW + 10)).encode()),
        ),
        vector(
            "request-fetch",
            r9,
            "mailbox.request",
            &input(Request::Fetch(auth.clone()).encode()),
        ),
        vector(
            "request-ack",
            r9,
            "mailbox.request",
            &input(ack(vec![[1; 32]])),
        ),
        vector(
            "request-ack-empty",
            r9,
            "mailbox.request",
            &input(ack(Vec::new())),
        ),
        vector(
            "request-ack-twice",
            r9,
            "mailbox.request",
            &input(ack(vec![[1; 32], [1; 32]])),
        ),
        vector(
            "request-store-with-auth",
            r9,
            "mailbox.request",
            &input(store_with_auth.encode()),
        ),
        vector(
            "request-junk",
            r9,
            "mailbox.request",
            &input(b"junk".to_vec()),
        ),
    ]
}

#[cfg(test)]
fn write() {
    let mut vs = address_vectors();
    vs.extend(rank_vectors());
    vs.extend(envelope_vectors());
    vs.extend(auth_vectors());
    vs.extend(pad_vectors());
    vs.extend(request_vectors());
    let doc = json!({"format": "love-vector/1", "lp": 51, "vectors": vs});
    let mut text = serde_json::to_string_pretty(&doc).unwrap();
    text.push('\n');
    std::fs::create_dir_all(file().parent().unwrap()).unwrap();
    std::fs::write(file(), text).unwrap();
}

#[test]
fn every_mailbox_vector_passes() {
    // spec: LP-51-R1, LP-51-R2, LP-51-R3, LP-51-R4, LP-51-R5, LP-51-R6, LP-51-R7, LP-51-R9, LP-51-R10
    if std::env::var_os("LOVE_WRITE_VECTORS").is_some() {
        write();
    }
    let (vectors, problems) = load_dir(file().parent().unwrap());
    assert!(problems.is_empty(), "{problems:?}");
    assert!(vectors.len() >= 35, "{}", vectors.len());
    let r = registry();
    for v in &vectors {
        assert_eq!(run_vector(&r, v), Verdict::Passed, "{}", v.id);
    }
    // Every error code the LP lists is exercised.
    let text = std::fs::read_to_string(file()).unwrap();
    let doc: Value = serde_json::from_str(&text).unwrap();
    let codes: Vec<&str> = doc["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["expected"]["error"].as_str())
        .collect();
    for code in [
        "malformed",
        "invalid",
        "key",
        "signature",
        "size",
        "expired",
        "too-long",
        "wrong-anchor",
        "stale",
        "too-large",
        "padding",
    ] {
        assert!(codes.contains(&code), "{code}");
    }
}

#[test]
fn malformed_inputs_are_invalid() {
    let reg = registry();
    let net = hex::encode(NET);
    let d = hex::encode([1; 32]);
    for (op, input) in [
        ("mailbox.address", json!({"key_hex": "00"})),
        ("mailbox.address", json!({"net_hex": "00", "key_hex": "00"})),
        ("mailbox.address", json!({"net_hex": net, "key_hex": "zz"})),
        ("mailbox.address", json!({"net_hex": net})),
        ("mailbox.rank", json!({"inbox_hex": d, "nodes": []})),
        ("mailbox.rank", json!({"net_hex": net, "nodes": []})),
        ("mailbox.rank", json!({"net_hex": net, "inbox_hex": d})),
        (
            "mailbox.rank",
            json!({"net_hex": net, "inbox_hex": d, "nodes": [5]}),
        ),
        (
            "mailbox.rank",
            json!({"net_hex": net, "inbox_hex": d, "nodes": ["zz"]}),
        ),
        (
            "mailbox.rank",
            json!({"net_hex": net, "inbox_hex": d, "nodes": ["00"]}),
        ),
        ("mailbox.envelope", json!({"envelope_hex": "00"})),
        ("mailbox.envelope", json!({"now": 1})),
        ("mailbox.envelope", json!({"now": -1, "envelope_hex": "00"})),
        (
            "mailbox.auth",
            json!({"net_hex": net, "anchor_hex": d, "auth_hex": "00"}),
        ),
        (
            "mailbox.auth",
            json!({"net_hex": net, "now": 1, "auth_hex": "00"}),
        ),
        (
            "mailbox.auth",
            json!({"anchor_hex": d, "now": 1, "auth_hex": "00"}),
        ),
        (
            "mailbox.auth",
            json!({"net_hex": net, "anchor_hex": d, "now": 1}),
        ),
        ("mailbox.pad", json!({"message_hex": "00"})),
        ("mailbox.pad", json!({"overhead": 1})),
        ("mailbox.unpad", json!({})),
        ("mailbox.request", json!({"request_hex": 5})),
    ] {
        let out: Result<Value, String> = reg.get(op).unwrap()(&input);
        assert_eq!(out, Err("invalid-input".to_owned()), "{op} {input}");
    }
    // An overhead beyond usize still means no bucket fits.
    let huge = json!({"message_hex": "", "overhead": u64::MAX});
    assert_eq!(
        reg.get("mailbox.pad").unwrap()(&huge),
        Err("too-large".to_owned())
    );
}
