//! LP-21 §6 bootstrap vectors. `LOVE_WRITE_VECTORS=1` regenerates
//! `spec/vectors/LP-21/bootstrap.json`; Ed25519 is deterministic, so the
//! file comes out the same each time.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

use love_crypto::ed25519::SigningKey;
use love_proto::{
    Record,
    bootstrap::{self, Entry, LIST_TTL},
    endpoint::mainline::{self, MAX_SEQ},
    records::{BootstrapEntry, BootstrapList, Invite},
};
use love_vectors::{Registry, Verdict, load_dir, lp21, run_vector};
use serde_json::{Value, json};

#[cfg(test)]
const NET: [u8; 32] = [0x4c; 32];
#[cfg(test)]
const NOW: u64 = 1_800_000_000;

#[cfg(test)]
fn file() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/LP-21/bootstrap.json")
}

#[cfg(test)]
fn registry() -> Registry {
    let mut r = Registry::new();
    lp21::register(&mut r);
    r
}

#[cfg(test)]
fn key() -> SigningKey {
    SigningKey::from_seed(&[0x6b; 32])
}

#[cfg(test)]
fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

#[cfg(test)]
fn anchor(n: u8) -> Entry {
    Entry {
        node: [n; 32],
        ep: [n ^ 0x80; 32],
        addrs: vec![addr(&format!("203.0.113.{n}:4433"))],
        wt: vec![addr(&format!("203.0.113.{n}:443"))],
    }
}

#[cfg(test)]
fn lan(n: u8) -> Entry {
    Entry {
        addrs: vec![addr(&format!("192.168.1.{n}:4433"))],
        wt: Vec::new(),
        ..anchor(n)
    }
}

#[cfg(test)]
fn vector(id: &str, spec: &[&str], operation: &str, input: &Value) -> Value {
    let expected = match registry().get(operation).unwrap()(input) {
        Ok(out) => json!({"outcome": "accept", "output": out}),
        Err(err) => json!({"outcome": "reject", "error": err}),
    };
    json!({"id": format!("LP-21/{id}"), "spec": spec, "operation": operation,
           "input": input, "expected": expected})
}

#[cfg(test)]
const INVITE: &[&str] = &["LP-21-R49", "LP-21-R50"];
#[cfg(test)]
const SEED: &[&str] = &["LP-21-R47", "LP-21-R51"];
#[cfg(test)]
const LIST: &[&str] = &["LP-21-R52", "LP-21-R53"];

#[cfg(test)]
fn raw_invite(v: u64, anchors: Vec<BootstrapEntry>, exp: Option<u64>) -> String {
    let r = Invite {
        v,
        net: NET,
        anchors,
        exp,
    };
    format!("LOVE:I/{}", bootstrap::base32(&r.encode()))
}

#[cfg(test)]
fn invite(id: &str, text: &str, devnet: bool) -> Value {
    vector(
        id,
        INVITE,
        "bootstrap.invite",
        &json!({"text": text, "now": NOW, "devnet": devnet}),
    )
}

#[cfg(test)]
fn invite_cases() -> Vec<Value> {
    let two = bootstrap::invite(&NET, &[anchor(1), anchor(2)], Some(NOW + 86_400)).unwrap();
    let lan_invite = bootstrap::invite(&NET, &[lan(7)], None).unwrap();
    let five = (1..=5).map(|n| anchor(n).to_record()).collect();
    vec![
        invite("invite-two-anchors", &two, false),
        invite("invite-lower-case", &two.to_lowercase(), false),
        invite(
            "invite-expired",
            &bootstrap::invite(&NET, &[anchor(1)], Some(NOW - 1)).unwrap(),
            false,
        ),
        invite("invite-devnet-lan", &lan_invite, true),
        invite("invite-lan", &lan_invite, false),
        invite(
            "invite-other-prefix",
            &two.replacen("LOVE:I/", "LOVE:B/", 1),
            false,
        ),
        invite("invite-padding", &format!("{two}="), false),
        invite(
            "invite-version-2",
            &raw_invite(2, vec![anchor(1).to_record()], None),
            false,
        ),
        invite("invite-five-anchors", &raw_invite(1, five, None), false),
    ]
}

#[cfg(test)]
fn seed(id: &str, records: &[String], devnet: bool) -> Value {
    vector(
        id,
        SEED,
        "bootstrap.seed",
        &json!({"records": records, "devnet": devnet}),
    )
}

#[cfg(test)]
fn seed_cases() -> Vec<Value> {
    let mixed = vec![
        "v=spf1 -all".to_owned(),
        bootstrap::seed(&anchor(1)),
        bootstrap::seed(&anchor(2)).to_lowercase(),
        "LOVE:B/AE".to_owned(),
        bootstrap::seed(&lan(3)),
    ];
    let many: Vec<String> = (1..=17).map(|n| bootstrap::seed(&anchor(n))).collect();
    vec![
        seed("seed-mixed", &mixed, false),
        seed("seed-devnet", &mixed, true),
        seed("seed-at-most-16", &many, false),
    ]
}

#[cfg(test)]
fn item(net: &[u8; 32], seq: u64, v: Vec<u8>) -> mainline::Item {
    let sig = key().sign(&mainline::signable(
        &bootstrap::salt(net),
        seq,
        &mainline::bencode(&v),
    ));
    mainline::Item {
        k: key().public_key(),
        seq,
        v,
        sig,
    }
}

#[cfg(test)]
fn list_value(v: u64, exp: u64, anchors: &[Entry], wt: bool) -> Vec<u8> {
    let anchors = anchors
        .iter()
        .map(|a| BootstrapEntry {
            wt: if wt { a.to_record().wt } else { Vec::new() },
            ..a.to_record()
        })
        .collect();
    BootstrapList { v, exp, anchors }.encode()
}

#[cfg(test)]
fn list(id: &str, devnet: bool, k: [u8; 32], item: &mainline::Item) -> Value {
    vector(
        id,
        LIST,
        "bootstrap.list",
        &json!({
            "net_hex": hex::encode(NET),
            "devnet": devnet,
            "now": NOW,
            "key_hex": hex::encode(k),
            "k_hex": hex::encode(item.k),
            "seq": item.seq,
            "v_hex": hex::encode(&item.v),
            "sig_hex": hex::encode(item.sig),
        }),
    )
}

#[cfg(test)]
fn list_cases() -> Vec<Value> {
    let k = key().public_key();
    let exp = NOW + 7 * 86_400;
    let good = bootstrap::sign_list(&key(), &NET, &[anchor(1), anchor(2)], 5, exp).unwrap();
    let mut flipped = good.clone();
    flipped.sig[9] ^= 1;
    let mut big_seq = good.clone();
    big_seq.seq = MAX_SEQ + 1;
    let many: Vec<_> = (1..=11).map(anchor).collect();
    let lan_list = bootstrap::sign_list(&key(), &NET, &[lan(4)], 1, exp).unwrap();
    vec![
        list("list-two-anchors", false, k, &good),
        list("list-other-key", false, [0xe9; 32], &good),
        list("list-bad-signature", false, k, &flipped),
        list(
            "list-other-network",
            false,
            k,
            &item(&[0x4d; 32], 5, list_value(1, exp, &[anchor(1)], false)),
        ),
        list(
            "list-not-cbor",
            false,
            k,
            &item(&NET, 1, b"Hello World!".to_vec()),
        ),
        list("list-seq-too-big", false, k, &big_seq),
        list(
            "list-too-big",
            false,
            k,
            &item(&NET, 1, list_value(1, exp, &many, false)),
        ),
        list(
            "list-webtransport",
            false,
            k,
            &item(&NET, 1, list_value(1, exp, &[anchor(1)], true)),
        ),
        list(
            "list-version-2",
            false,
            k,
            &item(&NET, 1, list_value(2, exp, &[anchor(1)], false)),
        ),
        list(
            "list-expired",
            false,
            k,
            &item(&NET, 1, list_value(1, NOW, &[anchor(1)], false)),
        ),
        list(
            "list-too-far",
            false,
            k,
            &item(
                &NET,
                1,
                list_value(1, NOW + LIST_TTL + 1, &[anchor(1)], false),
            ),
        ),
        list("list-devnet-lan", true, k, &lan_list),
        list("list-lan", false, k, &lan_list),
    ]
}

#[cfg(test)]
fn cases() -> Vec<Value> {
    let mut cases = invite_cases();
    cases.extend(seed_cases());
    cases.extend(list_cases());
    cases
}

#[cfg(test)]
fn write() {
    let doc = json!({"format": "love-vector/1", "lp": 21, "vectors": cases()});
    let mut text = serde_json::to_string_pretty(&doc).unwrap();
    text.push('\n');
    std::fs::write(file(), text).unwrap();
}

#[test]
#[cfg(test)]
fn every_bootstrap_vector_passes() {
    // spec: LP-21-R47, LP-21-R49, LP-21-R50, LP-21-R51, LP-21-R52, LP-21-R53
    if std::env::var_os("LOVE_WRITE_VECTORS").is_some() {
        write();
    }
    let (vectors, problems) = load_dir(file().parent().unwrap());
    assert!(problems.is_empty(), "{problems:?}");
    let ours: Vec<_> = vectors
        .iter()
        .filter(|v| v.operation.starts_with("bootstrap."))
        .collect();
    assert_eq!(ours.len(), 25);
    let r = registry();
    for v in ours {
        assert_eq!(run_vector(&r, v), Verdict::Passed, "{}", v.id);
    }
    let text = std::fs::read_to_string(file()).unwrap();
    let doc: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(doc["vectors"], Value::Array(cases()));
    let codes: Vec<&str> = doc["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["expected"]["error"].as_str())
        .collect();
    for code in [
        "malformed",
        "signature",
        "wrong-node",
        "invalid",
        "non-global",
        "expired",
    ] {
        assert!(codes.contains(&code), "{code}");
    }
}

#[test]
#[cfg(test)]
fn malformed_bootstrap_inputs_are_invalid() {
    let r = registry();
    let invite = r.get("bootstrap.invite").unwrap();
    let ok = json!({"text": "LOVE:I/", "now": NOW, "devnet": false});
    assert_eq!(invite(&ok), Err("malformed".to_owned()));
    for field in ["text", "now", "devnet"] {
        let mut input = ok.clone();
        input.as_object_mut().unwrap().remove(field);
        assert_eq!(invite(&input), Err("invalid-input".to_owned()), "{field}");
    }
    let seed = r.get("bootstrap.seed").unwrap();
    let ok = json!({"records": ["x"], "devnet": false});
    assert_eq!(seed(&ok), Ok(json!({"entries": []})));
    for bad in [
        json!({"records": ["x"]}),
        json!({"devnet": false}),
        json!({"records": [1], "devnet": false}),
    ] {
        assert_eq!(seed(&bad), Err("invalid-input".to_owned()), "{bad}");
    }
    let list = r.get("bootstrap.list").unwrap();
    let d = hex::encode([0u8; 32]);
    let ok = json!({"net_hex": d, "devnet": false, "now": NOW, "key_hex": d, "k_hex": d,
                    "seq": 1, "v_hex": "00", "sig_hex": hex::encode([0u8; 64])});
    assert_eq!(list(&ok), Err("malformed".to_owned()));
    for field in [
        "net_hex", "devnet", "now", "key_hex", "k_hex", "seq", "v_hex", "sig_hex",
    ] {
        let mut input = ok.clone();
        input.as_object_mut().unwrap().remove(field);
        assert_eq!(list(&input), Err("invalid-input".to_owned()), "{field}");
    }
    let mut short = ok;
    short["sig_hex"] = json!("00");
    assert_eq!(list(&short), Err("invalid-input".to_owned()));
}
