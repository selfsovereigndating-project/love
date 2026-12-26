//! LP-21 §5.4 Mainline copy vectors. `LOVE_WRITE_VECTORS=1` regenerates
//! `spec/vectors/LP-21/mainline.json`; Ed25519 is deterministic, so the
//! file comes out the same each time.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

use love_crypto::ed25519::SigningKey;
use love_proto::{
    Record, dht,
    endpoint::{
        Reach,
        mainline::{self, MAX_SEQ},
    },
    records::MainlineEndpoint,
    schema::Bytes,
};
use love_vectors::{Registry, Verdict, load_dir, lp21, run_vector};
use serde_json::{Value, json};

const NET: [u8; 32] = [0x4c; 32];
const NOW: u64 = 1_800_000_000;

#[cfg(test)]
fn file() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/LP-21/mainline.json")
}

#[cfg(test)]
fn registry() -> Registry {
    let mut r = Registry::new();
    lp21::register(&mut r);
    r
}

#[cfg(test)]
fn key() -> SigningKey {
    SigningKey::from_seed(&[0x5a; 32])
}

#[cfg(test)]
fn value(v: u64, exp: u64, relays: &[&str], quic: &[&str]) -> Vec<u8> {
    MainlineEndpoint {
        v,
        exp,
        relays: relays.iter().map(|r| (*r).to_owned()).collect(),
        quic: quic
            .iter()
            .map(|a| Bytes(dht::sock_addr(a.parse::<SocketAddr>().unwrap())))
            .collect(),
    }
    .encode()
}

/// An item holding `v`, signed by `key` on `net` as BEP 44 says.
#[cfg(test)]
fn item(key: &SigningKey, net: &[u8; 32], seq: u64, v: Vec<u8>) -> mainline::Item {
    let sig = key.sign(&mainline::signable(
        &mainline::salt(net),
        seq,
        &mainline::bencode(&v),
    ));
    mainline::Item {
        k: key.public_key(),
        seq,
        v,
        sig,
    }
}

#[cfg(test)]
struct Case<'a> {
    id: &'a str,
    spec: &'a [&'a str],
    devnet: bool,
    ep: [u8; 32],
    item: mainline::Item,
}

#[cfg(test)]
fn vector(case: &Case<'_>) -> Value {
    let input = json!({
        "net_hex": hex::encode(NET),
        "devnet": case.devnet,
        "now": NOW,
        "ep_hex": hex::encode(case.ep),
        "k_hex": hex::encode(case.item.k),
        "seq": case.item.seq,
        "v_hex": hex::encode(&case.item.v),
        "sig_hex": hex::encode(case.item.sig),
    });
    let expected = match registry().get("mainline.check").unwrap()(&input) {
        Ok(out) => json!({"outcome": "accept", "output": out}),
        Err(err) => json!({"outcome": "reject", "error": err}),
    };
    json!({"id": format!("LP-21/{}", case.id), "spec": case.spec, "operation": "mainline.check",
           "input": input, "expected": expected})
}

#[cfg(test)]
const R40: &[&str] = &["LP-21-R40", "LP-21-R42"];
#[cfg(test)]
const R41: &[&str] = &["LP-21-R41", "LP-21-R42"];
#[cfg(test)]
const RELAY: &str = "https://relay.example.org/";
#[cfg(test)]
const EXP: u64 = NOW + 3600;

#[cfg(test)]
fn c(id: &str, spec: &[&str], devnet: bool, ep: [u8; 32], item: mainline::Item) -> Value {
    vector(&Case {
        id,
        spec,
        devnet,
        ep,
        item,
    })
}

#[cfg(test)]
fn server() -> Reach {
    Reach {
        relays: vec![RELAY.to_owned(), "https://[2001:db8::7]:8443/".to_owned()],
        quic: vec![
            "203.0.113.5:4433".parse().unwrap(),
            "[2001:db8::5]:4433".parse().unwrap(),
        ],
        wt: vec!["203.0.113.5:443".parse().unwrap()],
        ..Reach::default()
    }
}

/// A copy of `reach` signed by [`key`].
#[cfg(test)]
fn signed(reach: &Reach, devnet: bool, exp: u64) -> mainline::Item {
    mainline::sign(&key(), &NET, devnet, reach, 7, exp).unwrap()
}

/// An item of [`key`] holding a `mainline-endpoint` with these fields.
#[cfg(test)]
fn raw(seq: u64, v: u64, relays: &[&str], quic: &[&str]) -> mainline::Item {
    item(&key(), &NET, seq, value(v, EXP, relays, quic))
}

/// Copies that check, and copies whose lists break LP-21-R41.
#[cfg(test)]
fn list_cases() -> Vec<Value> {
    let ep = key().public_key();
    let lan = Reach {
        quic: vec!["192.168.1.5:4433".parse().unwrap()],
        ..Reach::default()
    };
    let mapped = ["[::ffff:203.0.113.5]:4433"];
    vec![
        c(
            "mainline-server",
            R40,
            false,
            ep,
            signed(&server(), false, EXP),
        ),
        c(
            "mainline-relays-only",
            R41,
            false,
            ep,
            raw(1, 1, &[RELAY], &[]),
        ),
        c(
            "mainline-max-seq",
            R40,
            false,
            ep,
            raw(MAX_SEQ, 1, &[RELAY], &[]),
        ),
        c(
            "mainline-devnet-lan",
            R41,
            true,
            ep,
            signed(&lan, true, EXP),
        ),
        c("mainline-lan", R41, false, ep, signed(&lan, true, EXP)),
        c(
            "mainline-local-relay",
            R41,
            false,
            ep,
            raw(1, 1, &["https://relay.local/"], &[]),
        ),
        c(
            "mainline-version-2",
            R41,
            false,
            ep,
            raw(1, 2, &[RELAY], &[]),
        ),
        c("mainline-empty", R41, false, ep, raw(1, 1, &[], &[])),
        c(
            "mainline-duplicate-relay",
            R41,
            false,
            ep,
            raw(1, 1, &[RELAY, RELAY], &[]),
        ),
        c(
            "mainline-uppercase-relay",
            R41,
            false,
            ep,
            raw(1, 1, &["https://Relay.example/"], &[]),
        ),
        c(
            "mainline-mapped-address",
            R41,
            false,
            ep,
            raw(1, 1, &[], &mapped),
        ),
    ]
}

/// Copies refused for their key, signature, size, encoding or lifetime.
#[cfg(test)]
fn item_cases() -> Vec<Value> {
    let ep = key().public_key();
    let mut flipped = signed(&server(), false, EXP);
    flipped.sig[5] ^= 1;
    let mut big_seq = signed(&server(), false, EXP);
    big_seq.seq = MAX_SEQ + 1;
    let long = |c: char| {
        let label = c.to_string().repeat(63);
        format!("https://{label}.{label}.{label}.{}.example/", &label[..46])
    };
    let longs = [long('a'), long('b'), long('c'), long('d')];
    let longs: Vec<&str> = longs.iter().map(String::as_str).collect();
    let other_net = item(&key(), &[0x4d; 32], 7, value(1, EXP, &[RELAY], &[]));
    let not_cbor = item(&key(), &NET, 1, b"Hello World!".to_vec());
    vec![
        c(
            "mainline-other-key",
            R40,
            false,
            [0xe9; 32],
            signed(&server(), false, EXP),
        ),
        c("mainline-bad-signature", R40, false, ep, flipped),
        c("mainline-other-network", R40, false, ep, other_net),
        c("mainline-not-cbor", R40, false, ep, not_cbor),
        c("mainline-seq-too-big", R40, false, ep, big_seq),
        c("mainline-too-big", R40, false, ep, raw(1, 1, &longs, &[])),
        c(
            "mainline-expired",
            R40,
            false,
            ep,
            signed(&server(), false, NOW - 300),
        ),
        c(
            "mainline-too-long",
            R40,
            false,
            ep,
            signed(&server(), false, NOW + 3901),
        ),
    ]
}

#[cfg(test)]
fn cases() -> Vec<Value> {
    let mut cases = list_cases();
    cases.extend(item_cases());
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
fn every_mainline_vector_passes() {
    // spec: LP-21-R40, LP-21-R41, LP-21-R42
    if std::env::var_os("LOVE_WRITE_VECTORS").is_some() {
        write();
    }
    let (vectors, problems) = load_dir(file().parent().unwrap());
    assert!(problems.is_empty(), "{problems:?}");
    let ours: Vec<_> = vectors
        .iter()
        .filter(|v| v.operation == "mainline.check")
        .collect();
    assert_eq!(ours.len(), 19);
    let r = registry();
    for v in ours {
        assert_eq!(run_vector(&r, v), Verdict::Passed, "{}", v.id);
    }
    // The file is what the generator makes today.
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
        "too-long",
    ] {
        assert!(codes.contains(&code), "{code}");
    }
}

#[test]
fn malformed_mainline_inputs_are_invalid() {
    let r = registry();
    let check = r.get("mainline.check").unwrap();
    let d = hex::encode([0u8; 32]);
    let ok = json!({"net_hex": d, "devnet": false, "now": NOW, "ep_hex": d, "k_hex": d,
                    "seq": 1, "v_hex": "00", "sig_hex": hex::encode([0u8; 64])});
    assert_eq!(check(&ok), Err("malformed".to_owned()));
    for field in [
        "net_hex", "devnet", "now", "ep_hex", "k_hex", "seq", "v_hex", "sig_hex",
    ] {
        let mut input = ok.clone();
        input.as_object_mut().unwrap().remove(field);
        assert_eq!(check(&input), Err("invalid-input".to_owned()), "{field}");
    }
    let mut short = ok;
    short["sig_hex"] = json!("00");
    assert_eq!(check(&short), Err("invalid-input".to_owned()));
}
