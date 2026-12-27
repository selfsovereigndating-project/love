//! LP-21 §6 bootstrap vectors. `LOVE_WRITE_VECTORS=1` regenerates
//! `spec/vectors/LP-21/bootstrap.json`; nothing in it is random, so the
//! file comes out the same each time.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

use base64::{
    Engine,
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
};
use love_proto::{
    Record,
    bootstrap::{self, LINK, MAX_AGE},
    dht,
    records::{AddressBook, BookEntry, BootstrapEntry, BootstrapList, Invite},
    schema::Bytes,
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
fn addrs(list: &[&str]) -> Vec<Bytes> {
    list.iter()
        .map(|a| Bytes(dht::sock_addr(a.parse::<SocketAddr>().unwrap())))
        .collect()
}

#[cfg(test)]
fn record(node: u8, quic: &[&str], wt: &[&str]) -> BootstrapEntry {
    BootstrapEntry {
        node: [node; 32],
        ep: [node ^ 0xe0; 32],
        quic: addrs(quic),
        wt: addrs(wt),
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
const R47: &[&str] = &["LP-21-R47"];
#[cfg(test)]
const R50: &[&str] = &["LP-21-R50"];
#[cfg(test)]
const R52: &[&str] = &["LP-21-R52"];
#[cfg(test)]
const R53: &[&str] = &["LP-21-R53"];
#[cfg(test)]
const R55: &[&str] = &["LP-21-R54", "LP-21-R55"];

#[cfg(test)]
fn entry_case(id: &str, devnet: bool, bytes: &[u8]) -> Value {
    let input = json!({"devnet": devnet, "entry_hex": hex::encode(bytes)});
    vector(id, R47, "bootstrap.entry", &input)
}

#[cfg(test)]
fn entry_cases() -> Vec<Value> {
    let anchor = record(
        1,
        &["203.0.113.5:4433", "[2001:db8::5]:4433"],
        &["203.0.113.5:443"],
    );
    let five = [
        "203.0.113.5:1",
        "203.0.113.5:2",
        "203.0.113.5:3",
        "203.0.113.5:4",
        "203.0.113.5:5",
    ];
    let mut mapped = record(1, &[], &[]);
    mapped.quic = vec![Bytes(
        [&[0; 10][..], &[0xff, 0xff, 203, 0, 113, 5, 1, 187]].concat(),
    )];
    let mut port_zero = record(1, &[], &[]);
    port_zero.quic = vec![Bytes(vec![203, 0, 113, 5, 0, 0])];
    let lan = record(1, &["192.168.1.5:4433"], &[]);
    vec![
        entry_case("bootstrap-anchor", false, &anchor.encode()),
        entry_case(
            "bootstrap-webtransport-only",
            false,
            &record(1, &[], &["203.0.113.5:443"]).encode(),
        ),
        entry_case("bootstrap-empty", false, &record(1, &[], &[]).encode()),
        entry_case(
            "bootstrap-five-quic",
            false,
            &record(1, &five, &[]).encode(),
        ),
        entry_case(
            "bootstrap-duplicate-address",
            false,
            &record(1, &["203.0.113.5:4433", "203.0.113.5:4433"], &[]).encode(),
        ),
        entry_case("bootstrap-mapped-address", false, &mapped.encode()),
        entry_case("bootstrap-port-zero", false, &port_zero.encode()),
        entry_case("bootstrap-lan", false, &lan.encode()),
        entry_case("bootstrap-devnet-lan", true, &lan.encode()),
        entry_case(
            "bootstrap-nat64-lan",
            false,
            &record(1, &["[64:ff9b::c0a8:105]:4433"], &[]).encode(),
        ),
        entry_case("bootstrap-not-cbor", false, b"Hello World!"),
    ]
}

#[cfg(test)]
fn invite_case(id: &str, devnet: bool, link: &str) -> Value {
    let input = json!({"net_hex": hex::encode(NET), "devnet": devnet, "now": NOW, "link": link});
    vector(id, R50, "bootstrap.invite", &input)
}

#[cfg(test)]
fn link(net: [u8; 32], anchors: Vec<BootstrapEntry>, exp: Option<u64>) -> String {
    bootstrap::invite_link(&Invite { net, anchors, exp })
}

#[cfg(test)]
fn invite_cases() -> Vec<Value> {
    let a = record(1, &["203.0.113.5:4433"], &[]);
    let b = record(2, &["[2001:db8::6]:4433"], &["[2001:db8::6]:443"]);
    let two = vec![a.clone(), b.clone()];
    let nine: Vec<_> = (1..=9)
        .map(|n| record(n, &["203.0.113.5:4433"], &[]))
        .collect();
    // An invite whose CBOR length is not a multiple of 3, so that
    // base64url with padding ends in `=`.
    let cbor = [None, Some(1), Some(1000)]
        .into_iter()
        .map(|exp| {
            Invite {
                net: NET,
                anchors: two.clone(),
                exp,
            }
            .encode()
        })
        .find(|c| c.len() % 3 != 0)
        .unwrap();
    let good = link(NET, two.clone(), Some(NOW + 86_400));
    let long = format!("{good}{}", "A".repeat(2049 - good.len()));
    vec![
        invite_case("invite-two-anchors", false, &good),
        invite_case("invite-no-exp", false, &link(NET, two.clone(), None)),
        invite_case(
            "invite-other-network",
            false,
            &link([0x4d; 32], two.clone(), None),
        ),
        invite_case("invite-expired", false, &link(NET, two.clone(), Some(NOW))),
        invite_case("invite-nine-anchors", false, &link(NET, nine, None)),
        invite_case(
            "invite-duplicate-node",
            false,
            &link(NET, vec![a.clone(), b.clone(), a.clone()], None),
        ),
        invite_case(
            "invite-lan-ignored",
            false,
            &link(NET, vec![record(3, &["10.0.0.3:4433"], &[]), b], None),
        ),
        invite_case(
            "invite-padded",
            false,
            &format!("{LINK}{}", URL_SAFE.encode(&cbor)),
        ),
        invite_case(
            "invite-other-scheme",
            false,
            &format!("https://invite/{}", URL_SAFE_NO_PAD.encode(&cbor)),
        ),
        invite_case("invite-too-long", false, &long),
    ]
}

#[cfg(test)]
fn book_case(id: &str, devnet: bool, book: &AddressBook) -> Value {
    let input = json!({"net_hex": hex::encode(NET), "devnet": devnet, "now": NOW,
                       "book_hex": hex::encode(book.encode())});
    vector(id, R52, "bootstrap.book", &input)
}

#[cfg(test)]
fn book(v: u64, net: [u8; 32], entries: Vec<(BootstrapEntry, u64)>) -> AddressBook {
    AddressBook {
        v,
        net,
        entries: entries
            .into_iter()
            .map(|(entry, seen)| BookEntry { entry, seen })
            .collect(),
    }
}

#[cfg(test)]
fn book_cases() -> Vec<Value> {
    let entries = vec![
        (record(1, &["203.0.113.1:4433"], &[]), NOW - 100),
        (record(2, &["10.0.0.2:4433"], &[]), NOW),
        (record(3, &["198.51.100.3:4433"], &[]), NOW - MAX_AGE - 1),
        (record(4, &["192.0.2.4:4433"], &[]), NOW - MAX_AGE),
        (record(5, &["192.0.3.5:4433"], &[]), NOW + 1),
        (record(1, &["192.0.4.1:4433"], &[]), NOW),
        (record(6, &["203.0.113.6:4433"], &[]), NOW - 50),
        (record(7, &["203.0.113.7:4433"], &[]), NOW - 40),
        (record(8, &["192.0.5.8:4433"], &[]), NOW - 1),
    ];
    let one = vec![(record(1, &["203.0.113.1:4433"], &[]), NOW)];
    vec![
        book_case(
            "book-kept-latest-first",
            false,
            &book(1, NET, entries.clone()),
        ),
        book_case("book-devnet", true, &book(1, NET, entries)),
        book_case(
            "book-other-network",
            false,
            &book(1, [0x4d; 32], one.clone()),
        ),
        book_case("book-version-2", false, &book(2, NET, one)),
    ]
}

#[cfg(test)]
fn seed_case(id: &str, devnet: bool, records: &[String]) -> Value {
    vector(
        id,
        R53,
        "bootstrap.seed",
        &json!({"devnet": devnet, "records": records}),
    )
}

#[cfg(test)]
fn seed_text(record: &BootstrapEntry) -> String {
    format!("love-entry={}", URL_SAFE_NO_PAD.encode(record.encode()))
}

#[cfg(test)]
fn seed_cases() -> Vec<Value> {
    let one = record(1, &["203.0.113.1:4433"], &[]);
    let lan = record(2, &["10.0.0.2:4433"], &[]);
    let records = vec![
        "v=spf1 -all".to_owned(),
        seed_text(&one),
        seed_text(&one).to_uppercase(),
        "love-entry=!!".to_owned(),
        format!("love-entry={}", URL_SAFE.encode(one.encode())),
        seed_text(&lan),
        seed_text(&record(3, &[], &[])),
    ];
    let many: Vec<String> = (1..=20)
        .map(|n| seed_text(&record(n, &[&format!("203.0.113.{n}:4433")], &[])))
        .collect();
    vec![
        seed_case("seed-records", false, &records),
        seed_case("seed-devnet", true, &records),
        seed_case("seed-at-most-16", false, &many),
        seed_case("seed-empty", false, &[]),
    ]
}

#[cfg(test)]
fn rendezvous_key() -> love_crypto::ed25519::SigningKey {
    love_crypto::ed25519::SigningKey::from_seed(&[0x52; 32])
}

/// An item over any value, signed under the rendezvous salt.
#[cfg(test)]
fn raw_item(seq: u64, v: &[u8]) -> love_proto::endpoint::mainline::Item {
    use love_proto::endpoint::mainline;
    let key = rendezvous_key();
    love_proto::endpoint::mainline::Item {
        k: key.public_key(),
        seq,
        v: v.to_vec(),
        sig: key.sign(&mainline::signable(
            &bootstrap::salt(&NET),
            seq,
            &mainline::bencode(v),
        )),
    }
}

#[cfg(test)]
fn list_value(exp: u64, anchors: Vec<BootstrapEntry>) -> Vec<u8> {
    BootstrapList { exp, anchors }.encode()
}

#[cfg(test)]
fn list_case(
    id: &str,
    devnet: bool,
    key: [u8; 32],
    item: &love_proto::endpoint::mainline::Item,
) -> Value {
    let input = json!({"net_hex": hex::encode(NET), "devnet": devnet, "now": NOW,
                       "key_hex": hex::encode(key), "k_hex": hex::encode(item.k),
                       "seq": item.seq, "v_hex": hex::encode(&item.v),
                       "sig_hex": hex::encode(item.sig)});
    vector(id, R55, "bootstrap.list", &input)
}

#[cfg(test)]
fn list_cases() -> Vec<Value> {
    let key = rendezvous_key().public_key();
    let anchors = vec![
        record(1, &["203.0.113.1:4433"], &[]),
        record(2, &["10.0.0.2:4433"], &[]),
    ];
    let good = raw_item(7, &list_value(NOW + 3600, anchors.clone()));
    let mut forged = good.clone();
    forged.sig[0] ^= 1;
    let twice = vec![anchors[0].clone(), record(1, &["203.0.113.9:4433"], &[])];
    vec![
        list_case("list-valid", false, key, &good),
        list_case("list-devnet", true, key, &good),
        list_case("list-other-key", false, [0x53; 32], &good),
        list_case("list-forged", false, key, &forged),
        list_case(
            "list-expired",
            false,
            key,
            &raw_item(7, &list_value(NOW, anchors.clone())),
        ),
        list_case(
            "list-beyond-30-days",
            false,
            key,
            &raw_item(
                7,
                &list_value(NOW + bootstrap::LIST_TTL + 1, anchors.clone()),
            ),
        ),
        list_case(
            "list-at-30-days",
            false,
            key,
            &raw_item(7, &list_value(NOW + bootstrap::LIST_TTL, anchors)),
        ),
        list_case(
            "list-webtransport",
            false,
            key,
            &raw_item(
                7,
                &list_value(
                    NOW + 60,
                    vec![record(1, &["203.0.113.1:4433"], &["203.0.113.1:443"])],
                ),
            ),
        ),
        list_case(
            "list-same-node-twice",
            false,
            key,
            &raw_item(7, &list_value(NOW + 60, twice)),
        ),
        list_case("list-malformed", false, key, &raw_item(7, &[0xa0])),
    ]
}

#[cfg(test)]
fn cases() -> Vec<Value> {
    let mut cases = entry_cases();
    cases.extend(invite_cases());
    cases.extend(book_cases());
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
fn every_bootstrap_vector_passes() {
    // spec: LP-21-R47, LP-21-R50, LP-21-R52, LP-21-R53, LP-21-R54, LP-21-R55
    if std::env::var_os("LOVE_WRITE_VECTORS").is_some() {
        write();
    }
    let (vectors, problems) = load_dir(file().parent().unwrap());
    assert!(problems.is_empty(), "{problems:?}");
    let ours: Vec<_> = vectors
        .iter()
        .filter(|v| v.operation.starts_with("bootstrap."))
        .collect();
    assert_eq!(ours.len(), 39);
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
        "invalid",
        "non-global",
        "wrong-network",
        "expired",
        "wrong-node",
        "signature",
    ] {
        assert!(codes.contains(&code), "{code}");
    }
}

#[cfg(test)]
const KEY: &str = "0000000000000000000000000000000000000000000000000000000000000000";
#[cfg(test)]
const SIG: &str = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

#[test]
fn malformed_bootstrap_inputs_are_invalid() {
    let r = registry();
    let net = hex::encode(NET);
    for (op, input) in [
        ("bootstrap.entry", json!({"entry_hex": "a0"})),
        (
            "bootstrap.entry",
            json!({"devnet": false, "entry_hex": "zz"}),
        ),
        (
            "bootstrap.invite",
            json!({"net_hex": net, "devnet": false, "now": NOW}),
        ),
        (
            "bootstrap.invite",
            json!({"net_hex": "00", "devnet": false, "now": NOW, "link": LINK}),
        ),
        (
            "bootstrap.invite",
            json!({"net_hex": net, "devnet": false, "now": -1, "link": LINK}),
        ),
        (
            "bootstrap.book",
            json!({"net_hex": net, "devnet": 1, "now": NOW, "book_hex": "a0"}),
        ),
        (
            "bootstrap.book",
            json!({"net_hex": net, "devnet": false, "now": NOW}),
        ),
        (
            "bootstrap.invite",
            json!({"net_hex": net, "now": NOW, "link": LINK}),
        ),
        (
            "bootstrap.invite",
            json!({"net_hex": net, "devnet": false, "link": LINK}),
        ),
        (
            "bootstrap.book",
            json!({"net_hex": "00", "devnet": false, "now": NOW, "book_hex": "a0"}),
        ),
        (
            "bootstrap.book",
            json!({"net_hex": net, "devnet": false, "book_hex": "a0"}),
        ),
        ("bootstrap.seed", json!({"devnet": false})),
        ("bootstrap.seed", json!({"devnet": false, "records": [1]})),
        ("bootstrap.seed", json!({"records": []})),
        (
            "bootstrap.list",
            json!({"net_hex": "00", "devnet": false, "now": NOW, "key_hex": KEY,
                   "k_hex": KEY, "seq": 1, "v_hex": "a0", "sig_hex": SIG}),
        ),
        (
            "bootstrap.list",
            json!({"net_hex": net, "devnet": false, "now": NOW, "key_hex": "00",
                   "k_hex": KEY, "seq": 1, "v_hex": "a0", "sig_hex": SIG}),
        ),
        (
            "bootstrap.list",
            json!({"net_hex": net, "devnet": false, "now": NOW, "key_hex": KEY,
                   "k_hex": "00", "seq": 1, "v_hex": "a0", "sig_hex": SIG}),
        ),
        (
            "bootstrap.list",
            json!({"net_hex": net, "devnet": false, "now": NOW, "key_hex": KEY,
                   "k_hex": KEY, "v_hex": "a0", "sig_hex": SIG}),
        ),
        (
            "bootstrap.list",
            json!({"net_hex": net, "devnet": false, "now": NOW, "key_hex": KEY,
                   "k_hex": KEY, "seq": 1, "sig_hex": SIG}),
        ),
        (
            "bootstrap.list",
            json!({"net_hex": net, "devnet": false, "now": NOW, "key_hex": KEY,
                   "k_hex": KEY, "seq": 1, "v_hex": "a0", "sig_hex": "00"}),
        ),
        (
            "bootstrap.list",
            json!({"net_hex": net, "devnet": false, "now": NOW, "key_hex": KEY,
                   "k_hex": KEY, "seq": 1, "v_hex": "a0"}),
        ),
        (
            "bootstrap.list",
            json!({"net_hex": net, "now": NOW, "key_hex": KEY,
                   "k_hex": KEY, "seq": 1, "v_hex": "a0", "sig_hex": SIG}),
        ),
        (
            "bootstrap.list",
            json!({"net_hex": net, "devnet": false, "key_hex": KEY,
                   "k_hex": KEY, "seq": 1, "v_hex": "a0", "sig_hex": SIG}),
        ),
    ] {
        assert_eq!(
            r.get(op).unwrap()(&input),
            Err("invalid-input".to_owned()),
            "{op} {input}"
        );
    }
}
