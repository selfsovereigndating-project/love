//! The KRPC codec of the Mainline copy (LP-21 §5.4): canonical bencode
//! (BEP 3), the read-only queries of BEP 43 and BEP 44, and the parts of a
//! response the client reads.

use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
};

use love_proto::endpoint::mainline::{
    Item,
    krpc::{self, Value, dict},
};

type Node = ([u8; 20], SocketAddr);

#[cfg(test)]
fn bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}

/// A response to the query with transaction ID `tid`.
#[cfg(test)]
fn response(tid: &[u8], r: Value) -> Vec<u8> {
    krpc::encode(&dict([(b"r", r), (b"t", bytes(tid)), (b"y", bytes(b"r"))]))
}

/// The compact form of `node`: 26 bytes for IPv4 (BEP 5), 38 for IPv6
/// (BEP 32).
#[cfg(test)]
fn compact((id, addr): Node) -> Vec<u8> {
    let mut out = id.to_vec();
    match addr.ip() {
        IpAddr::V4(ip) => out.extend_from_slice(&ip.octets()),
        IpAddr::V6(ip) => out.extend_from_slice(&ip.octets()),
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
    out
}

#[test]
fn bencode_round_trips_in_canonical_form() {
    let value = dict([
        (
            b"a",
            Value::List(vec![Value::Int(-3), Value::Int(0), bytes(b"")]),
        ),
        (b"b", bytes(b"spam")),
    ]);
    let encoded = krpc::encode(&value);
    assert_eq!(encoded, b"d1:ali-3ei0e0:e1:b4:spame");
    assert_eq!(krpc::decode(&encoded), Some(value));
    assert_eq!(krpc::decode(b"i42e"), Some(Value::Int(42)));
    assert_eq!(krpc::decode(b"le"), Some(Value::List(Vec::new())));
    assert_eq!(krpc::decode(b"de"), Some(Value::Dict(BTreeMap::new())));
    // Four levels of lists or dictionaries (KRPC needs three), not five.
    assert_eq!(
        (krpc::MAX_DEPTH, krpc::NODE_LEN, krpc::NODE6_LEN),
        (4, 26, 38)
    );
    assert!(krpc::decode(b"lllleeee").is_some());
    assert_eq!(krpc::decode(b"llllleeeee"), None);
    assert!(krpc::decode(b"d1:ad1:ad1:aleeee").is_some());
    assert_eq!(krpc::decode(b"d1:ad1:ad1:ad1:aleeeee"), None);
    for bad in [
        &b""[..],
        b"i01e",
        b"i-0e",
        b"i-e",
        b"ie",
        b"i+1e",
        b"i1",
        b"i99999999999999999999e",
        b"02:ab",
        b"-1:a",
        b"3:ab",
        b"1:ab",
        b"x",
        b"l",
        b"li1e",
        b"d",
        b"d1:a",
        b"di1ei1ee",
        b"d1:bi1e1:ai2ee",
        b"d1:ai1e1:ai2ee",
        b"d-1:ae",
        b"d9223372036854775807:a",
        b"i\xffe",
    ] {
        assert_eq!(krpc::decode(bad), None, "{}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn values_answer_only_for_their_kind() {
    let d = dict([(b"n", Value::Int(1)), (b"s", bytes(b"ab"))]);
    assert_eq!(d.int(b"n"), Some(1));
    assert_eq!(d.int(b"s"), None);
    assert_eq!(d.int(b"x"), None);
    assert_eq!(d.fixed::<2>(b"s"), Some(*b"ab"));
    assert_eq!(d.fixed::<3>(b"s"), None);
    assert_eq!(d.fixed::<1>(b"s"), None);
    assert_eq!(Value::Int(1).get(b"n"), None);
    assert_eq!(d.bytes(), None);
}

// spec: LP-21-R40, LP-21-R43
#[test]
fn queries_are_read_only_bep44_messages() {
    let get = krpc::get(*b"aa", &[1; 20], &[2; 20]);
    let mut want = b"d1:ad2:id20:".to_vec();
    want.extend_from_slice(&[1; 20]);
    want.extend_from_slice(b"6:target20:");
    want.extend_from_slice(&[2; 20]);
    want.extend_from_slice(b"e1:q3:get2:roi1e1:t2:aa1:y1:qe");
    assert_eq!(get, want);
    let item = Item {
        k: [3; 32],
        seq: 7,
        v: b"xy".to_vec(),
        sig: [4; 64],
    };
    let put = krpc::decode(&krpc::put(*b"bb", &[1; 20], b"tok", b"salt", &item)).unwrap();
    let args = put.get(b"a").unwrap();
    assert_eq!(put.get(b"q").and_then(Value::bytes), Some(&b"put"[..]));
    assert_eq!(put.int(b"ro"), Some(1));
    assert_eq!(args.fixed(b"k"), Some(item.k));
    assert_eq!(args.int(b"seq"), Some(7));
    assert_eq!(args.fixed(b"sig"), Some(item.sig));
    assert_eq!(args.get(b"token").and_then(Value::bytes), Some(&b"tok"[..]));
    assert_eq!(args.get(b"salt").and_then(Value::bytes), Some(&b"salt"[..]));
    assert_eq!(args.get(b"v").and_then(Value::bytes), Some(&b"xy"[..]));
    let huge = Item {
        seq: u64::MAX,
        ..item
    };
    let put = krpc::decode(&krpc::put(*b"bb", &[1; 20], b"tok", b"salt", &huge)).unwrap();
    assert_eq!(put.get(b"a").unwrap().int(b"seq"), Some(i64::MAX));
}

#[test]
fn replies_are_matched_and_read() {
    let node: Node = ([5; 20], SocketAddr::from(([203, 0, 113, 7], 6881)));
    let mut nodes = compact(node);
    nodes.extend_from_slice(&[9; 25]);
    let ipv6_node: Node = ([6; 20], "[2001:db8::7]:6882".parse().unwrap());
    let mut ipv6_nodes = compact(ipv6_node);
    ipv6_nodes.extend_from_slice(&[9; 37]);
    let r = dict([
        (b"id", bytes(&[1; 20])),
        (b"k", bytes(&[3; 32])),
        (b"nodes", bytes(&nodes)),
        (b"nodes6", bytes(&ipv6_nodes)),
        (b"seq", Value::Int(4)),
        (b"sig", bytes(&[4; 64])),
        (b"token", bytes(b"tok")),
        (b"v", bytes(b"xy")),
    ]);
    let message = krpc::decode(&response(b"aa", r)).unwrap();
    let reply = krpc::reply(&message, *b"aa").unwrap();
    assert_eq!(reply.id, [1; 20]);
    assert_eq!(reply.token, Some(b"tok".to_vec()));
    // IPv4 nodes, then IPv6 ones (BEP 32); a trailing partial entry is
    // dropped.
    assert_eq!(reply.nodes, [node, ipv6_node]);
    assert_eq!(
        reply.item,
        Some(Item {
            k: [3; 32],
            seq: 4,
            v: b"xy".to_vec(),
            sig: [4; 64],
        })
    );
    assert_eq!(krpc::reply(&message, *b"ab"), None);
    let bare = krpc::decode(&response(b"aa", dict([(b"id", bytes(&[1; 20]))]))).unwrap();
    assert_eq!(
        krpc::reply(&bare, *b"aa"),
        Some(krpc::Reply {
            id: [1; 20],
            ..krpc::Reply::default()
        })
    );
    let negative = dict([
        (b"id", bytes(&[1; 20])),
        (b"k", bytes(&[3; 32])),
        (b"seq", Value::Int(-1)),
        (b"sig", bytes(&[4; 64])),
        (b"v", bytes(b"xy")),
    ]);
    let message = krpc::decode(&response(b"aa", negative)).unwrap();
    assert_eq!(krpc::reply(&message, *b"aa").unwrap().item, None);
    let not_bytes = dict([
        (b"id", bytes(&[1; 20])),
        (b"k", bytes(&[3; 32])),
        (b"seq", Value::Int(1)),
        (b"sig", bytes(&[4; 64])),
        (b"v", Value::Int(1)),
    ]);
    let message = krpc::decode(&response(b"aa", not_bytes)).unwrap();
    assert_eq!(krpc::reply(&message, *b"aa").unwrap().item, None);
    // An item missing any field is no item.
    let full = [
        (&b"k"[..], bytes(&[3; 32])),
        (b"seq", Value::Int(1)),
        (b"v", bytes(b"xy")),
        (b"sig", bytes(&[4; 64])),
    ];
    for n in 1..full.len() {
        let mut r: BTreeMap<Vec<u8>, Value> = full[..n]
            .iter()
            .map(|(k, v)| (k.to_vec(), v.clone()))
            .collect();
        r.insert(b"id".to_vec(), bytes(&[1; 20]));
        let message = krpc::decode(&response(b"aa", Value::Dict(r))).unwrap();
        assert_eq!(krpc::reply(&message, *b"aa").unwrap().item, None, "{n}");
    }
    for message in [
        dict([(b"t", bytes(b"aa")), (b"y", bytes(b"r"))]),
        dict([
            (b"r", dict([(b"id", bytes(&[1; 19]))])),
            (b"t", bytes(b"aa")),
            (b"y", bytes(b"r")),
        ]),
        dict([
            (b"r", dict([(b"id", bytes(&[1; 20]))])),
            (b"t", bytes(b"aa")),
            (b"y", bytes(b"e")),
        ]),
    ] {
        assert_eq!(krpc::reply(&message, *b"aa"), None);
    }
}

/// Seeds for the `krpc` fuzz target: both queries, a full response, one
/// with IPv6 nodes, a bare one and an error. Written when `LOVE_WRITE_CORPUS` is set; otherwise
/// checked to be current.
#[test]
fn fuzz_corpus_holds_every_sample() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/corpus/krpc");
    let write = std::env::var_os("LOVE_WRITE_CORPUS").is_some();
    let item = Item {
        k: [3; 32],
        seq: 7,
        v: b"xy".to_vec(),
        sig: [4; 64],
    };
    let mut nodes = compact(([5; 20], SocketAddr::from(([203, 0, 113, 7], 6881))));
    nodes.extend(compact(([6; 20], SocketAddr::from(([198, 51, 100, 2], 1)))));
    let full = dict([
        (b"id", bytes(&[1; 20])),
        (b"k", bytes(&item.k)),
        (b"nodes", bytes(&nodes)),
        (b"seq", Value::Int(7)),
        (b"sig", bytes(&item.sig)),
        (b"token", bytes(b"tok")),
        (b"v", bytes(&item.v)),
    ]);
    let error = dict([
        (
            b"e",
            Value::List(vec![Value::Int(206), bytes(b"bad signature")]),
        ),
        (b"t", bytes(b"aa")),
        (b"y", bytes(b"e")),
    ]);
    let samples = [
        ("get", krpc::get(*b"aa", &[1; 20], &[2; 20])),
        ("put", krpc::put(*b"aa", &[1; 20], b"tok", b"salt", &item)),
        ("response-full", response(b"aa", full)),
        (
            "response-nodes6",
            response(
                b"aa",
                dict([
                    (b"id", bytes(&[1; 20])),
                    (
                        b"nodes6",
                        bytes(&compact(([7; 20], "[2001:db8::1]:6881".parse().unwrap()))),
                    ),
                ]),
            ),
        ),
        (
            "response-bare",
            response(b"aa", dict([(b"id", bytes(&[1; 20]))])),
        ),
        ("error", krpc::encode(&error)),
    ];
    for (name, bytes) in samples {
        assert!(krpc::decode(&bytes).is_some(), "{name}");
        let path = dir.join(format!("{name}.bencode"));
        if write {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&path, &bytes).unwrap();
        }
        assert_eq!(
            std::fs::read(&path).unwrap(),
            bytes,
            "{name}: run with LOVE_WRITE_CORPUS=1"
        );
    }
}
