//! The LP-21 operations: every vector in `spec/vectors/LP-21` passes, and
//! malformed inputs are rejected. `LOVE_WRITE_VECTORS=1` regenerates the
//! vector file; every input is fixed, so the file is the same on each run.

use std::path::{Path, PathBuf};

use love_crypto::sig::{CompositeAlg, CompositeSigningKey, MlDsaSigningKey, SoftwareEcdsa};
use love_proto::{
    Record,
    dht::{Contact, Request, Response},
    records::{CompositeKey, DhtContact, DhtRequest, DhtResponse},
    schema::Bytes,
};
use love_vectors::{Registry, Verdict, load_dir, lp21, run_vector};
use serde_json::{Value, json};

#[cfg(test)]
fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/LP-21")
}

#[cfg(test)]
fn registry() -> Registry {
    let mut r = Registry::new();
    lp21::register(&mut r);
    r
}

#[cfg(test)]
fn run(op: &str, input: &Value) -> Result<Value, String> {
    registry().get(op).unwrap()(input)
}

/// A vector whose expected result is what the reference operation returns.
#[cfg(test)]
fn vector(id: &str, spec: &[&str], op: &str, input: &Value) -> Value {
    let expected = match run(op, input) {
        Ok(out) => json!({"outcome": "accept", "output": out}),
        Err(err) => json!({"outcome": "reject", "error": err}),
    };
    json!({"id": format!("LP-21/{id}"), "spec": spec, "operation": op, "input": input,
           "expected": expected})
}

#[cfg(test)]
fn node_key() -> CompositeKey {
    let alg = CompositeAlg::MlDsa65P384;
    let mut scalar = [3; 48];
    scalar[0] = 1;
    let signer = CompositeSigningKey::new(
        alg,
        MlDsaSigningKey::from_seed(alg.level(), &[3; 32]),
        SoftwareEcdsa::from_scalar(alg.curve(), &scalar).unwrap(),
    )
    .unwrap();
    let pk = signer.public_key();
    CompositeKey {
        alg: love_proto::cose::sig_alg_id(pk.alg()),
        pk: Bytes(pk.as_bytes().to_vec()),
    }
}

#[cfg(test)]
fn contact(n: u8, addrs: &[&str]) -> Contact {
    Contact {
        node: [n; 32],
        ep: [n ^ 0xff; 32],
        addrs: addrs.iter().map(|a| a.parse().unwrap()).collect(),
    }
}

#[cfg(test)]
fn raw_request(op: u64, key: Option<[u8; 32]>, value: Option<Vec<u8>>) -> String {
    hex::encode(
        DhtRequest {
            op,
            key,
            value: value.map(Bytes),
        }
        .encode(),
    )
}

#[cfg(test)]
fn raw_contact(addrs: Vec<Vec<u8>>) -> DhtContact {
    DhtContact {
        node: [5; 32],
        ep: [6; 32],
        addrs: addrs.into_iter().map(Bytes).collect(),
    }
}

#[cfg(test)]
fn nodes_response(nodes: Vec<DhtContact>) -> String {
    hex::encode(
        DhtResponse {
            nodes: Some(nodes),
            ..DhtResponse::default()
        }
        .encode(),
    )
}

#[cfg(test)]
const R1: &[&str] = &["LP-21-R1"];
#[cfg(test)]
const R2: &[&str] = &["LP-21-R2"];
#[cfg(test)]
const R3: &[&str] = &["LP-21-R3"];
#[cfg(test)]
const R6: &[&str] = &["LP-21-R6"];
#[cfg(test)]
const R9: &[&str] = &["LP-21-R9"];
#[cfg(test)]
const R10: &[&str] = &["LP-21-R10", "LP-21-R11"];
#[cfg(test)]
const R11: &[&str] = &["LP-21-R11"];

#[cfg(test)]
fn vectors() -> Vec<Value> {
    [
        id_vectors(),
        group_vectors(),
        request_vectors(),
        response_vectors(),
        address_vectors(),
    ]
    .concat()
}

#[cfg(test)]
fn id_vectors() -> Vec<Value> {
    let aid = hex::encode([0xa1; 32]);
    let id = |b: &[u8]| {
        let mut x = [0u8; 32];
        x[..b.len()].copy_from_slice(b);
        hex::encode(x)
    };
    let mut last = [0u8; 32];
    last[31] = 1;
    vec![
        vector(
            "node-id-mldsa65-p384",
            R1,
            "dht.node_id",
            &json!({"key_hex": hex::encode(node_key().encode())}),
        ),
        vector(
            "node-id-not-a-key",
            R1,
            "dht.node_id",
            &json!({"key_hex": "a0"}),
        ),
        vector(
            "key-endpoint-record",
            R2,
            "dht.key",
            &json!({"net_hex": hex::encode([7; 32]), "type": "endpoint-record", "name_hex": aid}),
        ),
        vector(
            "key-other-network",
            R2,
            "dht.key",
            &json!({"net_hex": hex::encode([8; 32]), "type": "endpoint-record", "name_hex": aid}),
        ),
        vector(
            "key-empty-name",
            R2,
            "dht.key",
            &json!({"net_hex": hex::encode([7; 32]), "type": "anchor-advert", "name_hex": ""}),
        ),
        vector(
            "distance-equal",
            R3,
            "dht.distance",
            &json!({"a_hex": id(&[1, 2]), "b_hex": id(&[1, 2])}),
        ),
        vector(
            "distance-first-bit",
            R3,
            "dht.distance",
            &json!({"a_hex": id(&[]), "b_hex": id(&[0x80])}),
        ),
        vector(
            "distance-bucket-9",
            R3,
            "dht.distance",
            &json!({"a_hex": id(&[0xff, 0x00]), "b_hex": id(&[0xff, 0x40])}),
        ),
        vector(
            "distance-last-bit",
            R3,
            "dht.distance",
            &json!({"a_hex": id(&[]), "b_hex": hex::encode(last)}),
        ),
    ]
}

#[cfg(test)]
fn group_vectors() -> Vec<Value> {
    let mut vs = Vec::new();
    for (name, ip, asn) in [
        ("groups-ipv4", "203.0.113.7", None),
        ("groups-ipv4-asn", "203.0.113.7", Some(64_500)),
        ("groups-ipv6", "2001:db8:1234:5678::1", None),
        ("groups-ipv6-asn", "2001:db8:1234:5678::1", Some(64_501)),
        ("groups-ipv4-mapped", "::ffff:203.0.113.7", None),
        ("groups-172-32-global", "172.32.0.1", None),
        ("groups-100-128-global", "100.128.0.1", None),
        ("groups-exempt-10", "10.1.2.3", None),
        ("groups-exempt-cgnat", "100.64.0.1", None),
        ("groups-exempt-172-31", "172.31.255.1", None),
        ("groups-exempt-192-168", "192.168.1.1", None),
        ("groups-exempt-loopback", "127.0.0.1", None),
        ("groups-exempt-link-local", "169.254.1.1", None),
        ("groups-exempt-zero", "0.1.2.3", None),
        ("groups-exempt-v6-loopback", "::1", None),
        ("groups-exempt-v6-unspecified", "::", None),
        ("groups-exempt-ula", "fd00::1", None),
        ("groups-exempt-v6-link-local", "fe80::1", None),
    ] {
        let mut input = json!({"ip": ip});
        if let Some(asn) = asn {
            input["asn"] = json!(asn);
        }
        vs.push(vector(name, R6, "dht.groups", &input));
    }
    vs
}

#[cfg(test)]
fn request_vectors() -> Vec<Value> {
    let req = |r: Request| hex::encode(r.encode());
    let mut vs = Vec::new();
    for (name, hex) in [
        ("request-ping", req(Request::Ping)),
        ("request-find-node", req(Request::FindNode([1; 32]))),
        ("request-get", req(Request::Get([2; 32]))),
        ("request-put", req(Request::Put([3; 32], vec![0xd2; 8]))),
        ("request-ping-with-key", raw_request(0, Some([0; 32]), None)),
        ("request-find-node-no-key", raw_request(1, None, None)),
        (
            "request-get-with-value",
            raw_request(2, Some([0; 32]), Some(vec![1])),
        ),
        ("request-put-no-value", raw_request(3, Some([0; 32]), None)),
        (
            "request-put-empty-value",
            raw_request(3, Some([0; 32]), Some(vec![])),
        ),
        (
            "request-put-oversized-value",
            raw_request(3, Some([0; 32]), Some(vec![0; 8193])),
        ),
        ("request-unknown-op", raw_request(4, None, None)),
        (
            "request-unknown-field",
            "a2626f7000637878780".to_owned() + "0",
        ),
        ("request-not-canonical", "a1626f701800".to_owned()),
    ] {
        vs.push(vector(
            name,
            R9,
            "dht.request",
            &json!({"request_hex": hex}),
        ));
    }
    vs
}

#[cfg(test)]
fn response_vectors() -> Vec<Value> {
    let v4 = "203.0.113.1:443";
    let v6 = "[2001:db8::1]:7000";
    let resp = |r: Response| hex::encode(r.encode());
    let twenty_one: Vec<Contact> = (0..21)
        .map(|n| contact(n, &[&format!("203.0.113.{n}:1")]))
        .collect();
    let mut vs = Vec::new();
    for (name, op, hex, spec) in [
        ("response-pong", "ping", resp(Response::Pong), R11),
        (
            "response-nodes",
            "find-node",
            resp(Response::Nodes(vec![
                contact(1, &[v4]),
                contact(2, &[v6, v4]),
            ])),
            R10,
        ),
        (
            "response-values",
            "get",
            resp(Response::Values(
                vec![contact(1, &[v4])],
                vec![vec![0xd2; 4]],
            )),
            R11,
        ),
        ("response-stored", "put", resp(Response::Stored(false)), R11),
        (
            "response-ping-with-stored",
            "ping",
            resp(Response::Stored(true)),
            R11,
        ),
        (
            "response-get-without-values",
            "get",
            resp(Response::Nodes(vec![])),
            R11,
        ),
        (
            "response-find-node-21-contacts",
            "find-node",
            resp(Response::Nodes(twenty_one)),
            R11,
        ),
        (
            "response-find-node-duplicate",
            "find-node",
            resp(Response::Nodes(vec![contact(1, &[v4]), contact(1, &[v6])])),
            R11,
        ),
        (
            "response-get-21-values",
            "get",
            resp(Response::Values(vec![], vec![vec![1]; 21])),
            R11,
        ),
        ("response-malformed", "ping", "80".to_owned(), R11),
    ] {
        vs.push(vector(
            name,
            spec,
            "dht.response",
            &json!({"op": op, "response_hex": hex}),
        ));
    }
    vs
}

/// Responses whose contacts break the address rules of LP-21-R10.
#[cfg(test)]
fn address_vectors() -> Vec<Value> {
    let mut vs = Vec::new();
    for (name, op, hex, spec) in [
        (
            "response-port-zero",
            "find-node",
            nodes_response(vec![raw_contact(vec![vec![203, 0, 113, 1, 0, 0]])]),
            R10,
        ),
        (
            "response-address-length",
            "find-node",
            nodes_response(vec![raw_contact(vec![vec![203, 0, 113, 1, 0, 1, 2]])]),
            R10,
        ),
        (
            "response-five-addresses",
            "find-node",
            nodes_response(vec![raw_contact(
                (1..=5).map(|p| vec![203, 0, 113, 1, 0, p]).collect(),
            )]),
            R10,
        ),
        (
            "response-repeated-address",
            "find-node",
            nodes_response(vec![raw_contact(vec![vec![203, 0, 113, 1, 0, 1]; 2])]),
            R10,
        ),
        (
            "response-mapped-address",
            "find-node",
            nodes_response(vec![raw_contact(vec![
                [&[0; 10][..], &[0xff, 0xff, 203, 0, 113, 1, 0, 1]].concat(),
            ])]),
            R10,
        ),
    ] {
        vs.push(vector(
            name,
            spec,
            "dht.response",
            &json!({"op": op, "response_hex": hex}),
        ));
    }
    vs
}

#[test]
fn every_lp21_vector_passes() {
    // spec: LP-21-R1, LP-21-R2, LP-21-R3, LP-21-R6, LP-21-R9, LP-21-R10, LP-21-R11
    let file = json!({"format": "love-vector/1", "lp": 21, "vectors": vectors()});
    let mut text = serde_json::to_string_pretty(&file).unwrap();
    text.push('\n');
    if std::env::var_os("LOVE_WRITE_VECTORS").is_some() {
        std::fs::create_dir_all(dir()).unwrap();
        std::fs::write(dir().join("dht.json"), &text).unwrap();
    }
    // The file holds exactly what the inputs give today.
    assert_eq!(
        std::fs::read_to_string(dir().join("dht.json")).unwrap(),
        text
    );
    let (vectors, problems) = load_dir(&dir());
    assert!(problems.is_empty(), "{problems:?}");
    assert!(vectors.len() >= 50);
    let reg = Registry::reference();
    for v in &vectors {
        assert_eq!(run_vector(&reg, v), Verdict::Passed, "{}", v.id);
    }
}

#[test]
fn malformed_inputs_are_invalid() {
    for (op, input) in [
        ("dht.node_id", &json!({})),
        ("dht.node_id", &json!({"key_hex": "zz"})),
        ("dht.key", &json!({"type": "t", "name_hex": ""})),
        (
            "dht.key",
            &json!({"net_hex": "00", "type": "t", "name_hex": ""}),
        ),
        (
            "dht.key",
            &json!({"net_hex": hex::encode([0; 32]), "name_hex": ""}),
        ),
        (
            "dht.key",
            &json!({"net_hex": hex::encode([0; 32]), "type": "t"}),
        ),
        ("dht.distance", &json!({"a_hex": hex::encode([0; 32])})),
        ("dht.distance", &json!({"b_hex": hex::encode([0; 32])})),
        ("dht.groups", &json!({})),
        ("dht.response", &json!({"response_hex": "a0"})),
        ("dht.groups", &json!({"ip": "not an address"})),
        ("dht.groups", &json!({"ip": "1.1.1.1", "asn": -1})),
        (
            "dht.groups",
            &json!({"ip": "1.1.1.1", "asn": 4_294_967_296_u64}),
        ),
        ("dht.request", &json!({"request_hex": 5})),
        (
            "dht.response",
            &json!({"op": "store", "response_hex": "a0"}),
        ),
        ("dht.response", &json!({"op": "ping"})),
    ] {
        assert_eq!(
            run(op, input),
            Err("invalid-input".to_owned()),
            "{op} {input}"
        );
    }
}
