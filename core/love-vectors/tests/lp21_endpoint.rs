//! LP-21 endpoint record vectors. `LOVE_WRITE_VECTORS=1` regenerates
//! `spec/vectors/LP-21/endpoint.json` (signatures are randomized, so the
//! envelopes change; the outcomes do not).

use std::path::{Path, PathBuf};

use love_crypto::sig::{CompositeAlg, CompositeSigningKey, MlDsaSigningKey, SoftwareEcdsa};
use love_proto::{
    Record, cose, dht,
    endpoint::{Reach, TTL},
    records::{CompositeKey, EndpointRecord, Header},
    schema::Bytes,
};
use love_vectors::{Registry, Verdict, load_dir, lp21, run_vector};
use serde_json::{Value, json};

type Signer = CompositeSigningKey<SoftwareEcdsa>;

const NET: [u8; 32] = [0x4c; 32];
const NOW: u64 = 1_800_000_000;

#[cfg(test)]
fn file() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/LP-21/endpoint.json")
}

#[cfg(test)]
fn registry() -> Registry {
    let mut r = Registry::new();
    lp21::register(&mut r);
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
fn node(s: &Signer) -> [u8; 32] {
    dht::node_id(&key(s))
}

#[cfg(test)]
fn server() -> Reach {
    Reach {
        ep: [0xe9; 32],
        relays: vec![
            "https://relay.example.org/".to_owned(),
            "https://[2001:db8::7]:8443/".to_owned(),
        ],
        quic: vec![
            "203.0.113.5:4433".parse().unwrap(),
            "[2001:db8::5]:4433".parse().unwrap(),
        ],
        wt: vec!["203.0.113.5:443".parse().unwrap()],
    }
}

#[cfg(test)]
fn leaf() -> Reach {
    Reach {
        ep: [0x1e; 32],
        relays: vec!["https://198.51.100.9/".to_owned()],
        ..Reach::default()
    }
}

#[cfg(test)]
fn record(s: &Signer, reach: &Reach, exp: Option<u64>) -> EndpointRecord {
    let addrs = |list: &[std::net::SocketAddr]| {
        list.iter()
            .map(|a| Bytes(dht::sock_addr(*a)))
            .collect::<Vec<_>>()
    };
    EndpointRecord {
        hdr: Header {
            v: 1,
            net: NET,
            seq: 7,
            exp,
        },
        key: key(s),
        ep: reach.ep,
        relays: reach.relays.clone(),
        quic: addrs(&reach.quic),
        wt: addrs(&reach.wt),
    }
}

#[cfg(test)]
fn signed(s: &Signer, r: &EndpointRecord) -> Vec<u8> {
    cose::sign(s, &NET, r).unwrap()
}

#[cfg(test)]
fn check(id: &str, spec: &[&str], devnet: bool, node: [u8; 32], env: &[u8]) -> Value {
    let input = json!({
        "net_hex": hex::encode(NET),
        "devnet": devnet,
        "now": NOW,
        "node_hex": hex::encode(node),
        "record_hex": hex::encode(env),
    });
    vector(id, spec, "endpoint.check", &input)
}

#[cfg(test)]
fn vector(id: &str, spec: &[&str], op: &str, input: &Value) -> Value {
    let expected = match registry().get(op).unwrap()(input) {
        Ok(out) => json!({"outcome": "accept", "output": out}),
        Err(err) => json!({"outcome": "reject", "error": err}),
    };
    json!({"id": format!("LP-21/{id}"), "spec": spec, "operation": op, "input": input,
           "expected": expected})
}

#[cfg(test)]
fn record_vectors() -> Vec<Value> {
    let s = signer(CompositeAlg::MlDsa65P384, 3);
    let n = node(&s);
    let exp = Some(NOW + TTL);
    let ok = |id: &str, spec: &[&str], r: &Reach| {
        check(id, spec, false, n, &signed(&s, &record(&s, r, exp)))
    };
    let mut vs = vec![
        ok(
            "endpoint-server",
            &["LP-21-R30", "LP-21-R31", "LP-21-R34"],
            &server(),
        ),
        ok("endpoint-leaf", &["LP-21-R31", "LP-21-R35"], &leaf()),
    ];
    let local = Reach {
        ep: [0x1e; 32],
        relays: vec!["https://127.0.0.1:3340/".to_owned()],
        quic: vec!["192.168.1.20:4433".parse().unwrap()],
        wt: vec![],
    };
    let local_env = signed(&s, &record(&s, &local, exp));
    vs.push(check(
        "endpoint-devnet-local",
        &["LP-21-R33"],
        true,
        n,
        &local_env,
    ));
    vs.push(check(
        "endpoint-local-off-devnet",
        &["LP-21-R33"],
        false,
        n,
        &local_env,
    ));
    for (id, at) in [
        ("endpoint-exp-max", Some(NOW + 3900)),
        ("endpoint-exp-too-long", Some(NOW + 3901)),
        ("endpoint-exp-skew", Some(NOW - 299)),
        ("endpoint-expired", Some(NOW - 300)),
        ("endpoint-no-exp", None),
    ] {
        vs.push(check(
            id,
            &["LP-21-R31", "LP-21-R34"],
            false,
            n,
            &signed(&s, &record(&s, &leaf(), at)),
        ));
    }
    let good = signed(&s, &record(&s, &leaf(), exp));
    vs.push(check(
        "endpoint-wrong-node",
        &["LP-21-R34"],
        false,
        [0; 32],
        &good,
    ));
    let mut v2 = record(&s, &leaf(), exp);
    v2.hdr.v = 2;
    vs.push(check(
        "endpoint-version-2",
        &["LP-21-R31"],
        false,
        n,
        &signed(&s, &v2),
    ));
    let mut other_net = record(&s, &leaf(), exp);
    other_net.hdr.net = [0x4d; 32];
    vs.push(check(
        "endpoint-header-net",
        &["LP-21-R31"],
        false,
        n,
        &signed(&s, &other_net),
    ));
    vs
}

#[cfg(test)]
fn local_vectors() -> Vec<Value> {
    let s = signer(CompositeAlg::MlDsa65P384, 3);
    let n = node(&s);
    let exp = Some(NOW + TTL);
    let mut vs = Vec::new();
    for (id, relay, quic) in [
        ("endpoint-localhost-relay", "https://localhost/", None),
        ("endpoint-home-arpa-relay", "https://nas.home.arpa/", None),
        (
            "endpoint-multicast",
            "https://relay.example.org/",
            Some("224.0.0.251:5353"),
        ),
        (
            "endpoint-broadcast",
            "https://relay.example.org/",
            Some("255.255.255.255:4433"),
        ),
        (
            "endpoint-nat64-lan",
            "https://relay.example.org/",
            Some("[64:ff9b::c0a8:114]:4433"),
        ),
    ] {
        let reach = Reach {
            ep: [0x1e; 32],
            relays: vec![relay.to_owned()],
            quic: quic.map(|q| q.parse().unwrap()).into_iter().collect(),
            wt: vec![],
        };
        vs.push(check(
            id,
            &["LP-21-R33"],
            false,
            n,
            &signed(&s, &record(&s, &reach, exp)),
        ));
    }
    vs
}

#[cfg(test)]
fn signature_vectors() -> Vec<Value> {
    let s = signer(CompositeAlg::MlDsa65P384, 3);
    let n = node(&s);
    let exp = Some(NOW + TTL);
    let mut vs = Vec::new();
    let r = record(&s, &leaf(), exp);
    let forger = signer(CompositeAlg::MlDsa65P384, 4);
    vs.push(check(
        "endpoint-forged",
        &["LP-21-R30", "LP-21-R34"],
        false,
        n,
        &signed(&forger, &r),
    ));
    let typed = cose::sign_payload(&s, &NET, "card-stub", &r.encode()).unwrap();
    vs.push(check(
        "endpoint-wrong-type",
        &["LP-21-R30"],
        false,
        n,
        &typed,
    ));
    let elsewhere = cose::sign(&s, &[0x4d; 32], &r).unwrap();
    vs.push(check(
        "endpoint-wrong-network",
        &["LP-21-R30"],
        false,
        n,
        &elsewhere,
    ));
    let k87 = signer(CompositeAlg::MlDsa87P384, 5);
    vs.push(check(
        "endpoint-key-87",
        &["LP-21-R30"],
        false,
        node(&k87),
        &signed(&k87, &record(&k87, &leaf(), exp)),
    ));
    vs.push(check(
        "endpoint-not-cose",
        &["LP-21-R34"],
        false,
        n,
        b"\x84\x40\xa0\x40",
    ));
    let empty = cose::sign_payload(&s, &NET, EndpointRecord::NAME, &[0xa0]).unwrap();
    vs.push(check(
        "endpoint-not-a-record",
        &["LP-21-R34"],
        false,
        n,
        &empty,
    ));
    vs
}

#[cfg(test)]
fn list_vectors() -> Vec<Value> {
    let s = signer(CompositeAlg::MlDsa65P384, 3);
    let n = node(&s);
    let exp = Some(NOW + TTL);
    let mut vs = Vec::new();
    let with = |f: &dyn Fn(&mut Reach)| {
        let mut r = server();
        f(&mut r);
        r
    };
    let lists: [(&str, Reach); 6] = [
        (
            "endpoint-5-relays",
            with(&|r| r.relays = (0..5).map(|i| format!("https://r{i}.example/")).collect()),
        ),
        (
            "endpoint-9-quic",
            with(&|r| {
                r.quic = (0..9)
                    .map(|i| std::net::SocketAddr::from(([203, 0, 113, i], 1)))
                    .collect();
            }),
        ),
        (
            "endpoint-5-wt",
            with(&|r| {
                r.wt = (0..5)
                    .map(|i| std::net::SocketAddr::from(([203, 0, 113, i], 1)))
                    .collect();
            }),
        ),
        (
            "endpoint-duplicate-relay",
            with(&|r| r.relays.push(r.relays[0].clone())),
        ),
        ("endpoint-duplicate-quic", with(&|r| r.quic.push(r.quic[0]))),
        (
            "endpoint-no-address",
            Reach {
                ep: [1; 32],
                ..Reach::default()
            },
        ),
    ];
    for (id, reach) in lists {
        vs.push(check(
            id,
            &["LP-21-R31"],
            false,
            n,
            &signed(&s, &record(&s, &reach, exp)),
        ));
    }
    let mut bad_relay = record(&s, &leaf(), exp);
    bad_relay.relays = vec!["https://relay.example:443/".to_owned()];
    vs.push(check(
        "endpoint-bad-relay",
        &["LP-21-R32"],
        false,
        n,
        &signed(&s, &bad_relay),
    ));
    for (id, bytes) in [
        (
            "endpoint-mapped-address",
            [&[0; 10][..], &[0xff, 0xff, 203, 0, 113, 1, 0, 1]].concat(),
        ),
        ("endpoint-port-zero", vec![203, 0, 113, 1, 0, 0]),
        ("endpoint-short-address", vec![203, 0, 113]),
    ] {
        let mut r = record(&s, &leaf(), exp);
        r.quic = vec![Bytes(bytes)];
        vs.push(check(id, &["LP-21-R31"], false, n, &signed(&s, &r)));
    }
    vs
}

#[cfg(test)]
fn ip_vectors() -> Vec<Value> {
    // Which addresses a record may list only on a devnet (LP-21-R33),
    // IPv6 forms leading to non-global IPv4 included (LP-21-R45).
    [
        "203.0.113.7",
        "192.168.1.1",
        "224.0.0.251",
        "2001:db8::1",
        "fd00::1",
        "ff02::1",
        "::ffff:10.0.0.1",
        "64:ff9b::c0a8:101",
        "64:ff9b::cb00:7107",
        "64:ff9b:1::cb00:7107",
        "2002:a00:1::1",
        "2002:cb00:7107::1",
        "2001:0:c0a8:101::34ff:8ef8",
        "2001:0:cb00:7107::3f57:fefe",
        "2001:0:cb00:7107::34ff:8ef8",
        "2001:db8::5efe:a00:1",
        "2001:db8::200:5efe:cb00:7107",
        "2002:cb00:7107::5efe:a00:1",
        "::a00:1",
        "::ffff:0:a00:1",
        "fec0::1",
    ]
    .into_iter()
    .enumerate()
    .map(|(i, ip)| {
        vector(
            &format!("local-{i}"),
            &["LP-21-R33", "LP-21-R45"],
            "endpoint.local",
            &json!({ "ip": ip }),
        )
    })
    .collect()
}

#[cfg(test)]
fn relay_vectors() -> Vec<Value> {
    let good = [
        "https://relay.example.org/",
        "https://relay.example:8443/",
        "https://203.0.113.7/",
        "https://[2001:db8::1]:65535/",
        "https://localhost/",
    ];
    let bad = [
        "http://relay.example/",
        "https://relay.example",
        "https://relay.example/path",
        "https://Relay.example/",
        "https://-relay.example/",
        "https://relay..example/",
        "https://user@relay.example/",
        "https://relay.example:443/",
        "https://relay.example:0/",
        "https://relay.example:08443/",
        "https://relay.example:65536/",
        "https://1.2.3/",
        "https://203.000.113.7/",
        "https://[2001:DB8::1]/",
        "https://[2001:db8:0:0:0:0:0:1]/",
        "https://[::ffff:203.0.113.7]/",
    ];
    good.iter()
        .chain(&bad)
        .enumerate()
        .map(|(i, url)| {
            vector(
                &format!("relay-{i}"),
                &["LP-21-R32"],
                "endpoint.relay",
                &json!({"relay": url}),
            )
        })
        .collect()
}

#[cfg(test)]
fn write() {
    let mut vs = record_vectors();
    vs.extend(local_vectors());
    vs.extend(signature_vectors());
    vs.extend(list_vectors());
    vs.extend(ip_vectors());
    vs.extend(relay_vectors());
    let doc = json!({"format": "love-vector/1", "lp": 21, "vectors": vs});
    let mut text = serde_json::to_string_pretty(&doc).unwrap();
    text.push('\n');
    std::fs::write(file(), text).unwrap();
}

#[test]
fn every_endpoint_vector_passes() {
    // spec: LP-21-R30, LP-21-R31, LP-21-R32, LP-21-R33, LP-21-R34
    if std::env::var_os("LOVE_WRITE_VECTORS").is_some() {
        write();
    }
    let (vectors, problems) = load_dir(file().parent().unwrap());
    assert!(problems.is_empty(), "{problems:?}");
    let ours: Vec<_> = vectors
        .iter()
        .filter(|v| v.operation.starts_with("endpoint."))
        .collect();
    assert!(ours.len() >= 45, "{}", ours.len());
    let r = registry();
    for v in ours {
        assert_eq!(run_vector(&r, v), Verdict::Passed, "{}", v.id);
    }
    // Every outcome the vectors claim is what the operation gives today.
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
        "signature",
        "key",
        "wrong-node",
        "invalid",
        "non-global",
        "missing-expiry",
        "expired",
        "too-long",
    ] {
        assert!(codes.contains(&code), "{code}");
    }
}

#[test]
fn malformed_inputs_are_invalid() {
    let r = registry();
    let check = r.get("endpoint.check").unwrap();
    let d = hex::encode([0u8; 32]);
    let ok = json!({"net_hex": d, "devnet": false, "now": NOW, "node_hex": d, "record_hex": "00"});
    assert_eq!(check(&ok), Err("malformed".to_owned()));
    for field in ["net_hex", "devnet", "now", "node_hex", "record_hex"] {
        let mut input = ok.clone();
        input.as_object_mut().unwrap().remove(field);
        assert_eq!(check(&input), Err("invalid-input".to_owned()), "{field}");
    }
    let relay = r.get("endpoint.relay").unwrap();
    assert_eq!(relay(&json!({})), Err("invalid-input".to_owned()));
    assert_eq!(relay(&json!({"relay": 1})), Err("invalid-input".to_owned()));
    let local = r.get("endpoint.local").unwrap();
    assert_eq!(local(&json!({})), Err("invalid-input".to_owned()));
    assert_eq!(
        local(&json!({"ip": "nope"})),
        Err("invalid-input".to_owned())
    );
}
