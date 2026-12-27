//! LP-40 shard provider vectors. `LOVE_WRITE_VECTORS=1` regenerates
//! `spec/vectors/LP-40/providers.json` (signatures are randomized, so the
//! envelopes change; the outcomes do not).

use std::path::{Path, PathBuf};

use love_crypto::sig::{CompositeAlg, CompositeSigningKey, MlDsaSigningKey, SoftwareEcdsa};
use love_proto::{
    Record, cose,
    records::{CompositeKey, EndpointRecord, Header, ShardProvider},
    schema::Bytes,
};
use love_vectors::{Registry, Verdict, load_dir, lp40, run_vector};
use serde_json::{Value, json};

type Signer = CompositeSigningKey<SoftwareEcdsa>;

const NET: [u8; 32] = [0x4c; 32];
const NOW: u64 = 1_800_000_000;
const TTL: u64 = 3600;
/// A cell at resolution 6, its shard, a neighbouring shard, the shard's
/// parent at resolution 3 and a pentagon at resolution 4.
const CELL: &str = "861fb4667ffffff";
const SHARD: &str = "841fb47ffffffff";
const COARSE: &str = "831fb4fffffffff";
const PENTAGON: &str = "8408001ffffffff";

#[cfg(test)]
fn file() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/LP-40/providers.json")
}

#[cfg(test)]
fn registry() -> Registry {
    let mut r = Registry::new();
    lp40::register(&mut r);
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
fn index(text: &str) -> u64 {
    u64::from_str_radix(text, 16).unwrap()
}

#[cfg(test)]
fn record(s: &Signer, shard: &str, seq: u64, exp: Option<u64>) -> ShardProvider {
    ShardProvider {
        hdr: Header {
            v: 1,
            net: NET,
            seq,
            exp,
        },
        shard: index(shard),
        key: key(s),
    }
}

#[cfg(test)]
fn signed(s: &Signer, r: &ShardProvider) -> Vec<u8> {
    cose::sign(s, &NET, r).unwrap()
}

#[cfg(test)]
fn vector(id: &str, spec: &[&str], op: &str, input: &Value) -> Value {
    let expected = match registry().get(op).unwrap()(input) {
        Ok(out) => json!({"outcome": "accept", "output": out}),
        Err(err) => json!({"outcome": "reject", "error": err}),
    };
    json!({"id": format!("LP-40/{id}"), "spec": spec, "operation": op, "input": input,
           "expected": expected})
}

#[cfg(test)]
fn near_vectors() -> Vec<Value> {
    [
        ("near-res6", CELL),
        ("near-shard", SHARD),
        ("near-pentagon", PENTAGON),
        ("near-coarse", COARSE),
        ("near-invalid", "0"),
    ]
    .iter()
    .map(|(id, cell)| vector(id, &["LP-40-R10"], "shard.near", &json!({"cell": cell})))
    .collect()
}

#[cfg(test)]
fn check(id: &str, spec: &[&str], shard: &str, env: &[u8]) -> Value {
    let input = json!({
        "net_hex": hex::encode(NET),
        "now": NOW,
        "shard": shard,
        "record_hex": hex::encode(env),
    });
    vector(id, spec, "provider.check", &input)
}

#[cfg(test)]
fn check_vectors() -> Vec<Value> {
    let s = signer(CompositeAlg::MlDsa65P384, 3);
    let exp = Some(NOW + TTL);
    let ok = record(&s, SHARD, 7, exp);
    let with = |f: &dyn Fn(&mut ShardProvider)| {
        let mut r = ok.clone();
        f(&mut r);
        signed(&s, &r)
    };
    let neighbour = "841fb43ffffffff";
    let p256 = signer(CompositeAlg::MlDsa65P256, 4);
    let other = signer(CompositeAlg::MlDsa65P384, 5);
    let endpoint = cose::sign(&s, &NET, &EndpointRecord::sample()).unwrap();
    let typed = cose::sign_payload(&s, &NET, "endpoint-record", &ok.encode()).unwrap();
    let elsewhere = cose::sign(&s, &[1; 32], &ok).unwrap();
    let r6 = &["LP-40-R6", "LP-40-R8"];
    let r7 = &["LP-40-R7", "LP-40-R8"];
    vec![
        check("provider-ok", r6, SHARD, &signed(&s, &ok)),
        check(
            "provider-ok-pentagon",
            r7,
            PENTAGON,
            &with(&|r| r.shard = index(PENTAGON)),
        ),
        check(
            "provider-wrong-shard",
            &["LP-40-R8"],
            neighbour,
            &signed(&s, &ok),
        ),
        check("provider-version", r7, SHARD, &with(&|r| r.hdr.v = 2)),
        check("provider-net", r7, SHARD, &with(&|r| r.hdr.net = [1; 32])),
        check("provider-cell", r7, CELL, &with(&|r| r.shard = index(CELL))),
        check(
            "provider-coarse",
            r7,
            COARSE,
            &with(&|r| r.shard = index(COARSE)),
        ),
        check(
            "provider-no-expiry",
            r7,
            SHARD,
            &with(&|r| r.hdr.exp = None),
        ),
        check(
            "provider-expired",
            &["LP-40-R8"],
            SHARD,
            &with(&|r| r.hdr.exp = Some(NOW - 300)),
        ),
        check(
            "provider-skew",
            &["LP-40-R8"],
            SHARD,
            &with(&|r| r.hdr.exp = Some(NOW - 299)),
        ),
        check(
            "provider-too-long",
            &["LP-40-R8"],
            SHARD,
            &with(&|r| r.hdr.exp = Some(NOW + TTL + 301)),
        ),
        check(
            "provider-longest",
            &["LP-40-R8"],
            SHARD,
            &with(&|r| r.hdr.exp = Some(NOW + TTL + 300)),
        ),
        check(
            "provider-key-profile",
            r6,
            SHARD,
            &cose::sign(&p256, &NET, &record(&p256, SHARD, 7, exp)).unwrap(),
        ),
        check("provider-other-signer", r6, SHARD, &signed(&other, &ok)),
        check("provider-other-network", r6, SHARD, &elsewhere),
        check("provider-other-type", r6, SHARD, &typed),
        check("provider-endpoint-record", r6, SHARD, &endpoint),
        check("provider-junk", r6, SHARD, b"junk"),
    ]
}

#[cfg(test)]
fn select_vectors() -> Vec<Value> {
    let (a, b) = (
        signer(CompositeAlg::MlDsa65P384, 3),
        signer(CompositeAlg::MlDsa65P384, 6),
    );
    let at = |s: &Signer, shard, seq, exp: u64| {
        hex::encode(signed(s, &record(s, shard, seq, Some(exp))))
    };
    let values = vec![
        at(&a, SHARD, 5, NOW + 100),
        at(&b, SHARD, 1, NOW + 100),
        at(&a, SHARD, 7, NOW + 200),
        at(&a, SHARD, 6, NOW + 400),
        at(&b, "841fb43ffffffff", 9, NOW + 100),
        at(&b, SHARD, 9, NOW - 400),
        hex::encode(b"junk"),
    ];
    let input = |values: Vec<String>| json!({"net_hex": hex::encode(NET), "now": NOW, "shard": SHARD, "values": values});
    vec![
        vector("select", &["LP-40-R12"], "provider.select", &input(values)),
        vector(
            "select-none",
            &["LP-40-R12"],
            "provider.select",
            &input(Vec::new()),
        ),
    ]
}

#[cfg(test)]
fn write() {
    let mut vs = near_vectors();
    vs.extend(check_vectors());
    vs.extend(select_vectors());
    let doc = json!({"format": "love-vector/1", "lp": 40, "vectors": vs});
    let mut text = serde_json::to_string_pretty(&doc).unwrap();
    text.push('\n');
    std::fs::write(file(), text).unwrap();
}

#[test]
fn every_provider_vector_passes() {
    // spec: LP-40-R6, LP-40-R7, LP-40-R8, LP-40-R10, LP-40-R12
    if std::env::var_os("LOVE_WRITE_VECTORS").is_some() {
        write();
    }
    let (vectors, problems) = load_dir(file().parent().unwrap());
    assert!(problems.is_empty(), "{problems:?}");
    let ours: Vec<_> = vectors
        .iter()
        .filter(|v| {
            ["shard.", "provider."]
                .iter()
                .any(|p| v.operation.starts_with(p))
        })
        .collect();
    assert!(ours.len() >= 25, "{}", ours.len());
    let r = registry();
    for v in ours {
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
        "invalid-cell",
        "malformed",
        "signature",
        "key",
        "wrong-shard",
        "invalid",
        "missing-expiry",
        "expired",
        "too-long",
    ] {
        assert!(codes.contains(&code), "{code}");
    }
}

#[test]
fn malformed_provider_inputs_are_invalid() {
    let reg = registry();
    let net = hex::encode(NET);
    for (op, input) in [
        ("shard.near", json!({})),
        (
            "provider.check",
            json!({"now": NOW, "shard": SHARD, "record_hex": "00"}),
        ),
        (
            "provider.check",
            json!({"net_hex": "00", "now": NOW, "shard": SHARD, "record_hex": "00"}),
        ),
        (
            "provider.check",
            json!({"net_hex": "zz", "now": NOW, "shard": SHARD, "record_hex": "00"}),
        ),
        (
            "provider.check",
            json!({"net_hex": net, "shard": SHARD, "record_hex": "00"}),
        ),
        (
            "provider.check",
            json!({"net_hex": net, "now": NOW, "record_hex": "00"}),
        ),
        (
            "provider.check",
            json!({"net_hex": net, "now": NOW, "shard": SHARD}),
        ),
        (
            "provider.check",
            json!({"net_hex": net, "now": NOW, "shard": SHARD, "record_hex": "z"}),
        ),
        (
            "provider.select",
            json!({"net_hex": net, "now": NOW, "shard": SHARD}),
        ),
        (
            "provider.select",
            json!({"net_hex": net, "now": NOW, "shard": SHARD, "values": [1]}),
        ),
        (
            "provider.select",
            json!({"net_hex": net, "now": NOW, "shard": SHARD, "values": ["z"]}),
        ),
        (
            "provider.select",
            json!({"now": NOW, "shard": SHARD, "values": []}),
        ),
        (
            "provider.select",
            json!({"net_hex": net, "shard": SHARD, "values": []}),
        ),
        (
            "provider.select",
            json!({"net_hex": net, "now": NOW, "values": []}),
        ),
    ] {
        let out: Result<Value, String> = reg.get(op).unwrap()(&input);
        assert_eq!(out, Err("invalid-input".to_owned()), "{op} {input}");
    }
}
