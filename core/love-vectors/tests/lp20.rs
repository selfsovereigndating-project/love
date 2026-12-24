//! The LP-20 operations: every vector in `spec/vectors/LP-20` passes, and
//! malformed inputs are rejected. `LOVE_WRITE_VECTORS=1` regenerates
//! `streams.json`; every input is fixed, so the file is the same on each run.
use std::path::{Path, PathBuf};

use love_crypto::sig::{CompositeAlg, CompositeSigningKey, MlDsaSigningKey, SoftwareEcdsa};
use love_proto::{
    Value as Cbor, encode,
    records::CompositeKey,
    schema::{Bytes, ToValue},
    transport::proof,
};
use love_vectors::{Registry, Verdict, load_dir, lp20, run_vector};
use serde_json::{Value, json};

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/LP-20")
}

#[cfg(test)]
fn run(op: &str, input: &Value) -> Result<Value, String> {
    let mut r = Registry::new();
    lp20::register(&mut r);
    r.get(op).unwrap()(input)
}

/// A vector whose expected result is what the reference operation returns.
fn vector(id: &str, spec: &[&str], op: &str, input: &Value) -> Value {
    let expected = match run(op, input) {
        Ok(out) => json!({"outcome": "accept", "output": out}),
        Err(err) => json!({"outcome": "reject", "error": err}),
    };
    json!({"id": format!("LP-20/{id}"), "spec": spec, "operation": op, "input": input,
           "expected": expected})
}

#[cfg(test)]
fn node_key() -> CompositeKey {
    let alg = CompositeAlg::MlDsa65P384;
    let signer = CompositeSigningKey::new(
        alg,
        MlDsaSigningKey::from_seed(alg.level(), &[3; 32]),
        SoftwareEcdsa::from_scalar(alg.curve(), &[3; 48]).unwrap(),
    )
    .unwrap();
    let pk = signer.public_key();
    CompositeKey {
        alg: love_proto::cose::sig_alg_id(pk.alg()),
        pk: Bytes(pk.as_bytes().to_vec()),
    }
}

const R4: &[&str] = &["LP-20-R4"];
const R10: &[&str] = &["LP-20-R10"];
/// Stands in for a `COSE_Sign1`: the frame body does not look inside it.
const SIGN1: &[u8] = &[0x84, 0x40, 0xa0, 0x40, 0x40];

fn proof_hex(items: Vec<Cbor>) -> Value {
    json!({"proof_hex": hex::encode(encode(&Cbor::Array(items)))})
}

fn vectors() -> Vec<Value> {
    let other = hex::encode([0xab; 32]);
    let key = node_key();
    let header = |network: &str, name: &str| json!({"network": network, "name": name, "major": 1});
    vec![
        vector(
            "header-mainnet-dht",
            R10,
            "transport.stream_header",
            &header("mainnet", "dht"),
        ),
        vector(
            "header-other-dht",
            R10,
            "transport.stream_header",
            &header(&other, "dht"),
        ),
        // `/love/` + 247 bytes + `/1` is 255 bytes, the longest ID.
        vector(
            "header-longest",
            R10,
            "transport.stream_header",
            &header("mainnet", &"n".repeat(247)),
        ),
        vector(
            "header-too-long",
            R10,
            "transport.stream_header",
            &header("mainnet", &"n".repeat(248)),
        ),
        vector(
            "proof",
            R4,
            "transport.proof",
            &json!({"proof_hex": hex::encode(proof(&key, SIGN1))}),
        ),
        vector(
            "proof-not-an-array",
            R4,
            "transport.proof",
            &json!({"proof_hex": "a0"}),
        ),
        vector(
            "proof-three-items",
            R4,
            "transport.proof",
            &proof_hex(vec![
                key.to_value(),
                Cbor::Bytes(SIGN1.to_vec()),
                Cbor::Bytes(vec![]),
            ]),
        ),
        vector(
            "proof-sign1-not-bytes",
            R4,
            "transport.proof",
            &proof_hex(vec![key.to_value(), Cbor::Text("sign1".into())]),
        ),
        vector(
            "proof-key-not-a-composite-key",
            R4,
            "transport.proof",
            &proof_hex(vec![
                Cbor::Bytes(key.pk.0.clone()),
                Cbor::Bytes(SIGN1.to_vec()),
            ]),
        ),
        vector(
            "proof-not-canonical",
            R4,
            "transport.proof",
            &json!({"proof_hex": format!("9f{}ff", &hex::encode(proof(&key, SIGN1))[2..])}),
        ),
    ]
}

#[test]
fn every_lp20_vector_passes() {
    // spec: LP-20-R2, LP-20-R3, LP-20-R4, LP-20-R10
    let file = json!({"format": "love-vector/1", "lp": 20, "vectors": vectors()});
    let mut text = serde_json::to_string_pretty(&file).unwrap();
    text.push('\n');
    if std::env::var_os("LOVE_WRITE_VECTORS").is_some() {
        std::fs::write(dir().join("streams.json"), &text).unwrap();
    }
    // The file holds exactly what the inputs give today.
    assert_eq!(
        std::fs::read_to_string(dir().join("streams.json")).unwrap(),
        text
    );
    let (vectors, problems) = load_dir(&dir());
    assert!(problems.is_empty(), "{problems:?}");
    assert!(vectors.len() >= 20);
    let registry = Registry::reference();
    for vector in vectors {
        assert_eq!(
            run_vector(&registry, &vector),
            Verdict::Passed,
            "{}",
            vector.id
        );
    }
}

#[test]
fn malformed_inputs_are_invalid() {
    for (op, input) in [
        (
            "transport.stream_header",
            json!({"network": "00", "name": "dht", "major": 1}),
        ),
        (
            "transport.stream_header",
            json!({"network": "mainnet", "major": 1}),
        ),
        (
            "transport.stream_header",
            json!({"network": "mainnet", "name": "dht"}),
        ),
        (
            "transport.stream_header",
            json!({"network": "mainnet", "name": "dht", "major": 4_294_967_296_u64}),
        ),
        ("transport.proof", json!({})),
        ("transport.proof", json!({"proof_hex": "zz"})),
        (
            "transport.binding",
            json!({"network": "mainnet", "carrier": "quic"}),
        ),
    ] {
        assert_eq!(
            run(op, &input),
            Err("invalid-input".to_owned()),
            "{op} {input}"
        );
    }
}
