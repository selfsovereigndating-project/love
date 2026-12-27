//! The LP-33 operations: every vector in `spec/vectors/LP-33` passes.
//! `LOVE_WRITE_VECTORS=1` regenerates the name and trust-list vectors.

use std::path::{Path, PathBuf};

use love_identity::name::{self, Style};
use love_vectors::{Registry, Verdict, load_dir, lp33, run_vector};
use serde_json::{Value, json};

#[cfg(test)]
fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/LP-33")
}

#[cfg(test)]
fn registry() -> Registry {
    let mut r = Registry::new();
    lp33::register(&mut r);
    r
}

#[cfg(test)]
fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

#[cfg(test)]
fn derive_vector(id: &str, spec: &[&str], aid: &[u8; 32], style: u64) -> Value {
    let reg = registry();
    let input = json!({"aid_hex": hex(aid), "style": style});
    let out = reg.get("name.derive").unwrap()(&input).unwrap();
    json!({"id": format!("LP-33/{id}"), "spec": spec, "operation": "name.derive",
           "input": input, "expected": {"outcome": "accept", "output": out}})
}

#[cfg(test)]
fn write_vectors() {
    let reg = registry();
    let lists = reg.get("name.lists").unwrap()(&json!({})).unwrap();
    let mut vs = vec![json!({
        "id": "LP-33/name-lists", "spec": ["LP-33-R11"], "operation": "name.lists",
        "description": "BLAKE3 digests of name lists v1",
        "input": {}, "expected": {"outcome": "accept", "output": lists}
    })];
    for i in 0u8..6 {
        let aid = love_crypto::hash::blake3(&[i]);
        for style in 0..3 {
            vs.push(derive_vector(
                &format!("derive-{i}-style-{style}"),
                &["LP-33-R9"],
                &aid,
                style,
            ));
        }
    }
    let blocked = (0u32..1_000_000)
        .map(|i| love_crypto::hash::blake3(&i.to_le_bytes()))
        .find(|aid| {
            let (f, l) = name::candidates(aid, Style::Masculine)[0];
            name::blocked(&format!("{f} {l}"))
        })
        .unwrap();
    let mut v = derive_vector("derive-skips-blocked", &["LP-33-R10"], &blocked, 1);
    let (f, l) = name::candidates(&blocked, Style::Masculine)[0];
    v["description"] = json!(format!(
        "The first candidate, {f} {l}, is on the block-list"
    ));
    vs.push(v);
    vs.push(json!({
        "id": "LP-33/derive-bad-style", "spec": ["LP-33-R8"], "operation": "name.derive",
        "input": {"aid_hex": hex(&[0; 32]), "style": 3},
        "expected": {"outcome": "reject", "error": "bad-style"}
    }));
    std::fs::create_dir_all(dir()).unwrap();
    let file = json!({"format": "love-vector/1", "lp": 33, "vectors": vs});
    let mut text = serde_json::to_string_pretty(&file).unwrap();
    text.push('\n');
    std::fs::write(dir().join("names.json"), text).unwrap();
    write_trust_vectors();
}

#[cfg(test)]
mod trust_gen {
    use love_crypto::sig::{CompositeAlg, CompositeSigningKey, MlDsaSigningKey, SoftwareEcdsa};
    use love_proto::{
        Record,
        records::{CompositeKey, TrustListUpdate, TrustSigners},
        schema::Bytes,
    };
    use love_zk::{csca::Csca, trust};

    pub type Signer = CompositeSigningKey<SoftwareEcdsa>;

    pub fn data(name: &str) -> Vec<u8> {
        std::fs::read(
            super::dir()
                .join("../../../core/love-zk/tests/data")
                .join(name),
        )
        .unwrap()
    }

    pub fn signer(seed: u8) -> Signer {
        let alg = CompositeAlg::MlDsa87P384;
        let mut scalar = [seed; 48];
        scalar[0] = 1;
        CompositeSigningKey::new(
            alg,
            MlDsaSigningKey::from_seed(alg.level(), &[seed; 32]),
            SoftwareEcdsa::from_scalar(alg.curve(), &scalar).unwrap(),
        )
        .unwrap()
    }

    pub fn signers(s: &[Signer]) -> Vec<u8> {
        TrustSigners {
            th: 2,
            keys: s
                .iter()
                .map(|k| CompositeKey {
                    alg: love_proto::cose::sig_alg_id(k.alg()),
                    pk: Bytes(k.public_key().as_bytes().to_vec()),
                })
                .collect(),
        }
        .encode()
    }

    pub const NET: [u8; 32] = [7; 32];

    /// The test CSCAs are added by the first update, at its effective time.
    pub const ADDED: u64 = 2_000;

    pub fn update(seq: u64, effective: u64, classes: &[&str], issuers: &[&str]) -> Vec<u8> {
        TrustListUpdate {
            seq,
            effective,
            cscas: ["bp256x.der", "p384.der", "rsa3072.der"]
                .map(|f| trust::entry(&Csca::from_der(&data(f)).unwrap(), ADDED))
                .to_vec(),
            suspended_issuers: issuers.iter().map(|s| (*s).to_owned()).collect(),
            suspended_classes: classes.iter().map(|s| (*s).to_owned()).collect(),
            revoked: None,
        }
        .encode()
    }

    pub fn bundle(u: &[u8], by: &[&Signer]) -> Vec<u8> {
        trust::bundle(
            u,
            by.iter()
                .map(|s| trust::approve(*s, &NET, u).unwrap())
                .collect(),
        )
    }
}

#[cfg(test)]
fn trust_vector(id: &str, spec: &str, op: &str, input: &Value, desc: &str) -> Value {
    let expected = match registry().get(op).unwrap()(input) {
        Ok(out) => json!({"outcome": "accept", "output": out}),
        Err(e) => json!({"outcome": "reject", "error": e}),
    };
    json!({"id": format!("LP-33/{id}"), "spec": [spec], "operation": op,
           "description": desc, "input": input, "expected": expected})
}

#[cfg(test)]
fn csca_vectors() -> Vec<Value> {
    [
        (
            "bp256x",
            "Explicit brainpoolP256r1 parameters map to the named curve",
        ),
        ("p384", "Named curve secp384r1"),
        ("rsa3072", "RSA, 3072-bit modulus"),
        ("not-ca", "Not a CA certificate"),
        ("bad-country", "Unknown country code"),
        ("k1-explicit", "Explicit parameters of an unsupported curve"),
        ("k1-named", "Named curve secp256k1 is not supported"),
        ("two-countries", "Two country attributes"),
        ("utf8-country", "Country encoded as UTF8String"),
    ]
    .iter()
    .map(|(file, desc)| {
        let input = json!({"cert_hex": hex(&trust_gen::data(&format!("{file}.der")))});
        trust_vector(
            &format!("csca-{file}"),
            "LP-33-R14",
            "csca.class",
            &input,
            desc,
        )
    })
    .collect()
}

/// Bundles of the test updates, by name: `u1` (seq 1), `u2-same-time` (seq 2,
/// same effective time), `u2-gap` (seq 2 first), `u2` (seq 2), and seq 2
/// updates suspending brainpoolP256r1, brainpoolP384r1 or NLD.
#[cfg(test)]
fn trust_bundle(name: &str, by: &[usize]) -> Value {
    use trust_gen::{bundle, signer, update};
    let u = match name {
        "u1" => update(1, 2_000, &[], &[]),
        "u2-same-time" | "u2-gap" => update(2, 2_000, &[], &[]),
        "u2" => update(2, 2_001, &[], &[]),
        "susp-bp256" => update(2, 3_000, &["ec:1.3.36.3.3.2.8.1.1.7"], &[]),
        "susp-bp384" => update(2, 3_000, &["ec:1.3.36.3.3.2.8.1.1.11"], &[]),
        _ => update(2, 3_000, &[], &["NLD"]),
    };
    let s: Vec<_> = by
        .iter()
        .map(|i| signer(u8::try_from(*i).unwrap() + 1))
        .collect();
    json!({"bundle_hex": hex(&bundle(&u, &s.iter().collect::<Vec<_>>()))})
}

type Steps<'a> = &'a [(&'a str, &'a [usize])];

#[cfg(test)]
fn trust_input(steps: Steps<'_>) -> Value {
    use trust_gen::{signer, signers};
    let set = signers(&[signer(1), signer(2), signer(3)]);
    let bundles: Vec<_> = steps.iter().map(|(n, by)| trust_bundle(n, by)).collect();
    json!({"net_hex": hex(&trust_gen::NET), "signers_hex": hex(&set), "bundles": bundles})
}

#[cfg(test)]
fn check_vectors() -> Vec<Value> {
    const OK: &[usize] = &[0, 1];
    const NOW: u64 = trust_gen::ADDED + love_zk::trust::ADDITION_DELAY;
    let mut vs = Vec::new();
    let check: [(&str, Steps<'_>, &str, &str, &str); 7] = [
        (
            "check-listed",
            &[("u1", OK)],
            "bp256x",
            "rsa2048",
            "Listed CSCA, nothing suspended",
        ),
        (
            "check-unknown",
            &[("u1", OK)],
            "bp384",
            "rsa2048",
            "CSCA not listed",
        ),
        (
            "check-suspended-curve",
            &[("u1", OK), ("susp-bp256", OK)],
            "bp256x",
            "rsa2048",
            "The CSCA's curve brainpoolP256r1 is suspended",
        ),
        (
            "check-other-curve",
            &[("u1", OK), ("susp-bp256", OK)],
            "p384",
            "rsa2048",
            "A suspension of one curve leaves others",
        ),
        (
            "check-suspended-dsc-curve",
            &[("u1", OK), ("susp-bp384", OK)],
            "p384",
            "bp384",
            "The document signer's curve brainpoolP384r1 is suspended",
        ),
        (
            "check-suspended-issuer",
            &[("u1", OK), ("susp-nld", OK)],
            "p384",
            "rsa2048",
            "The issuer NLD is suspended",
        ),
        (
            "check-unsupported-dsc-curve",
            &[("u1", OK)],
            "p384",
            "k1",
            "The document signer's key is on secp256k1, which is not supported",
        ),
    ];
    for (id, steps, csca, dsc, desc) in check {
        let mut input = trust_input(steps);
        input["csca_hex"] = json!(hex(&trust_gen::data(&format!("{csca}.der"))));
        input["dsc_spki_hex"] = json!(hex(&trust_gen::data(&format!("dsc-{dsc}.spki"))));
        input["now"] = json!(NOW);
        vs.push(trust_vector(id, "LP-33-R15", "trust.check", &input, desc));
    }
    let mut input = vs[vs.len() - 7]["input"].clone();
    input["now"] = json!(NOW - 1);
    vs.push(trust_vector(
        "check-pending",
        "LP-33-R16",
        "trust.check",
        &input,
        "One second before the CSCA's addition delay ends",
    ));
    vs
}

#[cfg(test)]
fn write_trust_vectors() {
    const OK: &[usize] = &[0, 1];
    let apply: [(&str, &str, Steps<'_>, &str); 7] = [
        (
            "trust-2-of-3",
            "LP-33-R12",
            &[("u1", &[0, 2])],
            "Two of three signers approve",
        ),
        (
            "trust-1-of-3",
            "LP-33-R12",
            &[("u1", &[1])],
            "One of three signers is below the threshold",
        ),
        (
            "trust-same-signer-twice",
            "LP-33-R12",
            &[("u1", &[1, 1])],
            "One signer's approval counts once",
        ),
        (
            "trust-seq-gap",
            "LP-33-R13",
            &[("u2-gap", OK)],
            "Sequence must start at 1",
        ),
        (
            "trust-effective-not-later",
            "LP-33-R13",
            &[("u1", OK), ("u2-same-time", OK)],
            "Effective time must increase",
        ),
        (
            "trust-two-updates",
            "LP-33-R13",
            &[("u1", OK), ("u2", &[1, 2])],
            "Two updates in order",
        ),
        (
            "trust-too-many-approvals",
            "LP-33-R12",
            &[("u1", &[0, 1, 2, 0])],
            "More approvals than signer keys",
        ),
    ];
    let mut vs = csca_vectors();
    for (id, spec, steps, desc) in apply {
        vs.push(trust_vector(
            id,
            spec,
            "trust.apply",
            &trust_input(steps),
            desc,
        ));
    }
    let mut input = trust_input(&[("u1", OK)]);
    input["net_hex"] = json!(hex(&[9; 32]));
    vs.push(trust_vector(
        "trust-other-network",
        "LP-33-R12",
        "trust.apply",
        &input,
        "Approvals for another network do not count",
    ));
    vs.extend(check_vectors());
    let file = json!({"format": "love-vector/1", "lp": 33, "vectors": vs});
    let mut text = serde_json::to_string_pretty(&file).unwrap();
    text.push('\n');
    std::fs::write(dir().join("trust.json"), text).unwrap();
}

/// A genesis of `kind` that meets its policy, with mock registration on
/// test networks.
#[cfg(test)]
fn genesis(kind: u64) -> love_proto::records::Genesis {
    use love_proto::{records::*, schema::Bytes};
    let test = kind != 0;
    let key = trust_gen::signer(1);
    Genesis {
        v: 1,
        name: format!("vector-{kind}"),
        kind,
        created: 1_797_811_200,
        // Test networks trust the public test CSCA; mainnet a real one.
        trust_list: vec![TrustAnchor {
            cert: Bytes(if test {
                love_zk::synthetic::test_csca().unwrap()
            } else {
                trust_gen::data("k1-named.der")
            }),
            suspended: false,
            test,
        }],
        proving_keys: Vec::new(),
        budgets: Vec::new(),
        anchors: AnchorRules {
            any: kind == 2,
            min_uptime: 950,
            keys: vec![anchor(1)],
        },
        reset: (kind == 1).then_some(1_805_587_200),
        bootstrap: vec![BootstrapEntry {
            node: [1; 32],
            ep: [2; 32],
            // 203.0.113.1:443, a documentation address.
            quic: vec![Bytes(vec![203, 0, 113, 1, 1, 187])],
            wt: Vec::new(),
        }],
        seeds: Vec::new(),
        rendezvous: None,
        algs: vec![AlgPolicy {
            alg: love_proto::cose::sig_alg_id(key.alg()),
            sunset: None,
        }],
        epoch_offset: 0,
        epoch: if test { 15 } else { 3600 },
        registration: u64::from(test),
        browser_signup: false,
        signers: TrustSigners {
            th: 1,
            keys: vec![CompositeKey {
                alg: love_proto::cose::sig_alg_id(key.alg()),
                pk: Bytes(key.public_key().as_bytes().to_vec()),
            }],
        },
    }
}

#[cfg(test)]
fn write_genesis_vectors() {
    use love_proto::Record;
    let reg = registry();
    let policy = reg.get("genesis.policy").unwrap();
    let cases: [(&str, &str, u64, bool, u64, &str); 6] = [
        (
            "testnet-signup",
            "LP-33-R24",
            1,
            true,
            1,
            "A mock testnet lets browsers sign up",
        ),
        (
            "devnet-signup",
            "LP-33-R24",
            2,
            true,
            1,
            "A mock devnet lets browsers sign up",
        ),
        (
            "testnet-no-signup",
            "LP-33-R25",
            1,
            false,
            1,
            "Without the flag browsers join only as linked devices",
        ),
        (
            "mainnet",
            "LP-33-R20",
            0,
            false,
            0,
            "Mainnet without browser sign-up",
        ),
        (
            "mainnet-signup",
            "LP-33-R20",
            0,
            true,
            0,
            "Mainnet refuses browser sign-up",
        ),
        (
            "signup-without-mock",
            "LP-33-R24",
            1,
            true,
            0,
            "Browser sign-up needs mock registration",
        ),
    ];
    let vs: Vec<Value> = cases
        .iter()
        .map(|&(id, spec, kind, signup, registration, desc)| {
            let mut g = genesis(kind);
            g.browser_signup = signup;
            g.registration = registration;
            let input = json!({"genesis_hex": hex(&g.encode())});
            let expected = match policy(&input) {
                Ok(out) => json!({"outcome": "accept", "output": out}),
                Err(e) => json!({"outcome": "reject", "error": e}),
            };
            json!({"id": format!("LP-33/genesis-{id}"), "spec": [spec], "operation": "genesis.policy",
                   "description": desc, "input": input, "expected": expected})
        })
        .collect();
    let mut vs = vs;
    vs.extend(anchor_vectors(policy));
    let file = json!({"format": "love-vector/1", "lp": 33, "vectors": vs});
    let mut text = serde_json::to_string_pretty(&file).unwrap();
    text.push('\n');
    std::fs::write(dir().join("genesis.json"), text).unwrap();
}

/// Genesis vectors for the anchor set (LP-33-R26).
#[cfg(test)]
fn anchor_vectors(policy: love_vectors::Operation) -> Vec<Value> {
    use love_proto::Record;
    let signer_key = genesis(1).signers.keys[0].clone();
    let many = (0..129)
        .map(|i| anchor(u8::try_from(i % 256).unwrap()))
        .collect::<Vec<_>>();
    let cases: Vec<(&str, u64, Vec<love_proto::records::CompositeKey>, &str)> = vec![
        (
            "anchors-devnet-one",
            2,
            vec![anchor(7)],
            "A devnet open to any anchor, finalised by its creator's key",
        ),
        (
            "anchors-four",
            0,
            (1..=4).map(anchor).collect(),
            "Mainnet with four anchors",
        ),
        ("anchors-too-many", 1, many, "129 anchors are refused"),
        ("anchors-empty", 1, vec![], "An empty anchor set is refused"),
        (
            "anchors-duplicate",
            1,
            vec![anchor(2), anchor(3), anchor(2)],
            "A key listed twice is refused",
        ),
        (
            "anchors-wrong-profile",
            1,
            vec![anchor(2), signer_key],
            "An ML-DSA-87 key is outside the node-key profile",
        ),
    ];
    cases
        .into_iter()
        .map(|(id, kind, keys, desc)| {
            let mut g = genesis(kind);
            g.anchors.keys = keys;
            let input = json!({"genesis_hex": hex(&g.encode())});
            let expected = match policy(&input) {
                Ok(out) => json!({"outcome": "accept", "output": out}),
                Err(e) => json!({"outcome": "reject", "error": e}),
            };
            json!({"id": format!("LP-33/genesis-{id}"), "spec": ["LP-33-R26"], "operation": "genesis.policy",
                   "description": desc, "input": input, "expected": expected})
        })
        .collect()
}

#[test]
fn every_lp33_vector_passes() {
    // spec: LP-33-R8, LP-33-R9, LP-33-R10, LP-33-R11, LP-33-R12, LP-33-R13, LP-33-R14, LP-33-R15, LP-33-R16, LP-33-R20, LP-33-R24, LP-33-R25, LP-33-R26
    if std::env::var_os("LOVE_WRITE_VECTORS").is_some() {
        write_vectors();
        write_genesis_vectors();
    }
    let (vectors, problems) = load_dir(&dir());
    assert!(problems.is_empty(), "{problems:?}");
    assert!(vectors.len() >= 35);
    let reg = registry();
    for v in &vectors {
        assert_eq!(run_vector(&reg, v), Verdict::Passed, "{}", v.id);
    }
}

#[test]
fn malformed_inputs_are_invalid() {
    let reg = registry();
    let derive = reg.get("name.derive").unwrap();
    for input in [
        json!({"style": 0}),
        json!({"aid_hex": "00", "style": 0}),
        json!({"aid_hex": "zz".repeat(32), "style": 0}),
        json!({"aid_hex": "00".repeat(32)}),
    ] {
        assert_eq!(derive(&input), Err("invalid-input".to_owned()), "{input}");
    }
    assert_eq!(
        reg.get("name.lists").unwrap()(&json!([])),
        Err("invalid-input".to_owned())
    );
}

#[test]
fn malformed_genesis_inputs_are_invalid() {
    use love_proto::Record;
    let policy = registry().get("genesis.policy").unwrap();
    let invalid = Err("invalid-input".to_owned());
    assert_eq!(policy(&json!({})), invalid);
    assert_eq!(policy(&json!({"genesis_hex": "00"})), invalid);
    let mut g = genesis(1);
    g.kind = 3;
    assert_eq!(policy(&json!({"genesis_hex": hex(&g.encode())})), invalid);
}

#[test]
fn malformed_trust_inputs_are_invalid() {
    let reg = registry();
    let invalid = Err("invalid-input".to_owned());
    assert_eq!(reg.get("csca.class").unwrap()(&json!({})), invalid);
    assert_eq!(
        reg.get("csca.class").unwrap()(&json!({"cert_hex": "0"})),
        invalid
    );
    assert_eq!(
        reg.get("csca.class").unwrap()(&json!({"cert_hex": "zz"})),
        invalid
    );
    let apply = reg.get("trust.apply").unwrap();
    let signers = hex(&trust_gen::signers(&[trust_gen::signer(1)]));
    let base = json!({"net_hex": hex(&[7; 32]), "signers_hex": signers, "bundles": []});
    let with = |key: &str, value: Value| {
        let mut v = base.clone();
        if value.is_null() {
            v.as_object_mut().unwrap().remove(key);
        } else {
            v[key] = value;
        }
        v
    };
    assert_eq!(
        apply(&base),
        Ok(json!({"seq": 0, "effective": 0, "cscas": 0}))
    );
    assert_eq!(
        apply(&with("signers_hex", json!("a0"))),
        Err("bad-encoding".to_owned())
    );
    for input in [
        with("signers_hex", Value::Null),
        with("bundles", Value::Null),
        with("bundles", json!([{}])),
        with("net_hex", Value::Null),
        with("net_hex", json!("0707")),
    ] {
        assert_eq!(apply(&input), invalid, "{input}");
    }
    let check = reg.get("trust.check").unwrap();
    let dsc = hex(&trust_gen::data("dsc-rsa2048.spki"));
    let csca = hex(&trust_gen::data("p384.der"));
    let full = |pairs: &[(&str, Value)]| {
        let mut v = base.clone();
        for (k, x) in pairs {
            v[*k] = x.clone();
        }
        v
    };
    for input in [
        with("bundles", Value::Null),
        base.clone(),
        full(&[("dsc_spki_hex", json!(dsc))]),
        full(&[("dsc_spki_hex", json!(dsc)), ("now", json!(0))]),
    ] {
        assert_eq!(check(&input), invalid, "{input}");
    }
    assert_eq!(
        check(&full(&[("dsc_spki_hex", json!("3000"))])),
        Err("bad-encoding".to_owned())
    );
    assert_eq!(
        check(&full(&[
            ("dsc_spki_hex", json!(dsc)),
            ("now", json!(0)),
            ("csca_hex", json!(csca))
        ])),
        Err("unknown-csca".to_owned())
    );
}

/// The node key of a test anchor (ML-DSA-65 + P-384, LP-33-R26).
#[cfg(test)]
fn anchor(seed: u8) -> love_proto::records::CompositeKey {
    use love_crypto::sig::{CompositeAlg, CompositeSigningKey, MlDsaSigningKey, SoftwareEcdsa};
    let alg = CompositeAlg::MlDsa65P384;
    let mut scalar = [seed; 48];
    scalar[0] = 1;
    let k = CompositeSigningKey::new(
        alg,
        MlDsaSigningKey::from_seed(alg.level(), &[seed; 32]),
        SoftwareEcdsa::from_scalar(alg.curve(), &scalar).unwrap(),
    )
    .unwrap();
    love_proto::records::CompositeKey {
        alg: love_proto::cose::sig_alg_id(alg),
        pk: love_proto::schema::Bytes(k.public_key().as_bytes().to_vec()),
    }
}
