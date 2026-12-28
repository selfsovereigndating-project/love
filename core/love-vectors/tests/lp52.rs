//! LP-52 device credential vectors. `LOVE_WRITE_VECTORS=1` regenerates
//! `spec/vectors/LP-52/device.json` (signatures are randomized, so the
//! envelopes change; the outcomes do not).

use std::path::{Path, PathBuf};

use love_chat::{device, provider::MlsSigner};
use love_crypto::sig::{CompositeAlg, CompositeSigningKey, MlDsaSigningKey, SoftwareEcdsa};
use love_identity::{
    inception,
    kel::{Kel, next_header},
};
use love_proto::{
    cose,
    records::{
        Aid, CompositeKey, DelegationEvent, DeletionEvent, Header, InceptionEvent, MlsDevice,
        NextKeys, RevocationEvent, WitnessSet,
    },
    schema::Bytes,
};
use love_vectors::{Expected, Registry, Verdict, load_dir, lp52, run_vector};
use serde_json::{Value, json};

type Signer = CompositeSigningKey<SoftwareEcdsa>;

const NET: [u8; 32] = [0x52; 32];

#[cfg(test)]
fn file() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/LP-52/device.json")
}

#[cfg(test)]
fn registry() -> Registry {
    let mut r = Registry::new();
    lp52::register(&mut r);
    r
}

#[cfg(test)]
fn signer(seed: u8) -> Signer {
    let alg = CompositeAlg::MlDsa65P384;
    let mut scalar = [seed; 48];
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
    inception::composite_key(&s.public_key())
}

#[cfg(test)]
fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// A log on [`NET`]: inception by `signer(seed)`, then the events `more`
/// builds.
#[cfg(test)]
struct Log {
    key: Signer,
    aid: Aid,
    kel: Kel,
    events: Vec<Vec<u8>>,
}

#[cfg(test)]
impl Log {
    fn new(seed: u8) -> Self {
        let key0 = signer(seed);
        let event = InceptionEvent {
            hdr: Header {
                v: 1,
                net: NET,
                seq: 0,
                exp: None,
            },
            keys: vec![key(&key0)],
            th: 1,
            next: NextKeys {
                th: 1,
                keys: vec![inception::commit(&key(&signer(seed ^ 0x80)), 1)],
            },
            wit: WitnessSet {
                th: 1,
                ws: vec![[1; 32]],
            },
            style: None,
        };
        let (envelope, aid) = inception::incept(&key0, &event).unwrap();
        let kel = Kel::incept(&NET, &envelope).unwrap();
        Self {
            key: key0,
            aid,
            kel,
            events: vec![envelope],
        }
    }

    fn push(&mut self, envelope: Vec<u8>) {
        self.kel.apply(&envelope).unwrap();
        self.events.push(envelope);
    }

    fn delegate(&mut self, device: &Signer) {
        let event = DelegationEvent {
            hdr: next_header(&self.kel),
            aid: self.aid,
            prior: *self.kel.last(),
            device: key(device),
            hw: 0,
        };
        self.push(cose::sign(&self.key, &NET, &event).unwrap());
    }

    fn revoke(&mut self, device: &Signer) {
        let event = RevocationEvent {
            hdr: next_header(&self.kel),
            aid: self.aid,
            prior: *self.kel.last(),
            device: inception::key_digest(&key(device)),
        };
        self.push(cose::sign(&self.key, &NET, &event).unwrap());
    }

    fn delete(&mut self) {
        let event = DeletionEvent {
            hdr: next_header(&self.kel),
            aid: self.aid,
            prior: *self.kel.last(),
        };
        self.push(cose::sign(&self.key, &NET, &event).unwrap());
    }

    fn json(&self) -> Value {
        json!({"events": self.events.iter().map(|e| json!({"envelope_hex": hex(e)})).collect::<Vec<_>>()})
    }
}

#[cfg(test)]
fn record(aid: Aid, device: &Signer, mls: &[u8]) -> MlsDevice {
    MlsDevice {
        hdr: Header {
            v: 1,
            net: NET,
            seq: 0,
            exp: None,
        },
        aid,
        device: inception::key_digest(&key(device)),
        mls: Bytes(mls.to_vec()),
    }
}

/// A vector of `mls-device.check`, its outcome from this implementation.
#[cfg(test)]
fn vector(id: &str, spec: &[&str], kels: &Value, identity: &[u8], sig_key: &[u8]) -> Value {
    let input = json!({"net_hex": hex(&NET), "kels": kels, "identity_hex": hex(identity),
                       "signature_key_hex": hex(sig_key)});
    let expected = match registry().get("mls-device.check").unwrap()(&input) {
        Ok(out) => json!({"outcome": "accept", "output": out}),
        Err(e) => json!({"outcome": "reject", "error": e}),
    };
    json!({"id": format!("LP-52/{id}"), "spec": spec, "operation": "mls-device.check",
           "input": input, "expected": expected})
}

/// Alice, with a phone and a revoked tablet, and Bob, deleted.
#[cfg(test)]
fn people() -> (Log, Log, Signer, Signer) {
    let (phone, tablet) = (signer(21), signer(22));
    let mut alice = Log::new(1);
    alice.delegate(&phone);
    alice.delegate(&tablet);
    alice.revoke(&tablet);
    let mut bob = Log::new(2);
    bob.delete();
    (alice, bob, phone, tablet)
}

#[cfg(test)]
fn write_vectors() {
    let (alice, bob, phone, tablet) = people();
    let (only_alice, both) = (json!([alice.json()]), json!([alice.json(), bob.json()]));
    let mls = MlsSigner::from_seed(&[0x33; 32]).public_key();
    let half = MlsSigner::from_seed(&[1; 32]).public_key();

    let vector = |id: &str, spec: &[&str], identity: &[u8], sig_key: &[u8]| {
        let deleted = id == "device-deleted-identity";
        vector(
            id,
            spec,
            if deleted { &both } else { &only_alice },
            identity,
            sig_key,
        )
    };
    let sign = |record: &MlsDevice, by: &Signer| cose::sign(by, &NET, record).unwrap();
    let made = |device: &Signer| {
        let signer = MlsSigner::from_seed(&[0x33; 32]);
        let credential = device::credential(device, &alice.aid, &NET, &signer).unwrap();
        credential.credential.serialized_content().to_vec()
    };
    let good = record(alice.aid, &alice.key, &mls);
    let mut other_net = good.clone();
    other_net.hdr.net = [6; 32];
    let mut expiring = good.clone();
    expiring.hdr.exp = Some(1);
    let mut unknown = good.clone();
    unknown.aid = [9; 32];
    let vs = vec![
        vector(
            "device-identity-key",
            &["LP-52-R6", "LP-52-R7"],
            &made(&alice.key),
            &mls,
        ),
        vector(
            "device-delegated",
            &["LP-52-R6", "LP-52-R7"],
            &made(&phone),
            &mls,
        ),
        vector(
            "device-shared-key",
            &["LP-52-R4", "LP-52-R7"],
            &sign(&record(alice.aid, &alice.key, &half), &alice.key),
            &half,
        ),
        vector(
            "device-other-network",
            &["LP-52-R6"],
            &sign(&other_net, &alice.key),
            &mls,
        ),
        vector(
            "device-exp",
            &["LP-52-R6"],
            &sign(&expiring, &alice.key),
            &mls,
        ),
        vector(
            "device-wrong-key",
            &["LP-52-R6"],
            &sign(&good, &alice.key),
            &half,
        ),
        vector(
            "device-unknown-member",
            &["LP-52-R7"],
            &sign(&unknown, &alice.key),
            &mls,
        ),
        vector(
            "device-revoked",
            &["LP-52-R7"],
            &sign(&record(alice.aid, &tablet, &mls), &tablet),
            &mls,
        ),
        vector(
            "device-deleted-identity",
            &["LP-52-R7"],
            &sign(&record(bob.aid, &bob.key, &mls), &bob.key),
            &mls,
        ),
        vector(
            "device-bad-signature",
            &["LP-52-R6"],
            &sign(&good, &phone),
            &mls,
        ),
        vector("device-not-a-record", &["LP-52-R6"], b"alice", &mls),
    ];
    let doc = json!({"format": "love-vector/1", "lp": 52, "vectors": vs});
    let mut text = serde_json::to_string_pretty(&doc).unwrap();
    text.push('\n');
    std::fs::create_dir_all(file().parent().unwrap()).unwrap();
    std::fs::write(file(), text).unwrap();
}

#[test]
fn every_device_vector_passes() {
    // spec: LP-52-R4, LP-52-R6, LP-52-R7
    if std::env::var_os("LOVE_WRITE_VECTORS").is_some() {
        write_vectors();
    }
    let (vectors, problems) = load_dir(file().parent().unwrap());
    assert!(problems.is_empty(), "{problems:?}");
    let r = registry();
    let checks: Vec<_> = vectors
        .iter()
        .filter(|v| v.operation == "mls-device.check")
        .collect();
    assert_eq!(checks.len(), 11);
    let rejected = |id: &str| {
        let v = checks
            .iter()
            .find(|v| v.id == format!("LP-52/{id}"))
            .unwrap();
        match &v.expected {
            Expected::Accept(_) => None,
            Expected::Reject(code) => Some(code.clone()),
        }
    };
    assert_eq!(rejected("device-identity-key"), None);
    assert_eq!(rejected("device-shared-key").as_deref(), Some("shared-key"));
    assert_eq!(
        rejected("device-revoked").as_deref(),
        Some("unknown-device")
    );
    assert_eq!(
        rejected("device-deleted-identity").as_deref(),
        Some("deleted")
    );
    for v in checks {
        assert_eq!(run_vector(&r, v), Verdict::Passed, "{}", v.id);
    }
}

#[test]
fn malformed_device_inputs() {
    let r = registry();
    let op = r.get("mls-device.check").unwrap();
    let invalid = Err("invalid-input".to_owned());
    let net = hex(&NET);
    assert_eq!(op(&json!({})), invalid);
    assert_eq!(op(&json!({"net_hex": "00"})), invalid);
    assert_eq!(op(&json!({"net_hex": net})), invalid);
    assert_eq!(op(&json!({"net_hex": net, "kels": [{}]})), invalid);
    assert_eq!(
        op(&json!({"net_hex": net, "kels": [{"events": [{"envelope_hex": "zz"}]}]})),
        invalid
    );
    assert_eq!(
        op(&json!({"net_hex": net, "kels": [{"events": []}]})),
        Err("bad-signature".to_owned())
    );
    assert_eq!(op(&json!({"net_hex": net, "kels": []})), invalid);
    assert_eq!(
        op(&json!({"net_hex": net, "kels": [], "identity_hex": ""})),
        invalid
    );
    assert_eq!(
        op(&json!({"net_hex": net, "kels": [], "identity_hex": "", "signature_key_hex": ""})),
        Err("malformed".to_owned())
    );
}

fn interop() -> Vec<love_vectors::Vector> {
    // The directory of LP-52's vectors, interop.json among them.
    let (vectors, problems) = load_dir(&file().with_file_name(""));
    assert!(problems.is_empty(), "{problems:?}");
    vectors
        .into_iter()
        .filter(|v| v.operation == "mls.welcome")
        .collect()
}

/// The conversations mls-rs and `OpenMLS` started for each other, which
/// `love-chat`'s tests made and mls-rs replays, replayed with `OpenMLS`.
// spec: LP-52-R1
// spec: LP-52-R8
// spec: LP-52-R10
// spec: LP-52-R15
#[test]
fn every_interop_vector_passes() {
    let r = registry();
    let vectors = interop();
    assert_eq!(vectors.len(), 3);
    for v in &vectors {
        assert_eq!(run_vector(&r, v), Verdict::Passed, "{}", v.id);
    }
}

#[test]
fn malformed_welcome_inputs() {
    let r = registry();
    let op = r.get("mls.welcome").unwrap();
    let base = interop()
        .into_iter()
        .find(|v| matches!(v.expected, Expected::Accept(_)))
        .unwrap()
        .input;
    let with = |key: &str, value: Value| {
        let mut input = base.clone();
        input[key] = value;
        op(&input)
    };
    let without = |key: &str| {
        let mut input = base.clone();
        input.as_object_mut().unwrap().remove(key);
        op(&input)
    };
    let invalid = Err("invalid-input".to_owned());
    let package = base["key_package_hex"].clone();
    let welcome = base["welcome_hex"].clone();
    let mut forged = hex::decode(package.as_str().unwrap()).unwrap();
    *forged.last_mut().unwrap() ^= 1;

    assert_eq!(op(&json!({})), invalid);
    assert_eq!(with("kels", json!([{}])), invalid);
    assert_eq!(without("key_package_hex"), invalid);
    assert_eq!(with("key_package_hex", welcome.clone()), invalid);
    assert_eq!(with("key_package_hex", json!(hex::encode(forged))), invalid);
    assert_eq!(without("init_key_hex"), invalid);
    assert_eq!(without("leaf_key_hex"), invalid);
    assert_eq!(without("welcome_hex"), invalid);
    assert_eq!(with("welcome_hex", package.clone()), invalid);
    assert_eq!(without("messages"), invalid);
    assert_eq!(with("messages", json!(["00"])), invalid);
    assert_eq!(with("messages", json!([welcome])), invalid);
    let first = base["messages"][0].clone();
    assert_eq!(
        with("messages", json!([first.clone(), first])),
        Err("commit".to_owned())
    );
    assert_eq!(without("export"), invalid);
    for key in ["use", "length", "context_hex"] {
        let mut export = base["export"].clone();
        export.as_object_mut().unwrap().remove(key);
        assert_eq!(with("export", export), invalid, "{key}");
    }
    let mut export = base["export"].clone();
    export["length"] = json!(1 << 20);
    assert_eq!(with("export", export), Err("message".to_owned()));
    // The wrong private init key cannot open the Welcome.
    let mut init = hex::decode(base["init_key_hex"].as_str().unwrap()).unwrap();
    init[0] ^= 1;
    assert_eq!(
        with("init_key_hex", json!(hex::encode(init))),
        Err("join".to_owned())
    );
}

/// `mls.welcome` rebuilds a joiner's `KeyPackageBundle` through serde, in
/// the layout `OpenMLS` gives it. A bundle `OpenMLS` makes itself must keep
/// that layout, or the import breaks; this pins it.
#[test]
fn openmls_keeps_the_bundle_layout_the_import_uses() {
    use love_chat::{provider::Provider, suite::SUITE};
    use openmls::prelude::{BasicCredential, CredentialWithKey, KeyPackage};

    let provider = Provider::new(openmls_memory_storage::MemoryStorage::default());
    let signer = MlsSigner::generate().unwrap();
    let credential = CredentialWithKey {
        credential: BasicCredential::new(b"layout".to_vec()).into(),
        signature_key: signer.public_key().into(),
    };
    let bundle = KeyPackage::builder()
        .build(SUITE, &provider, &signer, credential)
        .unwrap();
    let v = serde_json::to_value(&bundle).unwrap();
    let keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
    assert_eq!(
        keys,
        ["key_package", "private_encryption_key", "private_init_key"]
    );
    assert!(v["private_init_key"]["vec"].is_array());
    assert!(v["private_encryption_key"]["key"]["vec"].is_array());
}
