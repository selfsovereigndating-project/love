//! Interoperability vectors (#420): conversations one MLS implementation
//! starts and another joins, kept in `spec/vectors/LP-52/interop.json`.
//!
//! `LOVE_WRITE_VECTORS=1` writes them again from live runs: one where
//! `OpenMLS` starts and an mls-rs client joins, and one the other way round.
//! The sender's view is the expected output. `love-vectors` replays every
//! vector with `OpenMLS` (`mls.welcome`), and [`mlsrs_replays_every_vector`]
//! replays it with mls-rs, so each run is checked by both implementations.

use std::path::{Path, PathBuf};

use love_chat::{group, provider::MlsSigner};
use mls_rs::storage_provider::KeyPackageData;
use mls_rs::{
    CipherSuiteProvider as _, Client, CryptoProvider as _, ExtensionList, KeyPackageStorage as _,
    MlsMessage,
    client_builder::MlsConfig,
    extension::ExtensionType,
    group::ReceivedMessage,
    identity::basic::BasicIdentityProvider,
    mls_rules::{DefaultMlsRules, EncryptionOptions},
    storage_provider::in_memory::InMemoryKeyPackageStorage,
};
use openmls::prelude::{LeafNodeParameters, MlsMessageOut};
use openmls_traits::OpenMlsProvider as _;
use serde_json::{Value, json};

use crate::{
    common::{Device, NET, Person, kels},
    interop::{love_context, mlsrs_device_with, to_mlsrs, to_openmls_package},
    mlsrs::{LoveCrypto, SUITE},
};

const CONTEXT: &[u8] = b"LP-52 interop";

fn file() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/LP-52/interop.json")
}

fn kels_json(people: &[&Person]) -> Value {
    let logs: Vec<_> = people
        .iter()
        .map(|p| json!({"events": p.events.iter().map(|e| json!({"envelope_hex": hex::encode(e)})).collect::<Vec<_>>()}))
        .collect();
    json!(logs)
}

/// One run, as the sender saw it: the joiner's package and private keys,
/// the Welcome, the messages after it, and what the joiner should get.
struct Run<'a> {
    id: &'a str,
    people: [&'a Person; 2],
    package: Vec<u8>,
    keys: (Vec<u8>, Vec<u8>),
    welcome: Vec<u8>,
    messages: Vec<Vec<u8>>,
    plaintexts: [&'a [u8]; 2],
    epoch: u64,
    exporter: Vec<u8>,
}

impl Run<'_> {
    fn vector(&self) -> Value {
        let input = json!({
            "net_hex": hex::encode(NET),
            "kels": kels_json(&self.people),
            "key_package_hex": hex::encode(&self.package),
            "init_key_hex": hex::encode(&self.keys.0),
            "leaf_key_hex": hex::encode(&self.keys.1),
            "welcome_hex": hex::encode(&self.welcome),
            "messages": self.messages.iter().map(hex::encode).collect::<Vec<_>>(),
            "export": {"use": "interop", "context_hex": hex::encode(CONTEXT), "length": 32},
        });
        let output = json!({
            "plaintexts": self.plaintexts.iter().map(hex::encode).collect::<Vec<_>>(),
            "epoch": self.epoch,
            "exporter_hex": hex::encode(&self.exporter),
        });
        json!({"id": format!("LP-52/{}", self.id),
               "spec": ["LP-52-R1", "LP-52-R8", "LP-52-R10", "LP-52-R15"],
               "operation": "mls.welcome", "input": input,
               "expected": {"outcome": "accept", "output": output}})
    }
}

fn bytes(message: &MlsMessageOut) -> Vec<u8> {
    message.to_bytes().unwrap()
}

/// `OpenMLS` (Alice) starts; an mls-rs client of Bob joins.
fn openmls_starts() -> Value {
    let (alice, bob) = (Person::new(1), Person::new(2));
    let known = kels(&[&alice, &bob]);
    let a_dev = alice.primary();
    let bob_mls = MlsSigner::generate().unwrap();
    let bob_client = mlsrs_device_with(&bob, &bob.key, true, &bob_mls);
    let package = bob_client
        .generate_key_package_message(ExtensionList::new(), ExtensionList::new(), None)
        .unwrap();
    let suite = LoveCrypto.cipher_suite_provider(SUITE).unwrap();
    let reference = package.key_package_reference(&suite).unwrap().unwrap();
    let keys = bob_client
        .key_package_store()
        .get(&reference)
        .unwrap()
        .unwrap();

    let mut a = a_dev.create(&known);
    let (_, welcome) = group::add(
        &mut a,
        &a_dev.provider,
        &a_dev.signer,
        &[to_openmls_package(&package)],
        &known,
    )
    .unwrap();
    let hi = a_dev.send(&mut a, &known, b"hi from openmls");
    let bundle = a
        .self_update(
            &a_dev.provider,
            &a_dev.signer,
            LeafNodeParameters::default(),
        )
        .unwrap();
    a.merge_pending_commit(&a_dev.provider).unwrap();
    let next = a_dev.send(&mut a, &known, b"next epoch");
    let secret = group::export(&a, &a_dev.provider, "interop", CONTEXT, 32).unwrap();

    // The mls-rs client itself reads the run, before it becomes a vector.
    let (mut b, _) = bob_client
        .join_group(None, &to_mlsrs(&welcome), None)
        .unwrap();
    for m in [&hi, bundle.commit(), &next] {
        b.process_incoming_message(to_mlsrs(m)).unwrap();
    }
    assert_eq!(b.current_epoch(), a.epoch().as_u64());

    Run {
        id: "openmls-starts-mlsrs-joins",
        people: [&alice, &bob],
        package: package.to_bytes().unwrap(),
        keys: (keys.init_key.to_vec(), keys.leaf_node_key.to_vec()),
        welcome: bytes(&welcome),
        messages: vec![bytes(&hi), bytes(bundle.commit()), bytes(&next)],
        plaintexts: [b"hi from openmls", b"next epoch"],
        epoch: a.epoch().as_u64(),
        exporter: secret.to_vec(),
    }
    .vector()
}

/// The private keys `OpenMLS` stored with `device`'s only key package.
fn openmls_keys(device: &Device) -> (Vec<u8>, Vec<u8>) {
    let values = device.provider.storage().values.read().unwrap();
    let bundle: Value = serde_json::from_slice(values.values().next().unwrap()).unwrap();
    let vec = |v: &Value| -> Vec<u8> { serde_json::from_value(v["vec"].clone()).unwrap() };
    (
        vec(&bundle["private_init_key"]),
        vec(&bundle["private_encryption_key"]["key"]),
    )
}

/// An mls-rs client of Bob starts; `OpenMLS` (Alice) joins.
fn mlsrs_starts() -> Value {
    let (alice, bob) = (Person::new(1), Person::new(2));
    let a_dev = alice.primary();
    let bob_client = mlsrs_device_with(&bob, &bob.key, true, &MlsSigner::generate().unwrap());
    let package = MlsMessageOut::from(a_dev.key_package());
    let keys = openmls_keys(&a_dev);

    let mut b = bob_client
        .group_builder()
        .unwrap()
        .with_group_context_extensions(love_context())
        .build()
        .unwrap();
    let output = b
        .commit_builder()
        .add_member(to_mlsrs(&package))
        .unwrap()
        .build()
        .unwrap();
    b.apply_pending_commit().unwrap();
    let hi = b
        .encrypt_application_message(b"hi from mls-rs", vec![])
        .unwrap();
    let commit = b.commit_builder().build().unwrap();
    b.apply_pending_commit().unwrap();
    let next = b
        .encrypt_application_message(b"next epoch", vec![])
        .unwrap();
    let secret = b
        .export_secret(
            format!("{}interop", group::EXPORT_PREFIX).as_bytes(),
            CONTEXT,
            32,
        )
        .unwrap();

    Run {
        id: "mlsrs-starts-openmls-joins",
        people: [&alice, &bob],
        package: bytes(&package),
        keys,
        welcome: output.welcome_messages[0].to_bytes().unwrap(),
        messages: vec![
            hi.to_bytes().unwrap(),
            commit.commit_message.to_bytes().unwrap(),
            next.to_bytes().unwrap(),
        ],
        plaintexts: [b"hi from mls-rs", b"next epoch"],
        epoch: b.current_epoch(),
        exporter: secret.as_bytes().to_vec(),
    }
    .vector()
}

/// The first vector, with only the joiner's KEL: Love's client refuses to
/// join a group whose members it cannot check (LP-52-R8).
fn unknown_member(accepted: &Value) -> Value {
    let mut v = accepted.clone();
    v["id"] = json!("LP-52/joiner-without-the-senders-kel");
    v["spec"] = json!(["LP-52-R8"]);
    let kels = v["input"]["kels"].as_array().unwrap()[1..].to_vec();
    v["input"]["kels"] = json!(kels);
    v["expected"] = json!({"outcome": "reject", "error": "unknown-member"});
    v
}

fn write_vectors() {
    let first = openmls_starts();
    let vs = vec![first.clone(), mlsrs_starts(), unknown_member(&first)];
    let doc = json!({"format": "love-vector/1", "lp": 52, "vectors": vs});
    let mut text = serde_json::to_string_pretty(&doc).unwrap();
    text.push('\n');
    std::fs::write(file(), text).unwrap();
}

fn hex_of(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

/// An mls-rs client that holds the joiner's key package and keys.
fn joiner(input: &Value) -> Client<impl MlsConfig> {
    let package = MlsMessage::from_bytes(&hex_of(&input["key_package_hex"])).unwrap();
    let suite = LoveCrypto.cipher_suite_provider(SUITE).unwrap();
    let reference = package.key_package_reference(&suite).unwrap().unwrap();
    let store = InMemoryKeyPackageStorage::new();
    // An MLSMessage is its version and wire format, then the key package.
    let raw = hex_of(&input["key_package_hex"])[4..].to_vec();
    store.insert(
        reference.to_vec(),
        KeyPackageData::new(
            raw,
            hex_of(&input["init_key_hex"]).into(),
            hex_of(&input["leaf_key_hex"]).into(),
            u64::MAX,
        ),
    );
    let identity = package.as_key_package().unwrap().signing_identity().clone();
    let (secret, _) = suite.signature_key_generate().unwrap();
    Client::builder()
        .identity_provider(BasicIdentityProvider)
        .crypto_provider(LoveCrypto)
        .key_package_repo(store)
        .extension_type(ExtensionType::new(group::MOVED))
        .mls_rules(
            DefaultMlsRules::new().with_encryption_options(EncryptionOptions::new(
                true,
                mls_rs::client_builder::PaddingMode::None,
            )),
        )
        .signing_identity(identity, secret, SUITE)
        .build()
}

/// Replays an accepted vector with mls-rs.
fn replay(input: &Value) -> Value {
    let client = joiner(input);
    let welcome = MlsMessage::from_bytes(&hex_of(&input["welcome_hex"])).unwrap();
    let (mut g, _) = client.join_group(None, &welcome, None).unwrap();
    let mut plaintexts = vec![];
    for m in input["messages"].as_array().unwrap() {
        let m = MlsMessage::from_bytes(&hex_of(m)).unwrap();
        if let ReceivedMessage::ApplicationMessage(a) = g.process_incoming_message(m).unwrap() {
            plaintexts.push(hex::encode(a.data()));
        }
    }
    let export = &input["export"];
    let label = format!(
        "{}{}",
        group::EXPORT_PREFIX,
        export["use"].as_str().unwrap()
    );
    let length = usize::try_from(export["length"].as_u64().unwrap()).unwrap();
    let secret = g
        .export_secret(label.as_bytes(), &hex_of(&export["context_hex"]), length)
        .unwrap();
    json!({
        "plaintexts": plaintexts,
        "epoch": g.current_epoch(),
        "exporter_hex": hex::encode(secret.as_bytes()),
    })
}

// spec: LP-52-R1
// spec: LP-52-R10
// spec: LP-52-R15
#[test]
fn mlsrs_replays_every_vector() {
    if std::env::var_os("LOVE_WRITE_VECTORS").is_some() {
        write_vectors();
    }
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(file()).unwrap()).unwrap();
    let accepted: Vec<_> = doc["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["expected"]["outcome"] == "accept")
        .collect();
    assert_eq!(accepted.len(), 2);
    for v in accepted {
        assert_eq!(replay(&v["input"]), v["expected"]["output"], "{}", v["id"]);
    }
}
