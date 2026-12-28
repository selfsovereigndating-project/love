//! LP-52 operations, run against `love-chat`.
//!
//! - `mls-device.check`: input `{"net_hex", "kels", "identity_hex",
//!   "signature_key_hex"}`, where `kels` is a list of logs, each
//!   `{"events": [{"envelope_hex"}]}`, inception first; output
//!   `{"aid_hex", "device_hex"}` if the identity of a leaf's credential names
//!   a device of one of those logs for that key (LP-52-R4, R6, R7).
//!
//! - `mls.welcome`: input `{"net_hex", "kels", "key_package_hex",
//!   "init_key_hex", "leaf_key_hex", "welcome_hex", "messages", "export"}`:
//!   a joiner's key package (an `MLSMessage`) and its HPKE init and leaf
//!   private keys, a Welcome for it, then commits and application messages
//!   (`MLSMessage`s, as hex strings) in order, and `{"use", "context_hex",
//!   "length"}` of a secret to export at the end (LP-52-R10). Output
//!   `{"plaintexts", "epoch", "exporter_hex"}`. This is how conversations
//!   one MLS implementation starts are checked by another (LP-52-R1, R8,
//!   R15).
//!
//! Errors are the codes of [`CredentialError::code`] and
//! [`GroupError::code`], a code of `KelError::code` for a log that does not
//! replay, or `invalid-input`.

use std::collections::BTreeMap;

use love_chat::{
    device::{self, CredentialError},
    group::{self, GroupError, Received},
    provider::{Crypto, Provider},
    suite::{ALG_ID, check_announced},
};
use love_identity::kel::Kel;
use love_proto::records::AlgPolicy;
use openmls::prelude::{
    KeyPackageBundle, KeyPackageIn, MlsMessageBodyIn, MlsMessageIn, ProtocolVersion,
    tls_codec::Deserialize as _,
};
use openmls_memory_storage::MemoryStorage;
use openmls_traits::{OpenMlsProvider as _, storage::StorageProvider as _};
use serde_json::{Value, json};

use crate::Registry;

/// Adds the LP-52 operations to `registry`.
pub fn register(registry: &mut Registry) {
    registry.register("mls-device.check", check);
    registry.register("mls.welcome", welcome);
}

const INVALID: &str = "invalid-input";

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn bytes(v: Option<&Value>) -> Result<Vec<u8>, String> {
    v.and_then(Value::as_str)
        .and_then(|s| hex::decode(s).ok())
        .ok_or_else(|| INVALID.to_owned())
}

fn list(v: Option<&Value>) -> Result<&Vec<Value>, String> {
    v.and_then(Value::as_array)
        .ok_or_else(|| INVALID.to_owned())
}

fn invalid<E>(_: E) -> String {
    INVALID.to_owned()
}

fn kels_of(input: &Value, net: &[u8; 32]) -> Result<BTreeMap<[u8; 32], Kel>, String> {
    let mut kels = BTreeMap::new();
    for log in list(input.get("kels"))? {
        let events = list(log.get("events"))?
            .iter()
            .map(|e| bytes(e.get("envelope_hex")))
            .collect::<Result<Vec<_>, _>>()?;
        let kel =
            Kel::replay(net, events.iter().map(Vec::as_slice)).map_err(|e| e.code().to_owned())?;
        kels.insert(*kel.aid(), kel);
    }
    Ok(kels)
}

fn net_of(input: &Value) -> Result<[u8; 32], String> {
    <[u8; 32]>::try_from(bytes(input.get("net_hex"))?).map_err(invalid)
}

fn check(input: &Value) -> Result<Value, String> {
    let net = net_of(input)?;
    let kels = kels_of(input, &net)?;
    let identity = bytes(input.get("identity_hex"))?;
    let key = bytes(input.get("signature_key_hex"))?;
    let member = device::check(&identity, &key, &net, &kels)
        .map_err(|e: CredentialError| e.code().to_owned())?;
    Ok(json!({
        "aid_hex": to_hex(&member.aid),
        "device_hex": to_hex(&member.device),
    }))
}

fn message(hex: Option<&Value>) -> Result<MlsMessageIn, String> {
    MlsMessageIn::tls_deserialize_exact(bytes(hex)?).map_err(invalid)
}

fn group_err(e: GroupError) -> String {
    e.code().to_owned()
}

/// Stores the joiner's key package with its private keys, as `OpenMLS`
/// keeps a package it made itself.
fn import(provider: &Provider<MemoryStorage>, input: &Value) -> Result<(), String> {
    let MlsMessageBodyIn::KeyPackage(package) = message(input.get("key_package_hex"))?.extract()
    else {
        return Err(INVALID.to_owned());
    };
    let package =
        KeyPackageIn::validate(package, &Crypto, ProtocolVersion::Mls10).map_err(invalid)?;
    let bundle = serde_json::from_value::<KeyPackageBundle>(json!({
        "key_package": package,
        "private_init_key": {"vec": bytes(input.get("init_key_hex"))?},
        "private_encryption_key": {"key": {"vec": bytes(input.get("leaf_key_hex"))?}},
    }));
    // These cannot fail on this input: a validated package always hashes,
    // an in-memory store always takes it, and the bundle's serde layout is
    // pinned by `openmls_keeps_the_bundle_layout_the_import_uses`. How the
    // coverage gate should count such library errors is #436.
    bundle
        .map_err(invalid)
        .and_then(|b| {
            let reference = package.hash_ref(provider.crypto()).map_err(invalid);
            reference.map(|r| (b, r))
        })
        .and_then(|(b, r)| {
            provider
                .storage()
                .write_key_package(&r, &b)
                .map_err(invalid)
        })
}

fn welcome(input: &Value) -> Result<Value, String> {
    let net = net_of(input)?;
    let kels = kels_of(input, &net)?;
    let provider = Provider::new(MemoryStorage::default());
    import(&provider, input)?;
    let MlsMessageBodyIn::Welcome(welcome) = message(input.get("welcome_hex"))?.extract() else {
        return Err(INVALID.to_owned());
    };
    let suite = AlgPolicy {
        alg: ALG_ID,
        sunset: None,
    };
    // Love's suite with no sunset is announced at any time.
    let mut joined = check_announced(&net, &[suite], 0)
        .map_err(invalid)
        .and_then(|a| group::join(&provider, welcome, a, &kels).map_err(group_err))?;
    let mut plaintexts = vec![];
    for m in list(input.get("messages"))? {
        let m = message(Some(m))?
            .try_into_protocol_message()
            .map_err(invalid)?;
        if let Received::Application(text) =
            group::receive(&mut joined, &provider, m, &kels).map_err(group_err)?
        {
            plaintexts.push(to_hex(&text));
        }
    }
    let export = input.get("export").ok_or_else(|| INVALID.to_owned())?;
    let name = export
        .get("use")
        .and_then(Value::as_str)
        .ok_or_else(|| INVALID.to_owned())?;
    let length = export
        .get("length")
        .and_then(Value::as_u64)
        .and_then(|l| usize::try_from(l).ok())
        .ok_or_else(|| INVALID.to_owned())?;
    let context = bytes(export.get("context_hex"))?;
    let secret = group::export(&joined, &provider, name, &context, length).map_err(group_err)?;
    Ok(json!({
        "plaintexts": plaintexts,
        "epoch": joined.epoch().as_u64(),
        "exporter_hex": to_hex(&secret),
    }))
}
