//! LP-33 operations, run against `love-identity`.
//!
//! - `name.derive`: input `{"aid_hex", "style"}`, output `{"first", "last",
//!   "tag"}`.
//! - `name.lists`: input `{}`, output the BLAKE3 digests of the name lists:
//!   `{"feminine_hex", "masculine_hex", "neutral_hex", "surnames_hex",
//!   "blocked_hex"}`.
//!
//! - `csca.class`: input `{"cert_hex"}`, a CSCA certificate; output
//!   `{"issuer", "class"}`.
//! - `trust.apply`: input `{"net_hex", "signers_hex", "bundles":
//!   [{"bundle_hex"}]}`, a network ID, an encoded `trust-signers` and bundles
//!   applied in order from an empty trust list; output `{"seq",
//!   "effective", "cscas"}`.
//! - `trust.check`: as `trust.apply`, plus `csca_hex`, `dsc_spki_hex` (the
//!   document signer's public key) and `now`; output `{}` if a document on
//!   that chain may register at `now`.
//!
//! - `genesis.policy`: input `{"genesis_hex"}`, an encoded genesis; output
//!   `{"kind", "browser_signup"}` if it meets the policy of its kind
//!   (LP-33-R19 to R21, R24).
//!
//! Errors: `bad-style`, the codes of [`CscaError::code`],
//! [`TrustError::code`] and [`PolicyError::code`], `invalid-input` (also when
//! `name.lists` gets a non-object input, or a genesis does not decode or
//! names no known kind).

use love_identity::name::{self, NameError, Style};
use love_proto::{
    Record,
    records::{Genesis, TrustSigners},
};
use love_zk::{
    csca::{Csca, CscaError, KeyClass},
    network::{self, Kind, PolicyError},
    trust::{TrustError, TrustList},
};
use serde_json::{Value, json};

use crate::Registry;

/// Adds the LP-33 operations to `registry`.
pub fn register(registry: &mut Registry) {
    registry.register("name.derive", name_derive);
    registry.register("name.lists", name_lists);
    registry.register("csca.class", csca_class);
    registry.register("trust.apply", trust_apply);
    registry.register("trust.check", trust_check);
    registry.register("genesis.policy", genesis_policy);
}

const INVALID: &str = "invalid-input";

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn aid(input: &Value) -> Result<[u8; 32], String> {
    let hex = input
        .get("aid_hex")
        .and_then(Value::as_str)
        .filter(|h| h.len() == 64)
        .ok_or_else(|| INVALID.to_owned())?;
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = hex
            .get(2 * i..2 * i + 2)
            .and_then(|x| u8::from_str_radix(x, 16).ok())
            .ok_or_else(|| INVALID.to_owned())?;
    }
    Ok(out)
}

fn name_derive(input: &Value) -> Result<Value, String> {
    let aid = aid(input)?;
    let style = input
        .get("style")
        .and_then(Value::as_u64)
        .ok_or_else(|| INVALID.to_owned())?;
    let style = Style::from_u64(style).ok_or_else(|| NameError::BadStyle.code().to_owned())?;
    let n = name::derive(&aid, style);
    Ok(json!({ "first": n.first(), "last": n.last(), "tag": n.tag() }))
}

fn name_lists(input: &Value) -> Result<Value, String> {
    if !input.is_object() {
        return Err(INVALID.to_owned());
    }
    let names = [
        "feminine_hex",
        "masculine_hex",
        "neutral_hex",
        "surnames_hex",
        "blocked_hex",
    ];
    let out = names
        .iter()
        .zip(name::list_digests())
        .map(|(k, d)| ((*k).to_owned(), Value::String(to_hex(&d))))
        .collect::<serde_json::Map<_, _>>();
    Ok(Value::Object(out))
}

fn hex_field(input: &Value, name: &str) -> Result<Vec<u8>, String> {
    let hex = input
        .get(name)
        .and_then(Value::as_str)
        .filter(|h| h.len().is_multiple_of(2))
        .ok_or_else(|| INVALID.to_owned())?;
    (0..hex.len())
        .step_by(2)
        .map(|i| {
            hex.get(i..i + 2)
                .and_then(|b| u8::from_str_radix(b, 16).ok())
        })
        .collect::<Option<Vec<u8>>>()
        .ok_or_else(|| INVALID.to_owned())
}

fn csca_code(e: CscaError) -> String {
    e.code().to_owned()
}

fn csca_class(input: &Value) -> Result<Value, String> {
    let c = Csca::from_der(&hex_field(input, "cert_hex")?).map_err(csca_code)?;
    Ok(json!({ "issuer": c.issuer(), "class": c.class().to_string() }))
}

fn trust_list(input: &Value) -> Result<TrustList, String> {
    let signers = TrustSigners::decode(&hex_field(input, "signers_hex")?)
        .map_err(|_| TrustError::Encoding.code().to_owned())?;
    let bundles = input
        .get("bundles")
        .and_then(Value::as_array)
        .ok_or_else(|| INVALID.to_owned())?;
    let net = <[u8; 32]>::try_from(hex_field(input, "net_hex")?).map_err(|_| INVALID.to_owned())?;
    let mut tl = TrustList::new(net);
    for b in bundles {
        tl.apply(&signers, &hex_field(b, "bundle_hex")?)
            .map_err(|e| e.code().to_owned())?;
    }
    Ok(tl)
}

fn trust_apply(input: &Value) -> Result<Value, String> {
    let tl = trust_list(input)?;
    Ok(json!({ "seq": tl.seq(), "effective": tl.effective(), "cscas": tl.cscas().len() }))
}

fn trust_check(input: &Value) -> Result<Value, String> {
    let tl = trust_list(input)?;
    let dsc = KeyClass::of_spki(&hex_field(input, "dsc_spki_hex")?).map_err(csca_code)?;
    let now = input
        .get("now")
        .and_then(Value::as_u64)
        .ok_or_else(|| INVALID.to_owned())?;
    tl.check_chain(&hex_field(input, "csca_hex")?, &dsc, now)
        .map(|()| json!({}))
        .map_err(|e| e.code().to_owned())
}

fn genesis_policy(input: &Value) -> Result<Value, String> {
    // The schema already limits `kind` to 0, 1 and 2.
    let (g, kind) = Genesis::decode(&hex_field(input, "genesis_hex")?)
        .ok()
        .and_then(|g| Kind::of(&g).map(|k| (g, k)))
        .ok_or_else(|| INVALID.to_owned())?;
    network::check_policy(&g, kind)
        .map(|()| json!({ "kind": g.kind, "browser_signup": g.browser_signup }))
        .map_err(|e: PolicyError| e.code().to_owned())
}
