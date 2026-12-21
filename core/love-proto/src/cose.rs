//! COSE envelopes for records (LP-10 §2 and §3, RFC 9052).
//!
//! - A signed record is an untagged `COSE_Sign1`: a protected header holding
//!   the composite algorithm (`alg`, label 1), the record type (`typ`,
//!   label 16, RFC 9596) as `love/<rule name>` and the network ID (`net`,
//!   label -65701, LP-33), an empty unprotected header,
//!   the record's canonical encoding as payload, and a composite signature
//!   over the `Sig_structure`.
//! - A sealed record is an untagged `COSE_Encrypt0` in HPKE integrated mode
//!   (draft-ietf-cose-hpke): the protected header holds the HPKE suite, the
//!   record type and the network ID, the unprotected header holds the encapsulated key
//!   (`ek`, label -4), and the `Enc_structure` is the HPKE AAD.
//!
//! The verifier names the record type and the network it expects. Because
//! both sit in the signed protected header, a signature over one record type
//! never verifies as another (domain separation, LP-10 §6), and a record
//! signed or sealed on one network never verifies or opens on another
//! (LP-33).

use love_crypto::{
    aead::Cipher,
    hpke,
    sig::{ClassicalSigner, CompositeAlg, CompositePublicKey, CompositeSigningKey},
};

use crate::{
    codec,
    records::NetworkId,
    schema::{Record, SchemaError},
    value::Value,
};

/// COSE header label `alg`.
pub const LABEL_ALG: u64 = 1;
/// COSE header label `typ` (RFC 9596).
pub const LABEL_TYP: u64 = 16;
/// COSE header label `ek`, the HPKE encapsulated key (draft-ietf-cose-hpke).
pub const LABEL_EK: i64 = -4;
/// Provisional COSE header label `net`, the network ID (LP-33), from the
/// private-use range until a codepoint is assigned (P1.DATA.7, #272).
pub const LABEL_NET: i64 = -65_701;

/// The context passed to the composite signature, on top of COSE's own
/// `Sig_structure` (draft-ietf-lamps-pq-composite-sigs `ctx`).
pub const SIGN_CTX: &[u8] = b"love/cose-sign1";

/// Provisional COSE algorithm identifier of a composite signature algorithm,
/// from the private-use range until codepoints are assigned (LP-10 §6,
/// P1.DATA.7, #272).
#[must_use]
pub const fn sig_alg_id(alg: CompositeAlg) -> i64 {
    match alg {
        CompositeAlg::MlDsa65P384 => -65_537,
        CompositeAlg::MlDsa87P384 => -65_538,
        CompositeAlg::MlDsa65P256 => -65_539,
    }
}

/// Provisional COSE algorithm identifier of the HPKE suite: `MLKEM1024-P384`,
/// HKDF-SHA384 and the given AEAD (private-use range, as above).
#[must_use]
pub const fn hpke_alg_id(cipher: Cipher) -> i64 {
    match cipher {
        Cipher::ChaCha20Poly1305 => -65_601,
        Cipher::Aes256Gcm => -65_602,
    }
}

/// The `typ` of a record type: `love/<rule name>`.
#[must_use]
pub fn typ(record_name: &str) -> String {
    format!("love/{record_name}")
}

/// Why an envelope was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoseError {
    /// Not a well-formed Love COSE structure.
    Structure,
    /// Not canonical CBOR.
    Decode(codec::DecodeError),
    /// The envelope is for another record type.
    WrongType,
    /// The envelope is for another network (LP-33).
    WrongNetwork,
    /// The envelope names another algorithm than the key or caller expects.
    WrongAlg,
    /// The signature did not verify, or decryption failed.
    Crypto(love_crypto::Error),
    /// The payload does not match the record's schema.
    Schema(SchemaError),
}

impl core::fmt::Display for CoseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for CoseError {}

fn protected(alg: i64, typ: &str, net: &NetworkId) -> Vec<u8> {
    codec::encode(&crate::value::sorted_map(vec![
        (Value::Uint(LABEL_ALG), Value::int(alg)),
        (Value::Uint(LABEL_TYP), Value::Text(typ.to_owned())),
        (Value::int(LABEL_NET), Value::Bytes(net.to_vec())),
    ]))
}

fn sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    codec::encode(&Value::Array(vec![
        Value::Text("Signature1".to_owned()),
        Value::Bytes(protected.to_vec()),
        Value::Bytes(Vec::new()),
        Value::Bytes(payload.to_vec()),
    ]))
}

fn enc_structure(protected: &[u8]) -> Vec<u8> {
    codec::encode(&Value::Array(vec![
        Value::Text("Encrypt0".to_owned()),
        Value::Bytes(protected.to_vec()),
        Value::Bytes(Vec::new()),
    ]))
}

/// The four (Sign1) or three (Encrypt0) parts of an untagged COSE array.
fn parts(bytes: &[u8], arity: usize) -> Result<Vec<Value>, CoseError> {
    match codec::decode(bytes).map_err(CoseError::Decode)? {
        Value::Array(items) if items.len() == arity => Ok(items),
        _ => Err(CoseError::Structure),
    }
}

fn bytes_of(v: &Value) -> Result<&[u8], CoseError> {
    match v {
        Value::Bytes(b) => Ok(b),
        _ => Err(CoseError::Structure),
    }
}

/// What a protected header holds.
struct Protected {
    alg: i64,
    typ: String,
    net: NetworkId,
}

/// Reads a protected header: exactly `alg`, `typ` and `net`, nothing else.
fn read_protected(bytes: &[u8]) -> Result<Protected, CoseError> {
    let v = codec::decode(bytes).map_err(CoseError::Decode)?;
    let Value::Map(entries) = v else {
        return Err(CoseError::Structure);
    };
    match entries.as_slice() {
        [
            (Value::Uint(LABEL_ALG), alg),
            (Value::Uint(LABEL_TYP), Value::Text(t)),
            (k, Value::Bytes(n)),
        ] if *k == Value::int(LABEL_NET) => {
            let alg =
                <i64 as crate::schema::FromValue>::from_value(alg).or(Err(CoseError::Structure))?;
            let net = NetworkId::try_from(n.as_slice()).or(Err(CoseError::Structure))?;
            Ok(Protected {
                alg,
                typ: t.clone(),
                net,
            })
        }
        _ => Err(CoseError::Structure),
    }
}

fn expect(
    got: &Protected,
    alg_want: i64,
    typ_want: &str,
    net_want: &NetworkId,
) -> Result<(), CoseError> {
    if got.typ != typ_want {
        Err(CoseError::WrongType)
    } else if got.net != *net_want {
        Err(CoseError::WrongNetwork)
    } else if got.alg != alg_want {
        Err(CoseError::WrongAlg)
    } else {
        Ok(())
    }
}

// ------------------------------------------------------------ Sign1

/// Signs `payload` as a record of type `record_name` on the network `net`.
/// Prefer [`sign`].
///
/// # Errors
/// [`CoseError::Crypto`] if signing fails.
pub fn sign_payload<C: ClassicalSigner>(
    key: &CompositeSigningKey<C>,
    net: &NetworkId,
    record_name: &str,
    payload: &[u8],
) -> Result<Vec<u8>, CoseError> {
    let prot = protected(sig_alg_id(key.alg()), &typ(record_name), net);
    let tbs = sig_structure(&prot, payload);
    key.sign(&tbs, SIGN_CTX)
        .map(|sig| assemble_sign1(prot, payload, sig))
        .map_err(CoseError::Crypto)
}

fn assemble_sign1(prot: Vec<u8>, payload: &[u8], sig: Vec<u8>) -> Vec<u8> {
    codec::encode(&Value::Array(vec![
        Value::Bytes(prot),
        Value::Map(Vec::new()),
        Value::Bytes(payload.to_vec()),
        Value::Bytes(sig),
    ]))
}

/// Verifies a `COSE_Sign1` that must carry a record of type `record_name`
/// on the network `net`, and returns its payload. Prefer [`verify`].
///
/// # Errors
/// [`CoseError::Structure`] or [`CoseError::Decode`] for a malformed
/// envelope, [`CoseError::WrongType`] for another record type,
/// [`CoseError::WrongNetwork`] for another network,
/// [`CoseError::WrongAlg`] if the envelope's algorithm is not the key's, and
/// [`CoseError::Crypto`] if the signature fails.
pub fn verify_payload(
    key: &CompositePublicKey,
    net: &NetworkId,
    record_name: &str,
    envelope: &[u8],
) -> Result<Vec<u8>, CoseError> {
    let p = parts(envelope, 4)?;
    let prot = bytes_of(&p[0])?;
    if p[1] != Value::Map(Vec::new()) {
        return Err(CoseError::Structure);
    }
    let payload = bytes_of(&p[2])?;
    let sig = bytes_of(&p[3])?;
    let h = read_protected(prot)?;
    expect(&h, sig_alg_id(key.alg()), &typ(record_name), net)?;
    key.verify(&sig_structure(prot, payload), SIGN_CTX, sig)
        .map(|()| payload.to_vec())
        .map_err(CoseError::Crypto)
}

/// The composite algorithm with COSE identifier `id` (LP-10 §6).
#[must_use]
pub const fn sig_alg_from_id(id: i64) -> Option<CompositeAlg> {
    match id {
        -65_537 => Some(CompositeAlg::MlDsa65P384),
        -65_538 => Some(CompositeAlg::MlDsa87P384),
        -65_539 => Some(CompositeAlg::MlDsa65P256),
        _ => None,
    }
}

/// The payload of a `COSE_Sign1` envelope, NOT verified. Only for records
/// that name their own signing key, such as an inception event: decode the
/// payload, take the key from it, then call [`verify`] with that key.
///
/// # Errors
/// [`CoseError::Structure`] or [`CoseError::Decode`] for a malformed
/// envelope.
pub fn unverified_payload(envelope: &[u8]) -> Result<Vec<u8>, CoseError> {
    let p = parts(envelope, 4)?;
    bytes_of(&p[2]).map(<[u8]>::to_vec)
}

/// The record type (CDDL rule name) a `COSE_Sign1` envelope claims, NOT
/// verified: for dispatching to [`verify`] with the right type.
///
/// # Errors
/// [`CoseError::Structure`] or [`CoseError::Decode`] for a malformed
/// envelope or protected header, [`CoseError::WrongType`] for a `typ`
/// outside `love/`.
pub fn unverified_type(envelope: &[u8]) -> Result<String, CoseError> {
    let p = parts(envelope, 4)?;
    let h = read_protected(bytes_of(&p[0])?)?;
    h.typ
        .strip_prefix("love/")
        .map(str::to_owned)
        .ok_or(CoseError::WrongType)
}

/// The network a `COSE_Sign1` envelope claims, NOT verified: for routing
/// and diagnostics only. [`verify`] checks it.
///
/// # Errors
/// [`CoseError::Structure`] or [`CoseError::Decode`] for a malformed
/// envelope or protected header.
pub fn unverified_network(envelope: &[u8]) -> Result<NetworkId, CoseError> {
    let p = parts(envelope, 4)?;
    read_protected(bytes_of(&p[0])?).map(|h| h.net)
}

/// Signs a record on the network `net`.
///
/// # Errors
/// As [`sign_payload`].
pub fn sign<R: Record, C: ClassicalSigner>(
    key: &CompositeSigningKey<C>,
    net: &NetworkId,
    record: &R,
) -> Result<Vec<u8>, CoseError> {
    sign_payload(key, net, R::NAME, &record.encode())
}

/// Verifies a signed record of type `R` on the network `net` and decodes it.
///
/// # Errors
/// As [`verify_payload`], or [`CoseError::Schema`] if the payload is not a
/// valid `R`.
pub fn verify<R: Record>(
    key: &CompositePublicKey,
    net: &NetworkId,
    envelope: &[u8],
) -> Result<R, CoseError> {
    verify_payload(key, net, R::NAME, envelope).and_then(|p| decode_record::<R>(&p))
}

fn decode_record<R: Record>(payload: &[u8]) -> Result<R, CoseError> {
    R::decode(payload).map_err(CoseError::Schema)
}

// ------------------------------------------------------------ Encrypt0

/// Encrypts `payload` to `recipient` as a record of type `record_name` on
/// the network `net`.
/// Prefer [`seal`].
///
/// # Errors
/// [`CoseError::Crypto`] if encryption fails.
pub fn seal_payload(
    cipher: Cipher,
    recipient: &hpke::PublicKey,
    net: &NetworkId,
    record_name: &str,
    payload: &[u8],
) -> Result<Vec<u8>, CoseError> {
    let t = typ(record_name);
    let prot = protected(hpke_alg_id(cipher), &t, net);
    hpke::seal(
        cipher,
        recipient,
        t.as_bytes(),
        &enc_structure(&prot),
        payload,
    )
    .map(|(ek, ct)| assemble_encrypt0(prot, ek, ct))
    .map_err(CoseError::Crypto)
}

fn assemble_encrypt0(prot: Vec<u8>, ek: Vec<u8>, ct: Vec<u8>) -> Vec<u8> {
    codec::encode(&Value::Array(vec![
        Value::Bytes(prot),
        crate::value::sorted_map(vec![(Value::int(LABEL_EK), Value::Bytes(ek))]),
        Value::Bytes(ct),
    ]))
}

/// Decrypts a `COSE_Encrypt0` that must carry a record of type
/// `record_name` on the network `net`. Prefer [`open`].
///
/// # Errors
/// [`CoseError::Structure`] or [`CoseError::Decode`] for a malformed
/// envelope, [`CoseError::WrongType`] for another record type,
/// [`CoseError::WrongNetwork`] for another network,
/// [`CoseError::WrongAlg`] for another suite, [`CoseError::Crypto`] if
/// decryption fails.
pub fn open_payload(
    cipher: Cipher,
    recipient: &hpke::PrivateKey,
    net: &NetworkId,
    record_name: &str,
    envelope: &[u8],
) -> Result<Vec<u8>, CoseError> {
    let p = parts(envelope, 3)?;
    let prot = bytes_of(&p[0])?;
    let ek = match &p[1] {
        Value::Map(e) => match e.as_slice() {
            [(k, Value::Bytes(ek))] if *k == Value::int(LABEL_EK) => ek,
            _ => return Err(CoseError::Structure),
        },
        _ => return Err(CoseError::Structure),
    };
    let ct = bytes_of(&p[2])?;
    let h = read_protected(prot)?;
    expect(&h, hpke_alg_id(cipher), &typ(record_name), net)?;
    hpke::open(
        cipher,
        recipient,
        ek,
        h.typ.as_bytes(),
        &enc_structure(prot),
        ct,
    )
    .map_err(CoseError::Crypto)
}

/// Encrypts a record to `recipient` on the network `net`.
///
/// # Errors
/// As [`seal_payload`].
pub fn seal<R: Record>(
    cipher: Cipher,
    recipient: &hpke::PublicKey,
    net: &NetworkId,
    record: &R,
) -> Result<Vec<u8>, CoseError> {
    seal_payload(cipher, recipient, net, R::NAME, &record.encode())
}

/// Decrypts a sealed record of type `R` on the network `net` and decodes it.
///
/// # Errors
/// As [`open_payload`], or [`CoseError::Schema`].
pub fn open<R: Record>(
    cipher: Cipher,
    recipient: &hpke::PrivateKey,
    net: &NetworkId,
    envelope: &[u8],
) -> Result<R, CoseError> {
    open_payload(cipher, recipient, net, R::NAME, envelope).and_then(|p| decode_record::<R>(&p))
}
