//! Devices as members (LP-52 §2): each leaf's credential is an `mls-device`
//! record, signed by a device in its owner's key event log.

use std::collections::BTreeMap;

use love_crypto::sig::{ClassicalSigner, CompositeSigningKey};
use love_identity::{inception, kel::Kel};
use love_proto::{
    Record as _, cose,
    records::{Aid, CompositeKey, Digest, Header, MlsDevice, NetworkId},
    schema::Bytes,
};
use openmls::prelude::{BasicCredential, Credential, CredentialWithKey};

use crate::provider::MlsSigner;

/// Why a credential does not name a device of a known KEL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialError {
    /// Not a basic credential, or its identity is not a signed `mls-device`.
    Malformed,
    /// The record is for another network, or carries `exp`.
    WrongNetwork,
    /// The record's `mls` is not the leaf's signature key.
    WrongKey,
    /// The client knows no KEL for the record's `aid`.
    UnknownMember,
    /// The KEL is deleted.
    Deleted,
    /// The KEL has no such current key or delegated device.
    UnknownDevice,
    /// The record's signature does not verify under the device's key.
    BadSignature,
    /// The MLS key is a half of the device's composite key (LP-52-R4).
    SharedKey,
}

impl CredentialError {
    /// The error code used in test vectors (LP-2-R5).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::WrongNetwork => "wrong-network",
            Self::WrongKey => "wrong-key",
            Self::UnknownMember => "unknown-member",
            Self::Deleted => "deleted",
            Self::UnknownDevice => "unknown-device",
            Self::BadSignature => "bad-signature",
            Self::SharedKey => "shared-key",
        }
    }
}

impl core::fmt::Display for CredentialError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for CredentialError {}

/// The KELs a client knows, by AID.
pub trait Kels {
    /// The KEL of `aid`, if known.
    fn kel(&self, aid: &Aid) -> Option<&Kel>;
}

impl Kels for BTreeMap<Aid, Kel> {
    fn kel(&self, aid: &Aid) -> Option<&Kel> {
        self.get(aid)
    }
}

/// The device a leaf belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Member {
    /// The person.
    pub aid: Aid,
    /// BLAKE3 of the device's composite key.
    pub device: Digest,
}

/// Whether `mls` is the ML-DSA half of the composite key `key`.
fn shares_half(key: &CompositeKey, mls: &[u8]) -> bool {
    inception::public_key(key).is_ok_and(|pk| {
        let half = pk.alg().level().public_key_len();
        pk.as_bytes().get(..half) == Some(mls)
    })
}

/// The credential of a leaf with the MLS key `mls`, signed by the device
/// `device` of the identity `aid` on the network `net`.
///
/// # Errors
/// [`CredentialError::SharedKey`] if `mls` is a half of `device`'s key
/// (LP-52-R4), [`CredentialError::Malformed`] if signing fails.
// spec: LP-52-R4
// spec: LP-52-R6
pub fn credential<C: ClassicalSigner>(
    device: &CompositeSigningKey<C>,
    aid: &Aid,
    net: &NetworkId,
    mls: &MlsSigner,
) -> Result<CredentialWithKey, CredentialError> {
    let key = inception::composite_key(&device.public_key());
    let public = mls.public_key();
    if shares_half(&key, &public) {
        return Err(CredentialError::SharedKey);
    }
    let record = MlsDevice {
        hdr: Header {
            v: 1,
            net: *net,
            seq: 0,
            exp: None,
        },
        aid: *aid,
        device: inception::key_digest(&key),
        mls: Bytes(public.clone()),
    };
    cose::sign(device, net, &record)
        .map(|envelope| CredentialWithKey {
            credential: BasicCredential::new(envelope).into(),
            signature_key: public.into(),
        })
        .or(Err(CredentialError::Malformed))
}

/// The composite key of the device `digest` in `kel`: its current signing
/// key or a delegated device.
fn device_key<'a>(kel: &'a Kel, digest: &Digest) -> Option<&'a CompositeKey> {
    kel.keys()
        .iter()
        .find(|k| inception::key_digest(k) == *digest)
        .or_else(|| kel.devices().get(digest).map(|d| &d.key))
}

/// Checks a leaf's credential and signature key on the network `net`
/// against the KELs the client knows, and returns whose device it is.
///
/// # Errors
/// [`CredentialError::Malformed`] if `credential` is not a basic
/// credential, otherwise as [`check`].
// spec: LP-52-R6
pub fn verify(
    credential: &Credential,
    signature_key: &[u8],
    net: &NetworkId,
    kels: &impl Kels,
) -> Result<Member, CredentialError> {
    let basic =
        BasicCredential::try_from(credential.clone()).or(Err(CredentialError::Malformed))?;
    check(basic.identity(), signature_key, net, kels)
}

/// Checks the `identity` of a leaf's basic credential, a signed
/// `mls-device`, for the leaf's signature key on the network `net`.
///
/// # Errors
/// The first [`CredentialError`] found.
// spec: LP-52-R4
// spec: LP-52-R6
// spec: LP-52-R7
pub fn check(
    identity: &[u8],
    signature_key: &[u8],
    net: &NetworkId,
    kels: &impl Kels,
) -> Result<Member, CredentialError> {
    let record = cose::unverified_payload(identity)
        .ok()
        .and_then(|payload| MlsDevice::decode(&payload).ok())
        .ok_or(CredentialError::Malformed)?;
    if record.hdr.net != *net || record.hdr.exp.is_some() {
        return Err(CredentialError::WrongNetwork);
    }
    if record.mls.0 != signature_key {
        return Err(CredentialError::WrongKey);
    }
    let kel = kels
        .kel(&record.aid)
        .ok_or(CredentialError::UnknownMember)?;
    if kel.deleted() {
        return Err(CredentialError::Deleted);
    }
    let key = device_key(kel, &record.device).ok_or(CredentialError::UnknownDevice)?;
    if shares_half(key, signature_key) {
        return Err(CredentialError::SharedKey);
    }
    inception::public_key(key)
        .ok()
        .and_then(|pk| cose::verify::<MlsDevice>(&pk, net, identity).ok())
        .ok_or(CredentialError::BadSignature)?;
    Ok(Member {
        aid: record.aid,
        device: record.device,
    })
}
