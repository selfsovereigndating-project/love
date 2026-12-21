//! Inception events, AIDs and pre-rotation commitments (LP-30 §1).
//!
//! An identity starts with an inception event naming its current signing
//! key and committing to its next keys by digest only (pre-rotation): each
//! commitment carries a weight, and a rotation must reveal keys whose
//! weights reach the threshold. Version 1 uses one key; the weighted form
//! is ready for guardians. The AID is the BLAKE3 digest of the event's
//! canonical encoding, so it is the same for every implementation.

use std::collections::BTreeSet;

use love_crypto::{
    hash::blake3,
    sig::{ClassicalSigner, CompositePublicKey, CompositeSigningKey},
};
use love_proto::{
    Record, SchemaError,
    cose::{self, CoseError},
    records::{
        Aid, CompositeKey, Digest, InceptionEvent, KeyCommitment, NetworkId, NextKeys, WitnessSet,
    },
    schema::Bytes,
};

/// Why an inception event was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdError {
    /// The header is not `seq` 0 without `exp`.
    Header,
    /// A key names an unknown algorithm or is malformed for its algorithm.
    BadKey,
    /// The same key or commitment appears twice.
    Duplicate,
    /// A signing, commitment or witness threshold is out of range, or a
    /// weight is zero.
    Threshold,
    /// More signing keys than this version supports.
    Unsupported,
    /// The envelope is malformed or its signature fails.
    Cose(CoseError),
    /// The payload is not an inception event.
    Schema(SchemaError),
    /// The signer is not the event's key.
    WrongSigner,
    /// `style` is not 0, 1 or 2.
    BadStyle,
    /// The event is for another network than the one expected (LP-33-R17).
    WrongNetwork,
}

impl IdError {
    /// The error code used in test vectors (LP-2-R5).
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Header => "bad-header",
            Self::BadKey => "bad-key",
            Self::Duplicate => "duplicate",
            Self::Threshold => "bad-threshold",
            Self::Unsupported => "unsupported",
            Self::Cose(_) => "bad-signature",
            Self::Schema(_) => "bad-record",
            Self::WrongSigner => "wrong-signer",
            Self::BadStyle => "bad-style",
            Self::WrongNetwork => "wrong-network",
        }
    }
}

impl core::fmt::Display for IdError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for IdError {}

/// The digest of a composite key: BLAKE3 of its canonical encoding.
#[must_use]
pub fn key_digest(key: &CompositeKey) -> Digest {
    blake3(&key.encode())
}

/// A pre-rotation commitment to `key` with weight `w`.
#[must_use]
pub fn commit(key: &CompositeKey, w: u64) -> KeyCommitment {
    KeyCommitment {
        w,
        alg: key.alg,
        d: key_digest(key),
    }
}

/// The record form of a composite public key.
#[must_use]
pub fn composite_key(pk: &CompositePublicKey) -> CompositeKey {
    CompositeKey {
        alg: cose::sig_alg_id(pk.alg()),
        pk: Bytes(pk.as_bytes().to_vec()),
    }
}

/// The composite public key a record names (LP-30-R3).
///
/// # Errors
/// [`IdError::BadKey`] for an unknown algorithm or a key of the wrong
/// form.
pub fn public_key(key: &CompositeKey) -> Result<CompositePublicKey, IdError> {
    cose::sig_alg_from_id(key.alg)
        .and_then(|alg| CompositePublicKey::from_bytes(alg, &key.pk.0).ok())
        .ok_or(IdError::BadKey)
}

/// The AID of an inception event: BLAKE3 of its canonical encoding
/// (LP-30-R1).
#[must_use]
pub fn aid(event: &InceptionEvent) -> Aid {
    blake3(&event.encode())
}

fn in_range(th: u64, total: u64) -> Result<(), IdError> {
    if th == 0 || th > total {
        Err(IdError::Threshold)
    } else {
        Ok(())
    }
}

fn unique<T: Ord>(items: impl Iterator<Item = T>, len: usize) -> Result<(), IdError> {
    if items.collect::<BTreeSet<T>>().len() == len {
        Ok(())
    } else {
        Err(IdError::Duplicate)
    }
}

pub(crate) fn check_next(next: &NextKeys) -> Result<(), IdError> {
    let mut total: u64 = 0;
    for c in &next.keys {
        if c.w == 0 {
            return Err(IdError::Threshold);
        }
        if cose::sig_alg_from_id(c.alg).is_none() {
            return Err(IdError::BadKey);
        }
        total = total.saturating_add(c.w);
    }
    unique(next.keys.iter().map(|c| c.d), next.keys.len())?;
    in_range(next.th, total)
}

pub(crate) fn check_witnesses(wit: &WitnessSet) -> Result<(), IdError> {
    unique(wit.ws.iter(), wit.ws.len())?;
    in_range(wit.th, wit.ws.len() as u64)
}

/// Checks a list of signing keys and its threshold (LP-30-R3, R4).
pub(crate) fn check_keys(keys: &[CompositeKey], th: u64) -> Result<(), IdError> {
    // One key in this version: refuse more before parsing any.
    if keys.len() > 1 {
        return Err(IdError::Unsupported);
    }
    for k in keys {
        public_key(k)?;
    }
    in_range(th, keys.len() as u64)
}

/// Checks an inception event (LP-30-R2 to R6, R9).
///
/// # Errors
/// The first rule the event breaks.
pub fn validate(event: &InceptionEvent) -> Result<(), IdError> {
    if event.hdr.seq != 0 || event.hdr.exp.is_some() {
        return Err(IdError::Header);
    }
    check_keys(&event.keys, event.th)?;
    check_next(&event.next)?;
    check_witnesses(&event.wit)?;
    match event.style {
        Some(s) if s > 2 => Err(IdError::BadStyle),
        _ => Ok(()),
    }
}

/// Whether `revealed` keys satisfy the commitment `next`: the weights of
/// the commitments they match (same digest and algorithm), each counted
/// once, reach the threshold (LP-30-R8). A commitment that breaks
/// LP-30-R5 is never satisfied.
#[must_use]
pub fn satisfies(next: &NextKeys, revealed: &[CompositeKey]) -> bool {
    if check_next(next).is_err() {
        return false;
    }
    let algs: std::collections::BTreeMap<Digest, i64> =
        revealed.iter().map(|k| (key_digest(k), k.alg)).collect();
    let weight = next
        .keys
        .iter()
        .filter(|c| algs.get(&c.d) == Some(&c.alg))
        .fold(0u64, |w, c| w.saturating_add(c.w));
    weight >= next.th
}

/// Signs a valid inception event with its own key (LP-30-R7) and returns
/// the envelope and the AID.
///
/// # Errors
/// As [`validate`], [`IdError::WrongSigner`] if `signer` is not the
/// event's key, or [`IdError::Cose`] if signing fails.
pub fn incept<C: ClassicalSigner>(
    signer: &CompositeSigningKey<C>,
    event: &InceptionEvent,
) -> Result<(Vec<u8>, Aid), IdError> {
    validate(event)?;
    if event.keys != [composite_key(&signer.public_key())] {
        return Err(IdError::WrongSigner);
    }
    cose::sign(signer, &event.hdr.net, event)
        .map(|env| (env, aid(event)))
        .map_err(IdError::Cose)
}

/// Verifies a signed inception event for the network `net` and returns its
/// AID and the event (LP-30-R1 to R7, LP-33-R17).
///
/// # Errors
/// [`IdError::Cose`] or [`IdError::Schema`] for a malformed or badly
/// signed envelope, [`IdError::WrongNetwork`] if its header names another
/// network, or as [`validate`].
pub fn verify(envelope: &[u8], net: &NetworkId) -> Result<(Aid, InceptionEvent), IdError> {
    let payload = cose::unverified_payload(envelope).map_err(IdError::Cose)?;
    let event = InceptionEvent::decode(&payload).map_err(IdError::Schema)?;
    validate(&event)?;
    if event.hdr.net != *net {
        return Err(IdError::WrongNetwork);
    }
    public_key(&event.keys[0])
        .and_then(|pk| cose::verify::<InceptionEvent>(&pk, net, envelope).map_err(IdError::Cose))
        .map(|_| (blake3(&payload), event))
}
