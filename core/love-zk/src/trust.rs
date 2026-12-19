//! Threshold-signed trust-list updates and suspensions (LP-33 §7).
//!
//! The trust list holds the CSCA master list and the suspension list. It
//! changes only by a [`TrustBundle`]: an encoded `trust-list-update` plus
//! approvals, each a `COSE_Sign1` by one of the signers the genesis record
//! names, over the update's digest. An update takes effect when approvals
//! from at least the threshold of distinct signers verify, its sequence
//! number follows the one held and its effective time is later.
//!
//! Documents chain to a CSCA; [`TrustList::check_chain`] refuses a chain
//! whose CSCA is not listed, or whose issuer, CSCA key class or document
//! signer key class is suspended.

use std::collections::BTreeSet;

use love_crypto::{
    hash::blake3,
    sig::{ClassicalSigner, CompositeAlg, CompositeSigningKey},
};
use love_proto::{
    Record, cose,
    records::{CscaEntry, Timestamp, TrustApproval, TrustBundle, TrustListUpdate, TrustSigners},
    schema::Bytes,
};

use crate::csca::{Csca, CscaError, KeyClass};

/// Why an update or a chain was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustError {
    /// The bundle, update or an approval is not well formed.
    Encoding,
    /// The signer set is malformed: a bad key, a duplicate, or a threshold
    /// out of range.
    Signers,
    /// Fewer distinct signers than the threshold approved this update.
    Threshold,
    /// The sequence number does not follow the one held.
    Seq,
    /// The effective time is not later than the current state's.
    Effective,
    /// A CSCA certificate could not be parsed.
    Csca(CscaError),
    /// A CSCA entry's issuer or class does not match its certificate, or a
    /// certificate is listed twice.
    Entry,
    /// The document's CSCA is not on the master list.
    UnknownCsca,
    /// The issuer, CSCA key class or document-signer key class is
    /// suspended.
    Suspended,
}

impl TrustError {
    /// The error code used in test vectors (LP-2-R5).
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Encoding => "bad-encoding",
            Self::Signers => "bad-signers",
            Self::Threshold => "below-threshold",
            Self::Seq => "bad-seq",
            Self::Effective => "bad-effective",
            Self::Csca(e) => e.code(),
            Self::Entry => "bad-entry",
            Self::UnknownCsca => "unknown-csca",
            Self::Suspended => "suspended",
        }
    }
}

impl core::fmt::Display for TrustError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for TrustError {}

/// A listed CSCA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// The parsed certificate.
    pub csca: Csca,
    /// When it was added; the addition delay counts from here.
    pub added: Timestamp,
}

/// The trust list a node holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustList {
    seq: u64,
    effective: Timestamp,
    cscas: Vec<Listed>,
    suspended_issuers: BTreeSet<String>,
    suspended_classes: BTreeSet<String>,
}

fn encoding<E>(_: E) -> TrustError {
    TrustError::Encoding
}

/// Checks a signer set (LP-33-R12): every key a distinct composite
/// ML-DSA-87 + P-384 key (LP-33 §1, ADR-0002 §3), and a threshold from 1 to
/// the number of keys.
///
/// # Errors
/// [`TrustError::Signers`].
pub fn check_signers(signers: &TrustSigners) -> Result<(), TrustError> {
    let mut seen = BTreeSet::new();
    for k in &signers.keys {
        public_key(k)
            .filter(|pk| pk.alg() == CompositeAlg::MlDsa87P384)
            .ok_or(TrustError::Signers)?;
        if !seen.insert(k.pk.0.as_slice()) {
            return Err(TrustError::Signers);
        }
    }
    let n = signers.keys.len() as u64;
    if signers.th == 0 || signers.th > n {
        return Err(TrustError::Signers);
    }
    Ok(())
}

/// One signer's approval of an encoded update.
///
/// # Errors
/// [`TrustError::Encoding`] if `update` does not decode, or signing fails.
pub fn approve<C: ClassicalSigner>(
    signer: &CompositeSigningKey<C>,
    update: &[u8],
) -> Result<Vec<u8>, TrustError> {
    let u = TrustListUpdate::decode(update).map_err(encoding)?;
    cose::sign(
        signer,
        &TrustApproval {
            update: blake3(update),
            seq: u.seq,
        },
    )
    .map_err(encoding)
}

/// A bundle of an encoded update and its approvals.
#[must_use]
pub fn bundle(update: &[u8], approvals: Vec<Vec<u8>>) -> Vec<u8> {
    TrustBundle {
        update: Bytes(update.to_vec()),
        approvals: approvals.into_iter().map(Bytes).collect(),
    }
    .encode()
}

fn public_key(
    k: &love_proto::records::CompositeKey,
) -> Option<love_crypto::sig::CompositePublicKey> {
    cose::sig_alg_from_id(k.alg)
        .and_then(|alg| love_crypto::sig::CompositePublicKey::from_bytes(alg, &k.pk.0).ok())
}

/// How many distinct signers approved `update` (LP-33-R12). Signer keys
/// are distinct ([`check_signers`]), so each counts once.
fn approvals(signers: &TrustSigners, update: &[u8], seq: u64, envs: &[Bytes]) -> u64 {
    let digest = blake3(update);
    let approved = |pk: &love_crypto::sig::CompositePublicKey| {
        envs.iter().any(|env| {
            cose::verify::<TrustApproval>(pk, &env.0)
                .is_ok_and(|a| a.update == digest && a.seq == seq)
        })
    };
    signers
        .keys
        .iter()
        .filter_map(public_key)
        .filter(approved)
        .count() as u64
}

fn parse_entry(e: &CscaEntry) -> Result<Listed, TrustError> {
    let csca = Csca::from_der(&e.cert.0).map_err(TrustError::Csca)?;
    if csca.issuer() != e.issuer || csca.class().to_string() != e.class {
        return Err(TrustError::Entry);
    }
    Ok(Listed {
        csca,
        added: e.added,
    })
}

impl TrustList {
    /// The sequence number of the state held (0 before any update).
    #[must_use]
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// When the state held took effect.
    #[must_use]
    pub fn effective(&self) -> Timestamp {
        self.effective
    }

    /// The listed CSCAs.
    #[must_use]
    pub fn cscas(&self) -> &[Listed] {
        &self.cscas
    }

    /// Whether an issuer is suspended.
    #[must_use]
    pub fn issuer_suspended(&self, issuer: &str) -> bool {
        self.suspended_issuers.contains(issuer)
    }

    /// Whether a key class is suspended.
    #[must_use]
    pub fn class_suspended(&self, class: &KeyClass) -> bool {
        self.suspended_classes.contains(&class.to_string())
    }

    /// Applies a bundle approved by `signers` (LP-33-R12 to R14). On error
    /// the state is unchanged.
    ///
    /// # Errors
    /// The first rule the bundle breaks.
    pub fn apply(&mut self, signers: &TrustSigners, bundle: &[u8]) -> Result<(), TrustError> {
        check_signers(signers)?;
        let b = TrustBundle::decode(bundle).map_err(encoding)?;
        let u = TrustListUpdate::decode(&b.update.0).map_err(encoding)?;
        if approvals(signers, &b.update.0, u.seq, &b.approvals) < signers.th {
            return Err(TrustError::Threshold);
        }
        if u.seq != self.seq.saturating_add(1) {
            return Err(TrustError::Seq);
        }
        if u.effective <= self.effective {
            return Err(TrustError::Effective);
        }
        let cscas = u
            .cscas
            .iter()
            .map(parse_entry)
            .collect::<Result<Vec<_>, _>>()?;
        let distinct: BTreeSet<&[u8]> = cscas.iter().map(|l| l.csca.der()).collect();
        if distinct.len() != cscas.len() {
            return Err(TrustError::Entry);
        }
        *self = Self {
            seq: u.seq,
            effective: u.effective,
            cscas,
            suspended_issuers: u.suspended_issuers.into_iter().collect(),
            suspended_classes: u.suspended_classes.into_iter().collect(),
        };
        Ok(())
    }

    /// Checks that a document chaining to the CSCA `csca` (DER), whose
    /// document signer has a key of class `dsc_class`, may register
    /// (LP-33-R15).
    ///
    /// # Errors
    /// [`TrustError::UnknownCsca`] or [`TrustError::Suspended`].
    pub fn check_chain(&self, csca: &[u8], dsc_class: &KeyClass) -> Result<(), TrustError> {
        let listed = self
            .cscas
            .iter()
            .find(|l| l.csca.der() == csca)
            .ok_or(TrustError::UnknownCsca)?;
        if self.issuer_suspended(listed.csca.issuer())
            || self.class_suspended(listed.csca.class())
            || self.class_suspended(dsc_class)
        {
            return Err(TrustError::Suspended);
        }
        Ok(())
    }
}

/// The `csca-entry` of a parsed CSCA.
#[must_use]
pub fn entry(csca: &Csca, added: Timestamp) -> CscaEntry {
    CscaEntry {
        cert: Bytes(csca.der().to_vec()),
        issuer: csca.issuer().to_owned(),
        class: csca.class().to_string(),
        added,
    }
}
