//! Threshold-signed trust-list updates and suspensions (LP-33 §7).
//!
//! The trust list holds the CSCA master list, the suspension list and the
//! revocation set of document-signer keys, which never shrinks. It
//! changes only by a [`TrustBundle`]: an encoded `trust-list-update` plus
//! approvals, each a `COSE_Sign1` by one of the signers the genesis record
//! names, over the network ID and the update's digest. An update takes
//! effect when approvals from at least the threshold of distinct signers
//! verify, its sequence number follows the one held and its effective time
//! is later.
//!
//! Documents chain to a CSCA; [`TrustList::check_chain`] refuses a chain
//! whose CSCA is not listed or still inside its addition delay, or whose
//! issuer, CSCA key class or document-signer key class is suspended.

use std::collections::BTreeSet;

use love_crypto::{
    hash::blake3,
    sig::{ClassicalSigner, CompositeAlg, CompositeSigningKey},
};
use love_proto::{
    Record, cose,
    records::{
        CscaEntry, Digest, NetworkId, Timestamp, TrustApproval, TrustBundle, TrustListUpdate,
        TrustSigners,
    },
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
    /// The CSCA is still inside its addition delay.
    Pending,
    /// More approvals than signer keys.
    TooManyApprovals,
    /// The revocation set is not sorted without duplicates, or drops a key
    /// an earlier state revoked (LP-33-R5).
    Revocation,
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
            Self::Pending => "csca-pending",
            Self::TooManyApprovals => "too-many-approvals",
            Self::Revocation => "bad-revocation",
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
    /// When it was added; the addition delay counts from here. Until the
    /// transparency log exists (LP-33-R2) the signers set it, bounded below
    /// by the effective time of the update that added it.
    pub added: Timestamp,
}

/// How long a newly added CSCA waits before documents may chain to it,
/// in seconds (LP-33-R16).
pub const ADDITION_DELAY: u64 = 7 * 24 * 3600;

/// The trust list a node holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustList {
    net: NetworkId,
    seq: u64,
    effective: Timestamp,
    cscas: Vec<Listed>,
    suspended_issuers: BTreeSet<String>,
    suspended_classes: BTreeSet<String>,
    revoked: BTreeSet<Digest>,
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

/// One signer's approval of an encoded update for the network `net`.
///
/// # Errors
/// [`TrustError::Encoding`] if `update` does not decode, or signing fails.
pub fn approve<C: ClassicalSigner>(
    signer: &CompositeSigningKey<C>,
    net: &NetworkId,
    update: &[u8],
) -> Result<Vec<u8>, TrustError> {
    let u = TrustListUpdate::decode(update).map_err(encoding)?;
    cose::sign(
        signer,
        net,
        &TrustApproval {
            net: *net,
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

pub(crate) fn public_key(
    k: &love_proto::records::CompositeKey,
) -> Option<love_crypto::sig::CompositePublicKey> {
    cose::sig_alg_from_id(k.alg)
        .and_then(|alg| love_crypto::sig::CompositePublicKey::from_bytes(alg, &k.pk.0).ok())
}

/// Whether at least `th` distinct signers approved `update` for `net`
/// (LP-33-R12). Signer keys are distinct ([`check_signers`]), so each
/// counts once; it stops at the threshold.
fn approved(
    signers: &TrustSigners,
    net: &NetworkId,
    update: &[u8],
    seq: u64,
    envs: &[Bytes],
) -> bool {
    let digest = blake3(update);
    let by = |pk: &love_crypto::sig::CompositePublicKey| {
        envs.iter().any(|env| {
            cose::verify::<TrustApproval>(pk, net, &env.0)
                .is_ok_and(|a| a.net == *net && a.update == digest && a.seq == seq)
        })
    };
    let th = usize::try_from(signers.th).unwrap_or(usize::MAX);
    signers
        .keys
        .iter()
        .filter_map(public_key)
        .filter(by)
        .take(th)
        .count()
        == th
}

impl TrustList {
    /// An empty trust list for the network `net`, before any update.
    #[must_use]
    pub fn new(net: NetworkId) -> Self {
        Self {
            net,
            seq: 0,
            effective: 0,
            cscas: Vec::new(),
            suspended_issuers: BTreeSet::new(),
            suspended_classes: BTreeSet::new(),
            revoked: BTreeSet::new(),
        }
    }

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

    /// The revoked document-signer key hashes (LP-33-R3, R5).
    #[must_use]
    pub const fn revoked(&self) -> &BTreeSet<Digest> {
        &self.revoked
    }

    /// Applies a bundle approved by `signers` (LP-33-R5, R12 to R14, R16). The
    /// cheap checks come first, so a bundle with a stale sequence number or
    /// too many approvals costs no signature verification. On error the
    /// state is unchanged.
    ///
    /// # Errors
    /// The first rule the bundle breaks.
    pub fn apply(&mut self, signers: &TrustSigners, bundle: &[u8]) -> Result<(), TrustError> {
        check_signers(signers)?;
        let b = TrustBundle::decode(bundle).map_err(encoding)?;
        let u = TrustListUpdate::decode(&b.update.0).map_err(encoding)?;
        if u.seq != self.seq.saturating_add(1) {
            return Err(TrustError::Seq);
        }
        if u.effective <= self.effective {
            return Err(TrustError::Effective);
        }
        if b.approvals.len() > signers.keys.len() {
            return Err(TrustError::TooManyApprovals);
        }
        if !approved(signers, &self.net, &b.update.0, u.seq, &b.approvals) {
            return Err(TrustError::Threshold);
        }
        let cscas = u
            .cscas
            .iter()
            .map(|e| self.parse_entry(e, u.effective))
            .collect::<Result<Vec<_>, _>>()?;
        let distinct: BTreeSet<&[u8]> = cscas.iter().map(|l| l.csca.der()).collect();
        if distinct.len() != cscas.len() {
            return Err(TrustError::Entry);
        }
        let revoked = u.revoked.unwrap_or_default();
        let sorted = revoked.windows(2).all(|w| w[0] < w[1]);
        let revoked: BTreeSet<Digest> = revoked.into_iter().collect();
        if !sorted || !revoked.is_superset(&self.revoked) {
            return Err(TrustError::Revocation);
        }
        *self = Self {
            net: self.net,
            seq: u.seq,
            effective: u.effective,
            cscas,
            suspended_issuers: u.suspended_issuers.into_iter().collect(),
            suspended_classes: u.suspended_classes.into_iter().collect(),
            revoked,
        };
        Ok(())
    }

    /// Parses an entry of an update taking effect at `effective`. A CSCA
    /// already listed keeps its addition time; a new one's is the update's
    /// effective time or later (LP-33-R16).
    fn parse_entry(&self, e: &CscaEntry, effective: Timestamp) -> Result<Listed, TrustError> {
        let csca = Csca::from_der(&e.cert.0).map_err(TrustError::Csca)?;
        let added = self
            .cscas
            .iter()
            .find(|l| l.csca.der() == csca.der())
            .map_or(e.added >= effective, |l| l.added == e.added);
        if csca.issuer() != e.issuer || csca.class().to_string() != e.class || !added {
            return Err(TrustError::Entry);
        }
        Ok(Listed {
            csca,
            added: e.added,
        })
    }

    /// Checks that a document chaining to the CSCA `csca` (DER), whose
    /// document signer has a key of class `dsc_class`, may register at time
    /// `now` (LP-33-R15, R16). For a registration, `now` is the start of
    /// the registry epoch it is for (LP-31-R9).
    ///
    /// # Errors
    /// [`TrustError::UnknownCsca`], [`TrustError::Pending`] or
    /// [`TrustError::Suspended`].
    pub fn check_chain(
        &self,
        csca: &[u8],
        dsc_class: &KeyClass,
        now: Timestamp,
    ) -> Result<(), TrustError> {
        let listed = self
            .cscas
            .iter()
            .find(|l| l.csca.der() == csca)
            .ok_or(TrustError::UnknownCsca)?;
        if now < listed.added.saturating_add(ADDITION_DELAY) {
            return Err(TrustError::Pending);
        }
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
