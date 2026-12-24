//! Signed labels and the labels a client keeps (LP-60 §3, §4).
//!
//! A labeler is an identity with a key event log (LP-30). It signs labels
//! about cards: each names a subject (a card signer's AID or a card's
//! `n-bind`), a [`Reason`], an expiry, the labeler's appeal policy and, once
//! someone appeals, a [`Status`]. A client subscribes to labelers by
//! holding their logs in [`Labels`]; it accepts only their labels, keeps
//! the newest version per labeler and subject, and hides the cards that an
//! unexpired, unreversed label names.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use love_identity::{inception, kel::Kel};
use love_proto::{
    Record, cose,
    lifetime::MAX_SKEW,
    records::{Aid, CardStub, Digest, Label, NetworkId, Timestamp},
};

/// How far ahead a label may expire, in seconds (LP-60-R2).
pub const LABEL_MAX: u64 = 90 * 24 * 3600;

/// The longest appeal text, in bytes (LP-60-R4).
pub const APPEAL_MAX: usize = 256;

/// Why a label is given (LP-60-R3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reason {
    /// Code 1.
    Scam,
    /// Code 2.
    Spam,
    /// Code 3.
    Harassment,
    /// Code 4.
    Impersonation,
    /// Code 5. Hides the card until the person verifies again and the
    /// labeler reverses the label.
    SuspectedUnderage,
    /// Code 6.
    ProfileNudity,
}

impl Reason {
    /// The reason with wire code `code`, if it is one.
    #[must_use]
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Scam),
            2 => Some(Self::Spam),
            3 => Some(Self::Harassment),
            4 => Some(Self::Impersonation),
            5 => Some(Self::SuspectedUnderage),
            6 => Some(Self::ProfileNudity),
            _ => None,
        }
    }

    /// The wire code.
    #[must_use]
    pub const fn code(self) -> u64 {
        match self {
            Self::Scam => 1,
            Self::Spam => 2,
            Self::Harassment => 3,
            Self::Impersonation => 4,
            Self::SuspectedUnderage => 5,
            Self::ProfileNudity => 6,
        }
    }

    /// The name used in test vectors.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Scam => "scam",
            Self::Spam => "spam",
            Self::Harassment => "harassment",
            Self::Impersonation => "impersonation",
            Self::SuspectedUnderage => "suspected-underage",
            Self::ProfileNudity => "profile-nudity",
        }
    }
}

/// Where an appeal against a label stands (LP-60-R5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Status {
    /// Code 1: the labeler received an appeal; the label still applies.
    Received,
    /// Code 2: the labeler upheld the label.
    Upheld,
    /// Code 3: the labeler reversed the label; it hides nothing.
    Reversed,
}

impl Status {
    /// The status with wire code `code`, if it is one.
    #[must_use]
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Received),
            2 => Some(Self::Upheld),
            3 => Some(Self::Reversed),
            _ => None,
        }
    }

    /// The wire code.
    #[must_use]
    pub const fn code(self) -> u64 {
        match self {
            Self::Received => 1,
            Self::Upheld => 2,
            Self::Reversed => 3,
        }
    }

    /// The name used in test vectors.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Received => "received",
            Self::Upheld => "upheld",
            Self::Reversed => "reversed",
        }
    }
}

/// Why a label or a labeler was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LabelError {
    /// The envelope or its payload is not a well-formed label.
    Encoding,
    /// The label's labeler is not one the person subscribes to (LP-60-R6).
    NotSubscribed,
    /// The signature does not verify under the labeler's current signing
    /// key or a delegated device (LP-60-R1).
    Signature,
    /// The label or labeler log is for another network (LP-60-R1, R6).
    WrongNetwork,
    /// The labeler's log ends in a deletion.
    Deleted,
    /// The label has no `exp` (LP-60-R2).
    MissingExpiry,
    /// The label has expired (LP-60-R2).
    Expired,
    /// The label expires more than [`LABEL_MAX`] ahead (LP-60-R2).
    TooLong,
    /// The reason is not a code of LP-60-R3.
    Reason,
    /// The appeal text is empty or longer than [`APPEAL_MAX`] (LP-60-R4).
    Appeal,
    /// The status is not a code of LP-60-R5.
    Status,
    /// A newer version of the label is kept (LP-60-R7).
    Stale,
    /// Another version with the same `seq` is kept (LP-60-R7).
    Conflict,
    /// A newer version expires before the kept one (LP-60-R7).
    Shortened,
}

impl LabelError {
    /// The error code used in test vectors (LP-2-R5).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Encoding => "bad-encoding",
            Self::NotSubscribed => "not-subscribed",
            Self::Signature => "bad-signature",
            Self::WrongNetwork => "wrong-network",
            Self::Deleted => "deleted",
            Self::MissingExpiry => "missing-expiry",
            Self::Expired => "expired",
            Self::TooLong => "too-long",
            Self::Reason => "bad-reason",
            Self::Appeal => "bad-appeal",
            Self::Status => "bad-status",
            Self::Stale => "stale",
            Self::Conflict => "conflict",
            Self::Shortened => "shortened",
        }
    }
}

impl core::fmt::Display for LabelError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for LabelError {}

/// A label whose fields passed LP-60 §3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// The labeler's AID.
    pub labeler: Aid,
    /// A card signer's AID or a card's `n-bind`.
    pub subject: Digest,
    /// The version; the highest wins (LP-60-R7).
    pub seq: u64,
    /// When the label expires.
    pub exp: Timestamp,
    /// Why the label is given.
    pub reason: Reason,
    /// The labeler's appeal policy or address.
    pub appeal: String,
    /// Where an appeal stands, if one was made.
    pub status: Option<Status>,
}

impl Checked {
    /// Whether the label hides its subject at `now`: it has not expired
    /// and is not reversed (LP-60-R8).
    #[must_use]
    pub fn hides(&self, now: Timestamp) -> bool {
        !expired(self.exp, now) && self.status != Some(Status::Reversed)
    }
}

fn expired(exp: Timestamp, now: Timestamp) -> bool {
    exp.saturating_add(MAX_SKEW) <= now
}

/// Checks a label's fields at `now` (LP-60-R2 to R5). The signature is
/// checked by [`Labels::accept`].
///
/// # Errors
/// [`LabelError::MissingExpiry`], [`LabelError::Expired`],
/// [`LabelError::TooLong`], [`LabelError::Reason`], [`LabelError::Appeal`]
/// or [`LabelError::Status`].
pub fn check(label: &Label, now: Timestamp) -> Result<Checked, LabelError> {
    let exp = label.hdr.exp.ok_or(LabelError::MissingExpiry)?;
    if expired(exp, now) {
        return Err(LabelError::Expired);
    }
    if exp > now.saturating_add(LABEL_MAX + MAX_SKEW) {
        return Err(LabelError::TooLong);
    }
    let reason = Reason::from_code(label.reason).ok_or(LabelError::Reason)?;
    if label.appeal.is_empty() || label.appeal.len() > APPEAL_MAX {
        return Err(LabelError::Appeal);
    }
    let status = label
        .status
        .map(|s| Status::from_code(s).ok_or(LabelError::Status))
        .transpose()?;
    Ok(Checked {
        labeler: label.labeler,
        subject: label.subject,
        seq: label.hdr.seq,
        exp,
        reason,
        appeal: label.appeal.clone(),
        status,
    })
}

/// Checks that `envelope`, carrying `label`, is signed for the labeler's
/// network by its current signing key or a delegated device (LP-60-R1).
fn verify(kel: &Kel, label: &Label, envelope: &[u8]) -> Result<(), LabelError> {
    if label.hdr.net != *kel.net() {
        return Err(LabelError::WrongNetwork);
    }
    let signed = kel
        .keys()
        .iter()
        .chain(kel.devices().values().map(|d| &d.key))
        .filter_map(|k| inception::public_key(k).ok())
        .any(|pk| cose::verify_payload(&pk, kel.net(), Label::NAME, envelope).is_ok());
    if signed {
        Ok(())
    } else {
        Err(LabelError::Signature)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Kept {
    label: Checked,
    envelope: Vec<u8>,
}

/// The labelers a person subscribes to and the labels kept from them
/// (LP-60 §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Labels {
    net: NetworkId,
    labelers: BTreeMap<Aid, Kel>,
    kept: BTreeMap<(Aid, Digest), Kept>,
}

impl Labels {
    /// No labelers and no labels, on the network `net`.
    #[must_use]
    pub fn new(net: NetworkId) -> Self {
        Self {
            net,
            labelers: BTreeMap::new(),
            kept: BTreeMap::new(),
        }
    }

    /// Subscribes to the labeler whose log is `kel`, or updates the log of
    /// one already subscribed to, keeping its labels (LP-60-R6).
    ///
    /// # Errors
    /// [`LabelError::WrongNetwork`] for a log on another network,
    /// [`LabelError::Deleted`] for a deleted one.
    pub fn subscribe(&mut self, kel: Kel) -> Result<(), LabelError> {
        if *kel.net() != self.net {
            return Err(LabelError::WrongNetwork);
        }
        if kel.deleted() {
            return Err(LabelError::Deleted);
        }
        self.labelers.insert(*kel.aid(), kel);
        Ok(())
    }

    /// Unsubscribes from `labeler` and drops its labels at once
    /// (LP-60-R6). Returns whether it was subscribed to.
    pub fn unsubscribe(&mut self, labeler: &Aid) -> bool {
        self.kept.retain(|(l, _), _| l != labeler);
        self.labelers.remove(labeler).is_some()
    }

    /// The AIDs of the labelers subscribed to.
    pub fn labelers(&self) -> impl Iterator<Item = &Aid> {
        self.labelers.keys()
    }

    /// The number of labels kept.
    #[must_use]
    pub fn len(&self) -> usize {
        self.kept.len()
    }

    /// Whether no label is kept.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.kept.is_empty()
    }

    /// Drops every label that has expired at `now` (LP-60-R9).
    pub fn prune(&mut self, now: Timestamp) {
        self.kept.retain(|_, k| !expired(k.label.exp, now));
    }

    /// Takes a signed label at `now`, after dropping expired ones: from a
    /// subscribed labeler (LP-60-R6), signed by it (R1), well formed (R2 to
    /// R5) and newer than the version kept (R7). Receiving the kept
    /// version again is not an error.
    ///
    /// # Errors
    /// The first rule the label breaks; on error nothing is kept from it.
    pub fn accept(&mut self, envelope: &[u8], now: Timestamp) -> Result<(), LabelError> {
        self.prune(now);
        let label = cose::unverified_payload(envelope)
            .ok()
            .and_then(|p| Label::decode(&p).ok())
            .ok_or(LabelError::Encoding)?;
        let kel = self
            .labelers
            .get(&label.labeler)
            .ok_or(LabelError::NotSubscribed)?;
        verify(kel, &label, envelope)?;
        let label = check(&label, now)?;
        let key = (label.labeler, label.subject);
        if let Some(old) = self.kept.get(&key) {
            newer(old, &label, envelope)?;
        }
        self.kept.insert(
            key,
            Kept {
                label,
                envelope: envelope.to_vec(),
            },
        );
        Ok(())
    }

    /// The labels that hide a card with signer `aid` and binding nullifier
    /// `n_bind` at `now` (LP-60-R8), for showing their labeler, reason,
    /// appeal text and status. The card is hidden when there is any.
    #[must_use]
    pub fn hiding(&self, aid: &Aid, n_bind: &Digest, now: Timestamp) -> Vec<&Checked> {
        self.kept
            .values()
            .map(|k| &k.label)
            .filter(|l| (l.subject == *aid || l.subject == *n_bind) && l.hides(now))
            .collect()
    }

    /// Whether `stub` is hidden at `now` (LP-60-R8).
    #[must_use]
    pub fn hides(&self, stub: &CardStub, now: Timestamp) -> bool {
        !self.hiding(&stub.aid, &stub.bind.n_bind, now).is_empty()
    }
}

/// Whether `label`, signed as `envelope`, may replace `old` (LP-60-R7).
fn newer(old: &Kept, label: &Checked, envelope: &[u8]) -> Result<(), LabelError> {
    match label.seq.cmp(&old.label.seq) {
        Ordering::Less => Err(LabelError::Stale),
        Ordering::Equal if old.envelope == envelope => Ok(()),
        Ordering::Equal => Err(LabelError::Conflict),
        Ordering::Greater if label.exp < old.label.exp => Err(LabelError::Shortened),
        Ordering::Greater => Ok(()),
    }
}
