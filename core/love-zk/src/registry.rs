//! The personhood registry (LP-31 §3): a CRDT set of registrations and the
//! sparse Merkle tree of each epoch.
//!
//! The state is the set of verified registrations an anchor holds; merging
//! two states is their union. Everything else is a function of that set:
//! which registration is active for a document nullifier, and the tree of
//! an epoch. Two anchors holding the same registrations therefore compute
//! the same root, whatever order the registrations arrived in.
//!
//! Verifying a registration's proof is the caller's (for mock registrations
//! [`crate::synthetic::verify`]); this module keeps what it proved.

use std::collections::{BTreeMap, BTreeSet};

use love_proto::records::{Digest, Timestamp};

use crate::smt::Tree;

/// The re-registration cooldown, in seconds: 90 days (LP-31-R19). It does
/// not depend on the epoch length.
pub const COOLDOWN: u64 = 90 * 24 * 3600;

/// The expiry of an entry whose document never expires (LP-31-R20).
pub const NEVER: Timestamp = u64::MAX;

/// What a verified registration proved: the registry keeps these.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Entry {
    /// The document nullifier.
    pub n_doc: Digest,
    /// The commitment C = H(s).
    pub c: Digest,
    /// The registry epoch the registration names.
    pub epoch: u64,
    /// When the document expires, as the proof showed, or [`NEVER`].
    pub exp: Timestamp,
}

/// Why a registry operation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryError {
    /// The epoch length is zero (LP-33-R19).
    EpochLength,
    /// The epoch starts after the last time a timestamp can hold.
    EpochRange,
}

impl RegistryError {
    /// The error code used in test vectors (LP-2-R5).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::EpochLength => "epoch-length",
            Self::EpochRange => "epoch-range",
        }
    }
}

impl core::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for RegistryError {}

/// A registration as the registry orders them for one document nullifier:
/// by epoch, then commitment, then expiry (LP-31-R19).
type Version = (u64, Digest, Timestamp);

/// The registry state of one anchor (LP-31 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registry {
    epoch_len: u64,
    entries: BTreeMap<Digest, BTreeSet<Version>>,
}

impl Registry {
    /// An empty registry for epochs of `epoch_len` seconds, the genesis
    /// `epoch`.
    ///
    /// # Errors
    /// [`RegistryError::EpochLength`] if `epoch_len` is zero.
    pub fn new(epoch_len: u64) -> Result<Self, RegistryError> {
        if epoch_len == 0 {
            return Err(RegistryError::EpochLength);
        }
        Ok(Self {
            epoch_len,
            entries: BTreeMap::new(),
        })
    }

    /// The epoch length in seconds.
    #[must_use]
    pub const fn epoch_len(&self) -> u64 {
        self.epoch_len
    }

    /// When `epoch` starts, in seconds since 1970 (LP-31-R18).
    ///
    /// # Errors
    /// [`RegistryError::EpochRange`] if that is after the last time a
    /// timestamp can hold.
    pub const fn start(&self, epoch: u64) -> Result<Timestamp, RegistryError> {
        match epoch.checked_mul(self.epoch_len) {
            Some(t) => Ok(t),
            None => Err(RegistryError::EpochRange),
        }
    }

    /// Adds a verified registration; merging two states inserts every
    /// entry of one into the other. Returns whether it was new.
    ///
    /// # Errors
    /// [`RegistryError::EpochRange`] if its epoch has no start time.
    pub fn insert(&mut self, e: Entry) -> Result<bool, RegistryError> {
        self.start(e.epoch)?;
        Ok(self
            .entries
            .entry(e.n_doc)
            .or_default()
            .insert((e.epoch, e.c, e.exp)))
    }

    /// The number of registrations held, active or not.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.values().map(BTreeSet::len).sum()
    }

    /// Whether the registry holds no registration.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The registration active for `n_doc` in `epoch`, expired or not
    /// (LP-31-R19).
    #[must_use]
    pub fn active(&self, n_doc: &Digest, epoch: u64) -> Option<Entry> {
        self.entries
            .get(n_doc)
            .and_then(|versions| self.walk(versions, epoch))
            .map(|&(epoch, c, exp)| Entry {
                n_doc: *n_doc,
                c,
                epoch,
                exp,
            })
    }

    /// The active version among `versions` in `epoch`: the first in order,
    /// replaced by each later one whose epoch starts at least
    /// [`COOLDOWN`] after the epoch of the one it replaces.
    fn walk<'a>(&self, versions: &'a BTreeSet<Version>, epoch: u64) -> Option<&'a Version> {
        versions
            .iter()
            .take_while(|v| v.0 <= epoch)
            .fold(None, |active: Option<&Version>, v| match active {
                // Both epochs have start times, so the product cannot
                // exceed the later one's.
                Some(a) if (v.0 - a.0) * self.epoch_len < COOLDOWN => Some(a),
                _ => Some(v),
            })
    }

    /// The tree of `epoch`: for every document nullifier, the commitment of
    /// its active registration, unless its document expired at or before
    /// the epoch's start (LP-31-R20, R21).
    ///
    /// # Errors
    /// [`RegistryError::EpochRange`] if `epoch` has no start time.
    pub fn tree(&self, epoch: u64) -> Result<Tree, RegistryError> {
        let start = self.start(epoch)?;
        let mut tree = Tree::new();
        for (n_doc, versions) in &self.entries {
            if let Some(&(_, c, _)) = self.walk(versions, epoch).filter(|v| v.2 > start) {
                tree.insert(*n_doc, c);
            }
        }
        Ok(tree)
    }
}
