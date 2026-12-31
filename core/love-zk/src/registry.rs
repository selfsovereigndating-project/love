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

use crate::{smt::Tree, state::State};

/// The re-registration cooldown, in seconds: 90 days (LP-31-R19). It does
/// not depend on the epoch length.
pub const COOLDOWN: u64 = 90 * 24 * 3600;

/// The most entries one catch-up batch may hold (LP-31-R29).
pub const MAX_CATCH_UP: usize = 1024;

/// The most entries one catch-up batch may hold for one document.
pub const MAX_CATCH_UP_PER_DOC: usize = 16;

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
    /// The key hash of the document signer (LP-33-R3), if the registration
    /// discloses it (LP-31-R23).
    pub issuer: Option<Digest>,
}

/// Why a registry operation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryError {
    /// The epoch length is zero (LP-33-R19).
    EpochLength,
    /// The epoch starts after the last time a timestamp can hold.
    EpochRange,
    /// A client record does not name the next epoch to start (LP-31-R9).
    WrongEpoch,
    /// An entry names an epoch whose root is final (LP-31-R29).
    Sealed,
    /// The entries do not give the final root they were meant to reach.
    RootMismatch,
    /// A catch-up batch holds more than [`MAX_CATCH_UP`] entries.
    Batch,
}

impl RegistryError {
    /// The error code used in test vectors (LP-2-R5).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::EpochLength => "epoch-length",
            Self::EpochRange => "epoch-range",
            Self::WrongEpoch => "wrong-epoch",
            Self::Sealed => "sealed-epoch",
            Self::RootMismatch => "root-mismatch",
            Self::Batch => "batch-size",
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
/// by epoch, then commitment, then expiry, then issuer (LP-31-R19).
type Version = (u64, Digest, Timestamp, Option<Digest>);

/// The registry state of one anchor (LP-31 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registry {
    epoch_len: u64,
    entries: BTreeMap<Digest, BTreeSet<Version>>,
    revoked: BTreeMap<Digest, u64>,
    /// Entries naming this epoch or an earlier one come from other anchors
    /// only to reach a final root (LP-31-R29).
    sealed: Option<u64>,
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
            revoked: BTreeMap::new(),
            sealed: None,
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
            .insert((e.epoch, e.c, e.exp, e.issuer)))
    }

    /// The next epoch to start at time `now`, the only one a client record
    /// may name (LP-31-R9).
    ///
    /// # Errors
    /// [`RegistryError::EpochRange`] if it has no start time.
    pub fn next_epoch(&self, now: Timestamp) -> Result<u64, RegistryError> {
        let next = (now / self.epoch_len)
            .checked_add(1)
            .ok_or(RegistryError::EpochRange)?;
        self.start(next).map(|_| next)
    }

    /// Takes a verified client registration at time `now`: it must name the
    /// next epoch to start (LP-31-R9). Returns whether it was new.
    ///
    /// # Errors
    /// [`RegistryError::WrongEpoch`] if it names another epoch, and as
    /// [`Registry::next_epoch`].
    pub fn admit(&mut self, e: Entry, now: Timestamp) -> Result<bool, RegistryError> {
        if e.epoch != self.next_epoch(now)? {
            return Err(RegistryError::WrongEpoch);
        }
        self.insert(e)
    }

    /// Takes an entry from another anchor at time `now` (LP-31-R9, R29).
    /// Returns whether it was new.
    ///
    /// # Errors
    /// [`RegistryError::Sealed`] if it names a sealed epoch,
    /// [`RegistryError::WrongEpoch`] if it names one after the next to
    /// start, and as [`Registry::next_epoch`] and [`Registry::insert`].
    pub fn merge(&mut self, e: Entry, now: Timestamp) -> Result<bool, RegistryError> {
        if self.sealed.is_some_and(|s| e.epoch <= s) {
            return Err(RegistryError::Sealed);
        }
        if e.epoch > self.next_epoch(now)? {
            return Err(RegistryError::WrongEpoch);
        }
        self.insert(e)
    }

    /// Seals `epoch` and every earlier one, once its root is final
    /// (LP-31-R29): an epoch this anchor signed stays open until then.
    pub fn seal(&mut self, epoch: u64) {
        self.sealed = Some(self.sealed.map_or(epoch, |s| s.max(epoch)));
    }

    /// Whether this registry holds `e`.
    #[must_use]
    pub fn holds(&self, e: &Entry) -> bool {
        self.entries
            .get(&e.n_doc)
            .is_some_and(|v| v.contains(&(e.epoch, e.c, e.exp, e.issuer)))
    }

    /// The latest sealed epoch.
    #[must_use]
    pub const fn sealed(&self) -> Option<u64> {
        self.sealed
    }

    /// Catches up to `root` and `state`, final for `epoch` (LP-31-R29,
    /// R37, R42), with `entries`, those the anchor that signed them held
    /// for epochs `from` to `epoch` when it signed: the entries of those
    /// epochs held here are dropped, and of those sent, only the ones the
    /// final root and state need are taken. For each document, entries are
    /// left out, the latest first, while leaving one out keeps the
    /// document's leaf and active entry in `epoch`, computed from the
    /// entries kept and this registry's own of other epochs, so every entry
    /// taken changes one of them, and of two that give the same leaf the
    /// earlier is kept. A registration that missed the final epoch it
    /// names is therefore dropped (LP-31-R9, R40). Then seals `epoch`.
    /// Returns how many entries were added; nothing changes on an error.
    ///
    /// `from` may be at or before the latest sealed epoch: the caller
    /// starts there only to reach the latest final root when its chain
    /// does not hold that sealed epoch (LP-31-R29, R40).
    ///
    /// # Errors
    /// [`RegistryError::WrongEpoch`] if an entry names an epoch outside
    /// `from` to `epoch`; [`RegistryError::Batch`] if the final root and
    /// state need more than [`MAX_CATCH_UP`] of the entries, or more than
    /// [`MAX_CATCH_UP_PER_DOC`] of one document's are on its walk to the
    /// active entry, however many were sent; [`RegistryError::Sealed`] if `epoch` is before the
    /// latest sealed epoch; [`RegistryError::RootMismatch`] if the entries
    /// do not give `root` and `state`; and as [`Registry::start`].
    pub fn catch_up(
        &mut self,
        entries: &[Entry],
        from: u64,
        epoch: u64,
        root: &Digest,
        state: &Digest,
    ) -> Result<usize, RegistryError> {
        if entries.iter().any(|e| e.epoch < from || e.epoch > epoch) {
            return Err(RegistryError::WrongEpoch);
        }
        let mut docs: BTreeMap<Digest, BTreeSet<Version>> = BTreeMap::new();
        for e in entries {
            docs.entry(e.n_doc)
                .or_default()
                .insert((e.epoch, e.c, e.exp, e.issuer));
        }
        if self.sealed.is_some_and(|s| epoch < s) {
            return Err(RegistryError::Sealed);
        }
        let start = self.start(epoch)?;
        let mut base = self.clone();
        for versions in base.entries.values_mut() {
            versions.retain(|v| !(from..=epoch).contains(&v.0));
        }
        let mut next = base.clone();
        let mut added = 0;
        let mut taken = 0;
        for (n_doc, mut kept) in docs {
            let own = base.entries.get(&n_doc).cloned().unwrap_or_default();
            // An entry off the walk to the active one never changes it:
            // leave those out first, so that the search below stays small.
            let mut all = own.clone();
            all.extend(&kept);
            let walked = walk_of(base.epoch_len, &all, epoch);
            kept.retain(|v| walked.contains(v));
            // The limits apply to what the final root and state can need,
            // not to what was sent (LP-31-R37).
            if kept.len() > MAX_CATCH_UP_PER_DOC {
                return Err(RegistryError::Batch);
            }
            // What the final root and state hold of the document: its leaf
            // and its active entry, expired, revoked or not (LP-31-R42).
            let held = |sent: &BTreeSet<Version>| {
                let mut all = own.clone();
                all.extend(sent);
                (
                    base.leaf(&all, epoch, start),
                    base.walk(&all, epoch).copied(),
                )
            };
            // Leave out, one at a time and the latest first, entries
            // neither needs: an entry that changes nothing of `epoch`
            // could still change a later epoch's.
            while let Some(v) = kept.iter().rev().copied().find(|v| {
                let mut without = kept.clone();
                without.remove(v);
                held(&without) == held(&kept)
            }) {
                kept.remove(&v);
            }
            taken += kept.len();
            if taken > MAX_CATCH_UP {
                return Err(RegistryError::Batch);
            }
            added += kept
                .iter()
                .filter(|v| !self.entries.get(&n_doc).is_some_and(|o| o.contains(v)))
                .count();
            next.entries.entry(n_doc).or_default().extend(kept);
        }
        next.entries.retain(|_, v| !v.is_empty());
        // Every entry names `epoch` or earlier, which has a start, so the
        // tree of `epoch` can be built.
        if !next.gives(epoch, root, state) {
            return Err(RegistryError::RootMismatch);
        }
        next.seal(epoch);
        *self = next;
        Ok(added)
    }

    /// Restores what this anchor held for epochs `from` to `epoch` when it
    /// signed `root` and `state`, now final for `epoch` (LP-31-R37, R42):
    /// its entries of those epochs become `entries`, which it verified
    /// itself, so no batch limit applies. Then seals `epoch`; nothing
    /// changes on an error.
    ///
    /// # Errors
    /// As [`Registry::catch_up`], but never [`RegistryError::Batch`].
    pub fn restore(
        &mut self,
        entries: &[Entry],
        from: u64,
        epoch: u64,
        root: &Digest,
        state: &Digest,
    ) -> Result<(), RegistryError> {
        if entries.iter().any(|e| e.epoch < from || e.epoch > epoch) {
            return Err(RegistryError::WrongEpoch);
        }
        if self.sealed.is_some_and(|s| epoch < s) {
            return Err(RegistryError::Sealed);
        }
        self.start(epoch)?;
        let mut next = self.clone();
        for versions in next.entries.values_mut() {
            versions.retain(|v| !(from..=epoch).contains(&v.0));
        }
        for e in entries {
            next.entries
                .entry(e.n_doc)
                .or_default()
                .insert((e.epoch, e.c, e.exp, e.issuer));
        }
        next.entries.retain(|_, v| !v.is_empty());
        if !next.gives(epoch, root, state) {
            return Err(RegistryError::RootMismatch);
        }
        next.seal(epoch);
        *self = next;
        Ok(())
    }

    /// Once `root` and `state` are final for `epoch` and this registry's
    /// own (LP-31-R42),
    /// drops for each document nullifier the entries of `epoch` or earlier
    /// other than the one active in `epoch` (LP-31-R30), and seals
    /// `epoch` so that they cannot come back. Returns how many were
    /// dropped.
    ///
    /// # Errors
    /// [`RegistryError::RootMismatch`] if `root` and `state` are not this
    /// registry's of `epoch`, and as [`Registry::tree`].
    pub fn prune(
        &mut self,
        epoch: u64,
        root: &Digest,
        state: &Digest,
    ) -> Result<usize, RegistryError> {
        self.tree(epoch)?;
        if !self.gives(epoch, root, state) {
            return Err(RegistryError::RootMismatch);
        }
        // A final epoch is sealed, so pruned entries cannot come back.
        self.seal(epoch);
        let before = self.len();
        for versions in self.entries.values_mut() {
            let keep = active_version(self.epoch_len, versions, epoch).copied();
            versions.retain(|v| v.0 > epoch || Some(*v) == keep);
        }
        Ok(before - self.len())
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
            .map(|&(epoch, c, exp, issuer)| Entry {
                n_doc: *n_doc,
                c,
                epoch,
                exp,
                issuer,
            })
    }

    /// The active version among `versions` in `epoch`: the first in order,
    /// replaced by each later one whose epoch starts at least
    /// [`COOLDOWN`] after the epoch of the one it replaces.
    fn walk<'a>(&self, versions: &'a BTreeSet<Version>, epoch: u64) -> Option<&'a Version> {
        active_version(self.epoch_len, versions, epoch)
    }

    /// Records that the document signer with key hash `issuer` is revoked
    /// from `epoch` on (LP-31-R24). Revocations never lapse; merging keeps
    /// the earliest epoch recorded for a key.
    ///
    /// # Errors
    /// [`RegistryError::EpochRange`] if `epoch` has no start time.
    pub fn revoke(&mut self, issuer: Digest, epoch: u64) -> Result<(), RegistryError> {
        self.start(epoch)?;
        let from = self.revoked.entry(issuer).or_insert(epoch);
        *from = (*from).min(epoch);
        Ok(())
    }

    /// The first epoch whose reference state is a trust-list state that
    /// takes effect at `effective` and was logged at `logged` (LP-31-R9,
    /// R25): the first that starts no earlier than `effective` and at least
    /// one epoch length after `logged`.
    ///
    /// # Errors
    /// [`RegistryError::EpochRange`] if that epoch has no start time.
    pub fn first_epoch(
        &self,
        effective: Timestamp,
        logged: Timestamp,
    ) -> Result<u64, RegistryError> {
        let t = logged
            .checked_add(self.epoch_len)
            .ok_or(RegistryError::EpochRange)?
            .max(effective);
        let k = t.div_ceil(self.epoch_len);
        self.start(k).map(|_| k)
    }

    /// Whether this registry gives `root` and `state` for `epoch`.
    fn gives(&self, epoch: u64, root: &Digest, state: &Digest) -> bool {
        self.tree(epoch).map(|t| t.root()) == Ok(*root) && self.state(epoch) == Ok(*state)
    }

    /// The state digest of `epoch` (LP-31-R42): of every document's active
    /// entry in `epoch`, whether it expired or its issuer is revoked.
    ///
    /// # Errors
    /// [`RegistryError::EpochRange`] if `epoch` has no start time.
    pub fn state(&self, epoch: u64) -> Result<Digest, RegistryError> {
        self.start(epoch)?;
        let mut state = State::new();
        for (n_doc, versions) in &self.entries {
            if let Some(&(named, c, exp, issuer)) = self.walk(versions, epoch) {
                state.add(&Entry {
                    n_doc: *n_doc,
                    c,
                    epoch: named,
                    exp,
                    issuer,
                });
            }
        }
        Ok(state.digest())
    }

    /// The tree of `epoch`: for every document nullifier, the commitment of
    /// its active registration, unless its document expired at or before
    /// the epoch's start or its issuer is revoked from that epoch or an
    /// earlier one (LP-31-R20, R21, R24).
    ///
    /// # Errors
    /// [`RegistryError::EpochRange`] if `epoch` has no start time.
    pub fn tree(&self, epoch: u64) -> Result<Tree, RegistryError> {
        let start = self.start(epoch)?;
        let mut tree = Tree::new();
        for (n_doc, versions) in &self.entries {
            if let Some(c) = self.leaf(versions, epoch, start) {
                tree.insert(*n_doc, c);
            }
        }
        Ok(tree)
    }

    /// The leaf value of a document with `versions` in `epoch`, which
    /// starts at `start`: the commitment of its active entry, unless that
    /// entry has expired or its issuer is revoked.
    fn leaf(&self, versions: &BTreeSet<Version>, epoch: u64, start: Timestamp) -> Option<Digest> {
        let revoked = |issuer: &Option<Digest>| {
            issuer
                .and_then(|i| self.revoked.get(&i))
                .is_some_and(|&from| from <= epoch)
        };
        self.walk(versions, epoch)
            .filter(|v| v.2 > start && !revoked(&v.3))
            .map(|v| v.1)
    }
}

/// The versions [`active_version`] passes through up to `epoch`, each
/// active in turn.
fn walk_of(epoch_len: u64, versions: &BTreeSet<Version>, epoch: u64) -> BTreeSet<Version> {
    let mut walked = BTreeSet::new();
    let mut active: Option<&Version> = None;
    for v in versions.iter().take_while(|v| v.0 <= epoch) {
        // As in `active_version`.
        if active.is_none_or(|a| (v.0 - a.0) * epoch_len >= COOLDOWN) {
            active = Some(v);
            walked.insert(*v);
        }
    }
    walked
}

/// The active version among `versions`, for epochs of `epoch_len`
/// seconds, in `epoch`: the first in order, replaced by each later one
/// whose epoch starts at least [`COOLDOWN`] after the epoch of the one it
/// replaces.
fn active_version(epoch_len: u64, versions: &BTreeSet<Version>, epoch: u64) -> Option<&Version> {
    versions
        .iter()
        .take_while(|v| v.0 <= epoch)
        .fold(None, |active: Option<&Version>, v| match active {
            // Both epochs have start times, so the product cannot exceed
            // the later one's.
            Some(a) if (v.0 - a.0) * epoch_len < COOLDOWN => Some(a),
            _ => Some(v),
        })
}
