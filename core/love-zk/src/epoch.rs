//! Signed epoch roots and their finality (LP-31-R26 to R28).
//!
//! Each anchor of the network's anchor set signs, once per epoch, the root
//! of its registry tree as an `epoch-root` record. A root is final once
//! ⌊2n/3⌋ + 1 distinct anchors of the n in the set have signed records that
//! agree on the root, the leaf count and the reference trust-list state. An
//! anchor that signs two different roots for one epoch counts for neither.

use std::collections::{BTreeMap, BTreeSet};

use love_crypto::sig::{ClassicalSigner, CompositePublicKey, CompositeSigningKey};
use love_proto::{
    Record, cose,
    dht::node_id,
    records::{CompositeKey, Digest, EpochRoot, Genesis, Header, NetworkId},
    schema::Bytes,
};

use crate::network::anchor_key;

/// The record version of `epoch-root` headers.
pub const VERSION: u64 = 1;

/// Why an `epoch-root` record was refused (LP-31-R26, R28).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpochError {
    /// The envelope or its payload is not a well-formed `epoch-root`.
    Malformed,
    /// The header has the wrong version or network, a `seq` other than 0,
    /// or an `exp`.
    Header,
    /// The signing key is not in the anchor set.
    Stranger,
    /// The signature does not verify under the named anchor's key.
    Signature,
    /// The signer's key is outside the node-key profile (when signing).
    Key,
    /// The record names an epoch that has not started (LP-31-R26).
    Early,
    /// The record names an epoch whose votes were forgotten.
    Stale,
}

impl EpochError {
    /// The error code used in test vectors (LP-2-R5).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Header => "bad-header",
            Self::Stranger => "stranger",
            Self::Signature => "bad-signature",
            Self::Key => "bad-key",
            Self::Early => "early-epoch",
            Self::Stale => "stale-epoch",
        }
    }
}

impl core::fmt::Display for EpochError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for EpochError {}

/// What a final root, or one anchor's vote, says about an epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Root {
    /// The registry root.
    pub root: Digest,
    /// The state digest of the epoch (LP-31-R42).
    pub state: Digest,
    /// The number of leaves in the tree.
    pub count: u64,
    /// The sequence number of the epoch's reference trust-list state.
    pub trust: u64,
    /// The last final epoch the tree builds on, if any (LP-31-R40).
    pub base: Option<u64>,
}

/// The anchors whose signatures count (LP-31-R27), by node ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorSet {
    keys: BTreeMap<Digest, CompositePublicKey>,
}

impl AnchorSet {
    /// The anchor set of `keys`; keys outside the node-key profile are left
    /// out, as genesis policy refuses them anyway (LP-33-R26).
    #[must_use]
    pub fn new(keys: &[CompositeKey]) -> Self {
        Self {
            keys: keys
                .iter()
                .filter_map(|k| anchor_key(k).map(|pk| (node_id(k), pk)))
                .collect(),
        }
    }

    /// The initial anchor set of a genesis (LP-33-R26).
    #[must_use]
    pub fn of(genesis: &Genesis) -> Self {
        Self::new(&genesis.anchors.keys)
    }

    /// The number of anchors, n.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether the set is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The number of distinct anchors that make a root final: ⌊2n/3⌋ + 1
    /// (LP-31-R28), so any two quorums share more than n/3 anchors, and an
    /// empty set finalises nothing.
    #[must_use]
    pub fn quorum(&self) -> usize {
        2 * self.len() / 3 + 1
    }

    /// Whether the anchor with node ID `node` is in the set.
    #[must_use]
    pub fn contains(&self, node: &Digest) -> bool {
        self.keys.contains_key(node)
    }

    /// The node IDs of the set, in ascending order: as big-endian
    /// integers (LP-31-R45).
    pub fn nodes(&self) -> impl Iterator<Item = &Digest> {
        self.keys.keys()
    }

    /// The public key of the anchor with node ID `node`.
    pub(crate) fn key(&self, node: &Digest) -> Option<&CompositePublicKey> {
        self.keys.get(node)
    }
}

/// The record form of a public key.
fn composite_key(public: &CompositePublicKey) -> CompositeKey {
    CompositeKey {
        alg: cose::sig_alg_id(public.alg()),
        pk: Bytes(public.as_bytes().to_vec()),
    }
}

/// Signs, with the anchor key `signer`, the root `root` of `epoch` on `net`
/// (LP-31-R26).
///
/// # Errors
/// [`EpochError::Key`] for a key outside the node-key profile, and
/// [`EpochError::Signature`] if signing fails.
pub fn sign<C: ClassicalSigner>(
    signer: &CompositeSigningKey<C>,
    net: &NetworkId,
    epoch: u64,
    root: Root,
) -> Result<Vec<u8>, EpochError> {
    let key = composite_key(&signer.public_key());
    anchor_key(&key).ok_or(EpochError::Key)?;
    let record = EpochRoot {
        hdr: Header {
            v: VERSION,
            net: *net,
            seq: 0,
            exp: None,
        },
        epoch,
        root: root.root,
        state: root.state,
        count: root.count,
        trust: root.trust,
        base: root.base,
        anchor: node_id(&key),
    };
    cose::sign(signer, net, &record).map_err(|_| EpochError::Signature)
}

/// Checks a signed `epoch-root` on `net` from an anchor of `set`
/// (LP-31-R26, R28) and returns the epoch, the signing anchor's node ID
/// and its vote. The cheap checks run before the signature.
///
/// # Errors
/// Every [`EpochError`] but [`EpochError::Key`].
pub fn check(
    set: &AnchorSet,
    net: &NetworkId,
    envelope: &[u8],
) -> Result<(u64, Digest, Root), EpochError> {
    let payload = cose::unverified_payload(envelope).map_err(|_| EpochError::Malformed)?;
    let r = EpochRoot::decode(&payload).map_err(|_| EpochError::Malformed)?;
    if r.hdr.v != VERSION || r.hdr.net != *net || r.hdr.seq != 0 || r.hdr.exp.is_some() {
        return Err(EpochError::Header);
    }
    // A root builds only on an earlier epoch (LP-31-R40).
    if r.base.is_some_and(|b| b >= r.epoch) {
        return Err(EpochError::Malformed);
    }
    let key = set.keys.get(&r.anchor).ok_or(EpochError::Stranger)?;
    cose::verify_payload(key, net, EpochRoot::NAME, envelope).map_err(|_| EpochError::Signature)?;
    let vote = Root {
        root: r.root,
        state: r.state,
        count: r.count,
        trust: r.trust,
        base: r.base,
    };
    Ok((r.epoch, r.anchor, vote))
}

/// The votes an anchor has seen, and the roots they make final
/// (LP-31-R28).
#[derive(Debug, Clone)]
pub struct Finality {
    set: AnchorSet,
    net: NetworkId,
    check: Check,
    votes: BTreeMap<u64, BTreeMap<Digest, BTreeMap<Root, Vec<u8>>>>,
    /// The records already checked and held, with what they say: anchors
    /// pass the same records on again and again (LP-31-R36), and a record
    /// checked once need not be checked again.
    held: BTreeMap<Vec<u8>, (u64, Digest, Root)>,
    /// For each epoch with a final root, that root and ⌊2n/3⌋ + 1 records
    /// that make it final, in anchor order: its certificate, which stands
    /// whatever its signers sign later (LP-31-R28).
    certs: BTreeMap<u64, Cert>,
    /// The epoch whose certificate is kept below the floor whatever else
    /// is dropped: the anchor's sealed base (LP-31-R28).
    kept: Option<u64>,
    floor: u64,
}

/// A certificate: a final root, ⌊2n/3⌋ + 1 records that make it final and
/// their anchors, both in anchor order (LP-31-R28).
#[derive(Debug, Clone)]
struct Cert {
    root: Root,
    records: Vec<Vec<u8>>,
    signers: Vec<Digest>,
}

/// How a [`Finality`] checks a signed `epoch-root`: [`check`], or a
/// stand-in with the same contract in simulations.
pub type Check = fn(&AnchorSet, &NetworkId, &[u8]) -> Result<(u64, Digest, Root), EpochError>;

impl Finality {
    /// No votes yet, for the anchor set `set` of the network `net`.
    #[must_use]
    pub const fn new(set: AnchorSet, net: NetworkId) -> Self {
        Self::checking_with(set, net, check)
    }

    const fn checking_with(set: AnchorSet, net: NetworkId, check: Check) -> Self {
        Self {
            set,
            net,
            check,
            votes: BTreeMap::new(),
            held: BTreeMap::new(),
            certs: BTreeMap::new(),
            kept: None,
            floor: 0,
        }
    }

    /// As [`Finality::new`], checking records with `check` instead of
    /// [`check`]: simulations of many anchors use a cheap stand-in. Only
    /// with the `simulation` feature, which this crate's tests turn on:
    /// a stand-in would let unsigned votes make a root final.
    #[cfg(feature = "simulation")]
    #[must_use]
    pub const fn with_check(set: AnchorSet, net: NetworkId, check: Check) -> Self {
        Self::checking_with(set, net, check)
    }

    /// The anchor set.
    #[must_use]
    pub const fn set(&self) -> &AnchorSet {
        &self.set
    }

    /// Checks a signed `epoch-root` and records its vote; returns its
    /// epoch. `started` is the latest epoch that has started: no anchor
    /// signs a later one (LP-31-R26), so votes are held only for epochs
    /// that have begun, and at most two roots per anchor and epoch, since
    /// a second already rules the anchor out (LP-31-R28).
    ///
    /// # Errors
    /// [`EpochError::Early`] for an epoch after `started`,
    /// [`EpochError::Stale`] for one before [`Finality::forget_before`]
    /// was last called with, and as [`check`].
    pub fn add(&mut self, envelope: &[u8], started: u64) -> Result<u64, EpochError> {
        if let Some(&(epoch, ..)) = self.held.get(envelope) {
            return Ok(epoch);
        }
        let (epoch, anchor, vote) = (self.check)(&self.set, &self.net, envelope)?;
        if epoch > started {
            return Err(EpochError::Early);
        }
        if epoch < self.floor {
            return Err(EpochError::Stale);
        }
        let votes = self
            .votes
            .entry(epoch)
            .or_default()
            .entry(anchor)
            .or_default();
        // Only the record kept is remembered: an anchor may sign one vote
        // any number of times, each signature different.
        if votes.len() < 2
            && let std::collections::btree_map::Entry::Vacant(v) = votes.entry(vote)
        {
            v.insert(envelope.to_vec());
            self.held.insert(envelope.to_vec(), (epoch, anchor, vote));
        }
        // A new quorum counts no anchor that signed two roots; once one
        // forms, its certificate stands (LP-31-R28).
        if !self.certs.contains_key(&epoch)
            && let Some(cert) = self.tally(epoch)
        {
            self.certs.insert(epoch, cert);
        }
        Ok(epoch)
    }

    /// Takes `records`, signed `epoch-root`s another anchor sent together
    /// in answer to a roots request for `epoch` (LP-31-R36), as a
    /// certificate: if ⌊2n/3⌋ + 1 of them, from distinct anchors of the
    /// set, sign one root of `epoch`, that root is final, whatever else
    /// those anchors signed (LP-31-R28). `started` is the latest epoch
    /// that has started. Unlike [`Finality::add`], this takes an epoch
    /// before the floor too, so that an anchor learns a base the others
    /// built on long ago. Returns whether `epoch` has a certificate now.
    pub fn certify(&mut self, epoch: u64, records: &[Vec<u8>], started: u64) -> bool {
        if self.certs.contains_key(&epoch) {
            return true;
        }
        if epoch > started {
            return false;
        }
        let mut tally: BTreeMap<Root, BTreeMap<Digest, &Vec<u8>>> = BTreeMap::new();
        for envelope in records {
            let checked = self
                .held
                .get(envelope)
                .copied()
                .map_or_else(|| (self.check)(&self.set, &self.net, envelope), Ok);
            if let Ok((e, anchor, vote)) = checked
                && e == epoch
            {
                tally.entry(vote).or_default().insert(anchor, envelope);
            }
        }
        let quorum = self.set.quorum();
        let Some((root, signed)) = tally.into_iter().find(|(_, s)| s.len() >= quorum) else {
            return false;
        };
        let (signers, records) = signed
            .into_iter()
            .take(quorum)
            .map(|(a, r)| (a, r.clone()))
            .unzip();
        self.certs.insert(
            epoch,
            Cert {
                root,
                records,
                signers,
            },
        );
        true
    }

    /// The root that ⌊2n/3⌋ + 1 distinct anchors signed, none of the
    /// anchors that signed two different roots counting, with their
    /// records in anchor order.
    fn tally(&self, epoch: u64) -> Option<Cert> {
        let mut tally: BTreeMap<Root, Vec<(Digest, &Vec<u8>)>> = BTreeMap::new();
        for (anchor, votes) in self.votes.get(&epoch).into_iter().flatten() {
            if let [(vote, envelope)] = votes.iter().collect::<Vec<_>>()[..] {
                tally.entry(*vote).or_default().push((*anchor, envelope));
            }
        }
        let quorum = self.set.quorum();
        tally
            .into_iter()
            .find(|(_, records)| records.len() >= quorum)
            .map(|(root, records)| {
                let (signers, records) = records[..quorum]
                    .iter()
                    .map(|(a, r)| (*a, (*r).clone()))
                    .unzip();
                Cert {
                    root,
                    records,
                    signers,
                }
            })
    }

    /// Keeps the certificate of `epoch`, the anchor's sealed base, when
    /// [`Finality::forget_before`] drops those of earlier epochs
    /// (LP-31-R28).
    pub const fn keep(&mut self, epoch: Option<u64>) {
        self.kept = epoch;
    }

    /// Drops the votes of every epoch before `epoch`, for example once
    /// `epoch` is final, and refuses votes for them from then on. Of the
    /// certificates of those epochs it keeps the latest, which may be the
    /// base later roots build on, and the one [`Finality::keep`] names
    /// (LP-31-R28, R36, R40).
    pub fn forget_before(&mut self, epoch: u64) {
        self.floor = self.floor.max(epoch);
        self.votes = self.votes.split_off(&self.floor);
        let floor = self.floor;
        self.held.retain(|_, (e, ..)| *e >= floor);
        let mut older = core::mem::take(&mut self.certs);
        self.certs = older.split_off(&floor);
        let kept = self.kept.and_then(|k| older.remove_entry(&k));
        self.certs.extend(older.pop_last());
        self.certs.extend(kept);
    }

    /// The number of votes held, counting each anchor's roots per epoch.
    #[must_use]
    pub fn held(&self) -> usize {
        self.votes
            .values()
            .flat_map(BTreeMap::values)
            .map(BTreeMap::len)
            .sum()
    }

    /// The final root of `epoch`, if any (LP-31-R28): the root of its
    /// certificate, which ⌊2n/3⌋ + 1 distinct anchors signed, none of the
    /// anchors that had signed two different roots counting when it
    /// formed here, or taken whole from another anchor
    /// ([`Finality::certify`]). It must name `trust`, the sequence number
    /// of the epoch's reference trust-list state: a root naming another is
    /// never final (LP-31-R9).
    #[must_use]
    pub fn final_root(&self, epoch: u64, trust: u64) -> Option<Root> {
        self.quorum(epoch, trust).map(|(root, _)| root)
    }

    /// The final root of `epoch` as [`Finality::final_root`] finds it, with
    /// ⌊2n/3⌋ + 1 records that make it final, in anchor order
    /// (LP-31-R38).
    #[must_use]
    pub fn quorum(&self, epoch: u64, trust: u64) -> Option<(Root, Vec<Vec<u8>>)> {
        self.certs
            .get(&epoch)
            .filter(|c| c.root.trust == trust)
            .map(|c| (c.root, c.records.clone()))
    }

    /// The anchors whose single vote for `epoch` is `root`, and those of
    /// its certificate, held even once the votes are dropped, so that an
    /// anchor can still catch up to an old final root (LP-31-R37).
    #[must_use]
    pub fn signers(&self, epoch: u64, root: &Root) -> Vec<Digest> {
        let mut signers: BTreeSet<Digest> = self
            .votes
            .get(&epoch)
            .into_iter()
            .flatten()
            .filter(|(_, v)| v.len() == 1 && v.contains_key(root))
            .map(|(anchor, _)| *anchor)
            .collect();
        if let Some(c) = self.certs.get(&epoch).filter(|c| c.root == *root) {
            signers.extend(&c.signers);
        }
        signers.into_iter().collect()
    }

    /// Whether `envelope`, a record that checks, is a vote for `epoch`
    /// that counts for finality: its anchor signed that root and no other
    /// for that epoch (LP-31-R28).
    #[must_use]
    pub fn counts(&self, epoch: u64, envelope: &[u8]) -> bool {
        let Ok((e, anchor, vote)) = (self.check)(&self.set, &self.net, envelope) else {
            return false;
        };
        e == epoch
            && self
                .votes
                .get(&epoch)
                .and_then(|v| v.get(&anchor))
                .is_some_and(|roots| roots.len() == 1 && roots.contains_key(&vote))
    }

    /// The epochs with votes or a certificate held.
    #[must_use]
    pub fn epochs(&self) -> Vec<u64> {
        let mut epochs: Vec<u64> = self
            .votes
            .keys()
            .chain(self.certs.keys())
            .copied()
            .collect();
        epochs.sort_unstable();
        epochs.dedup();
        epochs
    }

    /// The records held for `epoch` (LP-31-R36): those of its certificate
    /// first, if it has one, then the others, at most two per anchor, in
    /// anchor and root order.
    #[must_use]
    pub fn records(&self, epoch: u64) -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = self
            .certs
            .get(&epoch)
            .map(|c| c.records.clone())
            .unwrap_or_default();
        for r in self
            .votes
            .get(&epoch)
            .into_iter()
            .flat_map(BTreeMap::values)
            .flat_map(BTreeMap::values)
        {
            if !out.contains(r) {
                out.push(r.clone());
            }
        }
        out
    }
}
