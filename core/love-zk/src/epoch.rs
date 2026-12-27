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
    /// The number of leaves in the tree.
    pub count: u64,
    /// The sequence number of the epoch's reference trust-list state.
    pub trust: u64,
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
        count: root.count,
        trust: root.trust,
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
    let key = set.keys.get(&r.anchor).ok_or(EpochError::Stranger)?;
    cose::verify_payload(key, net, EpochRoot::NAME, envelope).map_err(|_| EpochError::Signature)?;
    let vote = Root {
        root: r.root,
        count: r.count,
        trust: r.trust,
    };
    Ok((r.epoch, r.anchor, vote))
}

/// The votes an anchor has seen, and the roots they make final
/// (LP-31-R28).
#[derive(Debug, Clone)]
pub struct Finality {
    set: AnchorSet,
    net: NetworkId,
    votes: BTreeMap<u64, BTreeMap<Digest, BTreeSet<Root>>>,
    floor: u64,
}

impl Finality {
    /// No votes yet, for the anchor set `set` of the network `net`.
    #[must_use]
    pub const fn new(set: AnchorSet, net: NetworkId) -> Self {
        Self {
            set,
            net,
            votes: BTreeMap::new(),
            floor: 0,
        }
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
        let (epoch, anchor, vote) = check(&self.set, &self.net, envelope)?;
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
        if votes.len() < 2 {
            votes.insert(vote);
        }
        Ok(epoch)
    }

    /// Drops the votes of every epoch before `epoch`, for example once
    /// `epoch` is final, and refuses votes for them from then on.
    pub fn forget_before(&mut self, epoch: u64) {
        self.floor = self.floor.max(epoch);
        self.votes = self.votes.split_off(&self.floor);
    }

    /// The number of votes held, counting each anchor's roots per epoch.
    #[must_use]
    pub fn held(&self) -> usize {
        self.votes
            .values()
            .flat_map(BTreeMap::values)
            .map(BTreeSet::len)
            .sum()
    }

    /// The final root of `epoch`, if any (LP-31-R28): the root that
    /// ⌊2n/3⌋ + 1 distinct anchors signed, none of the anchors that signed two
    /// different roots counting.
    #[must_use]
    pub fn final_root(&self, epoch: u64) -> Option<Root> {
        let mut tally: BTreeMap<Root, usize> = BTreeMap::new();
        for votes in self.votes.get(&epoch)?.values() {
            if let [vote] = votes.iter().collect::<Vec<_>>()[..] {
                *tally.entry(*vote).or_default() += 1;
            }
        }
        let quorum = self.set.quorum();
        tally
            .into_iter()
            .find(|(_, n)| *n >= quorum)
            .map(|(root, _)| root)
    }

    /// The latest epoch with a final root, and that root.
    #[must_use]
    pub fn latest_final(&self) -> Option<(u64, Root)> {
        self.votes
            .keys()
            .rev()
            .find_map(|&e| self.final_root(e).map(|r| (e, r)))
    }
}
