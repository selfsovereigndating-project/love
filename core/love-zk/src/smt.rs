//! The registry's sparse Merkle tree (LP-31-R21, R22).
//!
//! Keys are 256-bit digests, read from their most significant bit down: a 0
//! bit goes left, a 1 bit right. An empty subtree hashes to 32 zero bytes, a
//! subtree holding one leaf hashes to that leaf's hash wherever it sits, and
//! any other subtree hashes its two halves. The root therefore depends only
//! on the set of leaves, never on the order they were inserted in, and a
//! proof is as long as the leaf is deep, about log2 of the leaf count.

use std::collections::BTreeMap;

use love_crypto::hash::blake3;
use love_proto::records::Digest;

/// The hash of an empty subtree, and the root of an empty tree.
pub const EMPTY: Digest = [0; 32];

/// Domain-separation tag of leaf hashes.
const LEAF_TAG: &[u8] = b"love/v1/registry-leaf";

/// Domain-separation tag of internal node hashes.
const NODE_TAG: &[u8] = b"love/v1/registry-node";

/// The number of bits in a key, and so the deepest a leaf can sit.
pub const KEY_BITS: usize = 256;

/// The hash of the leaf holding `value` under `key`.
#[must_use]
pub fn leaf_hash(key: &Digest, value: &Digest) -> Digest {
    blake3(&[LEAF_TAG, key, value].concat())
}

/// The hash of an internal node with children `left` and `right`.
#[must_use]
pub fn node_hash(left: &Digest, right: &Digest) -> Digest {
    blake3(&[NODE_TAG, left, right].concat())
}

/// Bit `i` of `key`, counted from the most significant bit of its first
/// byte.
const fn bit(key: &Digest, i: usize) -> bool {
    key[i / 8] >> (7 - i % 8) & 1 == 1
}

/// The hash of the subtree holding `leaves`, sorted and distinct, all of
/// which share their first `depth` bits.
fn subtree(leaves: &[(Digest, Digest)], depth: usize) -> Digest {
    match leaves {
        [] => EMPTY,
        [(k, v)] => leaf_hash(k, v),
        _ => {
            let (left, right) = leaves.split_at(split(leaves, depth));
            node_hash(&subtree(left, depth + 1), &subtree(right, depth + 1))
        }
    }
}

/// Where `leaves`, sorted and sharing their first `depth` bits, go from a 0
/// bit to a 1 bit at `depth`.
fn split(leaves: &[(Digest, Digest)], depth: usize) -> usize {
    leaves.partition_point(|(k, _)| !bit(k, depth))
}

/// A sparse Merkle tree mapping keys to values.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tree {
    leaves: BTreeMap<Digest, Digest>,
}

impl Tree {
    /// An empty tree.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the value under `key`, replacing any value it had.
    pub fn insert(&mut self, key: Digest, value: Digest) {
        self.leaves.insert(key, value);
    }

    /// The number of leaves.
    #[must_use]
    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    /// Whether the tree has no leaves.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// The value under `key`, if any.
    #[must_use]
    pub fn get(&self, key: &Digest) -> Option<&Digest> {
        self.leaves.get(key)
    }

    /// The leaves in key order.
    pub fn iter(&self) -> impl Iterator<Item = (&Digest, &Digest)> {
        self.leaves.iter()
    }

    fn sorted(&self) -> Vec<(Digest, Digest)> {
        self.leaves.iter().map(|(k, v)| (*k, *v)).collect()
    }

    /// The root (LP-31-R21).
    #[must_use]
    pub fn root(&self) -> Digest {
        subtree(&self.sorted(), 0)
    }

    /// A proof of what the tree holds under `key`: its value, or that it
    /// holds nothing there (LP-31-R22).
    #[must_use]
    pub fn prove(&self, key: &Digest) -> Proof {
        let all = self.sorted();
        let mut leaves = all.as_slice();
        let mut siblings = Vec::new();
        // Distinct keys part before their last bit, so this ends by then.
        for depth in 0..KEY_BITS {
            let [_, _, ..] = leaves else { break };
            let (left, right) = leaves.split_at(split(leaves, depth));
            let (on_path, off_path) = if bit(key, depth) {
                (right, left)
            } else {
                (left, right)
            };
            siblings.push(subtree(off_path, depth + 1));
            leaves = on_path;
        }
        let end = leaves
            .first()
            .map_or(End::Empty, |&(key, value)| End::Leaf { key, value });
        Proof { siblings, end }
    }
}

/// What a proof finds where its key's path ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// An empty subtree: no key with that prefix is in the tree.
    Empty,
    /// The only leaf in that subtree.
    Leaf {
        /// Its key, which shares the path's bits with the key proven.
        key: Digest,
        /// Its value.
        value: Digest,
    },
}

/// A proof of what a tree holds under one key (LP-31-R22).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    /// The hashes of the subtrees next to the key's path, from the root
    /// down.
    pub siblings: Vec<Digest>,
    /// What the path ends in.
    pub end: End,
}

/// Why a proof was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofError {
    /// The proof does not lead to the root, or has more than [`KEY_BITS`]
    /// siblings.
    Invalid,
}

impl ProofError {
    /// The error code used in test vectors (LP-2-R5).
    #[must_use]
    pub const fn code(self) -> &'static str {
        "invalid-proof"
    }
}

impl core::fmt::Display for ProofError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for ProofError {}

impl Proof {
    /// Checks the proof for `key` against `root` and returns the value the
    /// tree holds under `key`, or `None` if it holds nothing there
    /// (LP-31-R22).
    ///
    /// # Errors
    /// [`ProofError::Invalid`] if the proof does not show either.
    pub fn verify(&self, root: &Digest, key: &Digest) -> Result<Option<Digest>, ProofError> {
        let depth = self.siblings.len();
        if depth > KEY_BITS {
            return Err(ProofError::Invalid);
        }
        // A leaf off the key's path cannot hash up to the root: the
        // subtree at the path's end would have to hold that leaf alone.
        let (mut h, value) = match self.end {
            End::Empty => (EMPTY, None),
            End::Leaf { key: k, value } => {
                (leaf_hash(&k, &value), Some(value).filter(|_| k == *key))
            }
        };
        for (i, sibling) in self.siblings.iter().enumerate().rev() {
            h = if bit(key, i) {
                node_hash(sibling, &h)
            } else {
                node_hash(&h, sibling)
            };
        }
        if h == *root {
            Ok(value)
        } else {
            Err(ProofError::Invalid)
        }
    }
}
