//! The registry state digest (LP-31-R42).
//!
//! The tree of an epoch commits only to each document's leaf, its
//! commitment while it is unexpired and unrevoked. The state digest commits
//! to everything that decides later trees: for every document, its active
//! entry, whatever its expiry or issuer, with the epoch it names, from
//! which its cooldown runs (LP-31-R19).
//!
//! It is a homomorphic set hash, `LtHash` with 1024 16-bit lanes summed
//! modulo 2^16: each entry hashes to a vector of lanes, the set to their
//! lane-wise sum, so adding or removing an entry updates it without going
//! over the others, and the order entries come in does not matter. The
//! digest is the BLAKE3 hash of that sum. Finding two sets with one sum is
//! as hard as a short-integer-solution lattice problem in dimension 1024
//! modulo 2^16, with the lanes modelled as random.

use love_crypto::hash::{blake3, blake3_xof};
use love_proto::records::Digest;

use crate::registry::Entry;

/// The number of 16-bit lanes of the sum.
pub const LANES: usize = 1024;

/// Domain-separation tag of an entry's lanes.
const ITEM_TAG: &[u8] = b"love/v1/registry-state-item";

/// Domain-separation tag of the digest.
const STATE_TAG: &[u8] = b"love/v1/registry-state";

/// The bytes an entry is hashed from (LP-31-R42): `n-doc`, its epoch as 8
/// big-endian bytes, `c`, its expiry as 8 big-endian bytes, then a 0 byte
/// without an issuer or a 1 byte and the issuer.
#[must_use]
pub fn encode(e: &Entry) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + 8 + 32 + 8 + 33);
    out.extend_from_slice(&e.n_doc);
    out.extend_from_slice(&e.epoch.to_be_bytes());
    out.extend_from_slice(&e.c);
    out.extend_from_slice(&e.exp.to_be_bytes());
    match &e.issuer {
        Some(i) => {
            out.push(1);
            out.extend_from_slice(i);
        }
        None => out.push(0),
    }
    out
}

/// The lanes of an entry: the first 2048 bytes of the BLAKE3 output of the
/// item tag and its encoding, read as 1024 little-endian 16-bit numbers.
fn lanes(e: &Entry) -> Vec<u16> {
    let mut bytes = vec![0; LANES * 2];
    blake3_xof(&[ITEM_TAG, &encode(e)].concat(), &mut bytes);
    bytes
        .chunks_exact(2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .collect()
}

/// The sum of the lanes of a set of entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    sum: Vec<u16>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            sum: vec![0; LANES],
        }
    }
}

impl State {
    /// The state of no entries.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `e` to the set.
    pub fn add(&mut self, e: &Entry) {
        for (s, l) in self.sum.iter_mut().zip(lanes(e)) {
            *s = s.wrapping_add(l);
        }
    }

    /// Removes `e`, which the set holds.
    pub fn remove(&mut self, e: &Entry) {
        for (s, l) in self.sum.iter_mut().zip(lanes(e)) {
            *s = s.wrapping_sub(l);
        }
    }

    /// The sum: the lanes as 2048 bytes, each little-endian.
    #[must_use]
    pub fn sum(&self) -> Vec<u8> {
        self.sum.iter().flat_map(|l| l.to_le_bytes()).collect()
    }

    /// The digest: BLAKE3 of the tag and the sum.
    #[must_use]
    pub fn digest(&self) -> Digest {
        blake3(&[STATE_TAG, &self.sum()].concat())
    }
}
