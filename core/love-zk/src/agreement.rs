//! Agreement on each registry epoch ([ADR-0012]; LP-31-R26 to R28, R38,
//! R43, R45, R49, R53): the pure checks a client or an anchor runs on what
//! the agreement decides, with no I/O and no clock, so that they also build
//! for WebAssembly.
//!
//! - [`value_id`] names an `epoch-header`, the value decided for an epoch.
//! - [`History`], [`history_root`], [`history_prove`] and
//!   [`history_verify`] build and check the Merkle mountain range over the
//!   value IDs of earlier epochs.
//! - [`proposer`] picks the proposer of a round.
//! - [`sign_vote`], [`check_vote`], [`sign_proposal`] and
//!   [`check_proposal`] sign and check prevotes, precommits and proposals.
//! - [`certify`] finds the certificate of a header among precommits.
//! - [`check_prove`] checks a prove answer against a certified header.
//! - [`first_epoch`] gives the network's first epoch from its genesis.
//!
//! The round rules themselves, the state an anchor keeps and header
//! validity, which needs the registry, are in later steps of P1.ZK.14.
//!
//! [ADR-0012]: ../../../docs/adr/0012-bft-registry-finality.md

use std::collections::BTreeMap;

use love_crypto::{
    hash::blake3,
    sig::{ClassicalSigner, CompositeSigningKey},
};
use love_proto::{
    Record, cose,
    dht::node_id,
    records::{
        CompositeKey, Digest, EpochHeader, Header, NetworkId, RegistryPrecommit, RegistryPrevote,
        RegistryProposal,
    },
    schema::Bytes,
};

use crate::{
    epoch::AnchorSet,
    network::anchor_key,
    smt::{Proof, ProofError},
};

/// The record version of proposals and votes.
pub const VERSION: u64 = 1;

const HEADER_TAG: &[u8] = b"love/v1/epoch-header";
const PROPOSER_TAG: &[u8] = b"love/v1/proposer";
const SET_TAG: &[u8] = b"love/v1/anchor-set";
const LEAF_TAG: &[u8] = b"love/v1/history-leaf";
const NODE_TAG: &[u8] = b"love/v1/history-node";
const ROOT_TAG: &[u8] = b"love/v1/history-root";

/// Why a proposal, vote or answer was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgreementError {
    /// The envelope or its payload is not a well-formed record of its type.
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
    /// The record names a `policy` other than that of the set it is
    /// counted in (LP-31-R28).
    Policy,
    /// A proposal's header names another epoch than the proposal
    /// (LP-31-R26), or a prove answer names another epoch than the one
    /// asked, or its latest header is not the certified one (LP-31-R38).
    Epoch,
    /// A proposal's `valid-round` is not lower than its round (LP-31-R26).
    Round,
    /// An override names another record than the newest marked as not the
    /// anchor's own, or there is none (LP-31-R48).
    Override,
    /// A prove answer's history proof does not verify (LP-31-R38, R49).
    History,
    /// A prove answer's tree proof does not verify (LP-31-R22, R38).
    Proof,
}

impl AgreementError {
    /// The error code used in test vectors (LP-2-R5).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Header => "bad-header",
            Self::Stranger => "stranger",
            Self::Signature => "bad-signature",
            Self::Key => "bad-key",
            Self::Policy => "other-policy",
            Self::Epoch => "wrong-epoch",
            Self::Round => "bad-valid-round",
            Self::Override => "wrong-override",
            Self::History => "bad-history",
            Self::Proof => "invalid-proof",
        }
    }
}

impl core::fmt::Display for AgreementError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for AgreementError {}

impl From<ProofError> for AgreementError {
    fn from(_: ProofError) -> Self {
        Self::Proof
    }
}

/// The value ID of a header: BLAKE3(`love/v1/epoch-header` ‖ its canonical
/// CBOR encoding) (LP-31-R43).
#[must_use]
pub fn value_id(header: &EpochHeader) -> Digest {
    blake3(&[HEADER_TAG, &header.encode()].concat())
}

/// The network's first epoch: the first registry epoch that starts at or
/// after the genesis `created` time, for epochs of `epoch_len` seconds
/// (LP-31-R18, R53), or `None` if the length is 0 or that epoch's start
/// does not fit in 64 bits.
#[must_use]
pub fn first_epoch(created: u64, epoch_len: u64) -> Option<u64> {
    let k = created.checked_div(epoch_len)?;
    let k = if k * epoch_len == created { k } else { k + 1 };
    k.checked_mul(epoch_len).map(|_| k)
}

// ------------------------------------------------------------ History

fn leaf(value: &Digest) -> Digest {
    blake3(&[LEAF_TAG, value].concat())
}

fn node(left: &Digest, right: &Digest) -> Digest {
    blake3(&[NODE_TAG, left, right].concat())
}

/// The history root over `m` value IDs whose trees have the roots `peaks`,
/// from the oldest (LP-31-R49).
#[must_use]
pub fn history_root(m: u64, peaks: &[Digest]) -> Digest {
    let mut bytes = ROOT_TAG.to_vec();
    bytes.extend_from_slice(&m.to_be_bytes());
    for p in peaks {
        bytes.extend_from_slice(p);
    }
    blake3(&bytes)
}

/// The Merkle mountain range over the value IDs of decided headers, in
/// epoch order (LP-31-R49): the roots of its perfect trees, oldest and
/// tallest first, and how many value IDs it covers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct History {
    peaks: Vec<(u32, Digest)>,
    len: u64,
}

impl History {
    /// An empty history.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            peaks: Vec::new(),
            len: 0,
        }
    }

    /// The history over `m` value IDs whose trees have the roots `peaks`,
    /// from the oldest, as a state-synced anchor fetches them
    /// (LP-31-R50), or `None` if there are not as many peaks as `m` has
    /// binary ones.
    #[must_use]
    pub fn from_peaks(m: u64, peaks: &[Digest]) -> Option<Self> {
        if peaks.len() != m.count_ones() as usize {
            return None;
        }
        let heights = (0..u64::BITS).rev().filter(|h| m >> h & 1 == 1);
        Some(Self {
            peaks: heights.zip(peaks.iter().copied()).collect(),
            len: m,
        })
    }

    /// Adds the value ID of the next decided header.
    pub fn push(&mut self, value: &Digest) {
        let mut top = (0, leaf(value));
        while let Some(&(h, left)) = self.peaks.last()
            && h == top.0
        {
            self.peaks.pop();
            top = (h + 1, node(&left, &top.1));
        }
        self.peaks.push(top);
        self.len += 1;
    }

    /// How many value IDs it covers, m.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.len
    }

    /// Whether it covers none.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The roots of its trees, from the oldest.
    #[must_use]
    pub fn peaks(&self) -> Vec<Digest> {
        self.peaks.iter().map(|&(_, p)| p).collect()
    }

    /// Its history root (LP-31-R49).
    #[must_use]
    pub fn root(&self) -> Digest {
        history_root(self.len, &self.peaks())
    }
}

/// The trees of a history over `m` value IDs: for each, from the oldest,
/// the position of its first leaf and its height.
fn trees(m: u64) -> impl Iterator<Item = (u64, u32)> {
    let mut start = 0;
    (0..u64::BITS)
        .rev()
        .filter(move |h| m >> h & 1 == 1)
        .map(move |h| {
            let first = start;
            start += 1 << h;
            (first, h)
        })
}

/// The root of the perfect tree over `values`, whose length is a power of
/// two.
fn tree_root(values: &[Digest]) -> Digest {
    if let [v] = values {
        return leaf(v);
    }
    let (l, r) = values.split_at(values.len() / 2);
    node(&tree_root(l), &tree_root(r))
}

/// The history proof that the value ID at position `j` is covered by the
/// history over all of `values` (LP-31-R49): the hashes beside its path,
/// deepest first, then the roots of the other trees, from the oldest; or
/// `None` if `j` is out of range.
#[must_use]
pub fn history_prove(values: &[Digest], position: u64) -> Option<Vec<Digest>> {
    // No slice is longer than usize::MAX, so that position is never found.
    let target = usize::try_from(position).unwrap_or(usize::MAX);
    let mut path = Vec::new();
    let mut others = Vec::new();
    let mut found = false;
    let mut rest = values;
    while !rest.is_empty() {
        // The trees follow the binary digits of m: the tallest first.
        let size = 1_usize << rest.len().ilog2();
        let first = values.len() - rest.len();
        let (span, tail) = rest.split_at(size);
        if (first..first + size).contains(&target) {
            found = true;
            let mut offset = target - first;
            let mut level = span;
            while level.len() > 1 {
                let half = level.len() / 2;
                let (left, right) = level.split_at(half);
                if offset < half {
                    path.push(tree_root(right));
                    level = left;
                } else {
                    path.push(tree_root(left));
                    level = right;
                    offset -= half;
                }
            }
        } else {
            others.push(tree_root(span));
        }
        rest = tail;
    }
    path.reverse();
    path.extend(others);
    found.then_some(path)
}

/// Whether `proof` shows that `value` is the value ID at position `j` of a
/// history over `m` value IDs with the root `root` (LP-31-R49).
#[must_use]
pub fn history_verify(value: &Digest, j: u64, m: u64, proof: &[Digest], root: &Digest) -> bool {
    // The tree holding position j, its place among the trees, and j's
    // offset in it.
    let Some((position, h, i)) = trees(m).enumerate().find_map(|(position, (first, h))| {
        let offset = j.wrapping_sub(first);
        (offset < 1 << h).then_some((position, h, offset))
    }) else {
        return false;
    };
    let others = m.count_ones() as usize - 1;
    if proof.len() != h as usize + others {
        return false;
    }
    let (path, rest) = proof.split_at(h as usize);
    let mut acc = leaf(value);
    for (level, sibling) in path.iter().enumerate() {
        acc = if i >> level & 1 == 0 {
            node(&acc, sibling)
        } else {
            node(sibling, &acc)
        };
    }
    let mut peaks = rest.to_vec();
    peaks.insert(position, acc);
    history_root(m, &peaks) == *root
}

// ------------------------------------------------------------ Anchor set

/// The anchor set of policy `policy` over the genesis anchor keys `keys`
/// (LP-31-R27, LP-33-R26). Until the anchor-set policy record is specified
/// (#401), a header's `policy` is always 0 and the set is the genesis one.
///
/// # Errors
/// [`AgreementError::Policy`] for any policy but 0.
pub fn anchor_set(keys: &[CompositeKey], policy: u64) -> Result<AnchorSet, AgreementError> {
    if policy == 0 {
        Ok(AnchorSet::new(keys))
    } else {
        Err(AgreementError::Policy)
    }
}

// ------------------------------------------------------------ Proposer

/// The digest of an anchor set: BLAKE3(`love/v1/anchor-set` ‖ its node IDs
/// in ascending order) (LP-31-R45).
#[must_use]
pub fn set_digest(set: &AnchorSet) -> Digest {
    let mut bytes = SET_TAG.to_vec();
    for n in set.nodes() {
        bytes.extend_from_slice(n);
    }
    blake3(&bytes)
}

/// The node ID of the proposer of round `round` of epoch `epoch` on `net`:
/// A[(h mod n + r) mod n], with A the set in ascending node ID order and h
/// BLAKE3(`love/v1/proposer` ‖ network ID ‖ set digest ‖ epoch) as a
/// big-endian integer (LP-31-R45); `None` for an empty set.
#[must_use]
pub fn proposer(set: &AnchorSet, net: &NetworkId, epoch: u64, round: u64) -> Option<Digest> {
    let n = set.len() as u64;
    if n == 0 {
        return None;
    }
    let h = blake3(&[PROPOSER_TAG, net, &set_digest(set), &epoch.to_be_bytes()].concat());
    let modulus = u128::from(n);
    let h_mod = h
        .iter()
        .fold(0u128, |acc, &b| (acc * 256 + u128::from(b)) % modulus);
    let index = (h_mod + u128::from(round % n)) % modulus;
    set.nodes().nth(index as usize).copied()
}

// ------------------------------------------------------------ Votes

/// Which vote a record is (LP-31-R26).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A `registry-prevote`.
    Prevote,
    /// A `registry-precommit`.
    Precommit,
}

/// What a signed vote says (LP-31-R26).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Vote {
    /// Prevote or precommit.
    pub kind: Kind,
    /// The epoch, or height.
    pub epoch: u64,
    /// The round.
    pub round: u64,
    /// The value ID voted for, `None` for nil.
    pub value: Option<Digest>,
    /// The policy number of the anchor set voted in (LP-31-R27).
    pub policy: u64,
    /// The node ID of the signing anchor.
    pub anchor: Digest,
}

/// The record form of a public key.
fn composite_key<C: ClassicalSigner>(signer: &CompositeSigningKey<C>) -> CompositeKey {
    let public = signer.public_key();
    CompositeKey {
        alg: cose::sig_alg_id(public.alg()),
        pk: Bytes(public.as_bytes().to_vec()),
    }
}

/// The node ID of `signer`, if its key is in the node-key profile.
fn signer_node<C: ClassicalSigner>(
    signer: &CompositeSigningKey<C>,
) -> Result<Digest, AgreementError> {
    let key = composite_key(signer);
    anchor_key(&key).ok_or(AgreementError::Key)?;
    Ok(node_id(&key))
}

const fn header(net: &NetworkId) -> Header {
    Header {
        v: VERSION,
        net: *net,
        seq: 0,
        exp: None,
    }
}

fn header_ok(h: &Header, net: &NetworkId) -> bool {
    h.v == VERSION && h.net == *net && h.seq == 0 && h.exp.is_none()
}

/// Signs, with the anchor key `signer`, a vote of kind `kind` in `epoch`
/// and `round` for `value` (`None` for nil) in the set of policy `policy`
/// on `net` (LP-31-R26). The vote names the signer's node ID.
///
/// # Errors
/// [`AgreementError::Key`] for a key outside the node-key profile, and
/// [`AgreementError::Signature`] if signing fails.
pub fn sign_vote<C: ClassicalSigner>(
    signer: &CompositeSigningKey<C>,
    net: &NetworkId,
    kind: Kind,
    epoch: u64,
    round: u64,
    value: Option<Digest>,
    policy: u64,
) -> Result<Vec<u8>, AgreementError> {
    let anchor = signer_node(signer)?;
    let hdr = header(net);
    let result = match kind {
        Kind::Prevote => cose::sign(
            signer,
            net,
            &RegistryPrevote {
                hdr,
                epoch,
                round,
                value,
                policy,
                anchor,
            },
        ),
        Kind::Precommit => cose::sign(
            signer,
            net,
            &RegistryPrecommit {
                hdr,
                epoch,
                round,
                value,
                policy,
                anchor,
            },
        ),
    };
    result.map_err(|_| AgreementError::Signature)
}

/// Checks a signed prevote or precommit on `net` from an anchor of `set`,
/// the set of policy `policy` (LP-31-R26, R28), and returns what it says.
/// The record type decides which vote it is, so a prevote cannot pass as a
/// precommit. The cheap checks run before the signature.
///
/// # Errors
/// Every [`AgreementError`] from [`AgreementError::Malformed`] to
/// [`AgreementError::Policy`] but [`AgreementError::Key`].
pub fn check_vote(
    set: &AnchorSet,
    policy: u64,
    net: &NetworkId,
    envelope: &[u8],
) -> Result<Vote, AgreementError> {
    read_vote(set, Some(policy), net, envelope)
}

/// As [`check_vote`], with the policy checked only if `policy` is given.
fn read_vote(
    set: &AnchorSet,
    policy: Option<u64>,
    net: &NetworkId,
    envelope: &[u8],
) -> Result<Vote, AgreementError> {
    let typ = cose::unverified_type(envelope).map_err(|_| AgreementError::Malformed)?;
    let payload = cose::unverified_payload(envelope).map_err(|_| AgreementError::Malformed)?;
    let (kind, name, hdr, vote) = if typ == RegistryPrevote::NAME {
        let r = RegistryPrevote::decode(&payload).map_err(|_| AgreementError::Malformed)?;
        (
            Kind::Prevote,
            RegistryPrevote::NAME,
            r.hdr,
            (r.epoch, r.round, r.value, r.policy, r.anchor),
        )
    } else if typ == RegistryPrecommit::NAME {
        let r = RegistryPrecommit::decode(&payload).map_err(|_| AgreementError::Malformed)?;
        (
            Kind::Precommit,
            RegistryPrecommit::NAME,
            r.hdr,
            (r.epoch, r.round, r.value, r.policy, r.anchor),
        )
    } else {
        return Err(AgreementError::Malformed);
    };
    let (epoch, round, value, vote_policy, anchor) = vote;
    if !header_ok(&hdr, net) {
        return Err(AgreementError::Header);
    }
    if policy.is_some_and(|p| p != vote_policy) {
        return Err(AgreementError::Policy);
    }
    let key = set.key(&anchor).ok_or(AgreementError::Stranger)?;
    cose::verify_payload(key, net, name, envelope).map_err(|_| AgreementError::Signature)?;
    Ok(Vote {
        kind,
        epoch,
        round,
        value,
        policy: vote_policy,
        anchor,
    })
}

/// What a signed proposal says (LP-31-R26).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    /// The epoch, or height.
    pub epoch: u64,
    /// The round.
    pub round: u64,
    /// The round of the polka re-proposed, `None` for a new value.
    pub valid_round: Option<u64>,
    /// The header proposed.
    pub value: EpochHeader,
    /// The node ID of the proposer.
    pub anchor: Digest,
}

/// Signs, with the anchor key `signer`, a proposal of `value` in `epoch`
/// and `round` on `net`, re-proposing the polka of `valid_round` if given
/// (LP-31-R26). The proposal names the signer's node ID.
///
/// # Errors
/// As [`sign_vote`], and [`AgreementError::Epoch`] or
/// [`AgreementError::Round`] for a proposal [`check_proposal`] would
/// refuse: an anchor signs no such proposal.
pub fn sign_proposal<C: ClassicalSigner>(
    signer: &CompositeSigningKey<C>,
    net: &NetworkId,
    epoch: u64,
    round: u64,
    valid_round: Option<u64>,
    value: EpochHeader,
) -> Result<Vec<u8>, AgreementError> {
    let anchor = signer_node(signer)?;
    proposal_ok(epoch, round, valid_round, &value)?;
    let record = RegistryProposal {
        hdr: header(net),
        epoch,
        round,
        valid_round,
        value,
        anchor,
    };
    cose::sign(signer, net, &record).map_err(|_| AgreementError::Signature)
}

/// A proposal's header names its epoch, and its `valid-round` comes before
/// its round (LP-31-R26).
fn proposal_ok(
    epoch: u64,
    round: u64,
    valid_round: Option<u64>,
    value: &EpochHeader,
) -> Result<(), AgreementError> {
    if value.epoch != epoch {
        return Err(AgreementError::Epoch);
    }
    if valid_round.is_some_and(|vr| vr >= round) {
        return Err(AgreementError::Round);
    }
    Ok(())
}

/// Checks a signed proposal on `net` from an anchor of `set` (LP-31-R26)
/// and returns what it says. Whether it comes from the round's proposer
/// is for the caller to check with [`proposer`].
///
/// # Errors
/// As [`check_vote`], but for [`AgreementError::Policy`], and
/// [`AgreementError::Epoch`] if the header names another epoch or
/// [`AgreementError::Round`] if `valid-round` is not before the round.
pub fn check_proposal(
    set: &AnchorSet,
    net: &NetworkId,
    envelope: &[u8],
) -> Result<Proposal, AgreementError> {
    let payload = cose::unverified_payload(envelope).map_err(|_| AgreementError::Malformed)?;
    let r = RegistryProposal::decode(&payload).map_err(|_| AgreementError::Malformed)?;
    if !header_ok(&r.hdr, net) {
        return Err(AgreementError::Header);
    }
    proposal_ok(r.epoch, r.round, r.valid_round, &r.value)?;
    let key = set.key(&r.anchor).ok_or(AgreementError::Stranger)?;
    cose::verify_payload(key, net, RegistryProposal::NAME, envelope)
        .map_err(|_| AgreementError::Signature)?;
    Ok(Proposal {
        epoch: r.epoch,
        round: r.round,
        valid_round: r.valid_round,
        value: r.value,
        anchor: r.anchor,
    })
}

// ------------------------------------------------------------ Certificates

/// A certificate: q precommits from distinct anchors of the set for one
/// epoch, round and value ID, with the header that has that value ID
/// (LP-31-R28).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    /// The decided header.
    pub header: EpochHeader,
    /// The round whose precommits decided it.
    pub round: u64,
    /// The q precommit records, in ascending order of their signers' node
    /// IDs.
    pub records: Vec<Vec<u8>>,
    /// Their signers' node IDs, in the same order.
    pub signers: Vec<Digest>,
}

/// The certificate of `header` among `records`, signed precommits in any
/// order, under `set`, the anchor set of policy `policy` in force for the
/// header's epoch (LP-31-R27, R28), or `None` if no round has q valid
/// precommits from distinct anchors of the set for the header's value ID.
/// Records that do not check, votes of another epoch or value and
/// prevotes are ignored; a key counts at most once per round, and the
/// lowest round with a quorum is taken. What else the signers signed does
/// not matter: q records for one value form a quorum whatever conflicting
/// records their keys also signed.
#[must_use]
pub fn certify(
    set: &AnchorSet,
    policy: u64,
    net: &NetworkId,
    header: &EpochHeader,
    records: &[Vec<u8>],
) -> Option<Certificate> {
    let id = value_id(header);
    let mut rounds: BTreeMap<u64, BTreeMap<Digest, &Vec<u8>>> = BTreeMap::new();
    for envelope in records {
        if let Ok(v) = check_vote(set, policy, net, envelope)
            && v.kind == Kind::Precommit
            && v.epoch == header.epoch
            && v.value == Some(id)
        {
            rounds
                .entry(v.round)
                .or_default()
                .entry(v.anchor)
                .or_insert(envelope);
        }
    }
    let quorum = set.quorum();
    let (round, signed) = rounds.into_iter().find(|(_, s)| s.len() >= quorum)?;
    let (signers, records) = signed
        .into_iter()
        .take(quorum)
        .map(|(a, r)| (a, r.clone()))
        .unzip();
    Some(Certificate {
        header: header.clone(),
        round,
        records,
        signers,
    })
}

// ------------------------------------------------------------ Proofs

/// A prove answer (LP-31-R38): the header of the epoch asked, the latest
/// decided header, the history proof between them and the tree proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProveAnswer {
    /// `value`: the header of the epoch asked.
    pub value: EpochHeader,
    /// `latest`: the latest decided header.
    pub latest: EpochHeader,
    /// `history`: the history proof that `value` is covered by `latest`.
    pub history: Vec<Digest>,
    /// The tree proof for the key asked, in `value`'s tree.
    pub proof: Proof,
}

/// Checks a prove `answer` for `key` in epoch `asked`, on a network whose
/// first epoch is `first` (LP-31-R53), against `certified`, the latest
/// header whose certificate the client holds, checked under the anchor
/// set in force for its epoch (LP-31-R38), and returns what the tree of
/// `asked` holds under `key`.
///
/// # Errors
/// [`AgreementError::Epoch`] if `value` does not name `asked`, `latest` is
/// not `certified`, or `asked` is before `first` or after `latest`;
/// [`AgreementError::History`] if the history proof does not tie `value`
/// to `latest` (it must be empty when they are the same epoch);
/// [`AgreementError::Proof`] if the tree proof does not verify against
/// `value`'s root.
pub fn check_prove(
    first: u64,
    asked: u64,
    key: &Digest,
    certified: &EpochHeader,
    answer: &ProveAnswer,
) -> Result<Option<Digest>, AgreementError> {
    let (value, latest) = (&answer.value, &answer.latest);
    if value.epoch != asked
        || asked < first
        || latest.epoch < asked
        || value_id(latest) != value_id(certified)
    {
        return Err(AgreementError::Epoch);
    }
    let tied = if asked == latest.epoch {
        answer.history.is_empty() && value_id(value) == value_id(latest)
    } else {
        history_verify(
            &value_id(value),
            asked - first,
            latest.epoch - first,
            &answer.history,
            &latest.history,
        )
    };
    if !tied {
        return Err(AgreementError::History);
    }
    Ok(answer.proof.verify(&value.root, key)?)
}

// ------------------------------------------------------------ Restarts

/// The step of a round a record belongs to (LP-31-R48).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Step {
    /// A `registry-proposal`.
    Proposal,
    /// A `registry-prevote`.
    Prevote,
    /// A `registry-precommit`.
    Precommit,
}

impl Step {
    /// The step's name in test vectors.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Proposal => "proposal",
            Self::Prevote => "prevote",
            Self::Precommit => "precommit",
        }
    }
}

/// Where a proposal or vote sits: records are ordered by epoch, then
/// round, then step (LP-31-R48).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Position {
    /// The epoch, or height.
    pub epoch: u64,
    /// The round.
    pub round: u64,
    /// The step.
    pub step: Step,
}

/// The position of `envelope` and the value ID it names (`None` for a nil
/// vote), if it is a proposal or vote on `net` that verifies under a key
/// of `own`, the set holding the anchor's own key alone, whatever policy
/// it names.
fn own_record(
    own: &AnchorSet,
    net: &NetworkId,
    envelope: &[u8],
) -> Option<(Position, Option<Digest>)> {
    if let Ok(v) = read_vote(own, None, net, envelope) {
        let step = match v.kind {
            Kind::Prevote => Step::Prevote,
            Kind::Precommit => Step::Precommit,
        };
        let position = Position {
            epoch: v.epoch,
            round: v.round,
            step,
        };
        return Some((position, v.value));
    }
    let p = check_proposal(own, net, envelope).ok()?;
    let position = Position {
        epoch: p.epoch,
        round: p.round,
        step: Step::Proposal,
    };
    Some((position, Some(value_id(&p.value))))
}

/// The positions and values of the records of `records` that are the
/// anchor's own, as [`own_record`] finds them.
fn own_records<'a>(
    own: &'a AnchorSet,
    net: &'a NetworkId,
    records: &'a [Vec<u8>],
) -> impl Iterator<Item = (Position, Option<Digest>, &'a Vec<u8>)> + 'a {
    records
        .iter()
        .filter_map(move |r| own_record(own, net, r).map(|(p, v)| (p, v, r)))
}

/// What the peer vote check found (LP-31-R48).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PeerCheck {
    /// The shown records that fail the check: it passes if there is none.
    pub failing: Vec<Vec<u8>>,
    /// Every shown record of the anchor's key it does not hold, failing or
    /// not, to store as not its own.
    pub unheld: Vec<Vec<u8>>,
}

/// The peer vote check (LP-31-R48) over `shown`, the records peers
/// answered with. `own` is the set holding the anchor's own key alone and
/// `held` every record of its key it holds in durable storage, its own and
/// those marked as not its own. A shown record fails if it verifies under
/// the anchor's key, whatever policy it names, is not one it holds, and
/// is either newer than every record it holds, in the epoch of the newest,
/// or at the position of one it holds. Records that do not verify under its key are ignored.
#[must_use]
pub fn peer_check(
    own: &AnchorSet,
    net: &NetworkId,
    held: &[Vec<u8>],
    shown: &[Vec<u8>],
) -> PeerCheck {
    let held_positions: Vec<Position> = own_records(own, net, held).map(|(p, _, _)| p).collect();
    let newest = held_positions.iter().max().copied();
    let mut check = PeerCheck::default();
    for (p, _, r) in own_records(own, net, shown).filter(|&(_, _, r)| !held.contains(r)) {
        // Newer than every held record, or at the position of one (the
        // newest among them), fails; older fails in the newest record's
        // epoch, whose records durable storage holds all, or at a held
        // position.
        let fails = match newest.map(|n| (p.cmp(&n), n.epoch)) {
            Some((core::cmp::Ordering::Less, epoch)) => {
                p.epoch == epoch || held_positions.contains(&p)
            }
            _ => true,
        };
        if fails {
            check.failing.push(r.clone());
        }
        check.unheld.push(r.clone());
    }
    check
}

/// Where an anchor resumes after an override (LP-31-R48).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resume {
    /// The newest position among the records it holds: it signs nothing
    /// at or before it.
    pub after: Position,
    /// The newest precommit for a value among them, as its epoch, round
    /// and value ID: the lock it takes if that epoch is the current height
    /// and that round later than its `lockedRound`.
    pub lock: Option<(u64, u64, Digest)>,
}

/// Where an anchor whose peer vote check failed resumes on its operator's
/// override (LP-31-R48). `own` is the set holding its own key alone,
/// `signed` the records of its key it holds as its own, `not_own` those
/// marked as not its own, and `node` and `named` the node ID and position
/// the override names. The caller runs [`peer_check`] again over both
/// first, storing its unheld records as not its own: the override does
/// not apply if that check fails.
///
/// # Errors
/// [`AgreementError::Override`] if `node` is not the node ID of the key of
/// `own`, or `named` is not the newest position of `not_own`, or
/// `not_own` holds no record of the key.
pub fn resume(
    own: &AnchorSet,
    net: &NetworkId,
    signed: &[Vec<u8>],
    not_own: &[Vec<u8>],
    node: &Digest,
    named: Position,
) -> Result<Resume, AgreementError> {
    let newest_not_own = own_records(own, net, not_own).map(|(p, _, _)| p).max();
    if own.key(node).is_none() || newest_not_own != Some(named) {
        return Err(AgreementError::Override);
    }
    let all: Vec<(Position, Option<Digest>)> = own_records(own, net, signed)
        .chain(own_records(own, net, not_own))
        .map(|(p, v, _)| (p, v))
        .collect();
    // `named` is among them, so there is a newest position.
    let after = all.iter().map(|&(p, _)| p).fold(named, Ord::max);
    let lock = all
        .iter()
        .filter(|(p, _)| p.step == Step::Precommit)
        .filter_map(|&(p, v)| v.map(|v| (p.epoch, p.round, v)))
        .max_by_key(|&(epoch, round, _)| (epoch, round));
    Ok(Resume { after, lock })
}

// ------------------------------------------------------------ Inclusion

/// What the tree of the epoch a client's registration named shows for it
/// (LP-31-R52).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inclusion {
    /// The leaf holds its own `c`: taken.
    Taken,
    /// No leaf, or the `c` of a registration of its document it submitted
    /// before: not taken, as when a replacement was censored.
    NotTaken,
    /// Another `c`: a registration of its document it did not make is
    /// active.
    Other,
}

impl Inclusion {
    /// The outcome's name in test vectors.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Taken => "taken",
            Self::NotTaken => "not-taken",
            Self::Other => "other",
        }
    }
}

/// Whether a registration with commitment `c` was taken, given the `c` of
/// every registration of the same document the client submitted before,
/// `earlier`, and `leaf`, the value the checked tree proof shows under its
/// `n-doc` (LP-31-R52).
#[must_use]
pub fn inclusion(c: &Digest, earlier: &[Digest], leaf: Option<&Digest>) -> Inclusion {
    match leaf {
        Some(v) if v == c => Inclusion::Taken,
        Some(v) if !earlier.contains(v) => Inclusion::Other,
        _ => Inclusion::NotTaken,
    }
}
