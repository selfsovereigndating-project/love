//! Shard provider records (LP-40 §3): which anchors serve a shard.
//!
//! An anchor that replicates a shard's stubs signs a provider record with
//! its node key and puts it in the DHT under the shard's key, so the record
//! proves itself: [`check`] needs only the network and the time, and a DHT
//! server stores it under [`ProviderRules`]. [`near`] gives the shards an
//! anchor serves, [`Publisher`] signs and puts its records, and [`find`]
//! gets a shard's providers back.

use h3o::CellIndex;
use love_crypto::sig::{ClassicalSigner, CompositeAlg, CompositePublicKey};
use love_net::{
    Node,
    dht::{Accepted, Driver, Id, Mode, Rules, Wire},
    endpoint::Sequence,
};
use love_proto::{
    Record, cose,
    cose::CoseError,
    dht,
    lifetime::{self, LifetimeError},
    records::{CompositeKey, Header, NetworkId, NodeId, ShardProvider, Timestamp},
};

use crate::cell::{CellError, SHARD_RES};

/// The header version of this revision (LP-40-R7).
pub const VERSION: u64 = 1;
/// Longest a record lasts, in seconds (LP-40-R9).
pub const TTL: u64 = lifetime::SHARD_PROVIDER_MAX;
/// How often an anchor republishes while it serves a shard, in seconds
/// (LP-40-R9).
pub const REPUBLISH: u64 = 1800;
/// Most shards a node provides for at a time (LP-40-R10).
pub const MAX_SHARDS: usize = 7;

/// The DHT key of the provider records of `shard` on `net` (LP-40-R6): the
/// shard's H3 index as 8 big-endian bytes names it.
#[must_use]
pub fn key(net: &NetworkId, shard: u64) -> Id {
    dht::key(net, ShardProvider::NAME, &shard.to_be_bytes())
}

/// Whether `index` is a shard: a valid H3 cell at resolution 4 (LP-40-R4,
/// R7).
#[must_use]
pub fn is_shard(index: u64) -> bool {
    CellIndex::try_from(index).is_ok_and(|c| u8::from(c.resolution()) == SHARD_RES)
}

/// The shards near the cell `index`, at resolution 4 or finer, in
/// ascending order (LP-40-R10): its shard and the shards at grid distance
/// 1 from it, 7 in all or 6 around a pentagon.
///
/// # Errors
/// [`CellError::Invalid`] if `index` is not an H3 cell at resolution 4 or
/// finer.
pub fn near(index: u64) -> Result<Vec<u64>, CellError> {
    let shard = CellIndex::try_from(index)
        .ok()
        .and_then(|cell| cell.parent(h3o::Resolution::Four))
        .ok_or(CellError::Invalid)?;
    let mut shards: Vec<u64> = shard
        .grid_disk::<Vec<_>>(1)
        .into_iter()
        .map(u64::from)
        .collect();
    shards.sort_unstable();
    Ok(shards)
}

/// A record valid for its shard (LP-40-R8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provider {
    /// The anchor's node ID (LP-21-R1).
    pub node: NodeId,
    /// The anchor's node key.
    pub key: CompositePublicKey,
    /// The shard it serves.
    pub shard: u64,
    /// The record's sequence number.
    pub seq: u64,
    /// When it expires, in seconds since 1970-01-01T00:00:00Z.
    pub exp: Timestamp,
}

/// Why a record is not valid, or could not be signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderError {
    /// Not a signed `shard-provider`.
    Malformed,
    /// Another type, network or algorithm, or a signature that fails; or
    /// signing failed.
    Signature,
    /// Not an ML-DSA-65 + P-384 node key (LP-40-R6).
    Key,
    /// The record is for another shard.
    WrongShard,
    /// Breaks LP-40-R7, or a node cannot publish it (LP-40-R9, R10).
    Invalid,
    /// Its `exp` breaks LP-10-R15.
    Lifetime(LifetimeError),
}

impl ProviderError {
    /// The error code used in test vectors (LP-2-R5).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Signature => "signature",
            Self::Key => "key",
            Self::WrongShard => "wrong-shard",
            Self::Invalid => "invalid",
            Self::Lifetime(e) => e.code(),
        }
    }
}

impl core::fmt::Display for ProviderError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for ProviderError {}

impl From<CoseError> for ProviderError {
    fn from(_: CoseError) -> Self {
        Self::Signature
    }
}

/// The node key of a signer, or [`ProviderError::Key`] outside the node
/// key profile (LP-40-R6).
fn node_key(key: &CompositeKey) -> Result<CompositePublicKey, ProviderError> {
    cose::sig_alg_from_id(key.alg)
        .filter(|alg| *alg == CompositeAlg::MlDsa65P384)
        .and_then(|alg| CompositePublicKey::from_bytes(alg, &key.pk.0).ok())
        .ok_or(ProviderError::Key)
}

/// Checks a signed provider record on network `net` at time `now`
/// (LP-40-R8), for whichever shard it names. The cheap checks run before
/// the signature.
///
/// # Errors
/// Every [`ProviderError`] but [`ProviderError::WrongShard`].
pub fn check(envelope: &[u8], net: &NetworkId, now: Timestamp) -> Result<Provider, ProviderError> {
    checked(envelope, net, now, &|_| true)
}

/// Checks a signed provider record as [`check`] does, and that it is a
/// record of `shard` (LP-40-R8).
///
/// # Errors
/// As [`check`], or [`ProviderError::WrongShard`].
pub fn check_for(
    envelope: &[u8],
    shard: u64,
    net: &NetworkId,
    now: Timestamp,
) -> Result<Provider, ProviderError> {
    checked(envelope, net, now, &|s| s == shard)
}

/// Checks a signed provider record, refusing with
/// [`ProviderError::WrongShard`] one whose shard `wanted` refuses, all
/// before the signature, the one costly check.
fn checked(
    envelope: &[u8],
    net: &NetworkId,
    now: Timestamp,
    wanted: &dyn Fn(u64) -> bool,
) -> Result<Provider, ProviderError> {
    let payload = cose::unverified_payload(envelope).or(Err(ProviderError::Malformed))?;
    let record = ShardProvider::decode(&payload).or(Err(ProviderError::Malformed))?;
    let key = node_key(&record.key)?;
    if record.hdr.v != VERSION || record.hdr.net != *net || !is_shard(record.shard) {
        return Err(ProviderError::Invalid);
    }
    lifetime::check_header(ShardProvider::NAME, &record.hdr, now)
        .map_err(ProviderError::Lifetime)?;
    if !wanted(record.shard) {
        return Err(ProviderError::WrongShard);
    }
    cose::verify_payload(&key, net, ShardProvider::NAME, envelope)?;
    Ok(Provider {
        node: dht::node_id(&record.key),
        key,
        shard: record.shard,
        seq: record.hdr.seq,
        exp: record.hdr.exp.unwrap_or(0),
    })
}

/// The providers of `shard` among the values a get returned (LP-40-R12):
/// for each node, its valid record with the highest `seq`, in ascending
/// order of node ID.
#[must_use]
pub fn select(values: &[Vec<u8>], shard: u64, net: &NetworkId, now: Timestamp) -> Vec<Provider> {
    let mut providers: Vec<Provider> = Vec::new();
    for p in values
        .iter()
        .filter_map(|v| check_for(v, shard, net, now).ok())
    {
        match providers.iter_mut().find(|q| q.node == p.node) {
            Some(q) if p.seq > q.seq => *q = p,
            Some(_) => {}
            None => providers.push(p),
        }
    }
    providers.sort_unstable_by_key(|p| p.node);
    providers
}

/// The storage rules of shard provider records (LP-40-R11): a value is
/// stored under a key exactly when it is a valid record of the shard that
/// key belongs to, one slot per node.
#[derive(Clone, Copy, Debug)]
pub struct ProviderRules {
    net: NetworkId,
}

impl ProviderRules {
    /// The rules on network `net`.
    #[must_use]
    pub const fn new(net: NetworkId) -> Self {
        Self { net }
    }
}

impl Rules for ProviderRules {
    fn check(&self, key: &Id, value: &[u8], now: u64) -> Option<Accepted> {
        // The key is matched before the signature is verified, so a record
        // replayed under other keys costs no verification.
        let p = checked(value, &self.net, now, &|s| self::key(&self.net, s) == *key).ok()?;
        Some(Accepted {
            slot: p.node,
            seq: p.seq,
            expires: p.exp,
        })
    }
}

/// Signs and publishes one anchor's provider records (LP-40-R9, R10),
/// with a `seq` kept increasing as [`Sequence`] describes. Keep one per
/// node key for as long as the node runs.
#[derive(Debug)]
pub struct Publisher {
    mode: Mode,
    seq: Sequence,
}

impl Publisher {
    /// A publisher for a node in `mode`.
    #[must_use]
    pub fn new(mode: Mode) -> Self {
        Self::with_sequence(mode, Sequence::default())
    }

    /// A publisher for a node in `mode` that takes its `seq` from `seq`,
    /// such as a sequence resumed after a restart ([`Sequence::resume`]).
    #[must_use]
    pub const fn with_sequence(mode: Mode, seq: Sequence) -> Self {
        Self { mode, seq }
    }

    /// The highest `seq` this publisher has signed (or resumed from), for
    /// the node to keep across restarts.
    #[must_use]
    pub const fn last(&self) -> Option<u64> {
        self.seq.last()
    }

    /// The record of `node` providing for `shard`, signed at `now` and
    /// expiring [`TTL`] seconds later, with a `seq` above every one before.
    ///
    /// # Errors
    /// [`ProviderError::Invalid`] for a node in client mode (LP-40-R9) or
    /// a `shard` that is not one (LP-40-R7), and
    /// [`ProviderError::Signature`] if signing fails.
    pub fn sign<C: ClassicalSigner>(
        &mut self,
        node: &Node<C>,
        shard: u64,
        now: u64,
    ) -> Result<Vec<u8>, ProviderError> {
        let seq = self.next(shard, now)?;
        let record = ShardProvider {
            hdr: Header {
                v: VERSION,
                net: *node.net(),
                seq,
                exp: Some(now.saturating_add(TTL)),
            },
            shard,
            key: node.key(),
        };
        self.signed(seq, node.sign(&record))
    }

    /// The `seq` of a record for `shard` signed at `now`, if this node may
    /// publish one (LP-40-R7, R9).
    fn next(&self, shard: u64, now: u64) -> Result<u64, ProviderError> {
        if self.mode == Mode::Client || !is_shard(shard) {
            return Err(ProviderError::Invalid);
        }
        Ok(self.seq.peek(now))
    }

    /// The outcome of signing a record with `seq`, which counts as used only
    /// if signing succeeded. Not generic over the signer, so every path is
    /// one piece of code.
    fn signed(
        &mut self,
        seq: u64,
        signed: Result<Vec<u8>, CoseError>,
    ) -> Result<Vec<u8>, ProviderError> {
        let signed = signed?;
        self.seq.take(seq);
        Ok(signed)
    }

    /// Sign the records of `node` for every shard in `shards` at the DHT's
    /// time and put each under its shard's key (LP-40-R9). Returns, for
    /// each shard in order, how many servers stored its record. Call it at
    /// least every [`REPUBLISH`] seconds while the node serves them.
    ///
    /// # Errors
    /// [`ProviderError::Invalid`] for more than [`MAX_SHARDS`] shards or
    /// the same shard twice (LP-40-R10), before anything is signed; or as
    /// [`Publisher::sign`].
    pub async fn publish<C: ClassicalSigner, W: Wire>(
        &mut self,
        node: &Node<C>,
        dht: &Driver<W>,
        shards: &[u64],
    ) -> Result<Vec<usize>, ProviderError> {
        let repeated = shards
            .iter()
            .enumerate()
            .any(|(i, s)| shards[..i].contains(s));
        if shards.len() > MAX_SHARDS || repeated {
            return Err(ProviderError::Invalid);
        }
        let now = dht.now();
        let records = shards
            .iter()
            .map(|&shard| self.sign(node, shard, now))
            .collect::<Result<Vec<_>, _>>()?;
        let mut stored = Vec::with_capacity(records.len());
        for (&shard, record) in shards.iter().zip(records) {
            stored.push(dht.put(key(node.net(), shard), record).await);
        }
        Ok(stored)
    }
}

/// The providers of `shard` on network `net` that a lookup finds
/// (LP-40-R12), as [`select`] gives them.
pub async fn find<W: Wire>(dht: &Driver<W>, net: &NetworkId, shard: u64) -> Vec<Provider> {
    let values = dht.get(key(net, shard)).await;
    select(&values, shard, net, dht.now())
}

#[cfg(test)]
mod tests;
