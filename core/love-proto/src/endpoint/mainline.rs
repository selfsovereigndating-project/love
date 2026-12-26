//! LP-21 §5.4: the Mainline copy of an endpoint record, a BEP 44 mutable
//! item signed with the node's LP-20 endpoint key.
//!
//! This module builds and checks items, and [`krpc`] encodes and decodes
//! the messages that carry them; sending them to the Mainline DHT lives in
//! `love-net`.

use love_crypto::{ed25519, hash};

pub mod krpc;

use super::{EndpointError, Reach, VERSION, check_reach};
use crate::{
    Record, dht, lifetime,
    records::{EndpointRecord, MainlineEndpoint, NetworkId, Timestamp},
    schema::Bytes,
};

/// What every salt starts with (LP-21-R40).
pub const SALT_PREFIX: &[u8; 7] = b"love/ep";
/// Length of a salt: the prefix and a network ID.
pub const SALT_LEN: usize = 39;
/// Longest bencoded value (BEP 44, LP-21-R40).
pub const MAX_VALUE: usize = 1000;
/// Highest sequence number (BEP 44 uses signed 64-bit integers).
pub const MAX_SEQ: u64 = 0x7fff_ffff_ffff_ffff;

/// The salt of the copies on network `net` (LP-21-R40).
#[must_use]
pub fn salt(net: &NetworkId) -> [u8; SALT_LEN] {
    let mut salt = [0; SALT_LEN];
    salt[..SALT_PREFIX.len()].copy_from_slice(SALT_PREFIX);
    salt[SALT_PREFIX.len()..].copy_from_slice(net);
    salt
}

/// The Mainline target of the copy signed by endpoint key `ep` on `net`:
/// SHA-1 of the key and the salt (BEP 44).
#[must_use]
pub fn target(ep: &[u8; 32], net: &NetworkId) -> [u8; 20] {
    let mut data = ep.to_vec();
    data.extend_from_slice(&salt(net));
    hash::sha1(&data)
}

/// `bytes` as a bencoded byte string: its length in decimal, `:`, itself.
#[must_use]
pub fn bencode(bytes: &[u8]) -> Vec<u8> {
    let mut out = format!("{}:", bytes.len()).into_bytes();
    out.extend_from_slice(bytes);
    out
}

/// The buffer BEP 44 signs for an item with `salt`, `seq` and the
/// bencoded value `v` (LP-21-R40).
#[must_use]
pub fn signable(salt: &[u8], seq: u64, v: &[u8]) -> Vec<u8> {
    let mut out = b"4:salt".to_vec();
    out.extend_from_slice(&bencode(salt));
    out.extend_from_slice(format!("3:seqi{seq}e1:v").as_bytes());
    out.extend_from_slice(v);
    out
}

/// A BEP 44 mutable item that carries a copy; its salt follows from the
/// network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// The Ed25519 public key `k`: the node's endpoint key.
    pub k: [u8; 32],
    /// The sequence number.
    pub seq: u64,
    /// The canonical CBOR `mainline-endpoint` that the value `v`, a byte
    /// string, holds.
    pub v: Vec<u8>,
    /// The Ed25519 signature.
    pub sig: [u8; 64],
}

/// A copy valid for its endpoint key (LP-21-R42).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Copy {
    /// The item's sequence number.
    pub seq: u64,
    /// When it expires, in seconds since 1970-01-01T00:00:00Z.
    pub exp: Timestamp,
    /// How to reach the node: its endpoint key, relays and QUIC addresses.
    pub reach: Reach,
}

/// Checks the size and sequence number of an item (LP-21-R40).
fn fits(seq: u64, v: &[u8]) -> Result<(), EndpointError> {
    if seq <= MAX_SEQ && bencode(v).len() <= MAX_VALUE {
        Ok(())
    } else {
        Err(EndpointError::Invalid)
    }
}

/// Signs, with endpoint key `key`, the copy on `net` listing the relays and
/// QUIC addresses of `reach`, with sequence number `seq` and expiry `exp`
/// (LP-21-R40, R41); `reach`'s endpoint key and `WebTransport` addresses
/// are left out. `devnet` allows exempt addresses (LP-21-R33). The caller
/// keeps `seq` increasing and `exp` at most an hour ahead (LP-21-R43).
///
/// # Errors
/// As [`check_reach`] for lists a copy cannot carry, and
/// [`EndpointError::Invalid`] for an item over [`MAX_VALUE`] or a `seq`
/// over [`MAX_SEQ`].
pub fn sign(
    key: &ed25519::SigningKey,
    net: &NetworkId,
    devnet: bool,
    reach: &Reach,
    seq: u64,
    exp: Timestamp,
) -> Result<Item, EndpointError> {
    let reach = Reach {
        ep: key.public_key(),
        relays: reach.relays.clone(),
        quic: reach.quic.clone(),
        wt: Vec::new(),
    };
    check_reach(&reach, devnet)?;
    let v = MainlineEndpoint {
        v: VERSION,
        exp,
        relays: reach.relays,
        quic: reach
            .quic
            .iter()
            .map(|a| Bytes(dht::sock_addr(*a)))
            .collect(),
    }
    .encode();
    fits(seq, &v)?;
    let sig = key.sign(&signable(&salt(net), seq, &bencode(&v)));
    Ok(Item {
        k: reach.ep,
        seq,
        v,
        sig,
    })
}

/// Checks an item found under the target of endpoint key `ep` on `net` at
/// time `now` (LP-21-R42); `devnet` allows exempt addresses (LP-21-R33).
/// The cheap checks run before the signature.
///
/// # Errors
/// [`EndpointError::WrongNode`] for another key's item,
/// [`EndpointError::Malformed`] for a value that is not a canonical
/// `mainline-endpoint`, [`EndpointError::Signature`] for a signature that
/// fails, and otherwise as [`check_reach`] or for a lifetime that breaks
/// LP-21-R34.
pub fn check(
    item: &Item,
    ep: &[u8; 32],
    net: &NetworkId,
    devnet: bool,
    now: Timestamp,
) -> Result<Copy, EndpointError> {
    if item.k != *ep {
        return Err(EndpointError::WrongNode);
    }
    fits(item.seq, &item.v)?;
    let value = MainlineEndpoint::decode(&item.v).or(Err(EndpointError::Malformed))?;
    if value.v != VERSION {
        return Err(EndpointError::Invalid);
    }
    lifetime::check_expiry(EndpointRecord::NAME, Some(value.exp), now)
        .map_err(EndpointError::Lifetime)?;
    let reach = Reach {
        ep: *ep,
        relays: value.relays,
        quic: super::addresses(&value.quic)?,
        wt: Vec::new(),
    };
    check_reach(&reach, devnet)?;
    ed25519::verify(
        ep,
        &signable(&salt(net), item.seq, &bencode(&item.v)),
        &item.sig,
    )
    .or(Err(EndpointError::Signature))?;
    Ok(Copy {
        seq: item.seq,
        exp: value.exp,
        reach,
    })
}

/// The copy a resolver takes from the items a lookup returned for
/// endpoint key `ep` (LP-21-R44): the valid one with the highest `seq`.
#[must_use]
pub fn best(
    items: &[Item],
    ep: &[u8; 32],
    net: &NetworkId,
    devnet: bool,
    now: Timestamp,
) -> Option<Copy> {
    items
        .iter()
        .filter_map(|i| check(i, ep, net, devnet, now).ok())
        .max_by_key(|c| c.seq)
}

#[cfg(test)]
mod tests;
