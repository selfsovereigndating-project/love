//! LP-21 §5: endpoint records, how to reach one node now.
//!
//! A node signs its own record with the node key the record carries, so a
//! record proves itself: [`check`] needs only the network and the time.
//! Publishing and resolving over the DHT live in `love-net`. [`mainline`]
//! holds the record's copy on the Mainline DHT (LP-21 §5.4).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use love_crypto::sig::{ClassicalSigner, CompositeAlg, CompositePublicKey, CompositeSigningKey};

use crate::{
    Record, cose,
    cose::CoseError,
    dht::{self, Id},
    lifetime::{self, LifetimeError},
    records::{CompositeKey, EndpointRecord, Header, NetworkId, NodeId, Timestamp},
    schema::Bytes,
};

pub mod mainline;

/// The header version of this revision (LP-21-R31).
pub const VERSION: u64 = 1;
/// Most relays a record lists (LP-21-R31).
pub const MAX_RELAYS: usize = 4;
/// Most direct QUIC addresses a record lists (LP-21-R31).
pub const MAX_QUIC: usize = 8;
/// Most `WebTransport` addresses a record lists (LP-21-R31).
pub const MAX_WT: usize = 4;
/// Longest relay URL, in bytes (LP-21-R32).
pub const MAX_RELAY: usize = 255;
/// Longest a record lasts, in seconds (LP-21-R35).
pub const TTL: u64 = lifetime::ENDPOINT_RECORD_MAX;
/// How often a node republishes while online, in seconds (LP-21-R36).
pub const REPUBLISH: u64 = 1800;

/// The DHT key of the endpoint record of `node` on `net` (LP-21-R30).
#[must_use]
pub fn key(net: &NetworkId, node: &NodeId) -> Id {
    dht::key(net, EndpointRecord::NAME, node)
}

/// How to reach a node, as its record lists it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reach {
    /// LP-20 Ed25519 endpoint key.
    pub ep: [u8; 32],
    /// Relay URLs (LP-21-R32).
    pub relays: Vec<String>,
    /// Direct QUIC addresses: servers only.
    pub quic: Vec<SocketAddr>,
    /// `WebTransport` addresses: anchors only.
    pub wt: Vec<SocketAddr>,
}

impl Reach {
    /// Whether it lists a direct address, which a node in client mode must
    /// not publish (LP-21-R35).
    #[must_use]
    pub fn direct(&self) -> bool {
        !self.quic.is_empty() || !self.wt.is_empty()
    }
}

/// A record valid for its node (LP-21-R34).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// The node's ID (LP-21-R1).
    pub node: NodeId,
    /// The node key.
    pub key: CompositePublicKey,
    /// The record's sequence number.
    pub seq: u64,
    /// When it expires, in seconds since 1970-01-01T00:00:00Z.
    pub exp: Timestamp,
    /// How to reach the node.
    pub reach: Reach,
}

/// Why a record is not valid, or could not be signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointError {
    /// Not a signed `endpoint-record`.
    Malformed,
    /// Another type, network or algorithm, or a signature that fails; or
    /// signing failed.
    Signature,
    /// Not an ML-DSA-65 + P-384 node key (LP-21-R30).
    Key,
    /// The record is another node's.
    WrongNode,
    /// Breaks LP-21-R31 or R32.
    Invalid,
    /// Lists an address exempt from the diversity limits outside a devnet
    /// (LP-21-R33).
    NonGlobal,
    /// Its `exp` breaks LP-10-R15.
    Lifetime(LifetimeError),
}

impl EndpointError {
    /// The error code used in test vectors (LP-2-R5).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Signature => "signature",
            Self::Key => "key",
            Self::WrongNode => "wrong-node",
            Self::Invalid => "invalid",
            Self::NonGlobal => "non-global",
            Self::Lifetime(e) => e.code(),
        }
    }
}

impl core::fmt::Display for EndpointError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for EndpointError {}

impl From<CoseError> for EndpointError {
    fn from(_: CoseError) -> Self {
        Self::Signature
    }
}

/// The host of a relay URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Host {
    /// An IP address.
    Ip(IpAddr),
    /// A DNS name.
    Name(String),
}

/// The host and port of `url` if it is a relay URL as LP-21-R32 writes
/// one; the port is 443 when the URL names none.
#[must_use]
pub fn relay(url: &str) -> Option<(Host, u16)> {
    let rest = url
        .strip_prefix("https://")?
        .strip_suffix('/')
        .filter(|_| url.len() <= MAX_RELAY)?;
    let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
        let (ip, after) = v6.split_once(']')?;
        (Host::Ip(IpAddr::V6(ipv6(ip)?)), after)
    } else {
        let end = rest.find(':').unwrap_or(rest.len());
        (host(&rest[..end])?, &rest[end..])
    };
    let port = match port.strip_prefix(':') {
        None if port.is_empty() => 443,
        Some(digits) => self::port(digits)?,
        None => return None,
    };
    Some((host, port))
}

/// An IPv6 address in the text form of RFC 5952, not IPv4-mapped.
fn ipv6(text: &str) -> Option<Ipv6Addr> {
    let ip = text.parse::<Ipv6Addr>().ok()?;
    (ip.to_string() == text && ip.to_ipv4_mapped().is_none()).then_some(ip)
}

/// A dotted-decimal IPv4 address in its one written form, or a DNS name.
fn host(text: &str) -> Option<Host> {
    match text.parse::<Ipv4Addr>() {
        Ok(ip) => (ip.to_string() == text).then_some(Host::Ip(IpAddr::V4(ip))),
        Err(_) => dns_name(text).then(|| Host::Name(text.to_owned())),
    }
}

fn dns_name(text: &str) -> bool {
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    let last_numeric = text
        .rsplit('.')
        .next()
        .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()));
    text.split('.').all(label) && !last_numeric
}

/// A decimal port from 1 to 65535, other than 443, without leading zeros.
fn port(digits: &str) -> Option<u16> {
    let plain = digits.bytes().all(|b| b.is_ascii_digit()) && !digits.starts_with('0');
    let port = digits.parse::<u16>().ok().filter(|_| plain)?;
    (port != 443).then_some(port)
}

/// Whether `ip` is exempt from the diversity limits (LP-21-R6).
/// Special-use DNS names a relay host may not end in outside a devnet
/// (LP-21-R33): they name the host itself or its local network.
pub const LOCAL_NAMES: [&str; 5] = ["localhost", "local", "lan", "internal", "home.arpa"];

/// Whether a record may list `ip` only on a devnet (LP-21-R33): exempt
/// from the diversity limits (LP-21-R6), multicast, broadcast or reserved,
/// or an IPv6 address that leads to such an address (LP-21-R45).
#[must_use]
pub fn non_global(ip: IpAddr) -> bool {
    let outside = match ip.to_canonical() {
        IpAddr::V4(v4) => v4.octets()[0] >= 224,
        IpAddr::V6(v6) => v6.is_multicast(),
    };
    outside || dht::groups(ip, None).is_none() || dht::leads_to_non_global(ip)
}

/// Whether a relay host names something a record may list only on a devnet
/// (LP-21-R33): a non-global address, a name of one label, or a name in
/// [`LOCAL_NAMES`].
#[must_use]
pub fn local_host(host: &Host) -> bool {
    match host {
        Host::Ip(ip) => non_global(*ip),
        Host::Name(name) => {
            !name.contains('.')
                || LOCAL_NAMES.iter().any(|n| {
                    name.strip_suffix(n)
                        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
                })
        }
    }
}

fn distinct<T: PartialEq>(items: &[T]) -> bool {
    items
        .iter()
        .enumerate()
        .all(|(i, a)| !items[..i].contains(a))
}

/// Checks the lists of a record (LP-21-R31 to R33). `devnet` allows
/// exempt addresses.
///
/// # Errors
/// [`EndpointError::Invalid`] or [`EndpointError::NonGlobal`].
pub fn check_reach(reach: &Reach, devnet: bool) -> Result<(), EndpointError> {
    let hosts = reach
        .relays
        .iter()
        .map(|r| relay(r).map(|(host, _)| host))
        .collect::<Option<Vec<_>>>()
        .ok_or(EndpointError::Invalid)?;
    let sized = reach.relays.len() <= MAX_RELAYS
        && reach.quic.len() <= MAX_QUIC
        && reach.wt.len() <= MAX_WT;
    let listed = !reach.relays.is_empty() || reach.direct();
    let one_form = reach
        .quic
        .iter()
        .chain(&reach.wt)
        .all(|a| a.port() != 0 && a.ip().to_canonical() == a.ip());
    if !(sized
        && listed
        && one_form
        && distinct(&reach.relays)
        && distinct(&reach.quic)
        && distinct(&reach.wt))
    {
        return Err(EndpointError::Invalid);
    }
    let local = hosts.iter().any(local_host)
        || reach
            .quic
            .iter()
            .chain(&reach.wt)
            .map(SocketAddr::ip)
            .any(non_global);
    if local && !devnet {
        return Err(EndpointError::NonGlobal);
    }
    Ok(())
}

/// The node key of a signer, or [`EndpointError::Key`] outside the node
/// key profile (LP-21-R30).
fn node_key(key: &CompositeKey) -> Result<CompositePublicKey, EndpointError> {
    cose::sig_alg_from_id(key.alg)
        .filter(|alg| *alg == CompositeAlg::MlDsa65P384)
        .and_then(|alg| CompositePublicKey::from_bytes(alg, &key.pk.0).ok())
        .ok_or(EndpointError::Key)
}

/// The record form of a public key.
fn composite_key(public: &CompositePublicKey) -> CompositeKey {
    CompositeKey {
        alg: cose::sig_alg_id(public.alg()),
        pk: Bytes(public.as_bytes().to_vec()),
    }
}

/// Signs the endpoint record of the node with key `signer` on `net`: a
/// record listing `reach`, with sequence number `seq` and expiry `exp`
/// (LP-21-R30, R31). `devnet` allows exempt addresses (LP-21-R33). The
/// caller keeps `seq` increasing and `exp` at most [`TTL`] ahead
/// (LP-21-R35).
///
/// # Errors
/// [`EndpointError::Key`] for a key outside the node key profile, as
/// [`check_reach`] for lists a record cannot carry, and
/// [`EndpointError::Signature`] if signing fails.
pub fn sign<C: ClassicalSigner>(
    signer: &CompositeSigningKey<C>,
    net: &NetworkId,
    devnet: bool,
    reach: &Reach,
    seq: u64,
    exp: Timestamp,
) -> Result<Vec<u8>, EndpointError> {
    let key = composite_key(&signer.public_key());
    node_key(&key)?;
    check_reach(reach, devnet)?;
    let record = EndpointRecord {
        hdr: Header {
            v: VERSION,
            net: *net,
            seq,
            exp: Some(exp),
        },
        key,
        ep: reach.ep,
        relays: reach.relays.clone(),
        quic: reach
            .quic
            .iter()
            .map(|a| Bytes(dht::sock_addr(*a)))
            .collect(),
        wt: reach.wt.iter().map(|a| Bytes(dht::sock_addr(*a))).collect(),
    };
    cose::sign(signer, net, &record).map_err(EndpointError::from)
}

fn addresses(list: &[Bytes]) -> Result<Vec<SocketAddr>, EndpointError> {
    list.iter()
        .map(|a| dht::parse_sock_addr(&a.0))
        .collect::<Option<Vec<_>>>()
        .ok_or(EndpointError::Invalid)
}

/// Checks a signed endpoint record on network `net` at time `now`
/// (LP-21-R34), for whichever node signed it; `devnet` allows exempt
/// addresses (LP-21-R33). The cheap checks run before the signature.
///
/// # Errors
/// Every [`EndpointError`] but [`EndpointError::WrongNode`].
pub fn check(
    envelope: &[u8],
    net: &NetworkId,
    devnet: bool,
    now: Timestamp,
) -> Result<Resolved, EndpointError> {
    let payload = cose::unverified_payload(envelope).or(Err(EndpointError::Malformed))?;
    let record = EndpointRecord::decode(&payload).or(Err(EndpointError::Malformed))?;
    let key = node_key(&record.key)?;
    if record.hdr.v != VERSION || record.hdr.net != *net {
        return Err(EndpointError::Invalid);
    }
    lifetime::check_header(EndpointRecord::NAME, &record.hdr, now)
        .map_err(EndpointError::Lifetime)?;
    let reach = Reach {
        ep: record.ep,
        relays: record.relays,
        quic: addresses(&record.quic)?,
        wt: addresses(&record.wt)?,
    };
    check_reach(&reach, devnet)?;
    cose::verify_payload(&key, net, EndpointRecord::NAME, envelope)?;
    Ok(Resolved {
        node: dht::node_id(&record.key),
        key,
        seq: record.hdr.seq,
        exp: record.hdr.exp.unwrap_or(0),
        reach,
    })
}

/// Checks a signed endpoint record as [`check`] does, and that it is the
/// record of `node` (LP-21-R34).
///
/// # Errors
/// As [`check`], or [`EndpointError::WrongNode`].
pub fn check_for(
    envelope: &[u8],
    node: &NodeId,
    net: &NetworkId,
    devnet: bool,
    now: Timestamp,
) -> Result<Resolved, EndpointError> {
    let resolved = check(envelope, net, devnet, now)?;
    if resolved.node == *node {
        Ok(resolved)
    } else {
        Err(EndpointError::WrongNode)
    }
}

/// The record a resolver takes from the values a get returned for `node`
/// (LP-21-R38): the valid one with the highest `seq`.
#[must_use]
pub fn best(
    values: &[Vec<u8>],
    node: &NodeId,
    net: &NetworkId,
    devnet: bool,
    now: Timestamp,
) -> Option<Resolved> {
    values
        .iter()
        .filter_map(|v| check_for(v, node, net, devnet, now).ok())
        .max_by_key(|r| r.seq)
}

/// The sequence number of the next record a node publishes at `now`, after
/// one with `last` (LP-21-R35, R36): the time, or `last` plus one when that
/// is higher.
#[must_use]
pub const fn next_seq(last: Option<u64>, now: Timestamp) -> u64 {
    match last {
        Some(last) if last >= now => last.saturating_add(1),
        _ => now,
    }
}

#[cfg(test)]
mod tests;
