//! LP-21 §1 and §2.2: node IDs, DHT keys, distance, the address groups of the
//! diversity limits, and the DHT request and response messages.
//!
//! Routing tables, lookups and storage live in `love-net`; this module holds
//! only what two implementations must agree on byte for byte.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use love_crypto::hash::blake3;

use crate::{
    Record, Value, encode,
    records::{CompositeKey, DhtContact, DhtRequest, DhtResponse, NetworkId, NodeId},
    schema::Bytes,
};

/// Bucket size `k`: contacts per bucket and per answer.
pub const K: usize = 20;
/// Requests outstanding per lookup path, `α`.
pub const ALPHA: usize = 2;
/// Disjoint paths per lookup, `d`.
pub const PATHS: usize = 4;
/// Largest value a put may carry, in bytes.
pub const MAX_VALUE: usize = 8192;
/// Most values a get returns, and most values a server keeps per key.
pub const MAX_VALUES: usize = 20;
/// Most addresses a contact may list.
pub const MAX_ADDRS: usize = 4;

/// A point in the DHT's 256-bit space: a node ID or a DHT key.
pub type Id = [u8; 32];

/// LP-21-R1: BLAKE3-256 of the node key's canonical `composite-key` encoding.
#[must_use]
pub fn node_id(key: &CompositeKey) -> NodeId {
    blake3(&key.encode())
}

/// LP-21-R2: the DHT key of a record of type `record_type` on network `net`.
#[must_use]
pub fn key(net: &NetworkId, record_type: &str, name: &[u8]) -> Id {
    blake3(&encode(&Value::Array(vec![
        Value::Bytes(net.to_vec()),
        Value::Text(record_type.to_owned()),
        Value::Bytes(name.to_vec()),
    ])))
}

/// LP-21-R3: the exclusive or of two IDs. Compare results as byte arrays,
/// which orders them as big-endian integers.
#[must_use]
pub fn distance(a: &Id, b: &Id) -> Id {
    std::array::from_fn(|i| a[i] ^ b[i])
}

/// LP-21-R3: the bucket `other` falls in for a node with ID `own`, the
/// number of leading bits they share; `None` for the node's own ID.
#[must_use]
pub fn bucket(own: &Id, other: &Id) -> Option<u8> {
    // The first differing byte, of 32, and its leading zeros, at most 7,
    // give a shared prefix of at most 255 bits.
    (0u8..32)
        .zip(distance(own, other))
        .find(|&(_, byte)| byte != 0)
        .map(|(i, byte)| i * 8 + u8::try_from(byte.leading_zeros()).unwrap_or(0))
}

/// The prefix group of an address (LP-21-R6): its first 24 bits for IPv4 or
/// first 48 bits for IPv6.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Prefix {
    /// An IPv4 /24.
    V4([u8; 3]),
    /// An IPv6 /48.
    V6([u8; 6]),
}

/// The ASN group of an address (LP-21-R6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Asn {
    /// The autonomous system the node's IP-to-ASN table gives.
    Number(u32),
    /// The IPv4 /16 of an address the table does not cover.
    V4([u8; 2]),
    /// The IPv6 /32 of an address the table does not cover.
    V6([u8; 4]),
}

/// Both groups of a globally routed address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Groups {
    /// Its prefix group.
    pub prefix: Prefix,
    /// Its ASN group.
    pub asn: Asn,
}

/// LP-21-R6: the groups of `ip`, given the origin AS the node's IP-to-ASN
/// table holds for it, or `None` for an address exempt from the limits.
#[must_use]
pub fn groups(ip: IpAddr, asn: Option<u32>) -> Option<Groups> {
    match ip.to_canonical() {
        IpAddr::V4(v4) => (!exempt_v4(v4)).then(|| {
            let o = v4.octets();
            Groups {
                prefix: Prefix::V4([o[0], o[1], o[2]]),
                asn: asn.map_or(Asn::V4([o[0], o[1]]), Asn::Number),
            }
        }),
        IpAddr::V6(v6) => (!exempt_v6(v6)).then(|| {
            let o = v6.octets();
            Groups {
                prefix: Prefix::V6([o[0], o[1], o[2], o[3], o[4], o[5]]),
                asn: asn.map_or(Asn::V6([o[0], o[1], o[2], o[3]]), Asn::Number),
            }
        }),
    }
}

fn exempt_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // 0/8, 10/8, 127/8, 100.64/10, 169.254/16, 172.16/12, 192.168/16.
    matches!(o[0], 0 | 10 | 127)
        || (o[0] == 100 && o[1] & 0xc0 == 64)
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 172 && o[1] & 0xf0 == 16)
        || (o[0] == 192 && o[1] == 168)
}

fn exempt_v6(ip: Ipv6Addr) -> bool {
    let first = ip.segments()[0];
    // ::, ::1, fc00::/7, fe80::/10.
    ip.is_unspecified() || ip.is_loopback() || first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80
}

/// LP-21-R45: whether `ip` is an IPv6 address the network may carry to a
/// non-global IPv4 address (exempt from the limits, or in `224.0.0.0/3`):
/// one that embeds such an address in a form a host can recognise, NAT64
/// (RFC 6052 `64:ff9b::/96`), 6to4 (`2002::/16`), Teredo (`2001::/32`: the
/// server's address, and the client's with its bits flipped), ISATAP
/// (interface ID `0:5efe` or `200:5efe`), IPv4-compatible (`::/96`) or
/// IPv4-translated (`::ffff:0:0/96`); or one under the local-use NAT64
/// prefix `64:ff9b:1::/48`, which embeds it where each network picks, or
/// the old site-local `fec0::/10`. A 6rd prefix is the provider's own and
/// cannot be recognised.
///
/// Such an address is not exempt from the diversity limits: anyone with a
/// global prefix can form one with an ISATAP interface ID.
#[must_use]
pub fn leads_to_non_global(ip: IpAddr) -> bool {
    let IpAddr::V6(v6) = ip else {
        return false;
    };
    let o = v6.octets();
    let at = |i: usize| {
        let mut v4 = [0; 4];
        v4.copy_from_slice(&o[i..i + 4]);
        Ipv4Addr::from(v4)
    };
    let non_global = |v4: Ipv4Addr| exempt_v4(v4) || v4.octets()[0] >= 224;
    let s = v6.segments();
    // One address can take several of these forms (a 6to4 or Teredo
    // address with an ISATAP interface ID): every form it takes is checked.
    let last = matches!(
        s,
        [0x64, 0xff9b, 0, 0, 0, 0, ..]
            | [0, 0, 0, 0, 0, 0 | 0xffff, ..]
            | [0, 0, 0, 0, 0xffff, 0, ..]
            | [_, _, _, _, 0 | 0x200, 0x5efe, ..]
    ) && non_global(at(12));
    let six_to_four = s[0] == 0x2002 && non_global(at(2));
    let teredo = s[..2] == [0x2001, 0]
        && (non_global(at(4)) || non_global(Ipv4Addr::from(!u32::from(at(12)))));
    s[..3] == [0x64, 0xff9b, 1] || last || six_to_four || teredo || s[0] & 0xffc0 == 0xfec0
}

/// Why a DHT message was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not canonical CBOR, or not the message's schema.
    Malformed,
    /// Schema-valid, but breaks a rule of LP-21 §2.2.
    Invalid,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LP-21 message: {self:?}")
    }
}

impl std::error::Error for Error {}

/// The four operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// 0: is the server alive?
    Ping,
    /// 1: the servers closest to a target.
    FindNode,
    /// 2: the values under a key, and the closest servers.
    Get,
    /// 3: store a value under a key.
    Put,
}

/// A request that meets LP-21-R9.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// Ping.
    Ping,
    /// Find-node for a target ID or key.
    FindNode(Id),
    /// Get the values under a key.
    Get(Id),
    /// Put a value under a key.
    Put(Id, Vec<u8>),
}

impl Request {
    /// The request's operation.
    #[must_use]
    pub const fn op(&self) -> Op {
        match self {
            Self::Ping => Op::Ping,
            Self::FindNode(_) => Op::FindNode,
            Self::Get(_) => Op::Get,
            Self::Put(..) => Op::Put,
        }
    }

    /// Canonical encoding as a `dht-request`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let (op, key, value) = match self {
            Self::Ping => (0, None, None),
            Self::FindNode(key) => (1, Some(*key), None),
            Self::Get(key) => (2, Some(*key), None),
            Self::Put(key, value) => (3, Some(*key), Some(Bytes(value.clone()))),
        };
        DhtRequest { op, key, value }.encode()
    }

    /// Strict decoding (LP-21-R9).
    ///
    /// # Errors
    /// [`Error::Malformed`] off schema, [`Error::Invalid`] for fields that do
    /// not fit the operation or a value of the wrong size.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let r = DhtRequest::decode(bytes).map_err(|_| Error::Malformed)?;
        match (r.op, r.key, r.value) {
            (0, None, None) => Ok(Self::Ping),
            (1, Some(key), None) => Ok(Self::FindNode(key)),
            (2, Some(key), None) => Ok(Self::Get(key)),
            (3, Some(key), Some(Bytes(value))) if value_fits(&value) => Ok(Self::Put(key, value)),
            _ => Err(Error::Invalid),
        }
    }
}

fn value_fits(value: &[u8]) -> bool {
    (1..=MAX_VALUE).contains(&value.len())
}

/// A server as a response lists it: node ID, LP-20 endpoint key and direct
/// addresses (LP-21-R10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contact {
    /// Node ID (LP-21-R1).
    pub node: NodeId,
    /// LP-20 Ed25519 endpoint key.
    pub ep: [u8; 32],
    /// Direct socket addresses, the first preferred.
    pub addrs: Vec<SocketAddr>,
}

impl Contact {
    fn to_wire(&self) -> DhtContact {
        DhtContact {
            node: self.node,
            ep: self.ep,
            addrs: self.addrs.iter().map(|a| Bytes(sock_addr(*a))).collect(),
        }
    }

    fn from_wire(c: &DhtContact) -> Result<Self, Error> {
        let addrs = c
            .addrs
            .iter()
            .map(|a| parse_sock_addr(&a.0))
            .collect::<Option<Vec<_>>>()
            .filter(|addrs| addrs.len() <= MAX_ADDRS && distinct(addrs))
            .ok_or(Error::Invalid)?;
        Ok(Self {
            node: c.node,
            ep: c.ep,
            addrs,
        })
    }
}

fn distinct<T: PartialEq>(items: &[T]) -> bool {
    items
        .iter()
        .enumerate()
        .all(|(i, a)| !items[..i].contains(a))
}

/// The `sock-addr` bytes of an address: the IP address, then the port in
/// big-endian order.
#[must_use]
pub fn sock_addr(addr: SocketAddr) -> Vec<u8> {
    let mut out = match addr.ip() {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    out.extend_from_slice(&addr.port().to_be_bytes());
    out
}

/// Parses `sock-addr` bytes: 6 or 18 bytes with a port other than 0, and
/// no IPv4-mapped IPv6 address, so each address has one encoding.
#[must_use]
pub fn parse_sock_addr(bytes: &[u8]) -> Option<SocketAddr> {
    let (ip, port) = bytes.split_last_chunk::<2>()?;
    let port = u16::from_be_bytes(*port);
    let addr = if let Ok(v4) = <[u8; 4]>::try_from(ip) {
        SocketAddr::from((v4, port))
    } else {
        SocketAddr::from((<[u8; 16]>::try_from(ip).ok()?, port))
    };
    (port != 0 && addr.ip().to_canonical() == addr.ip()).then_some(addr)
}

/// A response that meets LP-21-R11 for the operation it answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Response {
    /// Ping.
    Pong,
    /// Find-node: the closest servers the responder knows.
    Nodes(Vec<Contact>),
    /// Get: the closest servers and the values under the key.
    Values(Vec<Contact>, Vec<Vec<u8>>),
    /// Put: whether the value was stored.
    Stored(bool),
}

impl Response {
    /// Canonical encoding as a `dht-response`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let wire = |nodes: &[Contact]| Some(nodes.iter().map(Contact::to_wire).collect());
        let r = match self {
            Self::Pong => DhtResponse::default(),
            Self::Nodes(nodes) => DhtResponse {
                nodes: wire(nodes),
                ..DhtResponse::default()
            },
            Self::Values(nodes, values) => DhtResponse {
                nodes: wire(nodes),
                values: Some(values.iter().cloned().map(Bytes).collect()),
                stored: None,
            },
            Self::Stored(stored) => DhtResponse {
                stored: Some(*stored),
                ..DhtResponse::default()
            },
        };
        r.encode()
    }

    /// Strict decoding of the answer to a request of operation `op`
    /// (LP-21-R10, LP-21-R11).
    ///
    /// # Errors
    /// [`Error::Malformed`] off schema, [`Error::Invalid`] for fields that do
    /// not fit `op`, too many or duplicate contacts, a bad address, or too
    /// many or wrongly sized values.
    pub fn decode(op: Op, bytes: &[u8]) -> Result<Self, Error> {
        let r = DhtResponse::decode(bytes).map_err(|_| Error::Malformed)?;
        match (op, r.nodes, r.values, r.stored) {
            (Op::Ping, None, None, None) => Ok(Self::Pong),
            (Op::FindNode, Some(nodes), None, None) => contacts(&nodes).map(Self::Nodes),
            (Op::Get, Some(nodes), Some(values), None) => {
                let values: Vec<Vec<u8>> = values.into_iter().map(|v| v.0).collect();
                if values.len() > MAX_VALUES || !values.iter().all(|v| value_fits(v)) {
                    return Err(Error::Invalid);
                }
                contacts(&nodes).map(|nodes| Self::Values(nodes, values))
            }
            (Op::Put, None, None, Some(stored)) => Ok(Self::Stored(stored)),
            _ => Err(Error::Invalid),
        }
    }
}

fn contacts(nodes: &[DhtContact]) -> Result<Vec<Contact>, Error> {
    let ids: Vec<NodeId> = nodes.iter().map(|c| c.node).collect();
    if nodes.len() > K || !distinct(&ids) {
        return Err(Error::Invalid);
    }
    nodes.iter().map(Contact::from_wire).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contact(n: u8, addrs: Vec<SocketAddr>) -> Contact {
        Contact {
            node: [n; 32],
            ep: [n ^ 0xff; 32],
            addrs,
        }
    }

    fn v4(a: [u8; 4], port: u16) -> SocketAddr {
        SocketAddr::from((a, port))
    }

    // spec: LP-21-R1
    #[test]
    fn node_id_hashes_the_composite_key_encoding() {
        let key = CompositeKey {
            alg: -65_537,
            pk: Bytes(vec![1, 2, 3]),
        };
        assert_eq!(node_id(&key), blake3(&key.encode()));
        let other = CompositeKey {
            alg: -65_538,
            ..key.clone()
        };
        assert_ne!(node_id(&key), node_id(&other));
    }

    // spec: LP-21-R2
    #[test]
    fn key_commits_network_type_and_name() {
        let k = key(&[1; 32], "endpoint-record", b"aid");
        // [h'01..', "endpoint-record", h'616964']
        let mut cbor = vec![0x83, 0x58, 0x20];
        cbor.extend_from_slice(&[1; 32]);
        cbor.push(0x6f);
        cbor.extend_from_slice(b"endpoint-record");
        cbor.extend_from_slice(&[0x43, b'a', b'i', b'd']);
        assert_eq!(k, blake3(&cbor));
        assert_ne!(k, key(&[2; 32], "endpoint-record", b"aid"));
        assert_ne!(k, key(&[1; 32], "anchor-advert", b"aid"));
        assert_ne!(k, key(&[1; 32], "endpoint-record", b"aie"));
    }

    // spec: LP-21-R3
    #[test]
    fn distance_and_bucket() {
        let a = [0u8; 32];
        let mut b = [0u8; 32];
        assert_eq!(distance(&a, &b), [0; 32]);
        assert_eq!(bucket(&a, &b), None);
        b[0] = 0x80;
        assert_eq!(bucket(&a, &b), Some(0));
        assert_eq!(distance(&a, &b)[0], 0x80);
        b[0] = 0x01;
        assert_eq!(bucket(&a, &b), Some(7));
        b[0] = 0;
        b[1] = 0x40;
        assert_eq!(bucket(&a, &b), Some(9));
        b[1] = 0;
        b[31] = 1;
        assert_eq!(bucket(&a, &b), Some(255));
        assert_eq!(distance(&[0xf0; 32], &[0x0f; 32]), [0xff; 32]);
        assert_eq!(distance(&[0xff; 32], &[0x0f; 32]), [0xf0; 32]);
    }

    // spec: LP-21-R6
    #[test]
    fn address_groups() {
        let g = groups(IpAddr::from([203, 0, 113, 7]), None).expect("global");
        assert_eq!(g.prefix, Prefix::V4([203, 0, 113]));
        assert_eq!(g.asn, Asn::V4([203, 0]));
        let g = groups(IpAddr::from([203, 0, 113, 7]), Some(64_500)).expect("global");
        assert_eq!(g.asn, Asn::Number(64_500));
        let ip6: Ipv6Addr = "2001:db8:1234:5678::1".parse().expect("ip");
        let g = groups(IpAddr::V6(ip6), None).expect("global");
        assert_eq!(g.prefix, Prefix::V6([0x20, 0x01, 0x0d, 0xb8, 0x12, 0x34]));
        assert_eq!(g.asn, Asn::V6([0x20, 0x01, 0x0d, 0xb8]));
        assert_eq!(
            groups(IpAddr::V6(ip6), Some(7)).map(|g| g.asn),
            Some(Asn::Number(7))
        );
        // IPv4-mapped IPv6 counts as the IPv4 address.
        let mapped: Ipv6Addr = "::ffff:203.0.113.7".parse().expect("ip");
        assert_eq!(
            groups(IpAddr::V6(mapped), None).map(|g| g.prefix),
            Some(Prefix::V4([203, 0, 113]))
        );
        for exempt in [
            [0, 1, 2, 3],
            [10, 1, 2, 3],
            [100, 64, 0, 1],
            [100, 127, 255, 1],
            [127, 0, 0, 1],
            [169, 254, 1, 1],
            [172, 16, 0, 1],
            [172, 31, 255, 1],
            [192, 168, 1, 1],
        ] {
            assert_eq!(groups(IpAddr::from(exempt), None), None, "{exempt:?}");
        }
        for global in [
            [1, 1, 1, 1],
            [100, 63, 0, 1],
            [100, 128, 0, 1],
            [169, 253, 1, 1],
            [169, 255, 1, 1],
            [172, 15, 0, 1],
            [172, 32, 0, 1],
            [192, 167, 1, 1],
            [192, 169, 1, 1],
            [11, 0, 0, 1],
        ] {
            assert!(groups(IpAddr::from(global), None).is_some(), "{global:?}");
        }
        for exempt in ["::", "::1", "fc00::1", "fdff::1", "fe80::1", "febf::1"] {
            let ip: Ipv6Addr = exempt.parse().expect("ip");
            assert_eq!(groups(IpAddr::V6(ip), None), None, "{exempt}");
        }
        for global in ["fbff::1", "fe00::1", "fec0::1", "2001:db8::1", "::2"] {
            let ip: Ipv6Addr = global.parse().expect("ip");
            assert!(groups(IpAddr::V6(ip), None).is_some(), "{global}");
        }
    }

    // spec: LP-21-R45
    #[test]
    fn ipv6_addresses_that_lead_to_non_global_ipv4() {
        for (addr, leads) in [
            ("64:ff9b::c0a8:101", true),
            ("64:ff9b::e000:1", true),
            ("64:ff9b::cb00:7101", false),
            ("64:ff9b:1::cb00:7101", true),
            ("2002:c0a8:101::1", true),
            ("2002:cb00:7101::1", false),
            ("::c0a8:101", true),
            ("::cb00:7101", false),
            ("::ffff:0:c0a8:101", true),
            ("::ffff:0:cb00:7101", false),
            ("2001:db8::5efe:c0a8:101", true),
            ("2001:db8::200:5efe:c0a8:101", true),
            ("2001:db8::5efe:cb00:7101", false),
            // Teredo: the server's address, then the client's with every
            // bit flipped (192.168.1.1 is 3f57:fefe, 203.0.113.1 34ff:8efe).
            ("2001:0:c0a8:101::3f57:fefe", true),
            ("2001:0:cb00:7101::3f57:fefe", true),
            ("2001:0:cb00:7101::34ff:8efe", false),
            // An address in several forms is checked in each.
            ("2002:c0a8:101::5efe:cb00:7101", true),
            ("2002:cb00:7101::5efe:c0a8:101", true),
            ("2002:cb00:7101::5efe:cb00:7101", false),
            ("2001:0:c0a8:101:0:5efe:cb00:7101", true),
            ("2001:0:cb00:7101:0:5efe:c0a8:101", true),
            ("2001:0:cb00:7101:0:5efe:34ff:8efe", false),
            ("fec0::1", true),
            ("fe00::1", false),
            ("2a01:4f8::1", false),
        ] {
            let ip: IpAddr = addr.parse().expect("ip");
            assert_eq!(leads_to_non_global(ip), leads, "{addr}");
        }
        assert!(!leads_to_non_global(IpAddr::from([192, 168, 1, 1])));
        // Not exempt from the limits: anyone can form an ISATAP one.
        let isatap: IpAddr = "2001:db8::5efe:c0a8:101".parse().expect("ip");
        assert!(groups(isatap, None).is_some());
    }

    // spec: LP-21-R9
    #[test]
    fn requests_round_trip_and_reject_wrong_fields() {
        for r in [
            Request::Ping,
            Request::FindNode([1; 32]),
            Request::Get([2; 32]),
            Request::Put([3; 32], vec![9; MAX_VALUE]),
            Request::Put([3; 32], vec![9]),
        ] {
            assert_eq!(Request::decode(&r.encode()), Ok(r));
        }
        assert_eq!(Request::Ping.op(), Op::Ping);
        assert_eq!(Request::FindNode([0; 32]).op(), Op::FindNode);
        assert_eq!(Request::Get([0; 32]).op(), Op::Get);
        assert_eq!(Request::Put([0; 32], vec![1]).op(), Op::Put);
        let raw = |op, key: Option<Id>, value: Option<Vec<u8>>| {
            DhtRequest {
                op,
                key,
                value: value.map(Bytes),
            }
            .encode()
        };
        for bad in [
            raw(0, Some([0; 32]), None),
            raw(0, None, Some(vec![1])),
            raw(1, None, None),
            raw(1, Some([0; 32]), Some(vec![1])),
            raw(2, None, None),
            raw(2, Some([0; 32]), Some(vec![1])),
            raw(3, Some([0; 32]), None),
            raw(3, None, Some(vec![1])),
            raw(3, Some([0; 32]), Some(vec![])),
            raw(3, Some([0; 32]), Some(vec![1; MAX_VALUE + 1])),
        ] {
            assert_eq!(Request::decode(&bad), Err(Error::Invalid));
        }
        assert_eq!(Request::decode(&[0xa0]), Err(Error::Malformed));
        assert_eq!(Request::decode(&raw(4, None, None)), Err(Error::Malformed));
        assert_eq!(Error::Invalid.to_string(), "LP-21 message: Invalid");
    }

    // spec: LP-21-R10
    #[test]
    fn socket_addresses() {
        let a = v4([203, 0, 113, 1], 443);
        assert_eq!(sock_addr(a), vec![203, 0, 113, 1, 1, 187]);
        assert_eq!(parse_sock_addr(&sock_addr(a)), Some(a));
        let b: SocketAddr = "[2001:db8::1]:7".parse().expect("addr");
        assert_eq!(sock_addr(b).len(), 18);
        assert_eq!(parse_sock_addr(&sock_addr(b)), Some(b));
        assert_eq!(parse_sock_addr(&[203, 0, 113, 1, 0, 0]), None);
        assert_eq!(parse_sock_addr(&[1]), None);
        assert_eq!(parse_sock_addr(&[1, 2, 3, 4, 5]), None);
        assert_eq!(parse_sock_addr(&[0; 17]), None);
        let mapped: SocketAddr = "[::ffff:203.0.113.1]:443".parse().expect("addr");
        assert_eq!(parse_sock_addr(&sock_addr(mapped)), None);
    }

    // spec: LP-21-R10, LP-21-R11
    #[test]
    fn responses_round_trip_and_reject_wrong_fields() {
        let c = contact(1, vec![v4([203, 0, 113, 1], 1)]);
        let full: Vec<Contact> = (0..20)
            .map(|n| contact(n, vec![v4([203, 0, 113, n], 1)]))
            .collect();
        for (op, r) in [
            (Op::Ping, Response::Pong),
            (Op::FindNode, Response::Nodes(vec![])),
            (Op::FindNode, Response::Nodes(full.clone())),
            (Op::Get, Response::Values(vec![c.clone()], vec![vec![1]])),
            (
                Op::Get,
                Response::Values(vec![], vec![vec![1; MAX_VALUE]; 20]),
            ),
            (Op::Put, Response::Stored(true)),
            (Op::Put, Response::Stored(false)),
        ] {
            assert_eq!(Response::decode(op, &r.encode()), Ok(r));
        }
        let four = contact(2, (1..=4).map(|p| v4([203, 0, 113, 1], p)).collect());
        let ok = Response::Nodes(vec![four.clone()]);
        assert_eq!(Response::decode(Op::FindNode, &ok.encode()), Ok(ok));
        let mut too_many = full.clone();
        too_many.push(contact(21, vec![v4([203, 0, 113, 21], 1)]));
        let five = contact(3, (1..=5).map(|p| v4([203, 0, 113, 1], p)).collect());
        let twice = contact(4, vec![v4([203, 0, 113, 1], 1); 2]);
        let port0 = DhtResponse {
            nodes: Some(vec![DhtContact {
                node: [5; 32],
                ep: [5; 32],
                addrs: vec![Bytes(vec![203, 0, 113, 1, 0, 0])],
            }]),
            ..DhtResponse::default()
        };
        for (op, bad) in [
            (Op::Ping, Response::Stored(true).encode()),
            (Op::Ping, Response::Nodes(vec![]).encode()),
            (Op::FindNode, Response::Pong.encode()),
            (Op::FindNode, Response::Values(vec![], vec![]).encode()),
            (Op::FindNode, Response::Nodes(too_many).encode()),
            (
                Op::FindNode,
                Response::Nodes(vec![c.clone(), c.clone()]).encode(),
            ),
            (Op::FindNode, Response::Nodes(vec![five]).encode()),
            (Op::FindNode, Response::Nodes(vec![twice]).encode()),
            (Op::FindNode, port0.encode()),
            (Op::Get, Response::Nodes(vec![]).encode()),
            (Op::Get, Response::Values(vec![], vec![vec![]]).encode()),
            (
                Op::Get,
                Response::Values(vec![], vec![vec![1; MAX_VALUE + 1]]).encode(),
            ),
            (
                Op::Get,
                Response::Values(vec![], vec![vec![1]; 21]).encode(),
            ),
            (
                Op::Get,
                Response::Values(vec![c.clone(), c.clone()], vec![]).encode(),
            ),
            (Op::Put, Response::Pong.encode()),
            (
                Op::Put,
                DhtResponse {
                    stored: Some(true),
                    values: Some(vec![]),
                    nodes: None,
                }
                .encode(),
            ),
        ] {
            assert_eq!(Response::decode(op, &bad), Err(Error::Invalid), "{op:?}");
        }
        assert_eq!(Response::decode(Op::Ping, &[0x80]), Err(Error::Malformed));
    }
}
