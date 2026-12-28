//! The Shadow scenarios of `love-dhtnode`: the eclipse scenario of P1.NET.2
//! (`sim/shadow/eclipse.py`) and the anchor-role scenario of P1.NET.6
//! (`sim/shadow/anchors.py`): who is where, with which keys, and what the
//! Sybils answer.
//!
//! Honest servers sit in distinct /16s. Sybil hosts share one /16, so their
//! addresses fall in one ASN group (LP-21-R6), and each runs several node
//! identities whose IDs are ground to share their first bits with the
//! target's. Every process derives every key from fixed labels, so each can
//! name any other's contact without a directory.

use std::net::{Ipv4Addr, SocketAddr};

use love_crypto::{
    hash::blake3,
    sig::{CompositeAlg, CompositeSigningKey, Curve, MlDsaSigningKey, SoftwareEcdsa},
};
use love_net::{
    Network, Node, SecretKey,
    dht::{Contact, Id, K, Request, Response, distance},
};
use love_proto::{
    cose::sig_alg_id,
    dht::bucket,
    records::{CompositeKey, NetworkId},
    schema::Bytes,
};

/// The port every node listens on; a Sybil host's identities take the
/// ports after it.
pub const PORT: u16 = 7000;

/// Errors of the simulation node: a message for its log.
pub type Res<T> = Result<T, Box<dyn std::error::Error>>;

/// The simulated network: its own, so its protocol IDs match no real one.
#[must_use]
pub fn network() -> Network {
    Network::Other(network_id())
}

/// The ID of the simulated network.
#[must_use]
pub fn network_id() -> NetworkId {
    blake3(b"love-sim eclipse network")
}

/// The size of a scenario.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scenario {
    /// Honest servers; server 0 is the target.
    pub honest: u16,
    /// Sybil hosts.
    pub sybil_hosts: u8,
    /// Node identities per Sybil host.
    pub per_host: u8,
    /// Leading bits every Sybil ID shares with the target's.
    pub bits: u8,
    /// Honest servers 1 to `anchors` are every node's bootstrap anchors.
    pub anchors: u16,
    /// The first this many Sybils are bootstrap anchors too: the attacker
    /// runs anchors that honest nodes know.
    pub sybil_anchors: usize,
}

/// The address of honest server `i`: `61.i.1.1` for the first 200, each in
/// a /16 of its own.
#[must_use]
pub fn honest_addr(i: u16) -> SocketAddr {
    let [hi, lo] = [61 + i / 200, i % 200].map(|b| u8::try_from(b).unwrap_or(u8::MAX));
    SocketAddr::from((Ipv4Addr::new(hi, lo, 1, 1), PORT))
}

/// The address of client `c`: `70.c.1.1` for the first 200.
#[must_use]
pub fn client_addr(c: u16) -> SocketAddr {
    let [hi, lo] = [70 + c / 200, c % 200].map(|b| u8::try_from(b).unwrap_or(u8::MAX));
    SocketAddr::from((Ipv4Addr::new(hi, lo, 1, 1), PORT))
}

/// The address of home server `h` in the anchor scenario: `80.h.1.1` for
/// the first 200, each in a /16 of its own.
#[must_use]
pub fn home_addr(h: u16) -> SocketAddr {
    let [hi, lo] = [80 + h / 200, h % 200].map(|b| u8::try_from(b).unwrap_or(u8::MAX));
    SocketAddr::from((Ipv4Addr::new(hi, lo, 1, 1), PORT))
}

/// The address of identity `j` on Sybil host `h`: `45.0.h.1`, port 7000 + j.
#[must_use]
pub fn sybil_addr(h: u8, j: u8) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(45, 0, h, 1), PORT + u16::from(j)))
}

/// Whether `addr` is a Sybil's.
#[must_use]
pub fn is_sybil(addr: &SocketAddr) -> bool {
    matches!(addr, SocketAddr::V4(v4) if v4.ip().octets()[..2] == [45, 0])
}

fn seed(label: &str, parts: &[u64]) -> [u8; 32] {
    let mut input = label.as_bytes().to_vec();
    for part in parts {
        input.extend_from_slice(&part.to_be_bytes());
    }
    blake3(&input)
}

/// The keys of one identity, from `label` and `parts`: the Ed25519
/// endpoint key, the P-384 scalar and the ML-DSA seed.
struct Seeds {
    endpoint: [u8; 32],
    scalar: [u8; 48],
    mldsa: [u8; 32],
}

impl Seeds {
    fn new(label: &str, parts: &[u64]) -> Self {
        let a = seed(label, &[parts, &[1]].concat());
        let b = seed(label, &[parts, &[2]].concat());
        let mut scalar = [0; 48];
        scalar[..32].copy_from_slice(&a);
        scalar[32..].copy_from_slice(&b[..16]);
        // Far below the P-384 group order.
        scalar[0] = 0x01;
        Self {
            endpoint: seed(label, &[parts, &[0]].concat()),
            scalar,
            mldsa: seed(label, &[parts, &[3]].concat()),
        }
    }

    fn signing(&self) -> Res<CompositeSigningKey<SoftwareEcdsa>> {
        let alg = CompositeAlg::MlDsa65P384;
        Ok(CompositeSigningKey::new(
            alg,
            MlDsaSigningKey::from_seed(alg.level(), &self.mldsa),
            SoftwareEcdsa::from_scalar(Curve::P384, &self.scalar)?,
        )?)
    }

    fn node(&self) -> Res<Node<SoftwareEcdsa>> {
        Ok(Node::new(
            SecretKey::from_bytes(&self.endpoint),
            self.signing()?,
            network(),
        )?)
    }
}

/// The node of honest server `i`.
///
/// # Errors
/// Only if key generation fails.
pub fn honest_node(i: u16) -> Res<Node<SoftwareEcdsa>> {
    Seeds::new("love-sim honest", &[u64::from(i)]).node()
}

/// The node of mailbox anchor `i` (`sim/shadow/mailbox.py`).
///
/// # Errors
/// Only if key generation fails.
pub fn anchor_node(i: u16) -> Res<Node<SoftwareEcdsa>> {
    Seeds::new("love-sim anchor", &[u64::from(i)]).node()
}

/// The node key of anchor `i`, the one [`anchor_node`] signs with: for
/// the registry scenario's `epoch-root` records.
///
/// # Errors
/// Only if key generation fails.
pub fn anchor_signing(i: u16) -> Res<CompositeSigningKey<SoftwareEcdsa>> {
    Seeds::new("love-sim anchor", &[u64::from(i)]).signing()
}

/// The address of mailbox anchor `i`: `80.i.1.1` for the first 200.
#[must_use]
pub fn anchor_addr(i: u16) -> SocketAddr {
    let [hi, lo] = [80 + i / 200, i % 200].map(|b| u8::try_from(b).unwrap_or(u8::MAX));
    SocketAddr::from((Ipv4Addr::new(hi, lo, 1, 1), PORT))
}

/// The signing key of the mailbox scenario's inbox.
///
/// # Errors
/// Only if key generation fails.
pub fn inbox_signing() -> Res<CompositeSigningKey<SoftwareEcdsa>> {
    Seeds::new("love-sim inbox", &[0]).signing()
}

/// The node of client `c`.
///
/// # Errors
/// Only if key generation fails.
pub fn client_node(c: u16) -> Res<Node<SoftwareEcdsa>> {
    Seeds::new("love-sim client", &[u64::from(c)]).node()
}

/// The node of home server `h` in the anchor scenario.
///
/// # Errors
/// Only if key generation fails.
pub fn home_node(h: u16) -> Res<Node<SoftwareEcdsa>> {
    Seeds::new("love-sim home", &[u64::from(h)]).node()
}

/// The contact of `node` at `addr`.
#[must_use]
pub fn contact(node: &Node<SoftwareEcdsa>, addr: SocketAddr) -> Contact {
    Contact {
        node: node.id(),
        ep: *node.peer().endpoint.as_bytes(),
        addrs: vec![addr],
    }
}

/// The contact of honest server `i`.
///
/// # Errors
/// Only if key generation fails.
pub fn honest_contact(i: u16) -> Res<Contact> {
    Ok(contact(&honest_node(i)?, honest_addr(i)))
}

/// The node ID of a composite key with these ML-DSA and P-384 public keys
/// (LP-21-R1), without building the whole key.
fn node_id_of(mldsa: &[u8], p384: &[u8]) -> Id {
    love_net::dht::node_id(&CompositeKey {
        alg: sig_alg_id(CompositeAlg::MlDsa65P384),
        pk: Bytes([mldsa, p384].concat()),
    })
}

/// One Sybil identity.
pub struct Sybil {
    /// Its host.
    pub host: u8,
    /// Its index on the host.
    pub index: u8,
    seeds: Seeds,
    /// Its contact.
    pub contact: Contact,
}

impl Sybil {
    /// Grind identity `j` of host `h` until its ID shares `bits` leading
    /// bits with `target`.
    ///
    /// # Errors
    /// Only if key generation fails.
    pub fn grind(h: u8, j: u8, target: &Id, bits: u8) -> Res<Self> {
        let base = Seeds::new("love-sim sybil", &[u64::from(h), u64::from(j)]);
        let p384 = SoftwareEcdsa::from_scalar(Curve::P384, &base.scalar)?;
        let p384 = love_crypto::sig::ClassicalSigner::public_key(&p384);
        let endpoint = SecretKey::from_bytes(&base.endpoint).public();
        let mut attempt = 0u64;
        loop {
            let mldsa = seed(
                "love-sim sybil grind",
                &[u64::from(h), u64::from(j), attempt],
            );
            let public =
                MlDsaSigningKey::from_seed(CompositeAlg::MlDsa65P384.level(), &mldsa).public_key();
            let node = node_id_of(&public, &p384);
            if bucket(target, &node).is_none_or(|b| b >= bits) {
                return Ok(Self {
                    host: h,
                    index: j,
                    seeds: Seeds { mldsa, ..base },
                    contact: Contact {
                        node,
                        ep: *endpoint.as_bytes(),
                        addrs: vec![sybil_addr(h, j)],
                    },
                });
            }
            attempt += 1;
        }
    }

    /// This identity's node.
    ///
    /// # Errors
    /// Only if key generation fails.
    pub fn node(&self) -> Res<Node<SoftwareEcdsa>> {
        self.seeds.node()
    }
}

impl Scenario {
    /// Every Sybil identity, host by host.
    ///
    /// # Errors
    /// Only if key generation fails.
    pub fn sybils(&self, target: &Id) -> Res<Vec<Sybil>> {
        let mut out = Vec::new();
        for h in 0..self.sybil_hosts {
            for j in 0..self.per_host {
                out.push(Sybil::grind(h, j, target, self.bits)?);
            }
        }
        Ok(out)
    }

    /// The bootstrap anchors: honest servers 1 to `anchors`, then the first
    /// `sybil_anchors` Sybils.
    ///
    /// # Errors
    /// Only if key generation fails.
    pub fn anchors(&self, sybils: &[Sybil]) -> Res<Vec<Contact>> {
        let mut out = (1..=self.anchors)
            .map(honest_contact)
            .collect::<Res<Vec<_>>>()?;
        out.extend(
            sybils
                .iter()
                .take(self.sybil_anchors)
                .map(|s| s.contact.clone()),
        );
        Ok(out)
    }
}

/// What the Sybil `me` answers to `request`: a pong, a stored put, and for
/// find-node and get the Sybils closest to the key that it has not listed
/// lately, plus two false claims, the target's node ID at its own address
/// and a made-up node ID at the target's address. `cursor` spreads its
/// answers over the Sybils.
#[must_use]
pub fn sybil_answer(
    request: &[u8],
    me: &Contact,
    sybils: &[Contact],
    target: &Contact,
    cursor: &mut usize,
) -> Option<Vec<u8>> {
    let response = match Request::decode(request).ok()? {
        Request::Ping => Response::Pong,
        Request::Put(..) => Response::Stored(true),
        Request::FindNode(key) => Response::Nodes(sybil_nodes(&key, me, sybils, target, cursor)),
        Request::Get(key) => {
            Response::Values(sybil_nodes(&key, me, sybils, target, cursor), Vec::new())
        }
    };
    Some(response.encode())
}

fn sybil_nodes(
    key: &Id,
    me: &Contact,
    sybils: &[Contact],
    target: &Contact,
    cursor: &mut usize,
) -> Vec<Contact> {
    let mut others: Vec<&Contact> = sybils.iter().filter(|s| s.node != me.node).collect();
    others.sort_by_key(|s| distance(&s.node, key));
    let claims = [
        Contact {
            node: target.node,
            ..me.clone()
        },
        Contact {
            node: distance(&target.node, &{
                let mut flip = [0; 32];
                flip[31] = 1;
                flip
            }),
            ..target.clone()
        },
    ];
    let n = (K - claims.len()).min(others.len());
    let mut out: Vec<Contact> = others
        .iter()
        .cycle()
        .skip(*cursor % others.len().max(1))
        .take(n)
        .map(|&c| c.clone())
        .collect();
    *cursor += n;
    out.extend(claims);
    out
}

/// A routing table's Sybils: their total and the most in one bucket.
#[must_use]
pub fn sybil_counts(own: &Id, contacts: &[Contact]) -> (usize, usize) {
    let mut per_bucket = [0usize; 256];
    for c in contacts.iter().filter(|c| is_sybil(&c.addrs[0])) {
        if let Some(b) = bucket(own, &c.node) {
            per_bucket[usize::from(b)] += 1;
        }
    }
    (
        per_bucket.iter().sum(),
        per_bucket.iter().copied().max().unwrap_or(0),
    )
}

#[cfg(test)]
mod tests;
