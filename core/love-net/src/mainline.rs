//! LP-21 §5.4 over the Mainline DHT: a read-only client (BEP 43)
//! that gets and puts the BEP 44 items carrying the Mainline copies of
//! endpoint records, so a node can be found when the Love DHT cannot be
//! reached. Native only: browsers cannot send UDP.
//!
//! The items themselves, their checks and their signatures are in
//! [`love_proto::endpoint::mainline`].

use std::{
    io,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

pub use love_proto::endpoint::mainline::{Copy, Item};
use love_proto::{
    endpoint::mainline::krpc,
    endpoint::{self, mainline},
    records::NetworkId,
};
use tokio::{net::UdpSocket, time::Instant};
use zeroize::Zeroizing;

/// The longest salt BEP 44 allows, in bytes.
pub const MAX_SALT: usize = 64;

/// Well-known Mainline routers a client starts its lookups from.
pub const BOOTSTRAP: [&str; 3] = [
    "router.bittorrent.com:6881",
    "dht.transmissionbt.com:6881",
    "dht.libtorrent.org:25401",
];
/// How many of the closest nodes a lookup keeps, and a put writes to.
pub const K: usize = 8;
/// How many requests a lookup has outstanding at once.
pub const ALPHA: usize = 3;
/// Most requests one lookup sends.
pub const MAX_QUERIES: usize = 64;
/// How long a round of requests waits for answers.
pub const TIMEOUT: Duration = Duration::from_secs(2);
/// Largest datagram read; anything longer is cut short and fails to decode.
const MAX_DATAGRAM: usize = 1500;

/// What a lookup of one target found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lookup {
    /// Every item a node returned, for the caller to check.
    pub items: Vec<Item>,
    /// The at most [`K`] nodes closest to the target that answered with a
    /// write token, closest first, with their tokens.
    pub closest: Vec<(SocketAddr, Vec<u8>)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    New,
    Answered,
    Failed,
}

struct Peer {
    addr: SocketAddr,
    id: Option<[u8; 20]>,
    token: Option<Vec<u8>>,
    state: State,
}

/// Whether a lookup may send to a node a response listed at `addr`: one
/// of the client's address family (IPv6 when `ipv6`; an IPv4-mapped IPv6
/// address is neither), with a port, and, unless `local`, at an address an
/// endpoint record could list outside a devnet (LP-21-R33): globally
/// routed, and not leading to a non-global IPv4 address (LP-21-R45).
fn followable(addr: SocketAddr, local: bool, ipv6: bool) -> bool {
    let family = match addr.ip() {
        IpAddr::V4(_) => !ipv6,
        IpAddr::V6(v6) => ipv6 && v6.to_ipv4_mapped().is_none(),
    };
    let ip = addr.ip();
    family && addr.port() != 0 && (local || !endpoint::non_global(ip))
}

fn distance(a: &[u8; 20], b: &[u8; 20]) -> [u8; 20] {
    std::array::from_fn(|i| a[i] ^ b[i])
}

/// A read-only Mainline client on one UDP socket. Each lookup gets its own
/// node ID and transaction IDs, but the socket's source port stays: a host
/// that moves between networks without NAT should bind a new client.
pub struct Mainline {
    socket: UdpSocket,
    bootstrap: Vec<SocketAddr>,
    local: bool,
    /// Whether the socket is IPv6, which a lookup then walks (BEP 32).
    ipv6: bool,
    timeout: Duration,
    /// Seeds a fresh node ID and transaction ID for each lookup. Whoever
    /// learns it can link the lookups, so it is wiped on drop and never
    /// printed.
    secret: Zeroizing<[u8; 32]>,
    lookups: u64,
    tid: u16,
}

impl std::fmt::Debug for Mainline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mainline")
            .field("socket", &self.socket)
            .field("bootstrap", &self.bootstrap)
            .field("local", &self.local)
            .field("ipv6", &self.ipv6)
            .field("timeout", &self.timeout)
            .field("lookups", &self.lookups)
            .finish_non_exhaustive()
    }
}

impl Mainline {
    /// A client bound to `bind` that starts its lookups from the addresses
    /// of `bind`'s family that `bootstrap` resolves to (`host:port` each, as
    /// [`BOOTSTRAP`]), and follows only nodes of that family: IPv4 nodes
    /// (BEP 5) from an IPv4 socket, IPv6 nodes (BEP 32) from an IPv6 one.
    /// A host with both binds a client for each. `local` lets it follow nodes at addresses that are
    /// not globally routed, for a devnet or a local testnet; otherwise it
    /// never sends to them, so no Mainline node can aim it at a LAN.
    ///
    /// # Errors
    /// When the system RNG fails or the socket cannot be bound.
    pub async fn bind(bind: SocketAddr, bootstrap: &[&str], local: bool) -> io::Result<Self> {
        let mut secret = Zeroizing::new([0; 32]);
        // Without randomness the node IDs and transaction IDs would be
        // predictable, which helps an off-path attacker steer lookups.
        let rng =
            love_crypto::random::fill(&mut *secret).or(Err(io::Error::from(io::ErrorKind::Other)));
        let socket = rng.and(UdpSocket::bind(bind).await)?;
        let mut addrs = Vec::new();
        for host in bootstrap {
            if let Ok(found) = tokio::net::lookup_host(host).await {
                addrs.extend(found.filter(|a| a.is_ipv6() == bind.is_ipv6()));
            }
        }
        Ok(Self {
            socket,
            bootstrap: addrs,
            local,
            ipv6: bind.is_ipv6(),
            timeout: TIMEOUT,
            secret,
            lookups: 0,
            tid: 0,
        })
    }

    /// The same client, waiting `timeout` for each round of answers.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The addresses lookups start from.
    #[must_use]
    pub fn bootstrap(&self) -> &[SocketAddr] {
        &self.bootstrap
    }

    fn tid(&mut self) -> [u8; 2] {
        self.tid = self.tid.wrapping_add(1);
        self.tid.to_be_bytes()
    }

    /// Sends every query, then reads answers until each has one or the
    /// round times out. An answer counts only from the address its query
    /// went to, with that query's transaction ID.
    async fn ask(&self, queries: &[(SocketAddr, [u8; 2], Vec<u8>)]) -> Vec<Option<krpc::Reply>> {
        for (addr, _, message) in queries {
            // A query that cannot be sent gets no answer and fails.
            let _ = self.socket.send_to(message, addr).await;
        }
        let mut replies = vec![None; queries.len()];
        let deadline = Instant::now() + self.timeout;
        let mut buf = [0; MAX_DATAGRAM];
        while replies.iter().any(Option::is_none) {
            let Ok(Ok((len, from))) =
                tokio::time::timeout_at(deadline, self.socket.recv_from(&mut buf)).await
            else {
                break;
            };
            let Some(message) = krpc::decode(&buf[..len]) else {
                continue;
            };
            for ((addr, tid, _), slot) in queries.iter().zip(&mut replies) {
                if *addr == from && slot.is_none() {
                    *slot = krpc::reply(&message, *tid);
                }
            }
        }
        replies
    }

    /// A node ID for the next lookup, and a fresh start for its
    /// transaction IDs: a read-only node is never stored, so each lookup
    /// can use its own, and Mainline nodes cannot link one client's
    /// lookups, as it moves between networks, by its ID or by transaction
    /// IDs that follow on from the last lookup's.
    ///
    /// Both come from one keyed BLAKE3 output (a PRF under the secret) of
    /// the lookup's number: bytes 0 to 19 are the ID, bytes 20 and 21 the
    /// start of the transaction IDs.
    fn fresh_id(&mut self) -> [u8; 20] {
        self.lookups += 1;
        let out = love_crypto::hash::blake3_keyed(&self.secret, &self.lookups.to_be_bytes());
        self.tid = u16::from_be_bytes([out[20], out[21]]);
        let mut id = [0; 20];
        id.copy_from_slice(&out[..20]);
        id
    }

    /// Looks up `target` (BEP 44 `get`) with a fresh node ID: at most
    /// [`ALPHA`] requests at a time, always to the closest nodes not yet
    /// asked among the [`K`] closest that have not failed, until those have
    /// all been asked or [`MAX_QUERIES`] have been sent.
    pub async fn get(&mut self, target: &[u8; 20]) -> Lookup {
        let id = self.fresh_id();
        self.lookup(target, &id).await
    }

    async fn lookup(&mut self, target: &[u8; 20], id: &[u8; 20]) -> Lookup {
        let mut peers: Vec<Peer> = self
            .bootstrap
            .iter()
            .map(|&addr| Peer {
                addr,
                id: None,
                token: None,
                state: State::New,
            })
            .collect();
        let mut items = Vec::new();
        let mut asked = 0;
        loop {
            // Peers with no ID yet (the routers) come first.
            peers.sort_by_key(|p| p.id.map(|id| distance(&id, target)));
            let batch: Vec<usize> = (0..peers.len())
                .filter(|&i| peers[i].state != State::Failed)
                .take(K)
                .filter(|&i| peers[i].state == State::New)
                .take(ALPHA.min(MAX_QUERIES - asked))
                .collect();
            if batch.is_empty() {
                break;
            }
            asked += batch.len();
            let queries: Vec<_> = batch
                .iter()
                .map(|&i| {
                    let tid = self.tid();
                    (peers[i].addr, tid, krpc::get(tid, id, target))
                })
                .collect();
            for (&i, reply) in batch.iter().zip(self.ask(&queries).await) {
                let Some(reply) = reply else {
                    peers[i].state = State::Failed;
                    continue;
                };
                peers[i].id = Some(reply.id);
                peers[i].token = reply.token;
                peers[i].state = State::Answered;
                items.extend(reply.item);
                for (id, addr) in reply.nodes {
                    if followable(addr, self.local, self.ipv6)
                        && !peers.iter().any(|p| p.addr == addr)
                    {
                        peers.push(Peer {
                            addr,
                            id: Some(id),
                            token: None,
                            state: State::New,
                        });
                    }
                }
            }
        }
        peers.sort_by_key(|p| p.id.map(|id| distance(&id, target)));
        let closest = peers
            .into_iter()
            .filter(|p| p.state == State::Answered)
            .filter_map(|p| Some((p.addr, p.token?)))
            .take(K)
            .collect();
        Lookup { items, closest }
    }

    /// Puts `item` on network `net`'s salt (BEP 44 `put`): looks its target
    /// up, then writes it to the closest nodes that handed out a token
    /// (LP-21-R43). Returns how many acknowledged it.
    pub async fn put(&mut self, net: &NetworkId, item: &Item) -> usize {
        self.put_salted(&mainline::salt(net), item).await
    }

    /// Puts `item` under `salt` (BEP 44 `put`), such as a network's
    /// rendezvous list (LP-21-R55): looks its target, SHA-1 of the key and
    /// the salt, up, then writes it to the closest nodes that handed out a
    /// token. Returns how many acknowledged it: none for a salt longer
    /// than BEP 44's [`MAX_SALT`] bytes, which is not looked up.
    pub async fn put_salted(&mut self, salt: &[u8], item: &Item) -> usize {
        if salt.len() > MAX_SALT {
            return 0;
        }
        let id = self.fresh_id();
        let mut data = item.k.to_vec();
        data.extend_from_slice(salt);
        let lookup = self.lookup(&love_crypto::hash::sha1(&data), &id).await;
        let queries: Vec<_> = lookup
            .closest
            .iter()
            .map(|(addr, token)| {
                let tid = self.tid();
                (*addr, tid, krpc::put(tid, &id, token, salt, item))
            })
            .collect();
        self.ask(&queries).await.iter().flatten().count()
    }

    /// The Mainline copy of the node with endpoint key `ep` on network
    /// `net`, if a lookup finds a valid one at `now` (LP-21-R44); `devnet`
    /// allows exempt addresses (LP-21-R33).
    pub async fn resolve(
        &mut self,
        ep: &[u8; 32],
        net: &NetworkId,
        devnet: bool,
        now: u64,
    ) -> Option<Copy> {
        let lookup = self.get(&mainline::target(ep, net)).await;
        mainline::best(&lookup.items, ep, net, devnet, now)
    }
}

#[cfg(test)]
pub(crate) mod tests;
