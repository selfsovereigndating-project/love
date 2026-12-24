//! LP-21 §2.6: the DHT on LP-20 QUIC streams.
//!
//! [`Driver`] runs a node's [`Dht`] over its LP-20 [`Listener`]: it serves
//! requests in server mode, sends the requests of lookups, gets and puts,
//! times them out, and admits a server to the routing table only after it
//! answered over a direct path, at the address that answer came from
//! (LP-21-R4).

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Mutex, MutexGuard, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use futures_util::{
    StreamExt,
    future::join,
    stream::{self, FuturesUnordered},
};
use iroh::{
    TransportAddr,
    endpoint::{Connection, Incoming, RecvStream, SendStream},
};
use love_crypto::sig::{ClassicalSigner, CompositePublicKey};
use love_proto::{
    dht::{bucket, node_id},
    records::NodeId,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    time::{Instant, timeout},
};

use super::{Admit, AsnTable, Contact, Dht, Id, Lookup, Mode, Request, Response, Rules};
use crate::{EndpointAddr, EndpointId, Listener, composite_key};

/// Longest `dht-request` a DHT stream may carry, in bytes (LP-21-R20).
pub const MAX_REQUEST: u32 = 16_384;
/// Longest `dht-response` a DHT stream may carry, in bytes (LP-21-R20).
pub const MAX_RESPONSE: u32 = 262_144;
/// How long a requester waits for an answer, and a server for a request
/// (LP-21-R8, LP-21-R21).
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a bucket may go without a lookup before a refresh (LP-21-R8).
pub const REFRESH: Duration = Duration::from_hours(1);

/// The QUIC error code that refuses a DHT stream.
const REFUSED: u32 = 1;

/// Most nodes whose last check a server remembers (LP-21-R22).
const MAX_CHECKED: usize = 4096;

/// Bounds on the connections a node keeps, which iroh keeps alive.
#[derive(Clone, Copy, Debug)]
struct Limits {
    /// Most connections a node serves at once; it refuses others.
    inbound: usize,
    /// How long a served connection may go without a new stream.
    idle: Duration,
    /// Most connections to contacts a node keeps open.
    outbound: usize,
}

const LIMITS: Limits = Limits {
    inbound: 1024,
    idle: Duration::from_mins(1),
    outbound: 256,
};

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Seconds since 1970-01-01T00:00:00Z, for the record store.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// A message on a DHT stream: its length as four big-endian bytes, then the
/// message (LP-21-R20).
fn frame(message: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(message.len())
        .unwrap_or(u32::MAX)
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(message);
    out
}

/// Reads one framed message of 1 to `max` bytes.
async fn read_message(recv: &mut (impl AsyncRead + Unpin), max: u32) -> Option<Vec<u8>> {
    let len = recv.read_u32().await.ok()?;
    if !(1..=max).contains(&len) {
        return None;
    }
    // A u32 fits in usize on every target the driver builds for.
    let mut message = vec![0; usize::try_from(len).unwrap_or_default()];
    recv.read_exact(&mut message).await.ok()?;
    Some(message)
}

/// Send `request`, a stream header and message, on a stream of its own,
/// and read the response message (LP-21-R20).
async fn ask_on(conn: &Connection, request: &[u8]) -> Option<Vec<u8>> {
    let (mut send, mut recv) = conn.open_bi().await.ok()?;
    // A send that fails shows as a failed read.
    drop(send.write_all(request).await);
    drop(send.finish());
    read_message(&mut recv, MAX_RESPONSE).await
}

/// The socket address of a direct path: not a relay (LP-21-R4).
fn direct_addr(addr: &TransportAddr) -> Option<SocketAddr> {
    match addr {
        TransportAddr::Ip(addr) => Some(*addr),
        _ => None,
    }
}

/// The remote address of the connection's selected path, if that path is
/// direct (LP-21-R4).
fn direct(conn: &Connection) -> Option<SocketAddr> {
    conn.paths()
        .iter()
        .find(iroh::endpoint::Path::is_selected)
        .and_then(|path| direct_addr(path.remote_addr()))
}

/// The ID in bucket `b` of the node with ID `own` whose bits after the
/// first `b + 1` are those of `noise` (LP-21-R3).
fn in_bucket(own: &Id, b: u8, noise: &Id) -> Id {
    let (byte, bit) = (usize::from(b / 8), b % 8);
    let flip = 0x80 >> bit;
    let low = flip - 1;
    let mut id = *own;
    id[byte] ^= flip;
    id[byte] ^= (id[byte] ^ noise[byte]) & low;
    id[byte + 1..].copy_from_slice(&noise[byte + 1..]);
    id
}

/// A random ID in bucket `b` of the node with ID `own` (LP-21-R8).
fn random_in(own: &Id, b: u8) -> Id {
    let mut noise = [0; 32];
    // Without randomness every refresh of a bucket looks up the same ID,
    // which still refreshes it.
    let _ = love_crypto::random::fill(&mut noise);
    in_bucket(own, b, &noise)
}

/// A node's DHT on its LP-20 endpoint.
pub struct Driver<'a, C: ClassicalSigner> {
    listener: Listener<'a, C>,
    header: Vec<u8>,
    own: NodeId,
    mode: Mode,
    dht: Mutex<Dht>,
    asn: Box<dyn AsnTable + Send + Sync>,
    rules: Box<dyn Rules + Send + Sync>,
    conns: Mutex<HashMap<([u8; 32], NodeId), Connection>>,
    looked_up: Mutex<HashMap<u8, Instant>>,
    checked: Mutex<HashMap<NodeId, Instant>>,
    limits: Limits,
    serving: AtomicUsize,
}

impl<'a, C: ClassicalSigner> Driver<'a, C> {
    /// The DHT of the node behind `listener`, in `mode`, with its IP-to-ASN
    /// table and, in server mode, the storage rules of the record types it
    /// carries.
    #[must_use]
    pub fn new(
        listener: Listener<'a, C>,
        mode: Mode,
        asn: Box<dyn AsnTable + Send + Sync>,
        rules: Box<dyn Rules + Send + Sync>,
    ) -> Self {
        let own = love_proto::dht::node_id(&composite_key(&listener.node.signing.public_key()));
        // "dht" keeps the protocol ID far below the 255-byte limit.
        let header = listener
            .node
            .network
            .stream_header("dht", 1)
            .unwrap_or_default();
        Self {
            listener,
            header,
            own,
            mode,
            dht: Mutex::new(Dht::new(own, mode)),
            asn,
            rules,
            conns: Mutex::new(HashMap::new()),
            looked_up: Mutex::new(HashMap::new()),
            checked: Mutex::new(HashMap::new()),
            limits: LIMITS,
            serving: AtomicUsize::new(0),
        }
    }

    /// This node's ID (LP-21-R1).
    #[must_use]
    pub const fn id(&self) -> NodeId {
        self.own
    }

    /// This node as a contact at `addrs`, to give others as a seed. A
    /// contact holds 1 to 4 distinct addresses (LP-21-R10).
    #[must_use]
    pub fn contact(&self, addrs: Vec<SocketAddr>) -> Contact {
        Contact {
            node: self.own,
            ep: *self.listener.node.secret.public().as_bytes(),
            addrs,
        }
    }

    /// The node's DHT state: its routing table and record store.
    pub fn dht(&self) -> MutexGuard<'_, Dht> {
        lock(&self.dht)
    }

    /// Answer DHT streams from any node until the endpoint closes. A node
    /// in client mode refuses every DHT stream (LP-21-R17).
    pub async fn serve(&self) {
        let incoming = stream::unfold((), |()| async {
            self.listener
                .endpoint
                .accept()
                .await
                .map(|incoming| (incoming, ()))
        });
        incoming
            .for_each_concurrent(None, |incoming| async {
                if self.serving.fetch_add(1, Ordering::Relaxed) < self.limits.inbound {
                    self.serve_connection(incoming).await;
                } else {
                    incoming.refuse();
                }
                self.serving.fetch_sub(1, Ordering::Relaxed);
            })
            .await;
    }

    /// Authenticate a connection from any node, then answer its streams one
    /// at a time while checking the node back (LP-21-R22).
    async fn serve_connection(&self, incoming: Incoming) {
        let Ok((conn, key)) = self.listener.handshake(incoming, None).await else {
            return;
        };
        let streams = async {
            while let Ok(Ok((send, recv))) = timeout(self.limits.idle, conn.accept_bi()).await {
                self.answer(send, recv).await;
            }
            conn.close(0_u32.into(), b"idle");
        };
        join(self.check_back(&conn, &key), streams).await;
    }

    /// In server mode, ping a node that connected over a direct path and is
    /// not in the routing table, at the address it connected from, at most
    /// once per [`REFRESH`]; it is admitted if it answers (LP-21-R4,
    /// LP-21-R22).
    async fn check_back(&self, conn: &Connection, key: &CompositePublicKey) {
        let node = node_id(&composite_key(key));
        let contact = direct(conn)
            .map(|from| Contact {
                node,
                ep: *conn.remote_id().as_bytes(),
                addrs: vec![from],
            })
            .filter(|_| self.mode == Mode::Server && self.due(&node));
        if let Some(contact) = contact {
            self.ping(&contact).await;
        }
    }

    /// Whether `node` is due a check: not in the routing table and not
    /// checked within [`REFRESH`]. Marks it checked if so.
    fn due(&self, node: &NodeId) -> bool {
        let held = self
            .dht()
            .table()
            .closest(node, 1)
            .first()
            .is_some_and(|c| c.node == *node);
        let mut checked = lock(&self.checked);
        let recent = checked.get(node).is_some_and(|at| at.elapsed() < REFRESH);
        if held || recent {
            return false;
        }
        if checked.len() >= MAX_CHECKED {
            checked.clear();
        }
        checked.insert(*node, Instant::now());
        true
    }

    async fn answer(&self, mut send: SendStream, mut recv: RecvStream) {
        let request = timeout(REQUEST_TIMEOUT, self.read_request(&mut recv))
            .await
            .ok()
            .flatten();
        let response = request.and_then(|request| self.dht().handle(&request, &*self.rules, now()));
        if let Some(response) = response {
            // A requester that has gone sees nothing either way.
            drop(send.write_all(&frame(&response)).await);
            drop(send.finish());
        } else {
            drop(send.reset(REFUSED.into()));
            drop(recv.stop(REFUSED.into()));
        }
    }

    /// The request on a stream that opens with the DHT protocol ID, unless
    /// this node is a client (LP-20-R10, LP-21-R17, LP-21-R20).
    async fn read_request(&self, recv: &mut RecvStream) -> Option<Vec<u8>> {
        let mut header = vec![0; self.header.len()];
        recv.read_exact(&mut header).await.ok()?;
        if header != self.header || self.mode == Mode::Client {
            return None;
        }
        read_message(recv, MAX_REQUEST).await
    }

    /// A connection to `contact`'s node, reused while it stays open.
    async fn connection(&self, contact: &Contact) -> Option<Connection> {
        let key = (contact.ep, contact.node);
        let open = lock(&self.conns)
            .get(&key)
            .filter(|conn| conn.close_reason().is_none())
            .cloned();
        if open.is_some() {
            return open;
        }
        let id = EndpointId::from_bytes(&contact.ep).ok()?;
        let addr =
            EndpointAddr::from_parts(id, contact.addrs.iter().map(|a| TransportAddr::Ip(*a)));
        let conn = self.listener.connect_node(addr, &contact.node).await.ok()?;
        let mut conns = lock(&self.conns);
        if conns.len() >= self.limits.outbound {
            for (_, old) in conns.drain() {
                old.close(0_u32.into(), b"full");
            }
        }
        conns.insert(key, conn.clone());
        Some(conn)
    }

    /// Send `request` to `contact` and return the valid response with the
    /// address it came from if the path was direct (LP-21-R11, LP-21-R20).
    async fn exchange(
        &self,
        contact: &Contact,
        request: &Request,
    ) -> Option<(Response, Option<SocketAddr>)> {
        let mut out = self.header.clone();
        out.extend_from_slice(&frame(&request.encode()));
        let attempt = async {
            let conn = self.connection(contact).await?;
            let message = ask_on(&conn, &out).await?;
            let response = Response::decode(request.op(), &message).ok()?;
            Some((response, direct(&conn)))
        };
        let result = timeout(REQUEST_TIMEOUT, attempt).await.ok().flatten();
        if result.is_none() {
            lock(&self.conns).remove(&(contact.ep, contact.node));
        }
        result
    }

    /// Send `request` to `contact`, and admit the contact if it answered
    /// over a direct path (LP-21-R4, LP-21-R5).
    async fn request(&self, contact: &Contact, request: &Request) -> Option<Response> {
        let (response, from) = self.exchange(contact, request).await?;
        self.admit(contact, from).await;
        Some(response)
    }

    /// Admit `contact`, which answered from `from` if the path was direct.
    async fn admit(&self, contact: &Contact, from: Option<SocketAddr>) {
        let admitted = from.map_or(Admit::Refused, |at| {
            self.dht()
                .table_mut()
                .admit(contact.node, contact.ep, at, &*self.asn)
        });
        let Admit::Full(oldest) = admitted else {
            return;
        };
        // The bucket's least recently seen contact keeps its place, as its
        // most recently seen, if it answers a ping (LP-21-R5).
        let answered = self.exchange(&oldest, &Request::Ping).await.is_some();
        let mut dht = self.dht();
        let table = dht.table_mut();
        if answered {
            for at in &oldest.addrs {
                table.admit(oldest.node, oldest.ep, *at, &*self.asn);
            }
        } else {
            table.remove(&oldest.node);
            drop(from.map(|at| table.admit(contact.node, contact.ep, at, &*self.asn)));
        }
    }

    /// Ping `contact`; true if it answered.
    pub async fn ping(&self, contact: &Contact) -> bool {
        self.request(contact, &Request::Ping).await.is_some()
    }

    /// Join the DHT: ping the seeds, so those that answer over a direct
    /// path enter the routing table, then look up this node's own ID.
    /// Returns the number of contacts in the routing table.
    pub async fn bootstrap(&self, seeds: &[Contact]) -> usize {
        let mut pings: FuturesUnordered<_> = seeds.iter().map(|seed| self.ping(seed)).collect();
        while pings.next().await.is_some() {}
        self.find_node(self.own).await;
        self.dht().table().len()
    }

    /// Run a lookup for `target` to its end with `request` (LP-21-R13 to
    /// LP-21-R16).
    async fn run(&self, target: Id, request: &Request) -> Lookup {
        if let Some(b) = bucket(&self.own, &target) {
            lock(&self.looked_up).insert(b, Instant::now());
        }
        let mut lookup = self.dht().lookup(target, &*self.asn);
        let mut pending = FuturesUnordered::new();
        loop {
            for contact in lookup.requests() {
                pending.push(async move {
                    let response = self.request(&contact, request).await;
                    (contact, response)
                });
            }
            let Some((contact, response)) = pending.next().await else {
                break;
            };
            match response {
                Some(Response::Nodes(nodes)) => {
                    lookup.answered(&contact.node, nodes, Vec::new(), &*self.asn);
                }
                Some(Response::Values(nodes, values)) => {
                    lookup.answered(&contact.node, nodes, values, &*self.asn);
                }
                _ => lookup.failed(&contact.node),
            }
        }
        lookup
    }

    /// The `k` servers closest to `target` (LP-21-R16).
    pub async fn find_node(&self, target: Id) -> Vec<Contact> {
        self.run(target, &Request::FindNode(target)).await.result()
    }

    /// Every distinct value stored under `key` on the servers a get reaches,
    /// for the caller to check under the rules of the record type
    /// (LP-21-R16).
    pub async fn get(&self, key: Id) -> Vec<Vec<u8>> {
        self.run(key, &Request::Get(key)).await.values().to_vec()
    }

    /// Store `value` under `key` on the `k` servers closest to it
    /// (LP-21-R16). Returns how many stored it.
    pub async fn put(&self, key: Id, value: Vec<u8>) -> usize {
        let request = Request::Put(key, value);
        let closest = self.find_node(key).await;
        let mut puts: FuturesUnordered<_> = closest
            .iter()
            .map(|contact| self.request(contact, &request))
            .collect();
        let mut stored = 0;
        while let Some(response) = puts.next().await {
            stored += usize::from(response == Some(Response::Stored(true)));
        }
        stored
    }

    /// Look up a random ID in every bucket that holds contacts and has gone
    /// an hour without a lookup (LP-21-R8).
    pub async fn refresh(&self) {
        for b in self.stale() {
            self.find_node(random_in(&self.own, b)).await;
        }
    }

    /// The buckets that hold contacts and have gone [`REFRESH`] without a
    /// lookup.
    fn stale(&self) -> Vec<u8> {
        (0..=u8::MAX)
            .filter(|b| {
                !self.dht().table().bucket(*b).is_empty()
                    && lock(&self.looked_up)
                        .get(b)
                        .is_none_or(|at| at.elapsed() >= REFRESH)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests;
