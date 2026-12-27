//! LP-21 §2 on a transport: lookups, puts and gets that send real
//! requests, the admission of servers that answered (LP-21-R4, LP-21-R5)
//! and bucket refresh (LP-21-R8). The transport is a [`Wire`]; on native
//! targets [`crate::Listener`] is one, over LP-20 QUIC streams.

use std::{
    collections::HashSet,
    future::Future,
    net::SocketAddr,
    sync::{Mutex, MutexGuard, PoisonError},
};

use futures_util::{StreamExt, stream::FuturesUnordered};
#[cfg(not(target_arch = "wasm32"))]
use love_proto::dht::Prefix;
use love_proto::{
    dht::bucket,
    records::{NetworkId, NodeId},
};
#[cfg(not(target_arch = "wasm32"))]
use std::collections::HashMap;

use super::{Admit, AsnTable, Book, Contact, Dht, Id, Lookup, Mode, Op, Request, Response, Rules};
use crate::Error;

/// Largest request frame: a put of the largest value, its key and their
/// encoding fit with room to spare.
pub const MAX_REQUEST: u32 = 16 * 1024;
/// Largest response frame: `k` contacts and 20 values of the largest size
/// fit with room to spare.
pub const MAX_RESPONSE: u32 = 192 * 1024;
/// Most connections a server serves at once; it accepts no more until one
/// ends.
pub const MAX_SERVED: usize = 256;
/// Most nodes a server remembers having checked back in the last
/// [`REFRESH_AFTER`] seconds; it checks back no others until they expire.
pub const MAX_CHECKED: usize = 4096;
/// Most of those nodes from one prefix group (LP-21-R6), so that one
/// network cannot use up the budget with fresh identities.
pub const MAX_CHECKED_PER_PREFIX: usize = 32;
/// Most connections a server serves at once from one prefix group; one
/// network cannot hold every slot.
pub const MAX_SERVED_PER_PREFIX: usize = 16;
/// Most streams a server answers on one connection.
pub const MAX_STREAMS: usize = 64;
/// Seconds a bucket goes without a lookup before [`Driver::refresh`] looks
/// one up in it (LP-21-R8).
pub const REFRESH_AFTER: u64 = 60 * 60;

/// A server's answer to one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// The encoded `dht-response`.
    pub response: Vec<u8>,
    /// The socket address the answer came from, if it came over a direct
    /// path of a connection that authenticated the contact's node ID; `None`
    /// for a relayed path. Only such an answer admits the server to the
    /// routing table (LP-21-R4).
    pub from: Option<SocketAddr>,
}

/// How a [`Driver`] reaches servers: one request to one contact, at its
/// first address only, over a connection that authenticated the contact's
/// node ID, giving up after the request timeout (LP-21-R8).
pub trait Wire {
    /// Send the encoded `request` to `to` and return its answer.
    fn send(&self, to: &Contact, request: &[u8]) -> impl Future<Output = Result<Answer, Error>>;
}

impl<W: Wire + ?Sized> Wire for &W {
    fn send(&self, to: &Contact, request: &[u8]) -> impl Future<Output = Result<Answer, Error>> {
        (**self).send(to, request)
    }
}

/// A node's DHT on a [`Wire`]: the engine's state behind a lock, so that
/// lookups and the server side can run at once.
pub struct Driver<W> {
    pub(crate) wire: W,
    dht: Mutex<Dht>,
    asn: Box<dyn AsnTable + Send + Sync>,
    rules: Box<dyn Rules + Send + Sync>,
    clock: Box<dyn Fn() -> u64 + Send + Sync>,
    /// When each bucket was last looked up in, in seconds since 1970.
    looked_up: Mutex<Vec<u64>>,
    /// The address book, if the node keeps one (LP-21 §6.6).
    book: Mutex<Option<Book>>,
    /// Most connections served at once.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) max_served: usize,
    /// When this server last checked back each node, and the node's prefix
    /// group if it has one (LP-21-R21).
    #[cfg(not(target_arch = "wasm32"))]
    checked: Mutex<HashMap<NodeId, (u64, Option<Prefix>)>>,
    /// Most nodes in `checked`, and most of one prefix group.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) max_checked: usize,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) max_checked_per_prefix: usize,
    /// Connections served now, by prefix group; `None` for relayed
    /// connections and addresses exempt from the diversity limits, which
    /// count as one group.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) serving: Mutex<HashMap<Option<Prefix>, usize>>,
    /// Most connections served at once from one prefix group.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) max_served_per_prefix: usize,
    /// Most streams answered on one connection, how long a connection may
    /// stay without a new stream, and how long it may stay at all.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) max_streams: usize,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) idle: std::time::Duration,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) lifetime: std::time::Duration,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A connection's place among those a server serves from one prefix group.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct Slot<'a> {
    serving: &'a Mutex<HashMap<Option<Prefix>, usize>>,
    prefix: Option<Prefix>,
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut serving = lock(self.serving);
        let count = serving.entry(self.prefix).or_default();
        *count = count.saturating_sub(1);
        serving.retain(|_, count| *count > 0);
    }
}

/// A random ID in bucket `b` of the node `own` (LP-21-R3): it shares the
/// first `b` bits of `own`, differs in the next one, and takes the rest
/// from `random`.
#[must_use]
pub fn in_bucket(own: &Id, b: u8, mut random: Id) -> Id {
    let byte = usize::from(b / 8);
    let bit = 0x80u8 >> (b % 8);
    random[..byte].copy_from_slice(&own[..byte]);
    // Bits above `bit` from `own`, `bit` flipped, bits below random.
    let below = bit - 1;
    random[byte] = ((own[byte] ^ bit) & !below) | (random[byte] & below);
    random
}

impl<W: Wire> Driver<W> {
    /// The DHT of the node `own` on `wire`. `asn` is the node's IP-to-ASN
    /// table (LP-21-R6), `rules` the storage rules of the record types it
    /// carries (LP-21-R18), and `clock` the time in seconds since 1970.
    pub fn new(
        wire: W,
        own: NodeId,
        mode: Mode,
        asn: Box<dyn AsnTable + Send + Sync>,
        rules: Box<dyn Rules + Send + Sync>,
        clock: Box<dyn Fn() -> u64 + Send + Sync>,
    ) -> Self {
        let now = clock();
        Self {
            wire,
            dht: Mutex::new(Dht::new(own, mode)),
            asn,
            rules,
            clock,
            looked_up: Mutex::new(vec![now; 256]),
            book: Mutex::new(None),
            #[cfg(not(target_arch = "wasm32"))]
            max_served: MAX_SERVED,
            #[cfg(not(target_arch = "wasm32"))]
            checked: Mutex::default(),
            #[cfg(not(target_arch = "wasm32"))]
            max_checked: MAX_CHECKED,
            #[cfg(not(target_arch = "wasm32"))]
            max_checked_per_prefix: MAX_CHECKED_PER_PREFIX,
            #[cfg(not(target_arch = "wasm32"))]
            serving: Mutex::default(),
            #[cfg(not(target_arch = "wasm32"))]
            max_served_per_prefix: MAX_SERVED_PER_PREFIX,
            #[cfg(not(target_arch = "wasm32"))]
            max_streams: MAX_STREAMS,
            #[cfg(not(target_arch = "wasm32"))]
            idle: std::time::Duration::from_secs(10),
            #[cfg(not(target_arch = "wasm32"))]
            lifetime: std::time::Duration::from_mins(1),
        }
    }

    /// Whether to check back `node`, which has just sent this server a
    /// request it answered from an address of prefix group `prefix`: not
    /// if it was checked back within [`REFRESH_AFTER`] seconds, nor while
    /// `max_checked` others were, or `max_checked_per_prefix` others of its
    /// prefix group (relayed and exempt nodes count as one group).
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn check_back(&self, node: NodeId, prefix: Option<Prefix>) -> bool {
        let now = (self.clock)();
        let mut checked = lock(&self.checked);
        checked.retain(|_, (at, _)| now.saturating_sub(*at) < REFRESH_AFTER);
        let crowded =
            checked.values().filter(|(_, q)| *q == prefix).count() >= self.max_checked_per_prefix;
        let check = !crowded && checked.len() < self.max_checked && !checked.contains_key(&node);
        if check {
            checked.insert(node, (now, prefix));
        }
        check
    }

    /// Take a serving slot for a connection from `prefix`, or `None` when
    /// that group already has its most; the slot frees when dropped.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn slot(&self, prefix: Option<Prefix>) -> Option<Slot<'_>> {
        let mut serving = lock(&self.serving);
        let count = serving.entry(prefix).or_default();
        (*count < self.max_served_per_prefix).then(|| {
            *count += 1;
            Slot {
                serving: &self.serving,
                prefix,
            }
        })
    }

    /// This driver, keeping `book` as its address book: every server that
    /// answers over a direct path enters or refreshes it (LP-21-R55).
    #[must_use]
    pub fn with_book(self, book: Book) -> Self {
        *lock(&self.book) = Some(book);
        self
    }

    /// A copy of the address book, for the node to store (LP-21-R56),
    /// without the servers silent for 30 days (LP-21-R55).
    #[must_use]
    pub fn book(&self) -> Option<Book> {
        let now = (self.clock)();
        lock(&self.book).as_mut().map(|book| {
            book.expire(now);
            book.clone()
        })
    }

    /// The contacts of the address book of network `net`, most recent
    /// first, without the servers silent for 30 days (LP-21-R55). A book of
    /// another network is replaced by an empty one of `net` (LP-21-R56).
    pub(crate) fn book_of(&self, net: &NetworkId) -> Vec<Contact> {
        let now = (self.clock)();
        let mut slot = lock(&self.book);
        let Some(book) = slot.as_mut() else {
            return Vec::new();
        };
        if book.net() != *net {
            *book = Book::new(*net);
        }
        book.expire(now);
        book.contacts()
    }

    /// The time of this node's clock, in seconds since 1970.
    #[must_use]
    pub fn now(&self) -> u64 {
        (self.clock)()
    }

    fn dht(&self) -> MutexGuard<'_, Dht> {
        lock(&self.dht)
    }

    /// The routing table's `n` contacts closest to `target`, closest first.
    #[must_use]
    pub fn closest(&self, target: &Id, n: usize) -> Vec<Contact> {
        self.dht().table().closest(target, n)
    }

    /// The number of contacts in the routing table.
    #[must_use]
    pub fn len(&self) -> usize {
        self.dht().table().len()
    }

    /// Whether the routing table is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The encoded answer to an encoded request from another node, or
    /// `None` when this node must not answer (LP-21-R9, LP-21-R17).
    pub fn answer(&self, request: &[u8]) -> Option<Vec<u8>> {
        let now = (self.clock)();
        self.dht().handle(request, &*self.rules, now)
    }

    /// Send `request` to `contact` and return its valid response
    /// (LP-21-R11). A server that answered over a direct path joins the
    /// routing table (LP-21-R4).
    ///
    /// # Errors
    /// The transport's error, or [`Error::Binding`] for a response that does
    /// not fit the request.
    pub async fn request(&self, contact: &Contact, request: &Request) -> Result<Response, Error> {
        self.ask(contact, &request.encode(), request.op()).await
    }

    async fn ask(&self, contact: &Contact, request: &[u8], op: Op) -> Result<Response, Error> {
        let answer = self.wire.send(contact, request).await?;
        let response = Response::decode(op, &answer.response).or(Err(Error::Binding))?;
        if let Some(from) = answer.from {
            if let Some(book) = lock(&self.book).as_mut() {
                let now = (self.clock)();
                book.expire(now);
                book.admit(contact.node, contact.ep, from, now, &*self.asn);
            }
            self.admit(contact, from).await;
        }
        Ok(response)
    }

    /// Admit `contact`, which has just answered from `from`. A full bucket
    /// pings its least recently seen contact and takes the new one only if
    /// that ping fails (LP-21-R5).
    async fn admit(&self, contact: &Contact, from: SocketAddr) {
        let admit = |dht: &mut Dht, node: &Contact, at: SocketAddr| {
            dht.table_mut().admit(node.node, node.ep, at, &*self.asn)
        };
        let Admit::Full(oldest) = admit(&mut self.dht(), contact, from) else {
            return;
        };
        let ping = self.wire.send(&oldest, &Request::Ping.encode()).await;
        let alive = ping.is_ok_and(|a| Response::decode(Op::Ping, &a.response).is_ok());
        let mut dht = self.dht();
        if alive {
            // Seen again: it becomes the bucket's most recent.
            admit(&mut dht, &oldest, oldest.addrs[0]);
        } else {
            dht.table_mut().remove(&oldest.node);
            admit(&mut dht, contact, from);
        }
    }

    /// Ping `contact`; whether it answered.
    pub async fn ping(&self, contact: &Contact) -> bool {
        self.request(contact, &Request::Ping).await.is_ok()
    }

    /// Join the DHT through `seeds`: ping each, then look up this node's own
    /// ID to fill the routing table. Returns how many distinct servers
    /// answered.
    pub async fn bootstrap(&self, seeds: &[Contact]) -> usize {
        let mut answered = HashSet::new();
        self.join(seeds, &mut answered).await;
        answered.len()
    }

    /// As [`Driver::bootstrap`], adding the node IDs that answered to
    /// `answered` and pinging none already in it.
    pub(crate) async fn join(&self, seeds: &[Contact], answered: &mut HashSet<NodeId>) {
        let fresh: Vec<NodeId> = seeds
            .iter()
            .filter(|seed| !answered.contains(&seed.node))
            .map(|seed| async move { self.ping(seed).await.then_some(seed.node) })
            .collect::<FuturesUnordered<_>>()
            .filter_map(std::future::ready)
            .collect()
            .await;
        answered.extend(fresh);
        let own = self.dht().table().own();
        self.find_node(own).await;
    }

    /// Run one lookup for `target` with `request` (LP-21-R13 to LP-21-R16).
    async fn run(&self, target: Id, request: &Request) -> Lookup {
        let mut lookup = self.dht().lookup(target, &*self.asn);
        let own = self.dht().table().own();
        if let Some(b) = bucket(&own, &target) {
            lock(&self.looked_up)[usize::from(b)] = (self.clock)();
        }
        let bytes = request.encode();
        let op = request.op();
        let mut pending = FuturesUnordered::new();
        loop {
            for contact in lookup.requests() {
                let bytes = &bytes;
                pending.push(async move {
                    let response = self.ask(&contact, bytes, op).await;
                    (contact.node, response)
                });
            }
            let Some((node, response)) = pending.next().await else {
                return lookup;
            };
            match response {
                Ok(Response::Nodes(nodes)) => lookup.answered(&node, nodes, vec![], &*self.asn),
                Ok(Response::Values(nodes, values)) => {
                    lookup.answered(&node, nodes, values, &*self.asn);
                }
                _ => lookup.failed(&node),
            }
        }
    }

    /// The `k` servers closest to `target` that answered (LP-21-R16).
    pub async fn find_node(&self, target: Id) -> Vec<Contact> {
        self.run(target, &Request::FindNode(target)).await.result()
    }

    /// Every distinct value stored under `key` on the servers a lookup
    /// reached, for the caller to check under the record type's rules
    /// (LP-21-R16).
    pub async fn get(&self, key: Id) -> Vec<Vec<u8>> {
        self.run(key, &Request::Get(key)).await.values().to_vec()
    }

    /// Store `value` under `key` on the `k` servers closest to it: a node
    /// lookup, then a put to every contact in its result (LP-21-R16).
    /// Returns how many stored it.
    pub async fn put(&self, key: Id, value: Vec<u8>) -> usize {
        let request = Request::Put(key, value);
        self.find_node(key)
            .await
            .iter()
            .map(|contact| self.request(contact, &request))
            .collect::<FuturesUnordered<_>>()
            .filter(|r| std::future::ready(matches!(r, Ok(Response::Stored(true)))))
            .count()
            .await
    }

    /// Look up a random ID in every bucket, up to the deepest one that holds
    /// a contact, that has gone [`REFRESH_AFTER`] seconds without a lookup
    /// (LP-21-R8). Returns how many buckets it looked up.
    pub async fn refresh(&self) -> usize {
        let now = (self.clock)();
        let own = self.dht().table().own();
        let deepest = (0..=255u8)
            .rev()
            .find(|&b| !self.dht().table().bucket(b).is_empty());
        let stale: Vec<u8> = deepest.map_or_else(Vec::new, |deepest| {
            let looked_up = lock(&self.looked_up);
            (0..=deepest)
                .filter(|&b| now.saturating_sub(looked_up[usize::from(b)]) >= REFRESH_AFTER)
                .collect()
        });
        for &b in &stale {
            let mut random = [0; 32];
            // Without randomness the lookup still lands in bucket `b`.
            let _ = love_crypto::random::fill(&mut random);
            self.find_node(in_bucket(&own, b, random)).await;
        }
        stale.len()
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
