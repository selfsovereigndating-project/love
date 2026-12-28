//! LP-21 §2 on a transport: lookups, puts and gets that send real
//! requests, the admission of servers that answered (LP-21-R4, LP-21-R5)
//! and bucket refresh (LP-21-R8). The transport is a [`Wire`]; on native
//! targets [`crate::Listener`] is one, over LP-20 QUIC streams.

use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::{
        Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};

use futures_util::{StreamExt, stream::FuturesUnordered};
#[cfg(not(target_arch = "wasm32"))]
use love_proto::dht::Prefix;
use love_proto::{
    anchor::{Caps, Reach, Refusal, Service, Usage},
    dht::bucket,
    records::NodeId,
};
#[cfg(not(target_arch = "wasm32"))]
use std::collections::HashMap;

use super::{Admit, AsnTable, Contact, Dht, Id, Lookup, Mode, Op, Request, Response, Rules};
use crate::Error;

/// Most servers whose last answer a driver remembers before it forgets
/// those no longer in its routing table.
pub const MAX_ANSWERED: usize = 4096;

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

    /// Every direct address the wire knows for the endpoint key `ep`, so
    /// may have sent packets to, for instance to validate a path
    /// (LP-20-R8). None by default: a wire that only ever writes to the
    /// address it was given.
    fn known(&self, ep: &[u8; 32]) -> impl Future<Output = Vec<SocketAddr>> {
        let _ = ep;
        async { Vec::new() }
    }
}

impl<W: Wire + ?Sized> Wire for &W {
    fn send(&self, to: &Contact, request: &[u8]) -> impl Future<Output = Result<Answer, Error>> {
        (**self).send(to, request)
    }

    fn known(&self, ep: &[u8; 32]) -> impl Future<Output = Vec<SocketAddr>> {
        (**self).known(ep)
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
    /// Each server that answered at a direct address, at that address,
    /// and when it last did, for the address book (LP-21-R51), whether or
    /// not the routing table holds it.
    answered_at: Mutex<std::collections::HashMap<NodeId, (Contact, u64)>>,
    /// How many of the latest answers `answered_at` keeps when pruned.
    pub(crate) max_answered: usize,
    /// What the anchor role measures (LP-21 §7).
    health: Health,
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

/// What the anchor role measures on a driver (LP-21 §7). Not generic, so
/// that its branches are the same for every wire.
#[derive(Debug)]
struct Health {
    /// Evidence of direct reachability (LP-21-R64).
    reach: Mutex<Reach>,
    /// The operator's caps and the traffic counted against them
    /// (LP-21-R68), once set.
    usage: Mutex<Option<(Caps, Usage)>>,
    /// When the node last exchanged an authenticated message with a peer,
    /// in seconds since 1970; 0 for never (LP-21-R63).
    exchanged: AtomicU64,
    /// The endpoint keys this node is talking to right now, with how many
    /// requests in flight and connections served each has. Path validation
    /// may be writing to any of their addresses (LP-21-R64).
    talking: Mutex<std::collections::HashMap<[u8; 32], usize>>,
}

/// A request in flight to, or a connection served for, an endpoint; it
/// ends when dropped.
pub(crate) struct Talk<'a> {
    talking: &'a Mutex<std::collections::HashMap<[u8; 32], usize>>,
    ep: [u8; 32],
}

impl Drop for Talk<'_> {
    fn drop(&mut self) {
        let mut talking = lock(self.talking);
        let n = talking.entry(self.ep).or_default();
        *n = n.saturating_sub(1);
        if *n == 0 {
            talking.remove(&self.ep);
        }
    }
}

impl Default for Health {
    fn default() -> Self {
        Self {
            reach: Mutex::new(Reach::new(false)),
            usage: Mutex::default(),
            exchanged: AtomicU64::new(0),
            talking: Mutex::default(),
        }
    }
}

impl Health {
    fn sent_to(&self, contact: &Contact, now: u64) {
        if let Some(at) = contact.addrs.first() {
            lock(&self.reach).sent(at.ip(), now);
        }
    }

    /// Note an exchange at `now`. The latest one counts, so that a clock
    /// set back after a jump ahead counts as up again at once.
    fn exchanged(&self, now: u64) {
        self.exchanged.store(now, Ordering::Relaxed);
    }

    /// Note that this node wrote to the direct address `at`, if any.
    fn wrote(&self, at: Option<SocketAddr>, now: u64) {
        if let Some(at) = at {
            lock(&self.reach).sent(at.ip(), now);
        }
    }

    /// Note the direct address a request was answered from, if it was.
    fn replied(&self, answer: &Result<Answer, Error>, now: u64) {
        self.wrote(answer.as_ref().ok().and_then(|a| a.from), now);
    }

    /// Note an authenticated connection from the endpoint `ep` accepted at
    /// `now` that arrived from `first`, over a direct path or, for `None`,
    /// over a relay, and that now runs on the direct path `path`, if any.
    /// Only the path it arrived on counts as evidence: a path found later
    /// may have been opened by this node's own packets. Nor does a
    /// connection from an endpoint this node is talking to: path
    /// validation may be writing to it now. The node answers on both.
    #[cfg(not(target_arch = "wasm32"))]
    fn inbound(
        &self,
        ep: &[u8; 32],
        first: Option<SocketAddr>,
        path: Option<SocketAddr>,
        asn: &dyn AsnTable,
        now: u64,
    ) -> bool {
        self.exchanged(now);
        let fresh = !lock(&self.talking).contains_key(ep);
        let counted = fresh
            && first
                .is_some_and(|at| lock(&self.reach).accepted(at.ip(), true, asn.asn(at.ip()), now));
        self.wrote(first, now);
        self.wrote(path, now);
        counted
    }

    /// Start talking to the endpoint `ep`.
    fn talk(&self, ep: [u8; 32]) -> Talk<'_> {
        *lock(&self.talking).entry(ep).or_default() += 1;
        Talk {
            talking: &self.talking,
            ep,
        }
    }

    fn last_exchange(&self) -> Option<u64> {
        Some(self.exchanged.load(Ordering::Relaxed)).filter(|&t| t > 0)
    }

    fn set_caps(&self, caps: Option<Caps>, now: u64) {
        let mut usage = lock(&self.usage);
        *usage = caps.map(|caps| {
            let counted = usage.take().map_or_else(|| Usage::new(now), |(_, u)| u);
            (caps, counted)
        });
    }

    fn charge(&self, service: Service, bytes: u64, now: u64) -> Result<(), Refusal> {
        match lock(&self.usage).as_mut() {
            Some((caps, usage)) => usage.charge(caps, service, bytes, now),
            None => Ok(()),
        }
    }

    /// Count `bytes` of DHT traffic; whether the caps allow them.
    fn counted(&self, bytes: usize, now: u64) -> bool {
        self.charge(
            Service::Other,
            u64::try_from(bytes).unwrap_or(u64::MAX),
            now,
        )
        .is_ok()
    }

    /// Answer `request` from `dht` if it is in server mode and the caps
    /// allow it: the request is counted before it can change the store,
    /// the response before it is given back. A node in client mode serves
    /// nobody, so it counts nothing.
    fn answer(
        &self,
        dht: &Mutex<Dht>,
        rules: &dyn Rules,
        request: &[u8],
        now: u64,
    ) -> Option<Vec<u8>> {
        if lock(dht).mode() == Mode::Client || !self.counted(request.len(), now) {
            return None;
        }
        let response = lock(dht).handle(request, rules, now)?;
        self.counted(response.len(), now).then_some(response)
    }

    fn full(&self, now: u64) -> bool {
        lock(&self.usage)
            .as_mut()
            .is_some_and(|(caps, usage)| usage.full(caps, now))
    }

    fn used(&self) -> Option<Usage> {
        lock(&self.usage).as_ref().map(|(_, usage)| usage.clone())
    }

    fn resume_caps(&self, caps: Caps, usage: Usage) {
        *lock(&self.usage) = Some((caps, usage));
    }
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
            answered_at: Mutex::default(),
            max_answered: MAX_ANSWERED,
            health: Health::default(),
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

    /// The time of this node's clock, in seconds since 1970.
    #[must_use]
    pub fn now(&self) -> u64 {
        (self.clock)()
    }

    pub(super) fn dht(&self) -> MutexGuard<'_, Dht> {
        lock(&self.dht)
    }

    /// The ASN group of `ip` in this node's IP-to-ASN table, for the
    /// address book's limits (LP-21-R50).
    pub(crate) fn asn_of(&self, ip: std::net::IpAddr) -> Option<u32> {
        self.asn.asn(ip)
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

    /// Whether this node answers requests (LP-21-R17).
    #[must_use]
    pub fn mode(&self) -> Mode {
        self.dht().mode()
    }

    /// Switch between client and server mode as the node's role changes
    /// (LP-21-R67).
    pub fn set_mode(&self, mode: Mode) {
        self.dht().set_mode(mode);
    }

    /// Count addresses exempt from the diversity limits as evidence of
    /// reachability, as on a devnet (LP-21-R64). Forgets the evidence
    /// gathered so far.
    pub fn set_devnet(&self, devnet: bool) {
        lock(&self.health.reach).set_devnet(devnet);
    }

    /// Note that this node sent a packet to `ip`: requests do so
    /// themselves; other services call this for the peers they contact
    /// (LP-21-R64).
    pub fn sent(&self, ip: IpAddr) {
        lock(&self.health.reach).sent(ip, (self.clock)());
    }

    /// Note that this node accepted an authenticated connection from `ip`,
    /// over a direct path or not: the DHT server does so itself; other
    /// services call this for the connections they accept. Returns whether
    /// it counts as evidence of reachability (LP-21-R64).
    pub fn accepted(&self, ip: IpAddr, direct: bool) -> bool {
        let now = (self.clock)();
        self.health.exchanged(now);
        let asn = self.asn.asn(ip);
        lock(&self.health.reach).accepted(ip, direct, asn, now)
    }

    /// Note an authenticated connection from the endpoint `ep` accepted
    /// that arrived from `first` over a direct path or, for `None`, over a
    /// relay, and now runs on the direct path `path`, if any (LP-21-R63,
    /// R64). It is no evidence while this node talks to `ep`.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn inbound(
        &self,
        ep: &[u8; 32],
        first: Option<SocketAddr>,
        path: Option<SocketAddr>,
    ) -> bool {
        self.health
            .inbound(ep, first, path, &*self.asn, (self.clock)())
    }

    /// Note that this node talks to the endpoint `ep` until the result is
    /// dropped: a connection from it meanwhile is no evidence (LP-21-R64).
    pub(crate) fn talk(&self, ep: [u8; 32]) -> Talk<'_> {
        self.health.talk(ep)
    }

    /// Note that this node wrote to the direct address `at`, if any
    /// (LP-21-R64).
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn wrote(&self, at: Option<SocketAddr>) {
        self.health.wrote(at, (self.clock)());
    }

    /// Whether this node is directly reachable now (LP-21-R64).
    #[must_use]
    pub fn reachable(&self) -> bool {
        lock(&self.health.reach).reachable((self.clock)())
    }

    /// How many distinct groups gave evidence of reachability in the last
    /// hour (LP-21-R64).
    #[must_use]
    pub fn sources(&self) -> usize {
        lock(&self.health.reach).sources((self.clock)())
    }

    /// When this node last exchanged an authenticated message with a peer:
    /// a server answered it or a peer connected to it (LP-21-R63).
    #[must_use]
    pub fn last_exchange(&self) -> Option<u64> {
        self.health.last_exchange()
    }

    /// Set the operator's caps, or `None` to count nothing (LP-21-R68).
    /// Traffic already counted this month stays counted, and records
    /// already stored stay stored.
    pub fn set_caps(&self, caps: Option<Caps>) {
        self.dht()
            .set_storage(caps.map_or(u64::MAX, |caps| caps.storage));
        self.health.set_caps(caps, (self.clock)());
    }

    /// Count `bytes` of service traffic against the caps, or refuse them;
    /// always allowed while no caps are set (LP-21-R68). The DHT server
    /// counts its own answers; other services call this.
    ///
    /// # Errors
    /// The [`Refusal`] that applies.
    pub fn charge(&self, service: Service, bytes: u64) -> Result<(), Refusal> {
        self.health.charge(service, bytes, (self.clock)())
    }

    /// Whether the monthly cap is reached (LP-21-R68).
    #[must_use]
    pub fn full(&self) -> bool {
        self.health.full((self.clock)())
    }

    /// The service traffic counted this month, while caps are set: to keep
    /// across restarts (LP-21-R68).
    #[must_use]
    pub fn used(&self) -> Option<Usage> {
        self.health.used()
    }

    /// Set the operator's caps with the traffic counted before a restart
    /// (LP-21-R68). A count from an earlier month starts the month afresh.
    pub fn resume_caps(&self, caps: Caps, usage: Usage) {
        self.dht().set_storage(caps.storage);
        self.health.resume_caps(caps, usage);
    }

    /// The encoded answer to an encoded request from another node, or
    /// `None` when this node must not answer (LP-21-R9, LP-21-R17) or its
    /// caps refuse the traffic (LP-21-R68).
    pub fn answer(&self, request: &[u8]) -> Option<Vec<u8>> {
        self.health
            .answer(&self.dht, &*self.rules, request, (self.clock)())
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

    /// Send `request` to `contact`, noting the address it goes to
    /// (LP-21-R64).
    async fn send(&self, contact: &Contact, request: &[u8]) -> Result<Answer, Error> {
        self.health.sent_to(contact, (self.clock)());
        let talk = self.health.talk(contact.ep);
        let answer = self.wire.send(contact, request).await;
        // Path validation may have sent to the address it answered from,
        // and to any other address the wire learned for the contact,
        // whether or not the request was answered.
        let now = (self.clock)();
        self.health.replied(&answer, now);
        for at in self.wire.known(&contact.ep).await {
            self.health.wrote(Some(at), now);
        }
        drop(talk);
        answer
    }

    async fn ask(&self, contact: &Contact, request: &[u8], op: Op) -> Result<Response, Error> {
        let answer = self.send(contact, request).await?;
        let response = Response::decode(op, &answer.response).or(Err(Error::Binding))?;
        self.health.exchanged((self.clock)());
        if let Some(from) = answer.from {
            self.admit(contact, from).await;
            self.answered(contact, from);
        }
        Ok(response)
    }

    /// Note that `contact` has just answered at the direct address `from`.
    /// Past twice `max_answered` entries ([`MAX_ANSWERED`] unless a test
    /// sets it), the record keeps the `max_answered` latest, so pruning
    /// runs once per as many answers as it keeps.
    fn answered(&self, contact: &Contact, from: SocketAddr) {
        let now = (self.clock)();
        // As the routing table does: an IPv4-mapped address is its IPv4
        // address (LP-21-R10).
        let at = Contact {
            addrs: vec![SocketAddr::new(from.ip().to_canonical(), from.port())],
            ..contact.clone()
        };
        let mut record = lock(&self.answered_at);
        record.insert(contact.node, (at, now));
        if record.len() > 2 * self.max_answered {
            let mut latest: Vec<_> = record.drain().collect();
            latest.sort_unstable_by(|(_, (_, a)), (_, (_, b))| b.cmp(a));
            latest.truncate(self.max_answered);
            record.extend(latest);
        }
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
        let ping = self.send(&oldest, &Request::Ping.encode()).await;
        let (alive, direct) = ping.map_or((false, None), |a| {
            (Response::decode(Op::Ping, &a.response).is_ok(), a.from)
        });
        let mut dht = self.dht();
        if alive {
            // Seen again: it becomes the bucket's most recent.
            admit(&mut dht, &oldest, oldest.addrs[0]);
            drop(dht);
            // Only an answer at a direct address counts for the book.
            if let Some(at) = direct {
                self.answered(&oldest, at);
            }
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
    /// ID to fill the routing table. Returns how many seeds answered.
    pub async fn bootstrap(&self, seeds: &[Contact]) -> usize {
        let answered = seeds
            .iter()
            .map(|seed| self.ping(seed))
            .collect::<FuturesUnordered<_>>()
            .filter(|&ok| std::future::ready(ok))
            .count()
            .await;
        let own = self.dht().table().own();
        self.find_node(own).await;
        answered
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

mod bootstrap;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
