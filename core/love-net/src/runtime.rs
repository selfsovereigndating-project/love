//! The node runtime of LP-21: what keeps a node in the overlay once it
//! runs. It starts the DHT from the address book and the bootstrap
//! sources (§6), publishes the node's endpoint record and, for a server,
//! its Mainline copy on schedule (§5.2, §5.4), resolves peers with the
//! Mainline fallback (LP-21-R44), puts the rendezvous list again
//! (LP-21-R55), and keeps the address book and the last `seq` in
//! [`Storage`] across restarts (LP-21-R35, R51).

use std::collections::HashMap;

use love_proto::{
    bootstrap::{AddressBook, Entry},
    endpoint::{self, mainline},
    records::{NetworkId, NodeId},
};

use crate::{
    ClassicalSigner, Node,
    bootstrap::{Fallback, Joined, Rendezvous, Txt},
    dht::{Driver, Mode, Wire},
    endpoint::{EndpointError, Publisher, REPUBLISH, Reach},
};

/// Where the address book is stored.
pub const BOOK_KEY: &str = "address-book";
/// Where the last `seq` the node signed is stored.
pub const SEQ_KEY: &str = "endpoint-seq";
/// How often a server puts the rendezvous list again, in seconds
/// (LP-21-R55).
pub const REPUT: u64 = 3600;

/// Where a node joins from besides its address book (LP-21-R49): its
/// genesis's anchors, DNS seeds and rendezvous key, and an invite the user
/// gave.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Start {
    /// Whether the network is a devnet, whose entries and records may list
    /// exempt addresses (LP-21-R33).
    pub devnet: bool,
    /// The genesis's bootstrap entries that meet LP-21-R47.
    pub genesis: Vec<Entry>,
    /// The entries of an invite the user has just given, if any.
    pub invite: Vec<Entry>,
    /// The genesis's DNS seeds that meet LP-21-R53.
    pub seeds: Vec<String>,
    /// The genesis's rendezvous key, if any (LP-21-R55).
    pub rendezvous: Option<[u8; 32]>,
}

/// What a node keeps across restarts: a small key-value store, such as a
/// file per key for `loved`, app storage on a phone or `IndexedDB` in a
/// browser.
pub trait Storage {
    /// The value stored under `key`, if any.
    fn load(&self, key: &str) -> Option<Vec<u8>>;
    /// Store `value` under `key`; whether it was kept.
    fn store(&mut self, key: &str, value: &[u8]) -> bool;
}

/// Why the runtime did not publish.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeError {
    /// Signing refused the record, as [`Publisher::sign`] says.
    Endpoint(EndpointError),
    /// The new `seq` could not be stored, so the record was not put
    /// anywhere: after a restart the node could sign it again.
    Storage,
}

impl From<EndpointError> for RuntimeError {
    fn from(e: EndpointError) -> Self {
        Self::Endpoint(e)
    }
}

impl core::fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Endpoint(e) => write!(f, "runtime: {e}"),
            Self::Storage => f.write_str("runtime: storage"),
        }
    }
}

impl std::error::Error for RuntimeError {}

/// What one [`Runtime::tick`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tick {
    /// How many DHT servers stored a new record, if one was published.
    pub published: Option<usize>,
    /// How many Mainline nodes stored a new copy, if one was published.
    pub copied: Option<usize>,
    /// How many buckets were refreshed (LP-21-R8).
    pub refreshed: usize,
    /// How many Mainline nodes stored the rendezvous list, if it was put.
    pub reput: Option<usize>,
    /// How many servers went into the address book (LP-21-R51).
    pub learned: usize,
}

/// One node's runtime on one network.
pub struct Runtime<'a, C: ClassicalSigner, W: Wire, S: Storage> {
    node: &'a Node<C>,
    dht: Driver<W>,
    storage: S,
    publisher: Publisher,
    book: AddressBook,
    start: Start,
    mode: Mode,
    /// When the record was last published, and what it listed.
    published: Option<(u64, Reach)>,
    /// The rendezvous item the last start took, and when it was last put.
    list: Option<(mainline::Item, Option<u64>)>,
    /// Endpoint keys of nodes whose records were resolved.
    known: HashMap<NodeId, [u8; 32]>,
}

impl<C: ClassicalSigner, W: Wire, S: Storage> core::fmt::Debug for Runtime<'_, C, W, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Runtime")
            .field("mode", &self.mode)
            .field("publisher", &self.publisher)
            .finish_non_exhaustive()
    }
}

/// A stored `seq`: eight big-endian bytes.
fn stored_seq(bytes: &[u8]) -> Option<u64> {
    <[u8; 8]>::try_from(bytes).ok().map(u64::from_be_bytes)
}

impl<'a, C: ClassicalSigner, W: Wire, S: Storage> Runtime<'a, C, W, S> {
    /// The runtime of `node` in `mode` on `dht`, joining from `start`: it
    /// loads the address book and the last `seq` from `storage`, so that
    /// after a restart it starts from the book and signs above every
    /// record before, whatever the clock did (LP-21-R35, R51, R52).
    pub fn new(node: &'a Node<C>, dht: Driver<W>, storage: S, mode: Mode, start: Start) -> Self {
        Self::with_clock(node, dht, storage, mode, start, crate::endpoint::millis)
    }

    /// As [`Runtime::new`], with `clock` giving the publisher's
    /// milliseconds since the Unix epoch.
    pub(crate) fn with_clock(
        node: &'a Node<C>,
        dht: Driver<W>,
        storage: S,
        mode: Mode,
        start: Start,
        clock: fn() -> u64,
    ) -> Self {
        let book = match storage.load(BOOK_KEY) {
            Some(bytes) => AddressBook::load(&bytes, node.net, start.devnet, dht.now(), &|ip| {
                dht.asn_of(ip)
            }),
            None => AddressBook::new(node.net, start.devnet),
        };
        let publisher = Publisher::with_clock(mode, start.devnet, clock);
        let publisher = match storage.load(SEQ_KEY).as_deref().and_then(stored_seq) {
            Some(last) => publisher.resume(last),
            None => publisher,
        };
        Self {
            node,
            dht,
            storage,
            publisher,
            book,
            start,
            mode,
            published: None,
            list: None,
            known: HashMap::new(),
        }
    }

    /// The DHT.
    pub const fn dht(&self) -> &Driver<W> {
        &self.dht
    }

    /// The storage.
    pub const fn storage(&self) -> &S {
        &self.storage
    }

    /// The publisher, whose [`Publisher::last`] is what is stored.
    pub const fn publisher(&self) -> &Publisher {
        &self.publisher
    }

    /// The address book.
    pub const fn book(&self) -> &AddressBook {
        &self.book
    }

    /// The rendezvous item this server puts again, if it holds one.
    pub fn list(&self) -> Option<&mainline::Item> {
        self.list.as_ref().map(|(item, _)| item)
    }

    const fn net(&self) -> NetworkId {
        self.node.net
    }

    /// Put the servers that answered into the address book, then store it
    /// (LP-21-R51). Returns how many went in, and whether it was kept.
    pub fn save_book(&mut self) -> (usize, bool) {
        let learned = self.dht.learn(&mut self.book);
        (learned, self.storage.store(BOOK_KEY, &self.book.encode()))
    }

    /// Store the last `seq` signed: after each signature and before the
    /// record goes anywhere (LP-21-R35, R36).
    fn save_seq(&mut self) -> Result<(), RuntimeError> {
        let last = self.publisher.last().unwrap_or_default();
        if self.storage.store(SEQ_KEY, &last.to_be_bytes()) {
            Ok(())
        } else {
            Err(RuntimeError::Storage)
        }
    }

    /// Join the DHT from the genesis list, the book, the invite, the DNS
    /// seeds through `dns` and the rendezvous list through `mainline`
    /// (LP-21-R49), then store the book. A rendezvous item found is kept,
    /// for a server to put again.
    pub async fn start<T: Txt, R: Rendezvous>(&mut self, dns: &T, mainline: &mut R) -> Joined {
        let net = self.net();
        let fallback = Fallback {
            seeds: &self.start.seeds,
            dns,
            rendezvous: self.start.rendezvous.map(|key| (net, key)),
            mainline,
        };
        let joined = self
            .dht
            .join_with(
                &mut self.book,
                &self.start.invite,
                &self.start.genesis,
                fallback,
            )
            .await;
        if let Some(item) = &joined.list {
            self.list = Some((item.clone(), None));
        }
        self.save_book();
        joined
    }

    /// Sign the record listing `reach`, store its `seq`, then put it in the
    /// DHT (LP-21-R36). Returns how many servers stored it.
    ///
    /// # Errors
    /// As [`Publisher::sign`], or [`RuntimeError::Storage`] when the `seq`
    /// could not be stored, in which case nothing was put.
    pub async fn publish(&mut self, reach: &Reach) -> Result<usize, RuntimeError> {
        let now = self.dht.now();
        let record = self.publisher.sign(self.node, reach, now)?;
        self.save_seq()?;
        let key = endpoint::key(&self.net(), &self.node.id());
        let stored = self.dht.put(key, record).await;
        self.published = Some((now, reach.clone()));
        Ok(stored)
    }

    /// Whether a record listing `reach` is due at the DHT's time: none was
    /// published, the last listed something else, or it is [`REPUBLISH`]
    /// seconds old (LP-21-R36).
    #[must_use]
    pub fn due(&self, reach: &Reach) -> bool {
        self.published.as_ref().is_none_or(|(at, listed)| {
            listed != reach || self.dht.now().saturating_sub(*at) >= REPUBLISH
        })
    }

    /// Resolve `node` (LP-21-R38), falling back to Mainline under an
    /// endpoint key the runtime already holds for it, from a record it
    /// resolved before, its address book or its routing table
    /// (LP-21-R44). Returns where to dial it. The servers that answered go
    /// into the book (LP-21-R51).
    pub async fn resolve<R: Rendezvous>(
        &mut self,
        node: &NodeId,
        mainline: &mut R,
    ) -> Option<Reach> {
        let (net, devnet, now) = (self.net(), self.start.devnet, self.dht.now());
        let resolved = self.dht.resolve(&net, devnet, node).await;
        self.dht.learn(&mut self.book);
        if let Some(resolved) = resolved {
            self.known.insert(*node, resolved.reach.ep);
            return Some(resolved.reach);
        }
        let ep = self.known_ep(node)?;
        let items = mainline.items(&mainline::target(&ep, &net)).await;
        mainline::best(&items, &ep, &net, devnet, now).map(|copy| copy.reach)
    }

    /// The endpoint key the runtime holds for `node`, if any.
    fn known_ep(&self, node: &NodeId) -> Option<[u8; 32]> {
        let book = self.book.entries().iter().map(|(e, _)| (e.node, e.ep));
        let table = self
            .dht
            .closest(node, 1)
            .into_iter()
            .map(|c| (c.node, c.ep));
        self.known
            .get(node)
            .copied()
            .or_else(|| book.chain(table).find(|(n, _)| n == node).map(|(_, ep)| ep))
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl<C: ClassicalSigner, W: Wire, S: Storage> Runtime<'_, C, W, S> {
    /// Sign the Mainline copy listing `reach`, store its `seq`, then put it
    /// (LP-21-R43). Returns how many Mainline nodes stored it.
    ///
    /// # Errors
    /// As [`Publisher::sign_mainline`], or [`RuntimeError::Storage`].
    pub async fn publish_mainline(
        &mut self,
        client: &mut crate::mainline::Mainline,
        reach: &Reach,
    ) -> Result<usize, RuntimeError> {
        let item = self
            .publisher
            .sign_mainline(self.node, reach, self.dht.now())?;
        self.save_seq()?;
        Ok(client.put(&self.net(), &item).await)
    }

    /// One round of upkeep at the DHT's time, for the node to run about
    /// once a minute: publish the record listing `reach` when due and, in
    /// server mode with a Mainline `client`, its copy (LP-21-R36, R43);
    /// refresh stale buckets (LP-21-R8); in server mode put the
    /// rendezvous list again at most every [`REPUT`] seconds (LP-21-R55);
    /// and put the servers that answered into the book and store it
    /// (LP-21-R51).
    ///
    /// # Errors
    /// As [`Runtime::publish`].
    pub async fn tick(
        &mut self,
        reach: &Reach,
        mut client: Option<&mut crate::mainline::Mainline>,
    ) -> Result<Tick, RuntimeError> {
        let mut tick = Tick::default();
        let server = self.mode == Mode::Server;
        if self.due(reach) {
            tick.published = Some(self.publish(reach).await?);
            if let Some(client) = client.as_deref_mut().filter(|_| server) {
                tick.copied = self.publish_mainline(client, reach).await.ok();
            }
        }
        tick.refreshed = self.dht.refresh().await;
        let now = self.dht.now();
        if let (true, Some(client), Some(key), Some((held, last))) =
            (server, client, self.start.rendezvous, self.list.as_ref())
            && last.is_none_or(|at| now.saturating_sub(at) >= REPUT)
        {
            // Look the list up again and put the valid item with the
            // highest seq, the held one or a newer one; drop the held one
            // once no item is valid (LP-21-R55).
            let net = self.node.net;
            let mut items = client
                .items(&love_proto::bootstrap::target(&key, &net))
                .await;
            items.push(held.clone());
            let best = love_proto::bootstrap::best_list(&items, &key, &net, self.start.devnet, now);
            self.list = None;
            if let Some((_, item)) = best {
                let salt = love_proto::bootstrap::salt(&net);
                tick.reput = Some(client.put_salted(&salt, &item).await);
                self.list = Some((item, Some(now)));
            }
        }
        tick.learned = self.save_book().0;
        Ok(tick)
    }
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests;
