//! LP-21 §6 over the DHT: a cold start from the address book and the five
//! bootstrap sources.
//!
//! [`Sources`] gathers what a node can start from: the genesis bootstrap
//! list, an invite, servers found on the LAN, the genesis DNS seeds and its
//! rendezvous key. [`Driver::start`] bootstraps from the address book first
//! and moves on to the next source only while fewer than [`ENOUGH`]
//! servers have answered (LP-21-R56). The formats and their checks are in
//! [`love_proto::bootstrap`]; the book is [`crate::dht::Book`].

use std::{collections::HashSet, future::Future};

pub use love_proto::bootstrap::{
    BootstrapError, Checked, Entry, List, Scope, base32, best_list, check_list, entries,
    from_base32, invite, invite_net, read_invite, seed, seed_entries, seeds_valid, sign_list,
    target,
};
use love_proto::{
    bootstrap,
    endpoint::mainline::Item,
    records::{BootstrapEntry, Genesis, NetworkId},
};

use crate::dht::{Contact, Driver, Wire};

/// How many servers must answer before a node stops trying further
/// sources (LP-21-R56).
pub const ENOUGH: usize = 3;
/// How many genesis anchors a node pings when it started from another
/// source (LP-21-R56).
pub const GENESIS_PINGS: usize = 2;
/// The genesis `kind` of a devnet (LP-33).
const DEVNET: u64 = 2;

/// Where a node started from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The address book (LP-21 §6.6).
    Book,
    /// An invite (LP-21 §6.2).
    Invite,
    /// The genesis bootstrap list.
    Genesis,
    /// Servers found on the LAN (LP-21 §6.5).
    Lan,
    /// DNS seeds (LP-21 §6.3).
    Dns,
    /// The rendezvous item on Mainline (LP-21 §6.4).
    Rendezvous,
}

/// What a node can start from on one network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sources {
    /// The network.
    pub net: NetworkId,
    /// Whether it is a devnet (LP-33 `kind` 2).
    pub devnet: bool,
    /// The anchors of an invite the user has just given.
    pub invite: Vec<Entry>,
    /// The genesis bootstrap list.
    pub genesis: Vec<Entry>,
    /// Servers found on the LAN.
    pub lan: Vec<Entry>,
    /// DNS names holding seeds.
    pub seeds: Vec<String>,
    /// The rendezvous key, if the genesis names one.
    pub rendezvous: Option<[u8; 32]>,
}

impl Sources {
    /// The sources a genesis gives network `net`, its ID: its bootstrap
    /// list, skipping entries that break LP-21-R47, its seeds unless they
    /// break LP-21-R51, and its rendezvous key.
    #[must_use]
    pub fn of(net: NetworkId, genesis: &Genesis) -> Self {
        let devnet = genesis.kind == DEVNET;
        Self {
            net,
            devnet,
            invite: Vec::new(),
            genesis: entries(&genesis.bootstrap, Scope::of(devnet)),
            lan: Vec::new(),
            seeds: if seeds_valid(&genesis.seeds) {
                genesis.seeds.clone()
            } else {
                Vec::new()
            },
            rendezvous: genesis.rendezvous,
        }
    }

    /// These sources with the anchors of `invite`, if it names this
    /// network, checked again under this network's scope (LP-21-R47,
    /// R50): an invite read as a devnet's brings no non-global anchor
    /// into a network that is not one.
    #[must_use]
    pub fn with_invite(mut self, invite: &Checked) -> Self {
        if invite.net == self.net {
            let scope = Scope::of(self.devnet);
            self.invite = invite
                .anchors
                .iter()
                .filter_map(|a| Entry::check(&a.to_record(), scope).ok())
                .collect();
        }
        self
    }

    /// These sources with the servers found on the LAN that meet LP-21-R54.
    #[must_use]
    pub fn with_lan(mut self, found: &[BootstrapEntry]) -> Self {
        self.lan = entries(found, Scope::Lan);
        self
    }
}

/// A DNS resolver for TXT records.
pub trait Txt {
    /// The TXT records of `name`, each the concatenation of its character
    /// strings; none if the lookup fails.
    fn txt(&self, name: &str) -> impl Future<Output = Vec<Vec<u8>>>;
}

/// A Mainline client.
pub trait Rendezvous {
    /// The BEP 44 items a lookup of `target` returns.
    fn items(&mut self, target: &[u8; 20]) -> impl Future<Output = Vec<Item>>;
}

/// No DNS, as in a browser.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoDns;

impl Txt for NoDns {
    async fn txt(&self, _: &str) -> Vec<Vec<u8>> {
        Vec::new()
    }
}

/// No Mainline, as in a browser, which cannot send UDP.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoMainline;

impl Rendezvous for NoMainline {
    async fn items(&mut self, _: &[u8; 20]) -> Vec<Item> {
        Vec::new()
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Txt for iroh::dns::DnsResolver {
    async fn txt(&self, name: &str) -> Vec<Vec<u8>> {
        self.lookup_txt(name, std::time::Duration::from_secs(10))
            .await
            .map(|records| {
                records
                    .map(|r| r.iter().flatten().copied().collect())
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Rendezvous for crate::mainline::Mainline {
    async fn items(&mut self, target: &[u8; 20]) -> Vec<Item> {
        self.get(target).await.items
    }
}

/// What a start did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// How many distinct servers answered, across the sources used.
    pub answered: usize,
    /// The sources it bootstrapped from, in order.
    pub used: Vec<Source>,
    /// How many genesis anchors answered a ping after a start from another
    /// source (LP-21-R56).
    pub pinged: usize,
    /// The rendezvous item it took, for a server to put again
    /// (LP-21-R53).
    pub list: Option<Item>,
}

/// The entries as contacts this node can dial: natively at their QUIC
/// addresses, in a browser at their `WebTransport` ones (LP-21-R47).
fn contacts(entries: &[Entry]) -> Vec<Contact> {
    #[cfg(not(target_arch = "wasm32"))]
    let dial = |e: &Entry| Some(e.contact());
    #[cfg(target_arch = "wasm32")]
    let dial = Entry::browser_contact;
    entries.iter().filter_map(dial).collect()
}

impl<W: Wire> Driver<W> {
    /// The entries of the seeds of `sources`, at most 16 from each
    /// (LP-21-R51), skipping a server listed twice.
    async fn seeded<T: Txt>(&self, sources: &Sources, dns: &T) -> Vec<Entry> {
        let mut found: Vec<Entry> = Vec::new();
        for name in &sources.seeds {
            let records = dns.txt(name).await;
            for e in seed_entries(&records, Scope::of(sources.devnet)) {
                if found.iter().all(|f| f.node != e.node) {
                    found.push(e);
                }
            }
        }
        found
    }

    /// The anchors of the valid rendezvous item with the highest `seq`
    /// (LP-21-R53), with the item.
    async fn rendezvous<R: Rendezvous>(
        &self,
        sources: &Sources,
        mainline: &mut R,
    ) -> Option<(List, Item)> {
        let key = sources.rendezvous?;
        let items = mainline.items(&bootstrap::target(&key, &sources.net)).await;
        best_list(&items, &key, &sources.net, sources.devnet, self.now())
    }

    /// Bootstrap the DHT (LP-21-R48, R56): from the address book first,
    /// then, while fewer than [`ENOUGH`] servers have answered, from an
    /// invite, the genesis list, the LAN, the DNS seeds through `dns` and
    /// the rendezvous item through `mainline`, in that order. When the
    /// genesis list was not among them, it pings genesis anchors until
    /// [`GENESIS_PINGS`] have answered or none is left, so that a book or
    /// seed filled by one attacker never holds every contact.
    pub async fn start<T: Txt, R: Rendezvous>(
        &self,
        sources: &Sources,
        dns: &T,
        mainline: &mut R,
    ) -> Report {
        let mut report = Report::default();
        let mut answered = HashSet::new();
        let book = self.book_of(&sources.net);
        if !book.is_empty() {
            self.join(&book, &mut answered).await;
            report.used.push(Source::Book);
        }
        for source in [
            Source::Invite,
            Source::Genesis,
            Source::Lan,
            Source::Dns,
            Source::Rendezvous,
        ] {
            if answered.len() >= ENOUGH {
                break;
            }
            let found = match source {
                Source::Invite => sources.invite.clone(),
                Source::Genesis => sources.genesis.clone(),
                Source::Lan => sources.lan.clone(),
                Source::Dns => self.seeded(sources, dns).await,
                _ => self.rendezvous(sources, mainline).await.map_or_else(
                    Vec::new,
                    |(list, item)| {
                        report.list = Some(item);
                        list.anchors
                    },
                ),
            };
            let found = contacts(&found);
            if !found.is_empty() {
                self.join(&found, &mut answered).await;
                report.used.push(source);
            }
        }
        report.answered = answered.len();
        if !report.used.contains(&Source::Genesis) {
            for anchor in contacts(&sources.genesis) {
                if report.pinged >= GENESIS_PINGS {
                    break;
                }
                if self.ping(&anchor).await {
                    report.pinged += 1;
                }
            }
        }
        report
    }
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests;
