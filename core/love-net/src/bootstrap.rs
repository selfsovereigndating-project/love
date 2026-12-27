//! The bootstrap sources a node asks only when its genesis list, address
//! book and invite are not enough: DNS seeds and the rendezvous list on
//! the Mainline DHT (LP-21 §6.1, §6.2). [`crate::dht::Driver::join_with`]
//! joins the DHT from all of them.

use std::future::Future;

use love_proto::{endpoint::mainline::Item, records::NetworkId};

/// A DNS resolver for TXT records.
pub trait Txt {
    /// The TXT records of `name`, each the join of its character strings;
    /// none if the lookup fails.
    fn txt(&self, name: &str) -> impl Future<Output = Vec<Vec<u8>>>;
}

/// A Mainline client, for the rendezvous list.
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

/// The sources after the invite (LP-21-R49), asked only while fewer than
/// three entries have answered.
#[derive(Debug)]
pub struct Fallback<'a, T, R> {
    /// The genesis's DNS seeds. Only those [`love_proto::bootstrap::seeds`]
    /// keeps are looked up (LP-21-R53).
    pub seeds: &'a [String],
    /// The resolver to ask them.
    pub dns: &'a T,
    /// The network and its genesis's rendezvous key, if it names one.
    pub rendezvous: Option<(NetworkId, [u8; 32])>,
    /// The Mainline client to look the rendezvous list up with.
    pub mainline: &'a mut R,
}

/// What a join did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Joined {
    /// How many entries answered: the bootstrap succeeded if any did.
    pub answered: usize,
    /// The valid rendezvous item with the highest `seq`, if the join
    /// looked it up and found one, for a server to put again
    /// (LP-21-R55).
    pub list: Option<Item>,
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests;
