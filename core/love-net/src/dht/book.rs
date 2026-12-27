//! LP-21 §6.6: the address book, the servers a node has reached, kept
//! across restarts so that it never needs a bootstrap source again.

use std::net::SocketAddr;

use love_proto::{
    Record,
    dht::{Contact, Groups, groups, parse_sock_addr, sock_addr},
    records::{AddressBook, BookEntry, NetworkId, NodeId},
    schema::Bytes,
};

use super::AsnTable;

/// Most servers in a book (LP-21-R55).
pub const BOOK_SIZE: usize = 256;
/// Most servers of one prefix group in a book (LP-21-R55).
pub const BOOK_PER_PREFIX: usize = 2;
/// Most servers of one ASN group in a book (LP-21-R55).
pub const BOOK_PER_ASN: usize = 8;
/// How long a server stays in a book without answering, in seconds
/// (LP-21-R55).
pub const BOOK_STALE: u64 = 30 * 24 * 3600;
/// The version of a stored book (LP-21-R56).
const VERSION: u64 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    node: NodeId,
    ep: [u8; 32],
    addr: SocketAddr,
    seen: u64,
    groups: Option<Groups>,
}

/// A node's address book on one network (LP-21-R55, R56).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Book {
    net: NetworkId,
    entries: Vec<Entry>,
}

impl Book {
    /// An empty book for network `net`.
    #[must_use]
    pub const fn new(net: NetworkId) -> Self {
        Self {
            net,
            entries: Vec::new(),
        }
    }

    /// The network the book belongs to.
    #[must_use]
    pub const fn net(&self) -> NetworkId {
        self.net
    }

    /// Enter or refresh a server that has just answered, at `now`, a
    /// request over a direct LP-20 connection that authenticated `node`
    /// and `ep`, from address `from` (LP-21-R55); `asn` is the node's
    /// IP-to-ASN table. Returns whether the book holds it afterwards at
    /// `from`.
    pub fn admit(
        &mut self,
        node: NodeId,
        ep: [u8; 32],
        from: SocketAddr,
        now: u64,
        asn: &dyn AsnTable,
    ) -> bool {
        let addr = SocketAddr::new(from.ip().to_canonical(), from.port());
        let old = self.entries.iter().position(|e| e.node == node);
        if let Some(i) = old.filter(|&i| self.entries[i].ep == ep && self.entries[i].addr == addr) {
            let entry = &mut self.entries[i];
            entry.seen = entry.seen.max(now);
            return true;
        }
        // A new address or endpoint key is admitted afresh, under the
        // limits; the old entry stays if they refuse it.
        let kept = old.map(|i| self.entries.remove(i));
        let groups = groups(addr.ip(), asn.asn(addr.ip()));
        let full = self.entries.len() >= BOOK_SIZE;
        let oldest = self
            .entries
            .iter()
            .enumerate()
            .min_by_key(|(_, e)| e.seen)
            .map(|(i, e)| (i, e.seen));
        let room = match oldest {
            Some((i, seen)) if full && seen < now => Some(Some(i)),
            _ if full => None,
            _ => Some(None),
        };
        let fits = self.fits(groups, room.flatten());
        if let Some(evict) = room.filter(|_| fits) {
            if let Some(i) = evict {
                self.entries.remove(i);
            }
            self.entries.push(Entry {
                node,
                ep,
                addr,
                seen: now,
                groups,
            });
            return true;
        }
        if let Some(entry) = kept {
            self.entries.push(entry);
        }
        false
    }

    /// Whether a server of groups `g` fits under the limits, leaving out
    /// entry `evict`, which it would replace. Servers at exempt addresses,
    /// with no groups, count as one prefix group (LP-21-R55).
    fn fits(&self, g: Option<Groups>, evict: Option<usize>) -> bool {
        let others = || {
            self.entries
                .iter()
                .enumerate()
                .filter(move |(i, _)| Some(*i) != evict)
                .map(|(_, e)| e.groups)
        };
        let Some(g) = g else {
            return others().filter(Option::is_none).count() < BOOK_PER_PREFIX;
        };
        others().flatten().filter(|h| h.prefix == g.prefix).count() < BOOK_PER_PREFIX
            && others().flatten().filter(|h| h.asn == g.asn).count() < BOOK_PER_ASN
    }

    /// Drop every server that has not answered for [`BOOK_STALE`] seconds
    /// at `now` (LP-21-R55).
    pub fn expire(&mut self, now: u64) {
        self.entries
            .retain(|e| now.saturating_sub(e.seen) <= BOOK_STALE);
    }

    /// The servers as contacts, the most recently answered first.
    #[must_use]
    pub fn contacts(&self) -> Vec<Contact> {
        let mut entries: Vec<&Entry> = self.entries.iter().collect();
        entries.sort_by_key(|e| std::cmp::Reverse(e.seen));
        entries
            .into_iter()
            .map(|e| Contact {
                node: e.node,
                ep: e.ep,
                addrs: vec![e.addr],
            })
            .collect()
    }

    /// The number of servers.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the book holds no server.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The book as stored: a canonical `address-book` (LP-21-R56).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        AddressBook {
            v: VERSION,
            net: self.net,
            servers: self
                .entries
                .iter()
                .map(|e| BookEntry {
                    node: e.node,
                    ep: e.ep,
                    addr: Bytes(sock_addr(e.addr)),
                    seen: e.seen,
                })
                .collect(),
        }
        .encode()
    }

    /// The book of network `net` stored as `bytes`, loaded at `now`
    /// (LP-21-R56): empty if `bytes` is not a stored book of `net`;
    /// otherwise its servers admitted again, the most recent first, under
    /// the limits of LP-21-R55, with no `seen` later than `now`.
    #[must_use]
    pub fn decode(bytes: &[u8], net: NetworkId, now: u64, asn: &dyn AsnTable) -> Self {
        let mut book = Self::new(net);
        let Ok(stored) = AddressBook::decode(bytes) else {
            return book;
        };
        if stored.v != VERSION || stored.net != net {
            return book;
        }
        let mut servers = stored.servers;
        servers.sort_by_key(|s| std::cmp::Reverse(s.seen));
        for s in servers {
            let seen = s.seen.min(now);
            if let Some(addr) = parse_sock_addr(&s.addr.0)
                && now.saturating_sub(seen) <= BOOK_STALE
                && book.entries.iter().all(|e| e.node != s.node)
            {
                book.admit(s.node, s.ep, addr, seen, asn);
            }
        }
        book
    }
}

#[cfg(test)]
mod tests;
