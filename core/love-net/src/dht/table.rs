//! LP-21 §2.1: the routing table and its diversity limits.

use std::{collections::HashMap, net::SocketAddr};

use super::AsnTable;
use love_proto::{
    dht::{Contact, Groups, Id, K, Prefix, bucket, distance, groups},
    records::NodeId,
};

/// How many contacts one group may hold (LP-21-R7).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub(crate) bucket_prefix: usize,
    pub(crate) bucket_asn: usize,
    pub(crate) table_prefix: usize,
}

/// The limits of LP-21-R7.
pub(crate) const LIMITS: Limits = Limits {
    bucket_prefix: 2,
    bucket_asn: 5,
    table_prefix: 10,
};

/// What [`Table::admit`] did with a contact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admit {
    /// The contact joined its bucket.
    Added,
    /// The contact was already there and is now its bucket's most recent.
    Seen,
    /// The bucket is full. Ping this, its least recently seen contact; if
    /// the ping fails, [`Table::remove`] it and admit the new contact again
    /// (LP-21-R5).
    Full(Contact),
    /// Refused: the node's own ID, or a diversity limit (LP-21-R7).
    Refused,
}

#[derive(Clone, Debug)]
struct Entry {
    contact: Contact,
    groups: Option<Groups>,
}

/// Up to 256 buckets of `k` server contacts, each least recently seen first.
#[derive(Clone, Debug)]
pub struct Table {
    own: NodeId,
    buckets: Vec<Vec<Entry>>,
    prefixes: HashMap<Prefix, usize>,
    limits: Limits,
}

impl Table {
    /// An empty table for the node with ID `own`.
    #[must_use]
    pub fn new(own: NodeId) -> Self {
        Self::with_limits(own, LIMITS)
    }

    pub(crate) fn with_limits(own: NodeId, limits: Limits) -> Self {
        Self {
            own,
            buckets: vec![Vec::new(); 256],
            prefixes: HashMap::new(),
            limits,
        }
    }

    /// The ID of the node whose table this is.
    #[must_use]
    pub const fn own(&self) -> NodeId {
        self.own
    }

    /// Admit a server that has just answered this node's request over a
    /// direct LP-20 connection that authenticated `node` (LP-21-R4). `from`
    /// is the address the answer came from and becomes the contact's only
    /// address, an IPv4-mapped IPv6 address taken as the IPv4 address it
    /// carries (LP-21-R6); `asn` is the node's IP-to-ASN table.
    pub fn admit(
        &mut self,
        node: NodeId,
        ep: [u8; 32],
        from: SocketAddr,
        asn: &dyn AsnTable,
    ) -> Admit {
        let from = SocketAddr::new(from.ip().to_canonical(), from.port());
        let Some(b) = bucket(&self.own, &node) else {
            return Admit::Refused;
        };
        let contact = Contact {
            node,
            ep,
            addrs: vec![from],
        };
        let entries = &mut self.buckets[usize::from(b)];
        let mut old = None;
        if let Some(i) = entries.iter().position(|e| e.contact.node == node) {
            if entries[i].contact == contact {
                let entry = entries.remove(i);
                entries.push(entry);
                return Admit::Seen;
            }
            // A new address or endpoint key: admit it afresh, under the
            // limits, and keep the old entry if they refuse it (LP-21-R7).
            old = Some((i, entries[i].clone()));
            self.remove(&node);
        }
        let groups = groups(from.ip(), asn.asn(from.ip()));
        if groups.is_some_and(|g| !self.fits(usize::from(b), g)) {
            if let Some((i, entry)) = old {
                self.restore(usize::from(b), i, entry);
            }
            return Admit::Refused;
        }
        let entries = &mut self.buckets[usize::from(b)];
        if entries.len() >= K {
            return Admit::Full(entries[0].contact.clone());
        }
        entries.push(Entry { contact, groups });
        if let Some(g) = groups {
            *self.prefixes.entry(g.prefix).or_default() += 1;
        }
        Admit::Added
    }

    fn restore(&mut self, b: usize, i: usize, entry: Entry) {
        if let Some(g) = entry.groups {
            *self.prefixes.entry(g.prefix).or_default() += 1;
        }
        self.buckets[b].insert(i, entry);
    }

    fn fits(&self, b: usize, g: Groups) -> bool {
        let entries = &self.buckets[b];
        let count = |same: &dyn Fn(&Groups) -> bool| {
            entries
                .iter()
                .filter(|e| e.groups.as_ref().is_some_and(same))
                .count()
        };
        count(&|h| h.prefix == g.prefix) < self.limits.bucket_prefix
            && count(&|h| h.asn == g.asn) < self.limits.bucket_asn
            && self.prefixes.get(&g.prefix).copied().unwrap_or(0) < self.limits.table_prefix
    }

    /// Remove a contact, for example after it failed a ping. Returns whether
    /// it was there.
    pub fn remove(&mut self, node: &NodeId) -> bool {
        let Some(b) = bucket(&self.own, node) else {
            return false;
        };
        let entries = &mut self.buckets[usize::from(b)];
        let Some(i) = entries.iter().position(|e| &e.contact.node == node) else {
            return false;
        };
        let entry = entries.remove(i);
        if let Some(g) = entry.groups {
            let left = self.prefixes.get(&g.prefix).map_or(0, |n| n - 1);
            if left == 0 {
                self.prefixes.remove(&g.prefix);
            } else {
                self.prefixes.insert(g.prefix, left);
            }
        }
        true
    }

    /// Up to `n` contacts closest to `target`, closest first.
    #[must_use]
    pub fn closest(&self, target: &Id, n: usize) -> Vec<Contact> {
        let mut all: Vec<&Contact> = self.buckets.iter().flatten().map(|e| &e.contact).collect();
        all.sort_by_key(|c| distance(&c.node, target));
        all.into_iter().take(n).cloned().collect()
    }

    /// The contacts of bucket `b`, least recently seen first.
    #[must_use]
    pub fn bucket(&self, b: u8) -> Vec<Contact> {
        self.buckets[usize::from(b)]
            .iter()
            .map(|e| e.contact.clone())
            .collect()
    }

    /// The number of contacts.
    #[must_use]
    pub fn len(&self) -> usize {
        self.buckets.iter().map(Vec::len).sum()
    }

    /// Whether the table holds no contact.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
