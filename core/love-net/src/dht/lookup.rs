//! LP-21 §2.3: lookups on disjoint paths.

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
};

use love_proto::{
    dht::{ALPHA, Asn, Contact, Id, K, PATHS, distance, groups, leads_to_non_global},
    records::NodeId,
};

use super::AsnTable;

/// Whether an address is exempt from the diversity limits (LP-21-R6).
fn exempt(addr: &SocketAddr) -> bool {
    groups(addr.ip(), None).is_none()
}

/// Whether an address is exempt or leads to a non-global IPv4 address
/// (LP-21-R45): one a lookup dials only when a server asked at an exempt
/// address listed it (LP-21-R14). Anyone with a global prefix can form an
/// address of the second kind, so being asked at one gives a server no
/// such right.
fn local(addr: &SocketAddr) -> bool {
    exempt(addr) || leads_to_non_global(addr.ip())
}

/// Candidates of one ASN group a path's selection may hold (LP-21-R15).
pub(crate) const PER_GROUP: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    New,
    Asked,
    Answered,
    Failed,
}

#[derive(Clone, Debug)]
struct Candidate {
    contact: Contact,
    distance: Id,
    group: Option<Asn>,
    state: State,
}

/// One lookup: `d` paths that never share a node (LP-21-R14).
///
/// Call [`Lookup::requests`] for the requests to send, report each outcome with
/// [`Lookup::answered`] or [`Lookup::failed`], and repeat until
/// [`Lookup::done`].
#[derive(Clone, Debug)]
pub struct Lookup {
    own: NodeId,
    target: Id,
    paths: Vec<Vec<Candidate>>,
    /// Every (node, first address) claim the lookup holds.
    seen: HashSet<(NodeId, Option<SocketAddr>)>,
    /// The nodes that have answered.
    responders: HashSet<NodeId>,
    values: Vec<Vec<u8>>,
    per_group: usize,
}

impl Lookup {
    /// A lookup for `target` by the node `own`, seeded with the closest
    /// contacts of its routing table (LP-21-R13).
    #[must_use]
    pub fn new(own: &NodeId, target: Id, seeds: Vec<Contact>, asn: &dyn AsnTable) -> Self {
        Self::with(own, target, seeds, asn, PATHS, PER_GROUP)
    }

    pub(crate) fn with(
        own: &NodeId,
        target: Id,
        mut seeds: Vec<Contact>,
        asn: &dyn AsnTable,
        paths: usize,
        per_group: usize,
    ) -> Self {
        let mut lookup = Self {
            own: *own,
            target,
            paths: vec![Vec::new(); paths],
            seen: HashSet::new(),
            responders: HashSet::new(),
            values: Vec::new(),
            per_group,
        };
        seeds.sort_by_key(|c| distance(&c.node, &target));
        let mut rank = 0;
        for seed in seeds {
            if lookup.fresh(&seed) {
                lookup.add(rank % paths, seed, asn);
                rank += 1;
            }
        }
        lookup
    }

    /// Whether `contact` is a new claim: not the lookup's own node, not a
    /// node that has answered, and no candidate yet with its node and first
    /// address (LP-21-R14). Records it.
    fn fresh(&mut self, contact: &Contact) -> bool {
        let addr = contact
            .addrs
            .first()
            .map(|a| SocketAddr::new(a.ip().to_canonical(), a.port()));
        contact.node != self.own
            && !self.responders.contains(&contact.node)
            && self.seen.insert((contact.node, addr))
    }

    fn add(&mut self, path: usize, contact: Contact, asn: &dyn AsnTable) {
        let group = contact
            .addrs
            .first()
            .map(|a| a.ip().to_canonical())
            .and_then(|ip| groups(ip, asn.asn(ip)))
            .map(|g| g.asn);
        let distance = distance(&contact.node, &self.target);
        let list = &mut self.paths[path];
        // Distances to one target are distinct for distinct nodes.
        let (Ok(at) | Err(at)) = list.binary_search_by_key(&distance, |c| c.distance);
        list.insert(
            at,
            Candidate {
                contact,
                distance,
                group,
                state: State::New,
            },
        );
    }

    /// The indices of a path's selection: its `k` closest candidates that
    /// have not failed, at most `per_group` of one ASN group (LP-21-R15).
    fn selection(&self, path: usize) -> Vec<usize> {
        let mut taken: HashMap<Asn, usize> = HashMap::new();
        let mut out = Vec::new();
        for (i, c) in self.paths[path].iter().enumerate() {
            if out.len() == K {
                break;
            }
            if c.state == State::Failed {
                continue;
            }
            if let Some(g) = c.group {
                let n = taken.entry(g).or_default();
                if *n == self.per_group {
                    continue;
                }
                *n += 1;
            }
            out.push(i);
        }
        out
    }

    /// The requests to send now, at most `α` outstanding per path, each to
    /// the closest candidate of its path's selection not yet asked, at its
    /// first address only (LP-21-R15), and never to a node that already has
    /// a request outstanding (LP-21-R14).
    pub fn requests(&mut self) -> Vec<Contact> {
        let mut out = Vec::new();
        for p in 0..self.paths.len() {
            let mut outstanding = self.paths[p]
                .iter()
                .filter(|c| c.state == State::Asked)
                .count();
            for i in self.selection(p) {
                if outstanding == ALPHA {
                    break;
                }
                let node = self.paths[p][i].contact.node;
                if self.paths[p][i].state == State::New && self.asked(&node).is_none() {
                    let c = &mut self.paths[p][i];
                    c.state = State::Asked;
                    outstanding += 1;
                    // Only the first address, the one the selection counted
                    // (LP-21-R15).
                    let mut dial = c.contact.clone();
                    dial.addrs.truncate(1);
                    out.push(dial);
                }
            }
        }
        out
    }

    /// The path and index of the candidate `node`, if a request to it is
    /// outstanding. A node has at most one (LP-21-R14).
    fn asked(&self, node: &NodeId) -> Option<(usize, usize)> {
        self.paths.iter().enumerate().find_map(|(p, list)| {
            list.iter()
                .position(|c| c.state == State::Asked && &c.contact.node == node)
                .map(|i| (p, i))
        })
    }

    /// `from` answered with valid `nodes` and, for a get, `values`. Its
    /// other candidates are dropped, and new contacts join the path that
    /// asked it; local addresses only if it was asked at an exempt one
    /// (LP-21-R14).
    pub fn answered(
        &mut self,
        from: &NodeId,
        nodes: Vec<Contact>,
        values: Vec<Vec<u8>>,
        asn: &dyn AsnTable,
    ) {
        let Some((path, i)) = self.asked(from) else {
            return;
        };
        self.paths[path][i].state = State::Answered;
        self.responders.insert(*from);
        for c in self.paths.iter_mut().flatten() {
            if c.contact.node == *from && c.state == State::New {
                c.state = State::Failed;
            }
        }
        let asked_exempt = self.paths[path][i].contact.addrs.first().is_none_or(exempt);
        for contact in nodes {
            if (asked_exempt || !contact.addrs.first().is_some_and(local)) && self.fresh(&contact) {
                self.add(path, contact, asn);
            }
        }
        for value in values {
            if !self.values.contains(&value) {
                self.values.push(value);
            }
        }
    }

    /// The request to `from` erred, timed out or got an invalid answer.
    pub fn failed(&mut self, from: &NodeId) {
        if let Some((path, i)) = self.asked(from) {
            self.paths[path][i].state = State::Failed;
        }
    }

    /// Whether every path has ended: each candidate in its selection has
    /// answered (LP-21-R15, LP-21-R16).
    #[must_use]
    pub fn done(&self) -> bool {
        (0..self.paths.len()).all(|p| {
            self.selection(p)
                .into_iter()
                .all(|i| self.paths[p][i].state == State::Answered)
        })
    }

    /// The `k` contacts closest to the target that answered on any path
    /// (LP-21-R16).
    #[must_use]
    pub fn result(&self) -> Vec<Contact> {
        let mut answered: Vec<&Candidate> = self
            .paths
            .iter()
            .flatten()
            .filter(|c| c.state == State::Answered)
            .collect();
        answered.sort_by_key(|c| c.distance);
        answered
            .into_iter()
            .take(K)
            .map(|c| c.contact.clone())
            .collect()
    }

    /// The distinct values received on any path, for the caller to check
    /// under the rules of the record type (LP-21-R16).
    #[must_use]
    pub fn values(&self) -> &[Vec<u8>] {
        &self.values
    }
}
