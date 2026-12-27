//! LP-21 §2: the DHT engine, without I/O.
//!
//! [`Dht`] holds a node's routing table and, in server mode, its record
//! store, and answers encoded requests. [`Lookup`] runs one lookup on
//! disjoint paths: the caller sends the requests it asks for, then reports
//! each answer or failure. Sending, timeouts and connections belong to the
//! caller, which must admit a contact to the table only after it answered
//! over a direct, authenticated connection (LP-21-R4).

use std::net::IpAddr;

pub use love_proto::dht::{
    ALPHA, Contact, Error, Id, K, MAX_VALUE, MAX_VALUES, Op, PATHS, Request, Response, distance,
    key, node_id,
};
use love_proto::records::NodeId;

mod driver;
mod lookup;
#[cfg(not(target_arch = "wasm32"))]
mod quic;
mod store;
mod table;

pub use driver::{
    Answer, Driver, MAX_ANSWERED, MAX_CHECKED, MAX_CHECKED_PER_PREFIX, MAX_REQUEST, MAX_RESPONSE,
    MAX_SERVED, MAX_SERVED_PER_PREFIX, MAX_STREAMS, REFRESH_AFTER, Wire, in_bucket,
};
pub use lookup::Lookup;
#[cfg(not(target_arch = "wasm32"))]
pub use quic::{REQUEST_TIMEOUT, Service};
pub use store::{Accepted, NoRules, Rules, Store};
pub use table::{Admit, Table};

/// Origin AS numbers for addresses, from the node's IP-to-ASN table
/// (LP-21-R6).
pub trait AsnTable {
    /// The autonomous system that originates `ip`, if the table covers it.
    fn asn(&self, ip: IpAddr) -> Option<u32>;
}

/// An empty IP-to-ASN table: every address falls back to its /16 or /32.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoAsn;

impl AsnTable for NoAsn {
    fn asn(&self, _: IpAddr) -> Option<u32> {
        None
    }
}

/// Whether a node answers DHT requests (LP-21-R17).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Sends requests and answers none: every leaf.
    Client,
    /// Answers requests: anchors and directly reachable home nodes.
    Server,
}

/// A node's DHT state.
#[derive(Debug)]
pub struct Dht {
    own: NodeId,
    mode: Mode,
    table: Table,
    store: Store,
}

impl Dht {
    /// An empty DHT for the node with ID `own`.
    #[must_use]
    pub fn new(own: NodeId, mode: Mode) -> Self {
        Self {
            own,
            mode,
            table: Table::new(own),
            store: Store::default(),
        }
    }

    /// Whether the node answers requests (LP-21-R17).
    #[must_use]
    pub const fn mode(&self) -> Mode {
        self.mode
    }

    /// Switch between client and server mode, as the node's role changes
    /// (LP-21-R67). The routing table and the store stay.
    pub const fn set_mode(&mut self, mode: Mode) {
        self.mode = mode;
    }

    /// Hold at most `bytes` of values in the store (LP-21-R68).
    pub fn set_storage(&mut self, bytes: u64) {
        self.store.set_max_bytes(bytes);
    }

    /// The routing table.
    #[must_use]
    pub const fn table(&self) -> &Table {
        &self.table
    }

    /// The routing table, to admit contacts that answered (LP-21-R4) and
    /// remove those that failed a ping (LP-21-R5).
    pub const fn table_mut(&mut self) -> &mut Table {
        &mut self.table
    }

    /// A lookup for `target`, seeded with the closest contacts of the table
    /// (LP-21-R13).
    #[must_use]
    pub fn lookup(&self, target: Id, asn: &dyn AsnTable) -> Lookup {
        Lookup::new(&self.own, target, self.table.closest(&target, K), asn)
    }

    /// The encoded answer to an encoded request, or `None` when the node must
    /// not answer: in client mode (LP-21-R17) or for an invalid request
    /// (LP-21-R9). The caller then closes the stream.
    pub fn handle(&mut self, request: &[u8], rules: &dyn Rules, now: u64) -> Option<Vec<u8>> {
        if self.mode == Mode::Client {
            return None;
        }
        let response = match Request::decode(request).ok()? {
            Request::Ping => Response::Pong,
            Request::FindNode(target) => Response::Nodes(self.table.closest(&target, K)),
            Request::Get(key) => {
                Response::Values(self.table.closest(&key, K), self.store.get(&key, now))
            }
            Request::Put(key, value) => Response::Stored(self.store.put(rules, key, value, now)),
        };
        Some(response.encode())
    }
}

#[cfg(test)]
mod tests;
