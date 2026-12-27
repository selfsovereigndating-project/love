//! An anchor's mailboxes (LP-51 §4), without I/O: the envelopes it holds
//! per inbox, the IDs it deleted on acks, its limits, and its answer to an
//! encoded request. Streams, timeouts and the prefix group of each
//! connection belong to the caller.

use std::collections::{BTreeSet, HashMap, VecDeque};

use love_proto::{
    Record,
    dht::Prefix,
    records::{MailboxEnvelope, NetworkId, NodeId, Timestamp},
};

use crate::{
    MAX_FETCH,
    wire::{Address, EnvelopeId, Request, Response, check_auth, check_envelope},
};

/// Most envelopes an anchor holds per inbox (LP-51-R16).
pub const MAX_ENVELOPES: usize = 256;
/// Most bytes of bodies an anchor holds per inbox (LP-51-R16).
pub const MAX_INBOX_BYTES: usize = 16 * 1024 * 1024;
/// Most bytes of bodies an anchor accepts per hour from one prefix group
/// (LP-51-R16).
pub const MAX_GROUP_BYTES: usize = 64 * 1024 * 1024;
/// What the remembered ID of an acknowledged envelope counts against an
/// anchor's capacity, in bytes (LP-51-R16).
pub const REMEMBERED_COST: usize = 64;
/// Bytes of bodies an anchor holds in all unless its operator sets
/// another limit.
pub const DEFAULT_CAPACITY: usize = 2 * 1024 * 1024 * 1024;

/// The admission rules of an inbox's kind (LP-51-R12): whether to accept
/// an envelope that meets LP-51-R5. The intro inbox (P1.MSG.2) and
/// conversation inboxes (P1.MSG.5) bring their own.
pub trait Admission {
    /// Whether to store `envelope` at time `now`.
    fn admit(&self, envelope: &MailboxEnvelope, now: Timestamp) -> bool;
}

/// Admits every envelope: inboxes whose kind sets no rule of its own.
#[derive(Clone, Copy, Debug, Default)]
pub struct Open;

impl Admission for Open {
    fn admit(&self, _: &MailboxEnvelope, _: Timestamp) -> bool {
        true
    }
}

/// An anchor's limits (LP-51-R16).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Most envelopes per inbox.
    pub envelopes: usize,
    /// Most bytes of bodies per inbox.
    pub inbox_bytes: usize,
    /// Most bytes of bodies in all, counting each remembered ID as
    /// [`REMEMBERED_COST`] bytes.
    pub capacity: usize,
    /// Most bytes of bodies accepted per hour from one prefix group.
    pub group_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            envelopes: MAX_ENVELOPES,
            inbox_bytes: MAX_INBOX_BYTES,
            capacity: DEFAULT_CAPACITY,
            group_bytes: MAX_GROUP_BYTES,
        }
    }
}

/// The mailboxes an anchor holds.
#[derive(Debug)]
pub struct Mailboxes {
    net: NetworkId,
    own: NodeId,
    limits: Limits,
    /// Each inbox's envelopes and their IDs, oldest first.
    inboxes: HashMap<Address, VecDeque<(EnvelopeId, MailboxEnvelope)>>,
    /// Every envelope held, by `exp`, so expiry pops only what expired.
    expiries: BTreeSet<(Timestamp, Address, EnvelopeId)>,
    /// The IDs of envelopes deleted on an ack, until their `exp`.
    acked: HashMap<EnvelopeId, Timestamp>,
    /// The same IDs by `exp`.
    forget: BTreeSet<(Timestamp, EnvelopeId)>,
    /// Bytes of bodies held in all.
    bytes: usize,
    /// The hour, in hours since 1970, whose stores `accepted` counts.
    hour: u64,
    /// Bytes of bodies accepted this hour per prefix group; `None` for
    /// relayed connections and exempt addresses, counted as one group.
    accepted: HashMap<Option<Prefix>, usize>,
}

impl Mailboxes {
    /// No mailboxes yet, for the anchor with node ID `own` on the network
    /// `net`.
    #[must_use]
    pub fn new(net: NetworkId, own: NodeId, limits: Limits) -> Self {
        Self {
            net,
            own,
            limits,
            inboxes: HashMap::new(),
            expiries: BTreeSet::new(),
            acked: HashMap::new(),
            forget: BTreeSet::new(),
            bytes: 0,
            hour: 0,
            accepted: HashMap::new(),
        }
    }

    /// How many envelopes the anchor holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inboxes.values().map(VecDeque::len).sum()
    }

    /// Whether the anchor holds no envelope.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inboxes.is_empty()
    }

    /// How many IDs of acknowledged envelopes the anchor remembers
    /// (LP-51-R14).
    #[must_use]
    pub fn remembered(&self) -> usize {
        self.acked.len()
    }

    /// Bytes of bodies the anchor holds.
    #[must_use]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }

    /// The encoded answer to an encoded request that came over a
    /// connection from the prefix group `from`, or `None` for an invalid
    /// request, whose stream the caller then resets (LP-51-R9). Envelopes
    /// whose `exp` has passed are dropped first (LP-51-R15).
    pub fn handle(
        &mut self,
        request: &[u8],
        from: Option<Prefix>,
        admission: &dyn Admission,
        now: Timestamp,
    ) -> Option<Vec<u8>> {
        let request = Request::decode(request).ok()?;
        self.expire(now);
        let response = match request {
            Request::Store(envelope) => self.store(envelope, from, admission, now),
            Request::Fetch(auth) => check_auth(&auth, &self.net, &self.own, now)
                .map_or(Response::Unauthorized, |inbox| self.fetch(&inbox)),
            Request::Ack(auth, ids) => check_auth(&auth, &self.net, &self.own, now)
                .map_or(Response::Unauthorized, |inbox| self.ack(&inbox, &ids)),
        };
        Some(response.encode())
    }

    /// LP-51-R12.
    fn store(
        &mut self,
        envelope: MailboxEnvelope,
        from: Option<Prefix>,
        admission: &dyn Admission,
        now: Timestamp,
    ) -> Response {
        let Ok(id) = check_envelope(&envelope, now) else {
            return Response::Refused;
        };
        if !admission.admit(&envelope, now) {
            return Response::Refused;
        }
        let held = self.inboxes.get(&envelope.to);
        if self.acked.contains_key(&id) || held.is_some_and(|h| h.iter().any(|(i, _)| *i == id)) {
            return Response::Stored(id);
        }
        let size = envelope.body.0.len();
        let (count, inbox_bytes) = held.map_or((0, 0), |h| {
            (h.len(), h.iter().map(|(_, e)| e.body.0.len()).sum())
        });
        let hour = now / 3600;
        if hour != self.hour {
            self.hour = hour;
            self.accepted.clear();
        }
        let group = self.accepted.entry(from).or_default();
        if count >= self.limits.envelopes
            || inbox_bytes + size > self.limits.inbox_bytes
            || self.bytes + self.acked.len() * REMEMBERED_COST + size > self.limits.capacity
            || *group + size > self.limits.group_bytes
        {
            return Response::Full;
        }
        *group += size;
        self.bytes += size;
        self.expiries.insert((envelope.exp, envelope.to, id));
        self.inboxes
            .entry(envelope.to)
            .or_default()
            .push_back((id, envelope));
        Response::Stored(id)
    }

    /// LP-51-R13.
    fn fetch(&self, inbox: &Address) -> Response {
        let held: Vec<&MailboxEnvelope> = self
            .inboxes
            .get(inbox)
            .into_iter()
            .flatten()
            .map(|(_, envelope)| envelope)
            .collect();
        let mut out = Vec::new();
        let mut size = 0;
        for envelope in &held {
            let len = envelope.encode().len();
            if !out.is_empty() && size + len > MAX_FETCH {
                break;
            }
            size += len;
            out.push((*envelope).clone());
        }
        let more = out.len() < held.len();
        Response::Envelopes(out, more)
    }

    /// LP-51-R14.
    fn ack(&mut self, inbox: &Address, ids: &[EnvelopeId]) -> Response {
        let mut deleted = 0;
        for id in ids {
            if let Some(envelope) = self.remove(inbox, id) {
                deleted += 1;
                self.expiries.remove(&(envelope.exp, *inbox, *id));
                self.acked.insert(*id, envelope.exp);
                self.forget.insert((envelope.exp, *id));
            }
        }
        Response::Deleted(deleted)
    }

    /// Takes the envelope `id` out of the inbox `inbox`, if held there.
    fn remove(&mut self, inbox: &Address, id: &EnvelopeId) -> Option<MailboxEnvelope> {
        let held = self.inboxes.get_mut(inbox)?;
        let (_, envelope) = held
            .iter()
            .position(|(i, _)| i == id)
            .and_then(|at| held.remove(at))?;
        if held.is_empty() {
            self.inboxes.remove(inbox);
        }
        self.bytes -= envelope.body.0.len();
        Some(envelope)
    }

    /// Drops the envelopes and acked IDs whose `exp` is at or before `now`
    /// (LP-51-R14, LP-51-R15). Only what expired is visited.
    pub fn expire(&mut self, now: Timestamp) {
        while let Some(&(exp, inbox, id)) = self.expiries.first() {
            if exp > now {
                break;
            }
            self.expiries.pop_first();
            self.remove(&inbox, &id);
        }
        while let Some(&(exp, id)) = self.forget.first() {
            if exp > now {
                break;
            }
            self.forget.pop_first();
            self.acked.remove(&id);
        }
    }
}

#[cfg(test)]
mod tests;
