//! The senders' and the owner's side of the mailbox protocol (LP-51-R3,
//! LP-51-R4, LP-51-R17), over any [`Courier`]. Rankings come from
//! [`crate::place::rank`] over the providers of the owner's shard.

use std::{
    collections::{HashMap, HashSet},
    future::Future,
};

use love_proto::records::{MailboxEnvelope, NodeId, Timestamp};

use crate::{
    MAX_IDS, MAX_RESPONSE, REPLICAS,
    place::fetch_set,
    wire::{EnvelopeId, Op, Request, Response, Signer, check_envelope, id},
};

/// How requests reach anchors: one encoded request to the anchor with
/// node ID `to`, over an authenticated connection to that node, on a
/// stream of its own (LP-51-R8). On native targets the node runtime
/// resolves the anchor's endpoint record and dials it.
pub trait Courier {
    /// Send `request` to `to` and return the encoded response, or `None`
    /// if the anchor could not be reached, reset the stream or timed out.
    /// A courier SHOULD stop reading past [`MAX_RESPONSE`] bytes
    /// (LP-51-R8); the client ignores longer responses either way.
    fn send(&self, to: &NodeId, request: &[u8]) -> impl Future<Output = Option<Vec<u8>>>;
}

/// The response to a request of operation `op`, if there is one, it fits
/// [`MAX_RESPONSE`] (LP-51-R8) and it decodes (LP-51-R11).
fn decode(response: Option<Vec<u8>>, op: Op) -> Option<Response> {
    response
        .filter(|r| r.len() <= MAX_RESPONSE as usize)
        .and_then(|r| Response::decode(op, &r).ok())
}

/// Store `envelope` on the anchors of `ranking`, in order, until
/// [`REPLICAS`] of them stored it or the ranking is exhausted
/// (LP-51-R3). Returns the anchors that stored it, whose receipts named
/// the envelope's ID (LP-51-R11); it was delivered if there is at least
/// one.
pub async fn deliver<C: Courier>(
    courier: &C,
    ranking: &[NodeId],
    envelope: &MailboxEnvelope,
) -> Vec<NodeId> {
    let receipt = Some(Response::Stored(id(envelope)));
    let request = Request::Store(envelope.clone()).encode();
    let mut stored = Vec::new();
    for node in ranking {
        if stored.len() == REPLICAS {
            break;
        }
        if stored.contains(node) {
            continue;
        }
        if decode(courier.send(node, &request).await, Op::Store) == receipt {
            stored.push(*node);
        }
    }
    stored
}

/// What one round of fetches returned.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Batch {
    /// Valid envelopes for the inbox not processed before, each once, in
    /// the order they arrived.
    pub envelopes: Vec<MailboxEnvelope>,
    /// Whether an anchor holds more: ack this batch, then fetch again.
    pub more: bool,
    /// The IDs of the valid envelopes each anchor returned, processed
    /// before or not, to acknowledge there.
    held: Vec<(NodeId, Vec<EnvelopeId>)>,
}

/// An inbox owner's state: the envelopes it has processed, until their
/// `exp` (LP-51-R17).
#[derive(Clone, Debug, Default)]
pub struct Owner {
    seen: HashMap<EnvelopeId, Timestamp>,
}

impl Owner {
    /// An owner that has processed nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// How many processed envelopes the owner remembers.
    #[must_use]
    pub fn processed(&self) -> usize {
        self.seen.len()
    }

    /// Fetch from the first [`crate::FETCH`] anchors of `ranking`
    /// (LP-51-R4). Envelopes for another inbox, invalid at `now` or
    /// processed before are left out of [`Batch::envelopes`] (LP-51-R17).
    pub async fn fetch<C: Courier>(
        &mut self,
        courier: &C,
        signer: &dyn Signer,
        ranking: &[NodeId],
        now: Timestamp,
    ) -> Batch {
        self.seen.retain(|_, exp| *exp > now);
        let inbox = signer.address();
        let mut batch = Batch::default();
        let mut fresh = HashSet::new();
        for node in fetch_set(ranking) {
            let Some(auth) = signer.auth(node, now) else {
                continue;
            };
            let response = courier.send(node, &Request::Fetch(auth).encode()).await;
            let Some(Response::Envelopes(envelopes, more)) = decode(response, Op::Fetch) else {
                continue;
            };
            batch.more |= more;
            let mut ids = Vec::new();
            for envelope in envelopes {
                let Some(id) = check_envelope(&envelope, now)
                    .ok()
                    .filter(|_| envelope.to == inbox)
                else {
                    continue;
                };
                ids.push(id);
                if !self.seen.contains_key(&id) && fresh.insert(id) {
                    batch.envelopes.push(envelope);
                }
            }
            ids.sort_unstable();
            ids.dedup();
            batch.held.push((*node, ids));
        }
        batch
    }

    /// Mark the envelopes of `batch` as processed and acknowledge each at
    /// every anchor that returned it (LP-51-R17). Returns how many
    /// envelopes the anchors said they deleted.
    pub async fn ack<C: Courier>(
        &mut self,
        courier: &C,
        signer: &dyn Signer,
        batch: &Batch,
        now: Timestamp,
    ) -> u64 {
        for envelope in &batch.envelopes {
            self.seen.insert(id(envelope), envelope.exp);
        }
        let mut deleted: u64 = 0;
        for (node, ids) in &batch.held {
            for chunk in ids.chunks(MAX_IDS) {
                let Some(auth) = signer.auth(node, now) else {
                    continue;
                };
                let request = Request::Ack(auth, chunk.to_vec()).encode();
                let response = courier.send(node, &request).await;
                if let Some(Response::Deleted(n)) = decode(response, Op::Ack) {
                    deleted = deleted.saturating_add(n);
                }
            }
        }
        deleted
    }
}

#[cfg(test)]
mod tests;
