//! The personhood registry's carriage (LP-31-R31 to R39) on LP-20 QUIC: an
//! anchor answers `registry` streams on the connections its DHT server
//! accepts with a [`RegistryAnchor`], and sends its own requests to the
//! other anchors of its set through a [`Carrier`]. Clients submit through a
//! relay hop with [`submit`] (PLAN §8.3, threat model STA.1.4) and ask for
//! roots and proofs with [`ask`].

use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use futures_util::future::join_all;
use iroh::endpoint::VarInt;
use love_proto::{
    Record,
    dht::Prefix,
    endpoint::{Reach, Resolved},
    records::{NetworkId, NodeId, Registration, RegistryRequest, RegistryResponse},
};
use love_zk::carriage::{Anchor, FORWARD, Outgoing, op, status, valid_response};
use tokio::time::timeout;

use crate::{
    ClassicalSigner, Listener,
    dht::{Driver, REQUEST_TIMEOUT, Service, Wire},
};

/// The protocol ID of registry streams (LP-31-R31).
pub const PROTOCOL: &str = "registry";

/// The major version of the registry protocol (LP-31-R31).
pub const MAJOR: u32 = 1;

/// The largest request and the largest response, in bytes (LP-31-R31):
/// [`love_zk::carriage::MAX_REQUEST`] and
/// [`love_zk::carriage::MAX_RESPONSE`].
pub const LIMITS: (u32, u32) = (262_144, 1_048_576);

/// The most requests an anchor's answers may leave waiting for its next
/// round, such as submits to pass on (LP-31-R33); past it, they are
/// dropped, and reconciliation brings those registrations later.
pub const MAX_OUTBOX: usize = 1024;

/// The most passes of requests one round sends: answers that keep asking,
/// or submits that keep coming, wait for the next round rather than keep
/// the anchor from polling and signing.
pub const PASSES: usize = 8;

/// The system clock, in seconds since 1970.
fn system_clock() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// An anchor's side of the registry carriage, served by its DHT server
/// with [`Driver::serve_with`] and driven by [`RegistryAnchor::step`].
pub struct RegistryAnchor {
    anchor: Mutex<Anchor>,
    outbox: Mutex<Vec<Outgoing>>,
    clock: Box<dyn Fn() -> u64 + Send + Sync>,
}

impl RegistryAnchor {
    /// Serve `anchor` with the system clock.
    #[must_use]
    pub fn new(anchor: Anchor) -> Self {
        Self::with_clock(anchor, Box::new(system_clock))
    }

    /// As [`RegistryAnchor::new`], with `clock` in seconds since 1970.
    #[must_use]
    pub fn with_clock(anchor: Anchor, clock: Box<dyn Fn() -> u64 + Send + Sync>) -> Self {
        Self {
            anchor: Mutex::new(anchor),
            outbox: Mutex::default(),
            clock,
        }
    }

    /// Run `f` on the anchor, such as to read its final roots.
    pub fn with_anchor<T>(&self, f: impl FnOnce(&mut Anchor) -> T) -> T {
        f(&mut self.anchor.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn outbox(&self) -> MutexGuard<'_, Vec<Outgoing>> {
        self.outbox.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One round of the anchor (LP-31-R33 to R37): it polls the anchor,
    /// whose [`love_zk::carriage::Sign`] keeps what it signs on durable
    /// storage (LP-31-R35), and sends the requests the poll and earlier
    /// answers made through `carrier`, feeding every response back, for
    /// at most [`PASSES`] passes; what is left waits for the next round.
    pub async fn step<C: ClassicalSigner>(&self, carrier: &Carrier<'_, C>) {
        let now = (self.clock)();
        let mut out = self.with_anchor(|a| a.poll(now));
        out.append(&mut self.outbox());
        for _ in 0..PASSES {
            if out.is_empty() {
                break;
            }
            let answers = join_all(out.iter().map(|(to, req)| carrier.send(to, req))).await;
            let now = (self.clock)();
            let mut next = core::mem::take(&mut *self.outbox());
            for ((to, req), resp) in out.into_iter().zip(answers) {
                // An anchor that did not answer is asked nothing more now.
                if let Some(resp) = resp {
                    next.extend(self.with_anchor(|a| a.answer(to, &req, &resp, now)));
                }
            }
            out = next;
        }
        let mut outbox = self.outbox();
        out.append(&mut outbox);
        out.truncate(MAX_OUTBOX);
        *outbox = out;
    }

    /// Runs [`RegistryAnchor::step`] every `every`, for as long as it is
    /// polled.
    pub async fn run<C: ClassicalSigner>(&self, carrier: &Carrier<'_, C>, every: Duration) {
        loop {
            self.step(carrier).await;
            tokio::time::sleep(every).await;
        }
    }
}

impl Service for RegistryAnchor {
    fn protocol(&self) -> (&str, u32) {
        (PROTOCOL, MAJOR)
    }

    fn limits(&self) -> (u32, u32) {
        LIMITS
    }

    fn answer(&self, request: &[u8], _peer: &NodeId, _from: Option<Prefix>) -> Option<Vec<u8>> {
        // Not canonical CBOR of the schema: invalid, so reset (LP-31-R31).
        let req = RegistryRequest::decode(request).ok()?;
        let now = (self.clock)();
        let (resp, out) = self.with_anchor(|a| a.handle(&req, now));
        let mut outbox = self.outbox();
        let room = MAX_OUTBOX.saturating_sub(outbox.len());
        outbox.extend(out.into_iter().take(room));
        resp.map(|r| r.encode())
    }
}

/// Carries an anchor's requests to the other anchors of its set over
/// LP-20 QUIC, dialling each where its endpoint record says and pinning
/// its keys (LP-21-R39), one stream per request (LP-31-R31).
pub struct Carrier<'a, C: ClassicalSigner> {
    listener: &'a Listener<'a, C>,
    peers: Mutex<HashMap<NodeId, Resolved>>,
}

impl<'a, C: ClassicalSigner> Carrier<'a, C> {
    /// A carrier from the anchor behind `listener`, knowing no anchor yet.
    #[must_use]
    pub fn new(listener: &'a Listener<'a, C>) -> Self {
        Self {
            listener,
            peers: Mutex::default(),
        }
    }

    fn peers(&self) -> MutexGuard<'_, HashMap<NodeId, Resolved>> {
        self.peers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Look up the endpoint records of `nodes` through `dht` (LP-21-R38)
    /// on network `net`, `devnet` as for
    /// [`crate::endpoint::EndpointRules::new`], and keep those found;
    /// returns how many of them it knows.
    pub async fn resolve<W: Wire>(
        &self,
        dht: &Driver<W>,
        net: &NetworkId,
        devnet: bool,
        nodes: &[NodeId],
    ) -> usize {
        let found = join_all(nodes.iter().map(|node| dht.resolve(net, devnet, node))).await;
        let mut peers = self.peers();
        for resolved in found.into_iter().flatten() {
            peers.insert(resolved.node, resolved);
        }
        nodes.iter().filter(|n| peers.contains_key(*n)).count()
    }

    /// Send `request` to the anchor `to`, if it is known: its response, or
    /// `None` if it could not be reached or did not answer in time.
    pub async fn send(&self, to: &NodeId, request: &RegistryRequest) -> Option<RegistryResponse> {
        let resolved = self.peers().get(to).cloned()?;
        ask(self.listener, &resolved.reach, &resolved.node, request).await
    }
}

/// Send `request` to `node` where `reach` says, on a stream of its own
/// (LP-31-R31), within [`REQUEST_TIMEOUT`]: the response if one came that
/// decodes, which the caller still checks against its request.
pub async fn ask<C: ClassicalSigner>(
    listener: &Listener<'_, C>,
    reach: &Reach,
    node: &NodeId,
    request: &RegistryRequest,
) -> Option<RegistryResponse> {
    let bytes = timeout(REQUEST_TIMEOUT, async {
        let conn = listener.connect_reach(reach, node).await.ok()?;
        let response = listener
            .exchange(&conn, (PROTOCOL, MAJOR), &request.encode(), LIMITS)
            .await;
        conn.close(VarInt::from_u32(0), b"");
        response.ok()
    })
    .await
    .ok()
    .flatten()?;
    RegistryResponse::decode(&bytes).ok()
}

/// Where a client dials an anchor to submit (PLAN §8.3, threat model
/// STA.1.4): through its relays alone, so that the anchor sees the relay's
/// address and not the client's. On a development network, an anchor with
/// no relay is dialled where it lists; otherwise `None`.
#[must_use]
pub fn hop(reach: &Reach, devnet: bool) -> Option<Reach> {
    if !reach.relays.is_empty() {
        return Some(Reach {
            quic: Vec::new(),
            wt: Vec::new(),
            ..reach.clone()
        });
    }
    devnet.then(|| reach.clone())
}

/// Submit `reg` from the node behind `listener`, a throwaway node of its
/// own listening with [`crate::Options::relay_only`], to the first
/// [`FORWARD`] of `anchors` that take it (LP-31-R33), each through a relay
/// hop ([`hop`]): with no IP socket, its connections can never move to a
/// direct path that would show the anchor its address (PLAN §8.3, threat
/// model STA.1.4). Returns the anchors that answered status 0, or `None`
/// off a development network for a listener with IP sockets, which
/// submits nowhere.
pub async fn submit<C: ClassicalSigner>(
    listener: &Listener<'_, C>,
    anchors: &[Resolved],
    reg: &Registration,
    devnet: bool,
) -> Option<Vec<NodeId>> {
    if !devnet && !listener.endpoint.bound_sockets().is_empty() {
        return None;
    }
    let request = RegistryRequest {
        op: op::SUBMIT,
        reg: Some(reg.clone()),
        epoch: None,
        prefix: None,
        bits: None,
        after: None,
        vote: None,
        key: None,
    };
    let mut took = Vec::new();
    for anchor in anchors {
        if took.len() == FORWARD {
            break;
        }
        let Some(reach) = hop(&anchor.reach, devnet) else {
            continue;
        };
        let answer = ask(listener, &reach, &anchor.node, &request).await;
        if answer.is_some_and(|r| r.status == status::OK && valid_response(op::SUBMIT, &r)) {
            took.push(anchor.node);
        }
    }
    Some(took)
}

#[cfg(test)]
mod tests;
