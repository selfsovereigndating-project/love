//! The personhood registry's carriage (LP-31-R31 to R39) on LP-20 QUIC: an
//! anchor answers `registry` streams on the connections its DHT server
//! accepts with a [`RegistryAnchor`], and sends its own requests to the
//! other anchors of its set through a [`Carrier`]. Clients submit through a
//! relay hop with [`submit`] (PLAN §8.3, threat model STA.1.4) and ask for
//! roots and proofs with [`ask`].

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use futures_util::{StreamExt, stream};
use iroh::endpoint::{Connection, VarInt};
use love_proto::{
    Record,
    dht::Prefix,
    endpoint::{Reach, Resolved},
    records::{NetworkId, NodeId, Registration, RegistryRequest, RegistryResponse},
};
use love_zk::carriage::{Anchor, FORWARD, Outgoing, op, status, valid_response};
use tokio::{
    sync::Mutex as AsyncMutex,
    time::{Instant, timeout},
};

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

/// The most requests a round has in flight at once: when every anchor
/// signs and votes at the same moment, more would open connections to
/// every other anchor at once.
pub const SENDS: usize = 16;

/// The longest a round waits for answers: past it, the requests not
/// answered wait for the next round, so that a slow anchor cannot hold up
/// the next poll, and with it the signing of an epoch (LP-31-R35).
pub const ROUND: Duration = Duration::from_secs(10);

/// The most requests one anchor is sent in a pass: an anchor's answers
/// decide how many requests follow them, so more wait for a later pass.
pub const PER_PEER: usize = 4;

/// `d` in whole milliseconds.
fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// Requests and the anchors they are for.
type Requests = Vec<Outgoing>;

/// Splits `out` into the requests a pass sends, at most [`PER_PEER`] to
/// each anchor, and the rest, in their order.
fn share(out: Requests) -> (Requests, Requests) {
    let mut count: HashMap<NodeId, usize> = HashMap::new();
    out.into_iter().partition(|(to, _)| {
        let n = count.entry(*to).or_default();
        *n += 1;
        *n <= PER_PEER
    })
}

/// How long [`Carrier::send`] waits for a dial and the answer, once it is
/// its turn: with [`PASSES`], and an anchor that failed counting as down
/// for as long, a round ends in seconds even when anchors are down, so
/// that the anchor signs every epoch on time.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(3);

/// How long a kept connection may go unused and still be used: half the
/// pause after which an anchor's server ends it.
pub const KEPT_IDLE: Duration = Duration::from_secs(5);

/// How long a kept connection is used in all: well within the lifetime
/// an anchor's server gives it.
pub const KEPT_LIFETIME: Duration = Duration::from_secs(45);

/// The most endpoint lookups a [`Carrier`] runs at once: many at once let
/// their requests time out on a busy node.
pub const LOOKUPS: usize = 4;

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
    /// The longest a round waits for answers, in milliseconds: [`ROUND`].
    round: AtomicU64,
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
            round: AtomicU64::new(millis(ROUND)),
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
        // Requests left for a later step: those past a peer's share of a
        // pass, and those not answered before the round's end.
        let mut later = Vec::new();
        let end = Instant::now() + Duration::from_millis(self.round.load(Ordering::Relaxed));
        for _ in 0..PASSES {
            let (now_out, rest) = share(core::mem::take(&mut out));
            later.extend(rest);
            if now_out.is_empty() {
                break;
            }
            // Answers in the order they come: one slow anchor does not hold
            // back those that others gave before the round's end.
            let mut answers: Vec<Option<Option<RegistryResponse>>> = vec![None; now_out.len()];
            stream::iter(now_out.iter().enumerate())
                .map(|(i, (to, req))| async move { (i, carrier.send(to, req).await) })
                .buffer_unordered(SENDS)
                .take_until(tokio::time::sleep_until(end))
                .for_each(|(i, resp)| {
                    answers[i] = Some(resp);
                    async {}
                })
                .await;
            let now = (self.clock)();
            let mut next = core::mem::take(&mut *self.outbox());
            for ((to, req), resp) in now_out.into_iter().zip(answers) {
                match resp {
                    // Not answered in time: it waits for the next round.
                    None => later.push((to, req)),
                    // An anchor that did not answer is asked nothing more now.
                    Some(None) => {}
                    Some(Some(answer)) => {
                        next.extend(self.with_anchor(|a| a.answer(to, &req, &answer, now)));
                    }
                }
            }
            out = next;
        }
        out.append(&mut later);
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

/// The connection kept to one anchor, if any, and until when the anchor
/// counts as down after a request to it failed.
#[derive(Default)]
struct Link {
    conn: Option<Kept>,
    down_until: Option<Instant>,
}

/// A connection kept, with what decides whether the anchor still answers
/// on it: an anchor's server ends a connection after
/// [`crate::dht::MAX_STREAMS`] streams, a pause or a lifetime, and opens
/// no stream on it after that.
struct Kept {
    conn: Connection,
    opened: Instant,
    used: Instant,
    streams: usize,
}

impl Kept {
    fn new(conn: Connection) -> Self {
        let now = Instant::now();
        Self {
            conn,
            opened: now,
            used: now,
            streams: 0,
        }
    }

    /// Whether a new stream on it is still answered: well within the
    /// server's limits.
    fn fresh(&self) -> bool {
        let now = Instant::now();
        self.streams < crate::dht::MAX_STREAMS
            && now.duration_since(self.used) < KEPT_IDLE
            && now.duration_since(self.opened) < KEPT_LIFETIME
    }
}

/// A [`Link`] behind a lock that lets one request at a time use it.
type Shared = Arc<AsyncMutex<Link>>;

/// Carries an anchor's requests to the other anchors of its set over
/// LP-20 QUIC, dialling each where its endpoint record says and pinning
/// its keys (LP-21-R39), one stream per request (LP-31-R31).
pub struct Carrier<'a, C: ClassicalSigner> {
    listener: &'a Listener<'a, C>,
    peers: Mutex<HashMap<NodeId, Resolved>>,
    conns: Mutex<HashMap<NodeId, Shared>>,
}

impl<'a, C: ClassicalSigner> Carrier<'a, C> {
    /// A carrier from the anchor behind `listener`, knowing no anchor yet.
    #[must_use]
    pub fn new(listener: &'a Listener<'a, C>) -> Self {
        Self {
            listener,
            peers: Mutex::default(),
            conns: Mutex::default(),
        }
    }

    fn peers(&self) -> MutexGuard<'_, HashMap<NodeId, Resolved>> {
        self.peers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn conns(&self) -> MutexGuard<'_, HashMap<NodeId, Shared>> {
        self.conns.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keep `resolved`, a record found otherwise than through
    /// [`Carrier::resolve`], whose validity the caller has checked.
    pub fn know(&self, resolved: Resolved) {
        self.peers().insert(resolved.node, resolved);
    }

    /// Whether it knows where `node` is.
    #[must_use]
    pub fn knows(&self, node: &NodeId) -> bool {
        self.peers().contains_key(node)
    }

    /// Look up the endpoint records of `nodes` through `dht` (LP-21-R38)
    /// on network `net`, [`LOOKUPS`] at a time, `devnet` as for
    /// [`crate::endpoint::EndpointRules::new`], and keep those found;
    /// returns how many of them it knows.
    pub async fn resolve<W: Wire>(
        &self,
        dht: &Driver<W>,
        net: &NetworkId,
        devnet: bool,
        nodes: &[NodeId],
    ) -> usize {
        // Each kept as it comes, for rounds running meanwhile to use.
        stream::iter(nodes)
            .map(|node| dht.resolve(net, devnet, node))
            .buffer_unordered(LOOKUPS)
            .for_each(|found| {
                if let Some(resolved) = found {
                    self.peers().insert(resolved.node, resolved);
                }
                async {}
            })
            .await;
        let peers = self.peers();
        nodes.iter().filter(|n| peers.contains_key(*n)).count()
    }

    /// Send `request` to the anchor `to`, if it is known, each on a stream
    /// of its own (LP-31-R31) over one connection kept per anchor, dialled
    /// again when it fails: the response, or `None` if the anchor could
    /// not be reached or did not answer in time.
    pub async fn send(&self, to: &NodeId, request: &RegistryRequest) -> Option<RegistryResponse> {
        let resolved = self.peers().get(to).cloned()?;
        let bytes = request.encode();
        // One request at a time per anchor: an anchor answers the streams
        // of one connection in turn, so more would only wait there. The
        // wait for the turn is not timed; the request is.
        let link = Arc::clone(self.conns().entry(*to).or_default());
        let mut link = link.lock().await;
        // An anchor that just failed is not tried again at once: requests
        // queued behind the failure would each wait out the timeout.
        if link.down_until.is_some_and(|t| Instant::now() < t) {
            return None;
        }
        let response = timeout(SEND_TIMEOUT, async {
            if let Some(kept) = link.conn.as_mut().filter(|k| k.fresh()) {
                kept.streams += 1;
                kept.used = Instant::now();
                if let Some(response) = exchange(self.listener, &kept.conn, &bytes).await {
                    return Some(response);
                }
            }
            if let Some(stale) = link.conn.take() {
                stale.conn.close(VarInt::from_u32(0), b"");
            }
            let conn = self
                .listener
                .connect_reach(&resolved.reach, &resolved.node)
                .await
                .ok()?;
            let mut kept = Kept::new(conn);
            kept.streams = 1;
            let response = exchange(self.listener, &kept.conn, &bytes).await;
            link.conn = Some(kept);
            response
        })
        .await;
        let response = response.ok().flatten();
        link.down_until = response.is_none().then(|| Instant::now() + SEND_TIMEOUT);
        response
    }
}

/// Send the encoded request `bytes` on a new stream of `conn`: the
/// response if one came that decodes. Callers bound the wait.
async fn exchange<C: ClassicalSigner>(
    listener: &Listener<'_, C>,
    conn: &Connection,
    bytes: &[u8],
) -> Option<RegistryResponse> {
    let answer = listener
        .exchange(conn, (PROTOCOL, MAJOR), bytes, LIMITS)
        .await
        .ok()?;
    RegistryResponse::decode(&answer).ok()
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
    timeout(REQUEST_TIMEOUT, async {
        let conn = listener.connect_reach(reach, node).await.ok()?;
        let response = exchange(listener, &conn, &request.encode()).await;
        conn.close(VarInt::from_u32(0), b"");
        response
    })
    .await
    .ok()
    .flatten()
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
