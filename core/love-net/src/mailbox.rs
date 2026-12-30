//! Mailboxes (LP-51) on LP-20 QUIC: an anchor answers `mailbox` streams on
//! the connections its DHT server accepts, and a [`QuicCourier`] carries
//! the requests of senders and owners to anchors it finds through their
//! endpoint records (LP-21-R38), over connections of a throwaway node of
//! its own so that anchors never learn who asks (LP-51-R18).

use std::{
    collections::HashMap,
    sync::{
        Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use futures_util::{StreamExt, TryFutureExt, future::ready, stream};
use iroh::{Endpoint, endpoint::VarInt};
use love_mailbox::{
    MAJOR, MAX_REQUEST, MAX_RESPONSE, PROTOCOL,
    client::Courier,
    store::{Admission, Mailboxes},
    wire::{Request, address, id},
};
use love_proto::{
    Record, cose,
    dht::Prefix,
    endpoint::Resolved,
    records::{MailboxAuth, NodeId},
};
use tokio::time::timeout;
use zeroize::Zeroizing;

use love_crypto::sig::{CompositeAlg, CompositeSigningKey, MlDsaSigningKey, SoftwareEcdsa};

use crate::{
    Error, Listener, Network, Node, Options, RelayMap, SecretKey,
    dht::{Driver, REQUEST_TIMEOUT, Service, Wire},
};

/// A node with fresh keys on `network`, for connections that must not show
/// who dials: LP-20 authenticates both ends, so a requester that dialled
/// under its own keys would show anchors its node ID. A [`QuicCourier`]
/// makes its own for mailbox requests (LP-51-R18) and shares it with
/// nobody; use this one for other requests, such as
/// [`crate::registry::submit`].
///
/// # Errors
/// [`Error::Io`] if the system's random number generator fails.
pub fn throwaway(network: Network) -> Result<Node<SoftwareEcdsa>, Error> {
    let alg = CompositeAlg::MlDsa65P384;
    let mut secret = Zeroizing::new([0; 32]);
    love_crypto::random::fill(secret.as_mut())
        .and_then(|()| MlDsaSigningKey::generate(alg.level()))
        .and_then(|mldsa| {
            SoftwareEcdsa::generate(alg.curve())
                .and_then(|ecdsa| CompositeSigningKey::new(alg, mldsa, ecdsa))
        })
        .or(Err(Error::Io))
        .and_then(|signing| Node::new(SecretKey::from_bytes(&secret), signing, network))
}

/// The system clock, in seconds since 1970.
fn system_clock() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// An anchor's mailboxes, served by its DHT server with
/// [`Driver::serve_with`]. It answers only while it provides a shard
/// (LP-51-R8, LP-40-R9), and its server only in server mode (LP-21-R17).
pub struct Anchor {
    mailboxes: Mutex<Mailboxes>,
    admission: Box<dyn Admission + Send + Sync>,
    providing: AtomicBool,
    clock: Box<dyn Fn() -> u64 + Send + Sync>,
}

impl Anchor {
    /// Serve `mailboxes`, admitting envelopes by `admission` (LP-51-R12),
    /// with the system clock. It starts providing no shard.
    #[must_use]
    pub fn new(mailboxes: Mailboxes, admission: Box<dyn Admission + Send + Sync>) -> Self {
        Self::with_clock(mailboxes, admission, Box::new(system_clock))
    }

    /// As [`Anchor::new`], with `clock` in seconds since 1970.
    #[must_use]
    pub fn with_clock(
        mailboxes: Mailboxes,
        admission: Box<dyn Admission + Send + Sync>,
        clock: Box<dyn Fn() -> u64 + Send + Sync>,
    ) -> Self {
        Self {
            mailboxes: Mutex::new(mailboxes),
            admission,
            providing: AtomicBool::new(false),
            clock,
        }
    }

    /// Record whether this node provides a shard now (LP-40-R9).
    pub fn set_providing(&self, providing: bool) {
        self.providing.store(providing, Ordering::Relaxed);
    }

    /// Whether this node provides a shard, so that it answers.
    #[must_use]
    pub fn providing(&self) -> bool {
        self.providing.load(Ordering::Relaxed)
    }

    /// Run `f` on the mailboxes, such as to read how many envelopes they
    /// hold.
    pub fn with_mailboxes<T>(&self, f: impl FnOnce(&mut Mailboxes) -> T) -> T {
        f(&mut self
            .mailboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner))
    }
}

impl Service for Anchor {
    fn protocol(&self) -> (&str, u32) {
        (PROTOCOL, MAJOR)
    }

    fn limits(&self) -> (u32, u32) {
        (MAX_REQUEST, MAX_RESPONSE)
    }

    fn answer(&self, request: &[u8], _peer: &NodeId, from: Option<Prefix>) -> Option<Vec<u8>> {
        if !self.providing() {
            return None;
        }
        let now = (self.clock)();
        self.with_mailboxes(|m| m.handle(request, from, &*self.admission, now))
    }
}

/// Most endpoint-record lookups [`QuicCourier::resolve`] runs at once.
pub const LOOKUPS: usize = 2;

/// Carries mailbox requests to anchors over LP-20 QUIC from a throwaway
/// node of its own (LP-51-R18), for one envelope or one inbox: the first
/// request it carries binds it, to that store's envelope or to the inbox of
/// that fetch's or ack's authorization, and it refuses every other. It
/// generates the node's keys itself and never gives the node out, so
/// nothing else can use that identity: make a courier for each envelope
/// stored and one for each inbox fetched.
///
/// It reaches only the anchors that [`QuicCourier::resolve`] found: that
/// looks up their endpoint records through the requester's DHT
/// (LP-21-R38), at most [`LOOKUPS`] at a time in the order of their node
/// IDs, and all before any request is signed or sent, so that lookups of
/// single anchors never follow an inbox's ranking and an owner's signed
/// fetches arrive within their 300 seconds (LP-51-R10).
/// Each request dials its anchor pinning its keys (LP-21-R39) and goes on a
/// stream of its own (LP-51-R8), within [`REQUEST_TIMEOUT`]; an anchor it
/// could not reach is forgotten until resolved again.
pub struct QuicCourier<'a, W: Wire> {
    node: Node<SoftwareEcdsa>,
    endpoint: Endpoint,
    dht: &'a Driver<W>,
    devnet: bool,
    resolved: Mutex<HashMap<NodeId, Resolved>>,
    bound: Mutex<Option<[u8; 32]>>,
}

impl<'a, W: Wire> QuicCourier<'a, W> {
    /// A courier with a fresh node on `network`, which dials with `relays`
    /// and `options` as [`Node::listen_with_options`] does, resolving
    /// anchors through `dht`, the requester's own DHT on that network;
    /// `devnet` as for [`crate::endpoint::EndpointRules::new`].
    ///
    /// # Errors
    /// [`Error::Io`] if the system's random number generator fails or the
    /// endpoint cannot bind.
    pub async fn new(
        network: Network,
        relays: RelayMap,
        options: &Options,
        dht: &'a Driver<W>,
        devnet: bool,
    ) -> Result<Self, Error> {
        ready(throwaway(network))
            .and_then(|node| async move {
                let endpoint = node.listen_with_options(relays, options).await?.endpoint;
                Ok(Self {
                    node,
                    endpoint,
                    dht,
                    devnet,
                    resolved: Mutex::default(),
                    bound: Mutex::default(),
                })
            })
            .await
    }

    /// The throwaway node's listener, to dial with.
    fn listener(&self) -> Listener<'_, SoftwareEcdsa> {
        Listener {
            endpoint: self.endpoint.clone(),
            node: &self.node,
        }
    }

    fn cache(&self) -> MutexGuard<'_, HashMap<NodeId, Resolved>> {
        self.resolved.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether this courier may carry `request`: one that decodes, for the
    /// envelope or the inbox it is bound to, or the first.
    fn admits(&self, request: &[u8]) -> bool {
        let net = self.node.net();
        let subject = match Request::decode(request) {
            Ok(Request::Store(envelope)) => Some(id(&envelope)),
            Ok(Request::Fetch(auth) | Request::Ack(auth, _)) => cose::unverified_payload(&auth)
                .ok()
                .and_then(|payload| MailboxAuth::decode(&payload).ok())
                .and_then(|record| address(net, &record.key).ok()),
            Err(_) => None,
        };
        let mut bound = self.bound.lock().unwrap_or_else(PoisonError::into_inner);
        subject.is_some_and(|subject| *bound.get_or_insert(subject) == subject)
    }

    /// Look up the endpoint records of `nodes` and keep those
    /// found; returns how many it knows of them. The lookups run on the
    /// requester's own DHT node, so pass every provider of the shard, the
    /// whole ranking, rather than the few anchors of one inbox: the
    /// lookups then show interest in the shard, not in the inbox (LP-51
    /// security considerations). At most [`LOOKUPS`] run at once, so that
    /// on a busy machine they do not starve each other's requests into
    /// timeouts, in the order of their node IDs: the order of a ranking
    /// would tell an observer of their timing which inbox it is for.
    pub async fn resolve(&self, nodes: &[NodeId]) -> usize {
        let net = self.node.net();
        let mut order: Vec<_> = nodes.iter().collect();
        order.sort_unstable();
        let found: Vec<_> = stream::iter(order)
            .map(|node| self.dht.resolve(net, self.devnet, node))
            .buffer_unordered(LOOKUPS)
            .collect()
            .await;
        let mut cache = self.cache();
        for resolved in found.into_iter().flatten() {
            cache.insert(resolved.node, resolved);
        }
        nodes.iter().filter(|n| cache.contains_key(*n)).count()
    }
}

impl<W: Wire> Courier for QuicCourier<'_, W> {
    async fn send(&self, to: &NodeId, request: &[u8]) -> Option<Vec<u8>> {
        if !self.admits(request) {
            return None;
        }
        let resolved = self.cache().get(to).cloned()?;
        let listener = self.listener();
        let response = timeout(REQUEST_TIMEOUT, async {
            let conn = listener.connect_resolved(&resolved).await.ok()?;
            let response = listener
                .exchange(
                    &conn,
                    (PROTOCOL, MAJOR),
                    request,
                    (MAX_REQUEST, MAX_RESPONSE),
                )
                .await;
            conn.close(VarInt::from_u32(0), b"");
            response.ok()
        })
        .await
        .ok()
        .flatten();
        if response.is_none() {
            // Look the anchor up again next time: it may have moved.
            self.cache().remove(to);
        }
        response
    }
}

#[cfg(test)]
mod tests;
