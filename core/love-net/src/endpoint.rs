//! LP-21 §5 over the DHT: publishing, storing and resolving endpoint
//! records, and dialing a resolved node.
//!
//! The record itself, its checks and its signature are in
//! [`love_proto::endpoint`]. A server also publishes a copy on the Mainline
//! DHT ([`Publisher::publish_mainline`], LP-21 §5.4).

pub use love_proto::endpoint::{EndpointError, REPUBLISH, Reach, Resolved, TTL};
use love_proto::{
    endpoint,
    records::{NetworkId, NodeId},
};
#[cfg(not(target_arch = "wasm32"))]
use {
    crate::{EndpointAddr, EndpointId, Error, Listener, mainline::Mainline},
    iroh::{RelayUrl, TransportAddr, endpoint::Connection},
    love_crypto::ed25519,
    love_proto::endpoint::{MAX_QUIC, MAX_RELAYS, mainline},
    zeroize::Zeroizing,
};

use crate::{
    ClassicalSigner, Node,
    dht::{Accepted, Driver, Id, Mode, Rules, Wire},
};

/// The storage rules of endpoint records (LP-21-R37): a value is stored
/// under a key exactly when it is a valid record of the node that key
/// belongs to.
#[derive(Clone, Copy, Debug)]
pub struct EndpointRules {
    net: NetworkId,
    devnet: bool,
}

impl EndpointRules {
    /// The rules on network `net`; `devnet` when it is a devnet, where
    /// records may list exempt addresses (LP-21-R33).
    #[must_use]
    pub const fn new(net: NetworkId, devnet: bool) -> Self {
        Self { net, devnet }
    }
}

impl Rules for EndpointRules {
    fn check(&self, key: &Id, value: &[u8], now: u64) -> Option<Accepted> {
        let record = endpoint::check(value, &self.net, self.devnet, now).ok()?;
        (endpoint::key(&self.net, &record.node) == *key).then_some(Accepted {
            slot: record.node,
            seq: record.seq,
            expires: record.exp,
        })
    }
}

/// `seq` units per millisecond of the clock (LP-21-R36): room for 1024
/// records a millisecond.
pub const SEQ_PER_MS: u64 = 1024;

/// Milliseconds since the Unix epoch.
pub(crate) fn millis() -> u64 {
    #[cfg(not(target_arch = "wasm32"))]
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    // `Date::now` counts milliseconds in an f64; read as seconds of a
    // duration, its whole part is the number of milliseconds.
    #[cfg(target_arch = "wasm32")]
    let ms = std::time::Duration::try_from_secs_f64(js_sys::Date::now())
        .ok()
        .map(|d| d.as_secs());
    ms.unwrap_or(0)
}

/// The `seq` of the records one node signs under one node key, kept
/// increasing (LP-21-R35, R36; LP-40-R9). Keep one per node key and record
/// type for as long as the node runs; it is neither `Copy` nor `Clone`, so
/// its state cannot fork.
///
/// A `seq` is a time in milliseconds times [`SEQ_PER_MS`], or the last one
/// plus one when that is higher (LP-21-R36). A sequence that has given
/// nothing knows nothing of the records signed before it, so its first
/// `seq` reads the system clock to the millisecond (or `now`, if the clock
/// cannot be read): started again at least a millisecond later, it lands
/// above every one of them, unless the clock stepped back. Every later
/// `seq` counts from `now` in whole seconds, the clock that sets `exp`, or
/// from the system clock when that is earlier, so no `seq` runs ahead of
/// the system clock whatever clock `now` comes from, and only the first
/// record shows the clock to the millisecond, a weak fingerprint (LP-21
/// §6).
///
/// A node that keeps [`Sequence::last`] across restarts and hands it to
/// [`Sequence::resume`] stays above it whatever the clock does, and shows
/// no millisecond clock at all.
#[derive(Debug)]
pub struct Sequence {
    last: Option<u64>,
    clock: fn() -> u64,
}

impl Default for Sequence {
    fn default() -> Self {
        Self::with_clock(millis)
    }
}

impl Sequence {
    /// A sequence with `clock` giving milliseconds since the Unix epoch in
    /// place of the system clock.
    #[must_use]
    pub const fn with_clock(clock: fn() -> u64) -> Self {
        Self { last: None, clock }
    }

    /// This sequence, continuing above `last`, the highest `seq` the node
    /// signed before it restarted. `last` must be the `seq` of the last
    /// record signed, so the node stores [`Sequence::last`] after each
    /// record it signs and before it puts the record anywhere.
    ///
    /// A `last` of `i64::MAX` or more can only be corrupt: no sequence
    /// gives one, and the next `seq` would not fit in a Mainline copy
    /// (LP-21-R40). It is ignored, and the sequence stays a new one.
    #[must_use]
    pub const fn resume(mut self, last: u64) -> Self {
        if last < u64::MAX >> 1 {
            self.last = Some(last);
        }
        self
    }

    /// The highest `seq` this sequence has given (or resumed from), for
    /// the node to keep across restarts (see [`Sequence::resume`]).
    #[must_use]
    pub const fn last(&self) -> Option<u64> {
        self.last
    }

    /// The `seq` of a record signed at `now`, in seconds since the Unix
    /// epoch. It counts as given only once [`Sequence::take`] takes it.
    #[must_use]
    pub fn peek(&self, now: u64) -> u64 {
        let (clock, seconds) = ((self.clock)(), now.saturating_mul(1000));
        let ms = match (self.last, clock) {
            (Some(_), _) => seconds.min(clock),
            // The clock cannot be read.
            (None, 0) => seconds,
            (None, _) => clock,
        };
        endpoint::next_seq(self.last, ms.saturating_mul(SEQ_PER_MS))
    }

    /// Record that `seq`, from [`Sequence::peek`], went into a signed
    /// record. A `seq` below the last one given leaves the sequence where
    /// it is, so it never goes back.
    pub fn take(&mut self, seq: u64) {
        self.last = Some(self.last.map_or(seq, |last| last.max(seq)));
    }
}

/// Signs and publishes one node's endpoint records, keeping their `seq`
/// increasing (LP-21-R35, R36) as [`Sequence`] describes. Keep one per
/// node key for as long as the node runs.
#[derive(Debug)]
pub struct Publisher {
    mode: Mode,
    devnet: bool,
    seq: Sequence,
}

impl Publisher {
    /// A publisher for a node in `mode`; `devnet` as for
    /// [`EndpointRules::new`].
    #[must_use]
    pub const fn new(mode: Mode, devnet: bool) -> Self {
        Self::with_clock(mode, devnet, millis)
    }

    /// As [`Publisher::new`], with `clock` giving milliseconds since the
    /// Unix epoch.
    #[must_use]
    pub(crate) const fn with_clock(mode: Mode, devnet: bool, clock: fn() -> u64) -> Self {
        Self {
            mode,
            devnet,
            seq: Sequence::with_clock(clock),
        }
    }

    /// This publisher, signing above `last`, as [`Sequence::resume`].
    #[must_use]
    pub const fn resume(mut self, last: u64) -> Self {
        self.seq = self.seq.resume(last);
        self
    }

    /// The highest `seq` this publisher has signed (or resumed from), for
    /// the node to keep across restarts (see [`Sequence::resume`]).
    #[must_use]
    pub const fn last(&self) -> Option<u64> {
        self.seq.last()
    }

    /// The record of `node` listing `reach`, signed at `now` and expiring
    /// [`TTL`] seconds later, with a `seq` above every one before (see
    /// [`Publisher`]).
    ///
    /// # Errors
    /// [`EndpointError::Invalid`] when a node in client mode lists a direct
    /// address (LP-21-R35), or as [`love_proto::endpoint::sign`].
    pub fn sign<C: ClassicalSigner>(
        &mut self,
        node: &Node<C>,
        reach: &Reach,
        now: u64,
    ) -> Result<Vec<u8>, EndpointError> {
        if self.mode == Mode::Client && reach.direct() {
            return Err(EndpointError::Invalid);
        }
        let seq = self.seq.peek(now);
        let record = endpoint::sign(
            &node.signing,
            &node.net,
            self.devnet,
            reach,
            seq,
            now.saturating_add(TTL),
        )?;
        self.seq.take(seq);
        Ok(record)
    }

    /// Sign the record of `node` listing `reach` at the DHT's time and put
    /// it under the node's key (LP-21-R16, R36). Returns how many servers
    /// stored it.
    ///
    /// # Errors
    /// As [`Publisher::sign`].
    pub async fn publish<C: ClassicalSigner, W: Wire>(
        &mut self,
        node: &Node<C>,
        dht: &Driver<W>,
        reach: &Reach,
    ) -> Result<usize, EndpointError> {
        let record = self.sign(node, reach, dht.now())?;
        Ok(dht.put(endpoint::key(&node.net, &node.id()), record).await)
    }

    /// Sign the Mainline copy of the record of `node` listing `reach` at
    /// `now`, with a `seq` above every record and copy before, and put it
    /// on Mainline (LP-21-R43). Returns how many Mainline nodes stored it.
    ///
    /// # Errors
    /// [`EndpointError::Invalid`] for a node in client mode, which must not
    /// publish a copy (LP-21-R43), or as [`mainline::sign`].
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn publish_mainline<C: ClassicalSigner>(
        &mut self,
        node: &Node<C>,
        dht: &mut Mainline,
        reach: &Reach,
        now: u64,
    ) -> Result<usize, EndpointError> {
        let item = self.sign_mainline(node, reach, now)?;
        Ok(dht.put(&node.net, &item).await)
    }

    /// The Mainline copy of the record of `node` listing `reach`, signed
    /// at `now` with a `seq` above every record and copy before
    /// (LP-21-R43), for the node to store [`Publisher::last`] before it
    /// puts the copy.
    ///
    /// # Errors
    /// As [`Publisher::publish_mainline`].
    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign_mainline<C: ClassicalSigner>(
        &mut self,
        node: &Node<C>,
        reach: &Reach,
        now: u64,
    ) -> Result<mainline::Item, EndpointError> {
        if self.mode == Mode::Client {
            return Err(EndpointError::Invalid);
        }
        let seq = self.seq.peek(now);
        let key = ed25519::SigningKey::from_seed(&Zeroizing::new(node.secret.to_bytes()));
        let item = mainline::sign(
            &key,
            &node.net,
            self.devnet,
            reach,
            seq,
            now.saturating_add(TTL),
        )?;
        self.seq.take(seq);
        Ok(item)
    }
}

impl<W: Wire> Driver<W> {
    /// The endpoint record of `node` on network `net`, if a lookup finds a
    /// valid one (LP-21-R38); `devnet` as for [`EndpointRules::new`].
    pub async fn resolve(&self, net: &NetworkId, devnet: bool, node: &NodeId) -> Option<Resolved> {
        let values = self.get(endpoint::key(net, node)).await;
        endpoint::best(&values, node, net, devnet, self.now())
    }
}

/// What a native node at `addr` can publish in `mode` (LP-21-R35): its
/// endpoint key, its relays and, in server mode only, its direct
/// addresses, leaving out exempt ones unless `devnet` (LP-21-R33) and
/// anything a record cannot carry.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn reach(addr: &EndpointAddr, mode: Mode, devnet: bool) -> Reach {
    let relays = addr
        .relay_urls()
        .map(ToString::to_string)
        .filter(|url| {
            endpoint::relay(url).is_some_and(|(host, _)| devnet || !endpoint::local_host(&host))
        })
        .take(MAX_RELAYS)
        .collect();
    // An IPv4 address and its IPv4-mapped form are one address: list it
    // once, or the record would break LP-21-R31.
    let mut quic = Vec::new();
    let listable = addr
        .ip_addrs()
        .filter(|a| {
            mode == Mode::Server && a.port() != 0 && (devnet || !endpoint::non_global(a.ip()))
        })
        .map(|a| std::net::SocketAddr::new(a.ip().to_canonical(), a.port()));
    for a in listable {
        if quic.len() < MAX_QUIC && !quic.contains(&a) {
            quic.push(a);
        }
    }
    Reach {
        ep: *addr.id.as_bytes(),
        relays,
        quic,
        wt: Vec::new(),
    }
}

/// Where to dial a resolved node (LP-21-R39): its endpoint key, its relays
/// and its QUIC addresses; `None` if its endpoint key is not an Ed25519
/// point.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn dial_addr(resolved: &Resolved) -> Option<EndpointAddr> {
    dial_reach(&resolved.reach)
}

/// Where to dial a node that `reach` lists: its endpoint key, its relays
/// and its QUIC addresses; `None` if its endpoint key is not an Ed25519
/// point.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn dial_reach(reach: &Reach) -> Option<EndpointAddr> {
    let id = EndpointId::from_bytes(&reach.ep).ok()?;
    let relays = reach
        .relays
        .iter()
        .filter_map(|url| url.parse::<RelayUrl>().ok())
        .map(TransportAddr::Relay);
    let direct = reach.quic.iter().copied().map(TransportAddr::Ip);
    Some(EndpointAddr::new(id).with_addrs(relays.chain(direct)))
}

#[cfg(not(target_arch = "wasm32"))]
impl<C: ClassicalSigner> Listener<'_, C> {
    /// What this endpoint can publish in `mode`, as [`reach`] says.
    #[must_use]
    pub fn reach(&self, mode: Mode, devnet: bool) -> Reach {
        reach(&self.addr(), mode, devnet)
    }

    /// Dial a resolved node, pinning its endpoint key and node ID
    /// (LP-21-R39).
    ///
    /// # Errors
    /// [`Error::Tls`] for an endpoint key that is not an Ed25519 point, or
    /// as [`Listener::connect_node`].
    pub async fn connect_resolved(&self, resolved: &Resolved) -> Result<Connection, Error> {
        self.connect_reach(&resolved.reach, &resolved.node).await
    }

    /// Dial `node` where `reach` says, such as a Mainline copy found under
    /// an endpoint key the caller already held for it, pinning that key
    /// and the node ID (LP-21-R39, R44).
    ///
    /// # Errors
    /// As [`Listener::connect_resolved`].
    pub async fn connect_reach(&self, reach: &Reach, node: &NodeId) -> Result<Connection, Error> {
        let addr = dial_reach(reach).ok_or(Error::Tls)?;
        self.connect_node(addr, node).await.map(|(conn, _)| conn)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
