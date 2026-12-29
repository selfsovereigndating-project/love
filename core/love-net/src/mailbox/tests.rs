//! Mailboxes between native nodes over QUIC on loopback.

use std::{
    net::{Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};

use love_crypto::sig::{
    CompositeAlg, CompositeSigningKey, Curve, MlDsaLevel, MlDsaSigningKey, SoftwareEcdsa,
};
use love_mailbox::{
    client::{Courier, Owner, deliver},
    place::rank,
    store::{Limits, Open},
    wire::{InboxKey, Request, Signer},
};
use love_proto::{
    endpoint::Reach,
    records::{MailboxEnvelope, NetworkId},
    schema::Bytes,
};

use super::*;
use crate::{
    ClassicalSigner, Error, Network, Node, RelayMap, SecretKey,
    dht::{Answer, Contact, Driver, Mode, NoAsn, Wire},
    endpoint::{EndpointRules, Publisher},
};

type Test = Result<(), Box<dyn std::error::Error>>;

const NET: NetworkId = [42; 32];

fn signing(n: u8) -> Result<CompositeSigningKey<SoftwareEcdsa>, Box<dyn std::error::Error>> {
    Ok(CompositeSigningKey::new(
        CompositeAlg::MlDsa65P384,
        MlDsaSigningKey::from_seed(MlDsaLevel::MlDsa65, &[n; 32]),
        SoftwareEcdsa::from_scalar(Curve::P384, &[n; 48])?,
    )?)
}

fn node(n: u8) -> Result<Node<SoftwareEcdsa>, Box<dyn std::error::Error>> {
    Ok(Node::new(
        SecretKey::from_bytes(&[n; 32]),
        signing(n)?,
        Network::Other(NET),
    )?)
}

/// Endpoints bound to IPv4 loopback alone, so that a CI machine's other
/// interfaces give no QUIC paths, and no DHT contact addresses, off
/// loopback: on CI the sender's lookups found the anchors once, then none.
fn local() -> Options {
    Options {
        port_mapping: false,
        bind: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
        ..Options::default()
    }
}

fn loopback<C: ClassicalSigner>(listener: &Listener<'_, C>) -> SocketAddr {
    let port = listener.endpoint.bound_sockets()[0].port();
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

fn dht<'a, C: ClassicalSigner>(
    listener: &'a Listener<'a, C>,
    mode: Mode,
) -> Driver<&'a Listener<'a, C>> {
    Driver::quic(
        listener,
        mode,
        Box::new(NoAsn),
        Box::new(EndpointRules::new(NET, true)),
    )
}

fn anchor<C: ClassicalSigner>(node: &Node<C>, providing: bool) -> Anchor {
    let anchor = Anchor::new(
        Mailboxes::new(NET, node.id(), Limits::default()),
        Box::new(Open),
    );
    anchor.set_providing(providing);
    anchor
}

/// The time, read apart from the anchor's clock.
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn envelope(to: [u8; 32], fill: u8) -> MailboxEnvelope {
    MailboxEnvelope {
        to,
        exp: now() + 3600,
        body: Bytes(vec![fill; 2048]),
    }
}

/// A courier on loopback, resolving through `dht`.
async fn courier<W: Wire>(dht: &Driver<W>) -> Result<QuicCourier<'_, W>, Error> {
    QuicCourier::new(Network::Other(NET), RelayMap::empty(), &local(), dht, true).await
}

/// Publish the endpoint record of `node` at `addr` through `dht`.
async fn publish<C: ClassicalSigner>(
    node: &Node<C>,
    dht: &Driver<&Listener<'_, C>>,
    addr: SocketAddr,
) -> Result<usize, Error> {
    let reach = Reach {
        ep: *node.peer().endpoint.as_bytes(),
        quic: vec![addr],
        ..Reach::default()
    };
    Publisher::new(Mode::Server, true)
        .publish(node, dht, &reach)
        .await
        .or(Err(Error::Binding))
}

/// An anchor's service that notes the node ID of every connection that
/// sends it a request.
struct Seen<'a> {
    anchor: &'a Anchor,
    peers: std::sync::Mutex<Vec<NodeId>>,
}

impl Service for Seen<'_> {
    fn protocol(&self) -> (&str, u32) {
        self.anchor.protocol()
    }

    fn limits(&self) -> (u32, u32) {
        self.anchor.limits()
    }

    fn answer(&self, request: &[u8], peer: &NodeId, from: Option<Prefix>) -> Option<Vec<u8>> {
        self.peers.lock().map(|mut p| p.push(*peer)).ok();
        self.anchor.answer(request, peer, from)
    }
}

/// Rounds of lookups and requests a helper tries, and the pause between
/// them: a slow, busy test machine times out lookups for a while. All the
/// helpers of one test stop trying again after [`SETTLE`] in all, so that
/// a broken build fails well within a mutation test's timeout.
const ROUNDS: usize = 10;
const PAUSE: Duration = Duration::from_secs(1);
const SETTLE: Duration = Duration::from_mins(1);

/// What the sender's DHT knows after a round of lookups that found only
/// `found` anchors, for the failure message: the time left, its table and how
/// many records a lookup of each anchor's key returns.
async fn state<C: ClassicalSigner>(
    dht: &Driver<&Listener<'_, C>>,
    ranking: &[NodeId],
    found: usize,
    until: Instant,
) -> String {
    let left = until.saturating_duration_since(Instant::now());
    let contacts: Vec<_> = dht
        .closest(&[0; 32], 16)
        .iter()
        .map(|c| (c.node[0], c.addrs.clone()))
        .collect();
    let mut values = Vec::new();
    for n in ranking {
        values.push(dht.get(love_proto::endpoint::key(&NET, n)).await.len());
    }
    format!(
        "found {found}, {left:?} left, table {} {contacts:?}, values {values:?}",
        dht.len()
    )
}

/// Pause before another round; whether there is time left for one.
async fn pause(until: Instant) -> bool {
    tokio::time::sleep(PAUSE).await;
    Instant::now() < until
}

/// Store `envelope` with a courier of its own (LP-51-R18), with
/// `dht` to resolve the anchors of `ranking`: how many of them it found,
/// where it stored it and whether it still knows where `probe` are.
/// Storing again is safe (LP-51-R12): it retries when a busy test machine
/// let a lookup or a request time out.
async fn store<C: ClassicalSigner>(
    dht: &Driver<&Listener<'_, C>>,
    ranking: &[NodeId],
    envelope: &MailboxEnvelope,
    probe: [NodeId; 2],
    until: Instant,
) -> Result<(usize, Vec<NodeId>, [bool; 2], Vec<String>), Box<dyn std::error::Error>> {
    let courier = courier(dht).await?;
    // All but one have records; on a loaded machine lookups time out, so
    // look up again, after a pause, until they all answer.
    let mut known = 0;
    let mut notes = Vec::new();
    for _ in 0..ROUNDS {
        known = courier.resolve(ranking).await;
        if known == ranking.len() - 1 {
            break;
        }
        notes.push(state(dht, ranking, known, until).await);
        if !pause(until).await {
            break;
        }
    }
    let mut on = deliver(&courier, ranking, envelope).await;
    // What the first attempt left it knowing.
    let cached = {
        let cache = courier.cache();
        probe.map(|n| cache.contains_key(&n))
    };
    // How many anchors each attempt knew and stored on, for the failure
    // message.
    notes.push(format!("stored {}", on.len()));
    for _ in 1..ROUNDS {
        if on.len() == 3 {
            break;
        }
        if !pause(until).await {
            break;
        }
        let found = courier.resolve(ranking).await;
        on = deliver(&courier, ranking, envelope).await;
        if found < ranking.len() - 1 {
            notes.push(state(dht, ranking, found, until).await);
        }
        notes.push(format!("stored {}", on.len()));
    }
    Ok((known, on, cached, notes))
}

/// Fetch the inbox of `key` from its anchors through a throwaway courier on
/// `dht`, and ack, until `anchors` hold nothing, as an owner does when a
/// busy machine let a request time out; fetching and acking again are safe
/// (LP-51-R13, R14). Returns the envelopes and how many copies were
/// deleted.
async fn drain<C: ClassicalSigner>(
    dht: &Driver<&Listener<'_, C>>,
    key: &InboxKey<SoftwareEcdsa>,
    ranking: &[NodeId],
    anchors: &[Anchor],
    until: Instant,
) -> Result<(Vec<MailboxEnvelope>, u64), Box<dyn std::error::Error>> {
    let owner = courier(dht).await?;
    let mut inbox = Owner::new();
    let mut received = Vec::new();
    let mut deleted = 0;
    for _ in 0..ROUNDS {
        owner.resolve(ranking).await;
        let batch = inbox.fetch(&owner, key, ranking, now()).await;
        deleted += inbox.ack(&owner, key, &batch, now()).await;
        received.extend(batch.envelopes);
        if anchors.iter().all(|a| a.with_mailboxes(|m| m.is_empty())) {
            break;
        }
        if !pause(until).await {
            break;
        }
    }
    Ok((received, deleted))
}

// spec: LP-51-R8, LP-51-R18, LP-21-R38
#[tokio::test]
async fn a_sender_and_an_owner_exchange_envelopes_through_anchors() -> Test {
    // Node 1 owns the inbox, node 2 sends, nodes 3 to 6 are anchors, of
    // which node 6 no longer provides a shard.
    let nodes = (1..=6).map(node).collect::<Result<Vec<_>, _>>()?;
    let mut listeners = Vec::new();
    for n in &nodes {
        listeners.push(n.listen_with_options(RelayMap::empty(), &local()).await?);
    }
    let modes = [
        Mode::Client,
        Mode::Client,
        Mode::Server,
        Mode::Server,
        Mode::Server,
        Mode::Server,
    ];
    let drivers: Vec<_> = listeners
        .iter()
        .zip(modes)
        .map(|(l, m)| {
            // Every loopback connection falls in one exempt group: let it
            // have every slot, as distinct networks would.
            let mut d = dht(l, m);
            d.max_served_per_prefix = crate::dht::MAX_SERVED;
            d
        })
        .collect();
    let anchors: Vec<_> = (2..6).map(|i| anchor(&nodes[i], i != 5)).collect();
    let key = InboxKey::new(NET, signing(100)?)?;
    let (first, second) = (envelope(key.address(), 1), envelope(key.address(), 2));
    // A node that published no endpoint record ranks among the anchors, and
    // one whose record names another node's address.
    let gone = node(7)?.id();
    let moved = node(8)?;
    let mut providers: Vec<_> = nodes[2..].iter().map(Node::id).collect();
    providers.extend([gone, moved.id()]);
    let ranking = rank(&NET, &key.address(), &providers);

    let until = Instant::now() + SETTLE;
    let test = async {
        let seed = Contact {
            node: nodes[2].id(),
            ep: *nodes[2].peer().endpoint.as_bytes(),
            addrs: vec![loopback(&listeners[2])],
        };
        for d in &drivers {
            d.bootstrap(std::slice::from_ref(&seed)).await;
        }
        for i in 2..6 {
            publish(&nodes[i], &drivers[i], loopback(&listeners[i])).await?;
        }
        publish(&moved, &drivers[2], loopback(&listeners[2])).await?;
        let probe = [moved.id(), nodes[2].id()];
        let (known, on_first, cached, tried_first) =
            store(&drivers[1], &ranking, &first, probe, until).await?;
        let (_, on_second, _, tried_second) =
            store(&drivers[1], &ranking, &second, probe, until).await?;
        let stored = [on_first, on_second];
        let tried = [tried_first, tried_second];
        let (received, deleted) = drain(&drivers[0], &key, &ranking, &anchors, until).await?;
        Ok::<_, Box<dyn std::error::Error>>((known, stored, received, deleted, cached, tried))
    };
    let seen: Vec<_> = anchors
        .iter()
        .map(|anchor| Seen {
            anchor,
            peers: std::sync::Mutex::default(),
        })
        .collect();
    let services: Vec<[&dyn Service; 1]> = seen.iter().map(|s| [s as &dyn Service]).collect();
    let (known, stored, received, deleted, cached, tried) = tokio::select! {
        e = drivers[2].serve_with(&services[0]) => Err(e.into()),
        e = drivers[3].serve_with(&services[1]) => Err(e.into()),
        e = drivers[4].serve_with(&services[2]) => Err(e.into()),
        e = drivers[5].serve_with(&services[3]) => Err(e.into()),
        t = test => t,
    }?;
    assert_eq!(known, ranking.len() - 1);
    // The courier forgets where an anchor it could not reach was.
    assert_eq!(cached, [false, true]);
    // Each envelope lands on the three anchors that provide a shard.
    let expected: Vec<_> = ranking
        .iter()
        .filter(|n| ![gone, moved.id(), nodes[5].id()].contains(n))
        .copied()
        .collect();
    assert_eq!(
        stored,
        [expected.clone(), expected],
        "per round: {tried:#?}"
    );
    assert_eq!(received, [first, second]);
    assert_eq!(deleted, 6);
    for a in &anchors {
        assert!(a.with_mailboxes(|m| m.is_empty()));
    }
    // No anchor saw the sender's or the owner's node ID.
    let peers: Vec<NodeId> = seen
        .iter()
        .flat_map(|s| s.peers.lock().map(|p| p.clone()).unwrap_or_default())
        .collect();
    assert!(peers.len() >= 6);
    assert!(!peers.contains(&nodes[0].id()) && !peers.contains(&nodes[1].id()));
    // They saw one identity for each envelope and one for the inbox.
    let identities: std::collections::HashSet<_> = peers.iter().collect();
    assert_eq!(identities.len(), 3);
    Ok(())
}

// spec: LP-51-R8
#[test]
fn an_anchor_that_provides_no_shard_does_not_answer() -> Test {
    let anchor = anchor(&node(1)?, false);
    assert_eq!(anchor.protocol(), (PROTOCOL, MAJOR));
    assert_eq!(anchor.limits(), (MAX_REQUEST, MAX_RESPONSE));
    let key = InboxKey::new(NET, signing(100)?)?;
    let request = love_mailbox::wire::Request::Store(envelope(key.address(), 1)).encode();
    assert!(!anchor.providing());
    assert_eq!(anchor.answer(&request, &[0; 32], None), None);
    anchor.set_providing(true);
    assert!(anchor.answer(&request, &[0; 32], None).is_some());
    assert_eq!(anchor.with_mailboxes(|m| m.len()), 1);
    Ok(())
}

// spec: LP-51-R18
#[tokio::test]
async fn a_courier_carries_one_envelope_or_one_inbox() -> Test {
    let a = node(1)?;
    let la = a.listen_with_options(RelayMap::empty(), &local()).await?;
    let dht = dht(&la, Mode::Client);
    let (key, other) = (
        InboxKey::new(NET, signing(100)?)?,
        InboxKey::new(NET, signing(101)?)?,
    );
    let store = |fill| Request::Store(envelope(key.address(), fill)).encode();
    let fetch = |k: &InboxKey<SoftwareEcdsa>| {
        k.auth(&[9; 32], now())
            .map(|auth| Request::Fetch(auth).encode())
            .ok_or("no auth")
    };
    // A sender's courier stores one envelope, on as many anchors as it
    // needs, and nothing else.
    let sending = courier(&dht).await?;
    assert!(sending.admits(&store(1)));
    assert!(sending.admits(&store(1)));
    assert!(!sending.admits(&store(2)));
    assert!(!sending.admits(&fetch(&key)?));
    // An owner's courier fetches and acks one inbox.
    let fetching = courier(&dht).await?;
    assert!(fetching.admits(&fetch(&key)?));
    let auth = key.auth(&[9; 32], now()).ok_or("no auth")?;
    assert!(fetching.admits(&Request::Ack(auth, vec![[1; 32]]).encode()));
    assert!(!fetching.admits(&fetch(&other)?));
    assert!(!fetching.admits(&store(1)));
    // Requests it cannot read bind nothing.
    let fresh = courier(&dht).await?;
    assert!(!fresh.admits(b"junk"));
    assert!(!fresh.admits(&Request::Fetch(vec![0]).encode()));
    assert!(fresh.admits(&store(3)));
    // Each has an identity of its own, which it dials under and which is
    // not the requester's.
    let ids = [&sending, &fetching, &fresh].map(|c| {
        let listener = c.listener();
        assert_eq!(listener.endpoint.id(), c.node.peer().endpoint);
        assert_eq!(listener.node.id(), c.node.id());
        c.node.id()
    });
    assert!(!ids.contains(&a.id()));
    assert_eq!(
        ids.iter().collect::<std::collections::HashSet<_>>().len(),
        3
    );
    // It sends nothing to an anchor it has not resolved, nor looks it up.
    assert_eq!(fresh.send(&[9; 32], &store(3)).await, None);
    assert_eq!(fresh.send(&[9; 32], b"junk").await, None);
    Ok(())
}

#[tokio::test]
async fn a_courier_whose_endpoint_cannot_bind_is_an_error() -> Test {
    let wire = Recorder::default();
    let dht = Driver::new(
        &wire,
        [7; 32],
        Mode::Client,
        Box::new(NoAsn),
        Box::new(crate::dht::NoRules),
        Box::new(now),
    );
    // No IP socket and no relay: the endpoint has no transport.
    let nowhere = Options {
        relay_only: true,
        ..local()
    };
    let made = QuicCourier::new(Network::Other(NET), RelayMap::empty(), &nowhere, &dht, true).await;
    assert!(matches!(made, Err(Error::Io)));
    Ok(())
}

/// A wire that answers pings, notes the order in which the keys of
/// lookups first reach it and the most lookups in flight at once, and
/// answers nothing else.
#[derive(Default)]
struct Recorder {
    order: std::sync::Mutex<Vec<love_proto::dht::Id>>,
    flying: std::sync::Mutex<Vec<love_proto::dht::Id>>,
    most: std::sync::atomic::AtomicUsize,
}

impl Wire for Recorder {
    async fn send(&self, _: &Contact, request: &[u8]) -> Result<Answer, Error> {
        let key = match love_proto::dht::Request::decode(request) {
            Ok(love_proto::dht::Request::Ping) => {
                return Ok(Answer {
                    response: love_proto::dht::Response::Pong.encode(),
                    from: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 9))),
                });
            }
            Ok(love_proto::dht::Request::Get(key)) => key,
            _ => return Err(Error::Timeout),
        };
        {
            let mut order = self.order.lock().map_err(|_| Error::Io)?;
            if !order.contains(&key) {
                order.push(key);
            }
            let mut flying = self.flying.lock().map_err(|_| Error::Io)?;
            flying.push(key);
            let distinct = flying
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len();
            self.most
                .fetch_max(distinct, std::sync::atomic::Ordering::Relaxed);
        }
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        let mut flying = self.flying.lock().map_err(|_| Error::Io)?;
        if let Some(at) = flying.iter().position(|k| *k == key) {
            flying.swap_remove(at);
        }
        Err(Error::Timeout)
    }
}

#[tokio::test]
async fn a_courier_looks_up_anchors_in_node_id_order_a_few_at_once() -> Test {
    let wire = Recorder::default();
    let dht = Driver::new(
        &wire,
        [7; 32],
        Mode::Client,
        Box::new(NoAsn),
        Box::new(crate::dht::NoRules),
        Box::new(now),
    );
    let seed = Contact {
        node: [1; 32],
        ep: [2; 32],
        addrs: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 9))],
    };
    assert_eq!(dht.bootstrap(&[seed]).await, 1);
    let courier = courier(&dht).await?;
    // A ranking in an order of its own.
    let ranking = [[9; 32], [3; 32], [200; 32], [4; 32], [60; 32]];
    assert_eq!(courier.resolve(&ranking).await, 0);
    let mut sorted = ranking;
    sorted.sort_unstable();
    let keys: Vec<_> = sorted
        .iter()
        .map(|n| love_proto::endpoint::key(&NET, n))
        .collect();
    assert_eq!(*wire.order.lock().map_err(|_| "poisoned")?, keys);
    assert_eq!(
        wire.most.load(std::sync::atomic::Ordering::Relaxed),
        LOOKUPS
    );
    Ok(())
}
