//! Registry carriage between native anchors over QUIC on loopback.

use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use love_crypto::sig::{
    CompositeAlg, CompositeSigningKey, Curve, MlDsaLevel, MlDsaSigningKey, SoftwareEcdsa,
};
use love_proto::{
    records::{Header, Proof},
    schema::Bytes,
};
use love_zk::{
    carriage::{MAX_REQUEST, MAX_RESPONSE},
    epoch::{self, AnchorSet, Finality},
    registry::{Entry, NEVER, Registry},
};

use super::*;
use crate::{
    Error, Network, Node, RelayMap, SecretKey,
    dht::{Contact, MAX_SERVED, Mode, NoAsn},
    endpoint::{EndpointRules, Publisher},
    ladder::Options,
};

type Test = Result<(), Box<dyn std::error::Error>>;

const NET: NetworkId = [43; 32];

/// The epoch length of a mock network (P1.ZK.4).
const E: u64 = 15;

/// The network's first epoch, and the one the test starts in.
const FIRST: u64 = 1000;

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

/// Endpoints bound to IPv4 loopback alone, as in the mailbox tests.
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

fn dht<'a, C: ClassicalSigner>(listener: &'a Listener<'a, C>) -> Driver<&'a Listener<'a, C>> {
    let mut d = Driver::quic(
        listener,
        Mode::Server,
        Box::new(NoAsn),
        Box::new(EndpointRules::new(NET, true)),
    );
    // Every loopback connection falls in one exempt group: let it have
    // every slot, as distinct networks would.
    d.max_served_per_prefix = MAX_SERVED;
    d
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

/// A registration that the stand-in verifier accepts unless `forged`.
fn reg(n: u16, epoch: u64, forged: bool) -> Registration {
    let d = |tag: u8| {
        let mut x = [tag; 32];
        x[..2].copy_from_slice(&n.to_be_bytes());
        x
    };
    Registration {
        hdr: Header {
            v: 1,
            net: NET,
            seq: 0,
            exp: None,
        },
        epoch,
        n_doc: d(1),
        c: d(2),
        issuer: None,
        reg: Proof {
            sys: u64::from(forged),
            pi: Bytes(Vec::new()),
        },
    }
}

/// The anchor of node `n`, among the nodes `all`, with the mock
/// registration verifier (until P1.QA.5), real votes, and `clock`.
fn anchor(
    n: u8,
    all: &[NodeId],
    keys: &[love_proto::records::CompositeKey],
    clock: &Arc<AtomicU64>,
) -> Result<RegistryAnchor, Box<dyn std::error::Error>> {
    let me = node(n.max(1))?.id();
    let signer = signing(n.max(1))?;
    let set = AnchorSet::new(keys);
    let inner = Anchor::new(
        me,
        all.to_vec(),
        Registry::new(E)?,
        Finality::new(set, NET),
        BTreeMap::new(),
        FIRST,
        (
            Box::new(|r: &Registration, _| {
                (r.reg.sys == 0).then_some(Entry {
                    n_doc: r.n_doc,
                    c: r.c,
                    epoch: r.epoch,
                    exp: NEVER,
                    issuer: None,
                })
            }),
            Box::new(move |e, root| epoch::sign(&signer, &NET, e, root).ok()),
            Box::new(|_| 3),
        ),
    );
    let clock = Arc::clone(clock);
    if n == 0 {
        // With the system clock.
        return Ok(RegistryAnchor::new(inner));
    }
    Ok(RegistryAnchor::with_clock(
        inner,
        Box::new(move || clock.load(Ordering::Relaxed)),
    ))
}

#[test]
fn limits_are_those_of_lp_31() {
    // spec: LP-31-R31
    assert_eq!(
        (LIMITS.0 as usize, LIMITS.1 as usize),
        (MAX_REQUEST, MAX_RESPONSE)
    );
}

#[test]
fn a_submit_goes_through_relays_alone() {
    // spec: LP-31-R33
    let direct = Reach {
        ep: [1; 32],
        quic: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 1))],
        ..Reach::default()
    };
    assert_eq!(hop(&direct, false), None);
    assert_eq!(hop(&direct, true), Some(direct.clone()));
    let relayed = Reach {
        relays: vec!["https://relay.invalid".into()],
        wt: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 2))],
        ..direct.clone()
    };
    let only = hop(&relayed, false).unwrap();
    assert_eq!(
        (only.relays, only.quic, only.wt),
        (relayed.relays, Vec::new(), Vec::new())
    );
}

#[test]
fn an_anchor_resets_invalid_requests_and_bounds_what_waits() -> Test {
    // spec: LP-31-R31, LP-31-R33
    let ids: Vec<NodeId> = (1..=4)
        .map(|n| node(n).map(|x| x.id()))
        .collect::<Result<_, _>>()?;
    let keys: Vec<_> = (1..=4)
        .map(|n| node(n).map(|x| x.key()))
        .collect::<Result<_, _>>()?;
    let clock = Arc::new(AtomicU64::new(FIRST * E));
    let a = anchor(1, &ids, &keys, &clock)?;
    assert_eq!(a.protocol(), (PROTOCOL, MAJOR));
    assert_eq!(a.limits(), LIMITS);
    assert_eq!(a.answer(&[0xff], &ids[1], None), None);
    // With the system clock, a submit of the next epoch is taken.
    let real = anchor(0, &ids, &keys, &clock)?;
    let late = RegistryRequest {
        op: op::SUBMIT,
        reg: Some(reg(
            0,
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() / E + 1,
            false,
        )),
        epoch: None,
        prefix: None,
        bits: None,
        after: None,
        as_of: None,
        vote: None,
        key: None,
    };
    let r = real.answer(&late.encode(), &ids[1], None);
    assert_eq!(
        r.map(|b| RegistryResponse::decode(&b).map(|r| r.status)),
        Some(Ok(status::OK))
    );
    // Each submit is passed on to three anchors; what waits stops at its
    // cap.
    for n in 0..=u16::try_from(MAX_OUTBOX / FORWARD)? {
        let submit = RegistryRequest {
            op: op::SUBMIT,
            reg: Some(reg(n, FIRST + 1, false)),
            epoch: None,
            prefix: None,
            bits: None,
            after: None,
            as_of: None,
            vote: None,
            key: None,
        };
        let r = a
            .answer(&submit.encode(), &ids[1], None)
            .map(|b| RegistryResponse::decode(&b).map(|r| r.status));
        assert_eq!(r, Some(Ok(status::OK)));
    }
    assert_eq!(a.outbox().len(), MAX_OUTBOX);
    Ok(())
}

/// Rounds of lookups a helper tries: a busy test machine times out
/// lookups for a while.
const ROUNDS: usize = 10;

/// Look `nodes` up through `carrier` until it knows them all.
async fn resolve_all<C: ClassicalSigner>(
    carrier: &Carrier<'_, C>,
    dht: &Driver<&Listener<'_, C>>,
    nodes: &[NodeId],
) -> usize {
    let mut known = 0;
    for _ in 0..ROUNDS {
        known = carrier.resolve(dht, &NET, true, nodes).await;
        if known == nodes.len() {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    known
}

/// One round of every anchor at time `now`, storing signing records.
async fn round<C: ClassicalSigner>(
    anchors: &[RegistryAnchor],
    carriers: &[Carrier<'_, C>],
    clock: &AtomicU64,
    now: u64,
) {
    clock.store(now, Ordering::Relaxed);
    for (a, c) in anchors.iter().zip(carriers) {
        a.step(c).await;
    }
}

/// What the anchors and a client do once their DHT is up: returns the
/// anchors that took a good submit, a forged one, and one dialled with
/// no relay off a development network.
async fn exchange<C: ClassicalSigner>(
    nodes: &[Node<C>],
    listeners: &[Listener<'_, C>],
    drivers: &[Driver<&Listener<'_, C>>],
    anchors: &[RegistryAnchor],
    clock: &AtomicU64,
    client: &Listener<'_, SoftwareEcdsa>,
) -> Result<[Option<Vec<NodeId>>; 2], Box<dyn std::error::Error>> {
    let ids: Vec<NodeId> = nodes.iter().map(Node::id).collect();
    let seed = Contact {
        node: ids[0],
        ep: *nodes[0].peer().endpoint.as_bytes(),
        addrs: vec![loopback(&listeners[0])],
    };
    for d in drivers {
        d.bootstrap(std::slice::from_ref(&seed)).await;
    }
    for i in 0..nodes.len() {
        publish(&nodes[i], &drivers[i], loopback(&listeners[i])).await?;
    }
    let carriers: Vec<_> = listeners.iter().map(Carrier::new).collect();
    // The last anchor does not know the first yet: what it asks of it
    // gets no answer this round.
    for (i, c) in carriers.iter().enumerate() {
        let wanted = if i == 3 { &ids[1..] } else { &ids[..] };
        assert_eq!(resolve_all(c, &drivers[i], wanted).await, wanted.len());
    }
    let mut resolved = Vec::new();
    for id in &ids {
        resolved.extend(drivers[0].resolve(&NET, true, id).await);
    }
    let good = submit(client, &resolved, &reg(1, FIRST + 1, false), true).await;
    let forged = submit(client, &resolved, &reg(2, FIRST + 1, true), true).await;
    // Off a development network, a client with IP sockets submits nowhere,
    // and one with none cannot reach an anchor directly at all.
    let hidden = submit(client, &resolved, &reg(3, FIRST + 1, false), false).await;
    assert_eq!(hidden, None);
    let only = crate::mailbox::throwaway(Network::Other(NET))?;
    let relayed = Options {
        relay_only: true,
        port_mapping: false,
        ..Options::default()
    };
    let only = only
        .listen_with_options(
            RelayMap::from("https://relay.invalid".parse::<iroh::RelayUrl>()?),
            &relayed,
        )
        .await?;
    assert!(only.endpoint.bound_sockets().is_empty());
    // Relay-only, it may submit anywhere, but anchors that list no relay
    // are not dialled.
    let none = submit(&only, &resolved, &reg(3, FIRST + 1, false), false).await;
    assert_eq!(none, Some(Vec::new()));
    let direct = timeout(
        Duration::from_secs(20),
        submit(&only, &resolved, &reg(3, FIRST + 1, false), true),
    )
    .await;
    assert!(direct.is_err() || direct == Ok(Some(Vec::new())));
    round(anchors, &carriers, clock, FIRST * E + 1).await;
    assert_eq!(
        resolve_all(&carriers[3], &drivers[3], &ids).await,
        ids.len()
    );
    let started = (FIRST + 1) * E;
    for now in [
        started + 1,
        started + E.div_ceil(2),
        started + E.div_ceil(2) + 1,
    ] {
        round(anchors, &carriers, clock, now).await;
    }
    // Rounds go on by themselves too.
    let ran = timeout(
        Duration::from_secs(3),
        anchors[0].run(&carriers[0], Duration::from_millis(10)),
    )
    .await;
    assert!(ran.is_err());
    // An anchor it does not know, or that is not where it says, gives no
    // answer.
    let roots = RegistryRequest {
        op: op::ROOTS,
        reg: None,
        epoch: Some(FIRST + 1),
        prefix: None,
        bits: None,
        after: None,
        as_of: None,
        vote: None,
        key: None,
    };
    assert!(
        Carrier::new(&listeners[0])
            .send(&ids[1], &roots)
            .await
            .is_none()
    );
    let elsewhere = ask(&listeners[0], &resolved[1].reach, &ids[2], &roots).await;
    assert!(elsewhere.is_none());
    links(listeners, &carriers[0], &ids, &resolved, &roots).await;
    rounds(&anchors[0], &carriers[0], &ids, &roots).await;
    // A node with no record is not kept.
    assert_eq!(
        carriers[0]
            .resolve(&drivers[0], &NET, true, &[[7; 32]])
            .await,
        0
    );
    Ok([good, forged])
}

/// The record `carrier` keeps for `node`.
fn resolved_of<C: ClassicalSigner>(carrier: &Carrier<'_, C>, node: NodeId) -> Resolved {
    carrier.peers().get(&node).unwrap().clone()
}

/// What a round leaves for the next: the requests not answered in time.
async fn rounds<C: ClassicalSigner>(
    a: &RegistryAnchor,
    carrier: &Carrier<'_, C>,
    ids: &[NodeId],
    roots: &RegistryRequest,
) {
    let mine = |a: &RegistryAnchor| {
        a.outbox()
            .iter()
            .filter(|(to, r)| *to == ids[1] && r == roots)
            .count()
    };
    let kept = core::mem::take(&mut *a.outbox());
    // Past the round's end, nothing is sent and everything waits.
    a.round.store(0, Ordering::Relaxed);
    *a.outbox() = vec![(ids[1], roots.clone()); 5];
    let start = Instant::now();
    a.step(carrier).await;
    assert!(start.elapsed() < SEND_TIMEOUT);
    assert_eq!(mine(a), 5);
    // An anchor that never answers holds up only its own requests, and
    // only until the round's end; at most LEFT_PER_ANCHOR of them wait.
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let ghost = node(9).unwrap();
    let mut nowhere = resolved_of(carrier, ids[1]);
    nowhere.node = ghost.id();
    nowhere.reach.ep = *ghost.peer().endpoint.as_bytes();
    nowhere.reach.quic = vec![silent.local_addr().unwrap()];
    nowhere.reach.relays.clear();
    carrier.know(nowhere);
    a.round.store(2000, Ordering::Relaxed);
    let mut out = vec![(ghost.id(), roots.clone()); LEFT_PER_ANCHOR + 1];
    out.push((ids[2], roots.clone()));
    *a.outbox() = out;
    let start = Instant::now();
    a.step(carrier).await;
    assert!(start.elapsed() < SEND_TIMEOUT);
    let left = |a: &RegistryAnchor, to| {
        a.outbox()
            .iter()
            .filter(|(t, r)| *t == to && r == roots)
            .count()
    };
    assert_eq!((left(a, ghost.id()), left(a, ids[2])), (LEFT_PER_ANCHOR, 0));
    a.round.store(millis(ROUND), Ordering::Relaxed);
    // With nothing to send, a round ends at once.
    a.outbox().clear();
    let start = Instant::now();
    a.step(carrier).await;
    assert!(start.elapsed() < SEND_TIMEOUT);
    // Within the round, one anchor's requests all go, one after another:
    // a catch-up's many fetches to one signer.
    *a.outbox() = vec![(ids[1], roots.clone()); 12];
    a.step(carrier).await;
    assert_eq!(mine(a), 0);
    *a.outbox() = kept;
}

/// What [`Carrier::send`] does with a kept connection that fails and with
/// an anchor that is not where it says.
async fn links<C: ClassicalSigner>(
    listeners: &[Listener<'_, C>],
    carrier: &Carrier<'_, C>,
    ids: &[NodeId],
    resolved: &[Resolved],
    roots: &RegistryRequest,
) {
    // A connection kept that fails is dialled again; an anchor that is
    // not where it says is not reached.
    let fresh = Carrier::new(&listeners[0]);
    assert!(!fresh.knows(&ids[1]) && carrier.knows(&ids[1]));
    let told = Carrier::new(&listeners[0]);
    told.know(resolved[1].clone());
    assert!(told.knows(&ids[1]));
    // A request answered first, so that a connection is kept.
    tokio::time::sleep(SEND_TIMEOUT).await;
    assert!(carrier.send(&ids[1], roots).await.is_some());
    let kept = Arc::clone(carrier.conns().get(&ids[1]).unwrap());
    kept.lock()
        .await
        .conn
        .as_ref()
        .unwrap()
        .conn
        .close(VarInt::from_u32(0), b"");
    assert!(carrier.send(&ids[1], roots).await.is_some());
    // One the anchor would no longer answer on is not used: after too many
    // streams, a pause or too long.
    let long = tokio::time::Instant::now()
        .checked_sub(KEPT_LIFETIME)
        .unwrap();
    for spoil in [0, 1, 2] {
        {
            let mut link = kept.lock().await;
            let k = link.conn.as_mut().unwrap();
            match spoil {
                0 => k.streams = crate::dht::MAX_STREAMS,
                1 => k.used = long,
                _ => k.opened = long,
            }
            assert!(!k.fresh());
        }
        assert!(carrier.send(&ids[1], roots).await.is_some());
        assert!(kept.lock().await.conn.as_ref().unwrap().fresh());
    }
    // Each request on a kept connection counts one stream more.
    let streams = |l: &Link| l.conn.as_ref().unwrap().streams;
    let before = streams(&*kept.lock().await);
    assert!(carrier.send(&ids[1], roots).await.is_some());
    assert_eq!(streams(&*kept.lock().await), before + 1);
    let mut wrong = resolved[1].clone();
    wrong.node = ids[2];
    fresh.peers().insert(ids[2], wrong);
    assert!(fresh.send(&ids[2], roots).await.is_none());
    // Down for a while: not dialled again at once.
    let again = std::time::Instant::now();
    assert!(fresh.send(&ids[2], roots).await.is_none());
    assert!(again.elapsed() < Duration::from_secs(1));
    let link = Arc::clone(fresh.conns().get(&ids[2]).unwrap());
    let until = link.lock().await.down_until.unwrap();
    assert!(until > Instant::now());
    // Even where it is now found, it is not tried before that time...
    fresh.know(resolved[2].clone());
    assert!(fresh.send(&ids[2], roots).await.is_none());
    // ...and is from then on.
    link.lock().await.down_until = Some(Instant::now());
    assert!(fresh.send(&ids[2], roots).await.is_some());
}

// spec: LP-31-R31, LP-31-R33, LP-31-R35, LP-31-R36
#[tokio::test]
async fn native_anchors_agree_on_final_roots_over_quic() -> Test {
    let nodes = (1..=4).map(node).collect::<Result<Vec<_>, _>>()?;
    let ids: Vec<NodeId> = nodes.iter().map(Node::id).collect();
    let keys: Vec<_> = nodes.iter().map(Node::key).collect();
    let mut listeners = Vec::new();
    for n in &nodes {
        listeners.push(n.listen_with_options(RelayMap::empty(), &local()).await?);
    }
    let drivers: Vec<_> = listeners.iter().map(dht).collect();
    let clock = Arc::new(AtomicU64::new(FIRST * E));
    let anchors = (1..=4)
        .map(|n| anchor(n, &ids, &keys, &clock))
        .collect::<Result<Vec<_>, _>>()?;
    let thrown = crate::mailbox::throwaway(Network::Other(NET))?;
    let client = thrown
        .listen_with_options(RelayMap::empty(), &local())
        .await?;
    let test = exchange(&nodes, &listeners, &drivers, &anchors, &clock, &client);
    let services: Vec<[&dyn Service; 1]> = anchors.iter().map(|a| [a as &dyn Service]).collect();
    let [good, forged] = tokio::select! {
        e = drivers[0].serve_with(&services[0]) => Err(e.into()),
        e = drivers[1].serve_with(&services[1]) => Err(e.into()),
        e = drivers[2].serve_with(&services[2]) => Err(e.into()),
        e = drivers[3].serve_with(&services[3]) => Err(e.into()),
        t = test => t,
    }?;
    assert_eq!(good, Some(ids[..3].to_vec()));
    assert_eq!(forged, Some(Vec::new()));
    // Every anchor holds the registration, and all agree on the final
    // root of its epoch.
    let finals: Vec<_> = anchors
        .iter()
        .map(|a| {
            a.with_anchor(|x| {
                (
                    x.final_root(FIRST + 1),
                    x.registrations(FIRST + 1).map(BTreeMap::len),
                )
            })
        })
        .collect();
    assert!(finals[0].0.is_some());
    assert!(finals.iter().all(|f| *f == (finals[0].0, Some(1))));
    Ok(())
}
