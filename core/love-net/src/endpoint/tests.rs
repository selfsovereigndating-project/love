//! Endpoint records over the DHT, on real QUIC endpoints over loopback.

use std::{
    cell::Cell,
    future::Future,
    net::{Ipv4Addr, SocketAddr},
};

use love_crypto::sig::{
    CompositeAlg, CompositeSigningKey, Curve, MlDsaLevel, MlDsaSigningKey, SoftwareEcdsa,
};
use love_proto::endpoint::check;

use super::*;
use crate::{
    Network, RelayMap, SecretKey,
    dht::{Contact, NoAsn, Store},
    mainline::tests::Testnet,
};

type Test = Result<(), Box<dyn std::error::Error>>;

const NET: NetworkId = [42; 32];
const NOW: u64 = 1_800_000_000;
/// The test clock's start, in milliseconds, and the `seq` it gives.
const MS: u64 = NOW * 1000;
const SEQ: u64 = MS * SEQ_PER_MS;

thread_local! {
    static CLOCK: Cell<u64> = const { Cell::new(MS) };
}

/// A clock each test thread sets for itself.
fn clock() -> u64 {
    CLOCK.with(Cell::get)
}

fn set_clock(ms: u64) {
    CLOCK.with(|c| c.set(ms));
}

fn node(n: u8) -> Result<Node<SoftwareEcdsa>, Box<dyn std::error::Error>> {
    let signing = CompositeSigningKey::new(
        CompositeAlg::MlDsa65P384,
        MlDsaSigningKey::from_seed(MlDsaLevel::MlDsa65, &[n; 32]),
        SoftwareEcdsa::from_scalar(Curve::P384, &[n; 48])?,
    )?;
    Ok(Node::new(
        SecretKey::from_bytes(&[n; 32]),
        signing,
        Network::Other(NET),
    )?)
}

fn ep<C: ClassicalSigner>(node: &Node<C>) -> [u8; 32] {
    *node.peer().endpoint.as_bytes()
}

fn relays_only<C: ClassicalSigner>(node: &Node<C>) -> Reach {
    Reach {
        ep: ep(node),
        relays: vec!["https://relay.example/".to_owned()],
        ..Reach::default()
    }
}

fn server_reach<C: ClassicalSigner>(node: &Node<C>) -> Reach {
    Reach {
        quic: vec![SocketAddr::from(([203, 0, 113, 1], 4433))],
        ..relays_only(node)
    }
}

// spec: LP-21-R37
#[test]
fn the_rules_store_a_record_only_under_its_nodes_key() -> Test {
    let b = node(2)?;
    set_clock(MS);
    let mut publisher = Publisher::with_clock(Mode::Server, false, clock);
    let first = publisher.sign(&b, &server_reach(&b), NOW)?;
    let second = publisher.sign(&b, &server_reach(&b), NOW)?;
    let rules = EndpointRules::new(NET, false);
    let key = endpoint::key(&NET, &b.id());
    assert_eq!(
        rules.check(&key, &first, NOW),
        Some(Accepted {
            slot: b.id(),
            seq: SEQ,
            expires: NOW + TTL,
        })
    );
    assert_eq!(rules.check(&[0; 32], &first, NOW), None);
    assert_eq!(rules.check(&key, b"junk", NOW), None);
    assert_eq!(rules.check(&key, &first, NOW + TTL + 300), None);
    assert_eq!(
        EndpointRules::new([1; 32], false).check(&key, &first, NOW),
        None
    );
    // In a store: one slot per node, the higher seq wins.
    let mut store = Store::default();
    assert!(store.put(&rules, key, second.clone(), NOW));
    assert!(!store.put(&rules, key, first, NOW));
    assert_eq!(store.get(&key, NOW), vec![second]);
    Ok(())
}

// spec: LP-21-R35
#[test]
fn a_client_publishes_only_relays_and_seq_increases() -> Test {
    let a = node(1)?;
    let mut client = Publisher::with_clock(Mode::Client, false, clock);
    assert_eq!(
        client.sign(&a, &server_reach(&a), NOW),
        Err(EndpointError::Invalid)
    );
    let wt = Reach {
        wt: vec![SocketAddr::from(([203, 0, 113, 1], 443))],
        ..relays_only(&a)
    };
    assert_eq!(client.sign(&a, &wt, NOW), Err(EndpointError::Invalid));
    let mut seqs = Vec::new();
    for (now, ms) in [
        (NOW, MS),
        (NOW, MS),
        (NOW - 10, MS - 10_000),
        (NOW + 5, MS + 5),
    ] {
        set_clock(ms);
        let record = check(&client.sign(&a, &relays_only(&a), now)?, &NET, false, now)?;
        assert_eq!((record.node, record.exp), (a.id(), now + TTL));
        seqs.push(record.seq);
    }
    // Later ones count from `now` in seconds, or from the clock when it is
    // earlier, as here.
    assert_eq!(seqs, [SEQ, SEQ + 1, SEQ + 2, SEQ + 5 * SEQ_PER_MS]);
    assert_eq!(client.last(), Some(SEQ + 5 * SEQ_PER_MS));
    // A refused record does not use up a seq.
    set_clock(MS);
    let mut server = Publisher::with_clock(Mode::Server, false, clock);
    assert_eq!(
        server.sign(&a, &Reach::default(), NOW),
        Err(EndpointError::Invalid)
    );
    let record = check(&server.sign(&a, &server_reach(&a), NOW)?, &NET, false, NOW)?;
    assert_eq!(record.seq, SEQ);
    Ok(())
}

// spec: LP-21-R35
#[test]
fn a_publisher_started_again_signs_above_every_record_before() -> Test {
    let a = node(1)?;
    let sign = |p: &mut Publisher| -> Result<u64, Box<dyn std::error::Error>> {
        Ok(check(&p.sign(&a, &relays_only(&a), NOW)?, &NET, false, NOW)?.seq)
    };
    // A burst of records within one millisecond...
    set_clock(MS);
    let mut first = Publisher::with_clock(Mode::Client, false, clock);
    let burst = [sign(&mut first)?, sign(&mut first)?, sign(&mut first)?];
    assert_eq!(burst, [SEQ, SEQ + 1, SEQ + 2]);
    // ...then a restart a millisecond later, within the same second.
    set_clock(MS + 1);
    let mut again = Publisher::with_clock(Mode::Client, false, clock);
    assert_eq!(again.last(), None);
    let restarted = sign(&mut again)?;
    assert!(restarted > SEQ + 2);
    // After the clock steps back, a node that kept its last seq stays
    // above it...
    set_clock(MS - 60_000);
    let mut resumed = Publisher::with_clock(Mode::Client, false, clock).resume(restarted);
    assert_eq!(resumed.last(), Some(restarted));
    assert_eq!(sign(&mut resumed)?, restarted + 1);
    // ...and counts from the whole seconds of `now`, not the system clock.
    set_clock(MS + 10_000);
    let mut later = Publisher::with_clock(Mode::Client, false, clock).resume(restarted);
    let mut at = |now: u64| check(&later.sign(&a, &relays_only(&a), now)?, &NET, false, now);
    assert_eq!(at(NOW + 7)?.seq, (NOW + 7) * 1000 * SEQ_PER_MS);
    assert_eq!(at(NOW + 7)?.seq, (NOW + 7) * 1000 * SEQ_PER_MS + 1);
    // A stored value at or above i64::MAX is corrupt: it is ignored.
    set_clock(MS);
    let top = (u64::MAX >> 1) - 1;
    let mut highest = Publisher::with_clock(Mode::Client, false, clock).resume(top);
    assert_eq!(sign(&mut highest)?, u64::MAX >> 1);
    let mut corrupt = Publisher::with_clock(Mode::Client, false, clock).resume(u64::MAX >> 1);
    assert_eq!(corrupt.last(), None);
    assert_eq!(sign(&mut corrupt)?, SEQ);
    // A `now` ahead of the system clock cannot push seq past it, so a
    // restart a millisecond later still lands above.
    set_clock(MS);
    let mut ahead = Publisher::with_clock(Mode::Client, false, clock);
    let fast = |p: &mut Publisher| -> Result<u64, Box<dyn std::error::Error>> {
        Ok(check(
            &p.sign(&a, &relays_only(&a), NOW + 10)?,
            &NET,
            false,
            NOW + 10,
        )?
        .seq)
    };
    assert_eq!([fast(&mut ahead)?, fast(&mut ahead)?], [SEQ, SEQ + 1]);
    set_clock(MS + 1);
    let mut after = Publisher::with_clock(Mode::Client, false, clock);
    assert!(fast(&mut after)? > SEQ + 1);
    // A clock that cannot be read gives 0: the first seq counts from `now`.
    set_clock(0);
    let mut unread = Publisher::with_clock(Mode::Client, false, clock);
    assert_eq!(sign(&mut unread)?, SEQ);
    // The real clock counts milliseconds since the epoch (between 2023
    // and 2286), here with `now` at 0 so that it alone sets the first seq.
    let mut real = Publisher::new(Mode::Client, false);
    let first = check(&real.sign(&a, &relays_only(&a), 0)?, &NET, false, 0)?.seq;
    assert!(first > 1_700_000_000_000 * SEQ_PER_MS);
    assert!(first < 10_000_000_000_000 * SEQ_PER_MS);
    Ok(())
}

// spec: LP-21-R33, LP-21-R35
#[test]
fn a_native_node_publishes_what_a_record_can_carry() -> Test {
    let a = node(1)?;
    let id = a.peer().endpoint;
    let urls = [
        "https://relay.example/",
        "http://plain.example/",
        "https://127.0.0.1:3340/",
        "https://relay.local/",
    ];
    let mut addr = EndpointAddr::new(id);
    for url in urls {
        addr = addr.with_relay_url(url.parse()?);
    }
    for ip in [
        "203.0.113.1:1",
        "127.0.0.1:2",
        "[::ffff:203.0.113.2]:3",
        "203.0.113.2:3",
        "203.0.113.3:0",
        "[::ffff:224.0.0.1]:4",
    ] {
        addr = addr.with_ip_addr(ip.parse()?);
    }
    let global = reach(&addr, Mode::Server, false);
    assert_eq!(global.ep, *id.as_bytes());
    assert_eq!(global.relays, ["https://relay.example/"]);
    let mut quic = global.quic.clone();
    quic.sort();
    assert_eq!(
        quic,
        [
            "203.0.113.1:1".parse::<SocketAddr>()?,
            "203.0.113.2:3".parse()?
        ]
    );
    assert!(global.wt.is_empty());
    let devnet = reach(&addr, Mode::Server, true);
    assert_eq!(devnet.relays.len(), 3);
    assert_eq!(devnet.quic.len(), 4);
    let client = reach(&addr, Mode::Client, true);
    assert!(!client.direct());
    assert_eq!(client.relays.len(), 3);
    // Never more than a record carries.
    let mut many = EndpointAddr::new(id);
    for i in 0..10u8 {
        many = many
            .with_ip_addr(SocketAddr::from(([203, 0, 113, i], 1)))
            .with_relay_url(format!("https://r{i}.example/").parse()?);
    }
    let capped = reach(&many, Mode::Server, false);
    assert_eq!((capped.relays.len(), capped.quic.len()), (4, 8));
    Ok(())
}

// spec: LP-21-R39
#[test]
fn a_resolved_node_is_dialed_at_its_relays_and_addresses() -> Test {
    let a = node(1)?;
    let mut publisher = Publisher::new(Mode::Server, false);
    let resolved = check(
        &publisher.sign(&a, &server_reach(&a), NOW)?,
        &NET,
        false,
        NOW,
    )?;
    let addr = dial_addr(&resolved).ok_or("no address")?;
    assert_eq!(addr.id, a.peer().endpoint);
    assert_eq!(
        addr.relay_urls()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["https://relay.example/"]
    );
    assert_eq!(
        addr.ip_addrs().copied().collect::<Vec<_>>(),
        server_reach(&a).quic
    );
    let off_curve = (0..=255u8)
        .map(|b| [b; 32])
        .find(|ep| EndpointId::from_bytes(ep).is_err())
        .ok_or("every key decodes")?;
    let mut broken = resolved;
    broken.reach.ep = off_curve;
    assert!(dial_addr(&broken).is_none());
    Ok(())
}

/// The contact of `node`, listening on `listener`, at its loopback address.
fn contact<C: ClassicalSigner>(node: &Node<C>, listener: &Listener<'_, C>) -> Contact {
    Contact {
        node: node.id(),
        ep: ep(node),
        addrs: vec![loopback(listener)],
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

/// Run `test` while `server` serves; fail if serving stops first.
async fn serving<C: ClassicalSigner, T>(
    server: &Driver<&Listener<'_, C>>,
    test: impl Future<Output = T>,
) -> Result<T, Error> {
    tokio::select! {
        e = server.serve() => Err(e),
        t = test => Ok(t),
    }
}

// spec: LP-21-R36, LP-21-R38, LP-21-R39
#[tokio::test]
async fn a_node_resolves_and_dials_a_published_node() -> Test {
    let (a, b, s) = (node(1)?, node(2)?, node(3)?);
    let (la, lb, ls) = (
        a.listen(RelayMap::empty()).await?,
        b.listen(RelayMap::empty()).await?,
        s.listen(RelayMap::empty()).await?,
    );
    let (client, home, anchor) = (
        dht(&la, Mode::Client),
        dht(&lb, Mode::Server),
        dht(&ls, Mode::Server),
    );
    let seed = contact(&s, &ls);
    let home_reach = Reach {
        ep: ep(&b),
        quic: vec![loopback(&lb)],
        ..Reach::default()
    };
    let mut publisher = Publisher::new(Mode::Server, true);
    let (before, stored, first, again, second, dialed) = serving(
        &anchor,
        serving(&home, async {
            assert_eq!(client.bootstrap(std::slice::from_ref(&seed)).await, 1);
            assert_eq!(home.bootstrap(std::slice::from_ref(&seed)).await, 1);
            let before = client.resolve(&NET, true, &b.id()).await;
            let stored = publisher.publish(&b, &home, &home_reach).await;
            let first = client.resolve(&NET, true, &b.id()).await;
            let again = publisher.publish(&b, &home, &home_reach).await;
            let second = client.resolve(&NET, true, &b.id()).await;
            let dialed = match &second {
                Some(resolved) => Some(la.connect_resolved(resolved).await),
                None => None,
            };
            (before, stored, first, again, second, dialed)
        }),
    )
    .await??;
    assert_eq!(before, None);
    assert_eq!((stored, again), (Ok(1), Ok(1)));
    let (first, second) = (first.ok_or("not found")?, second.ok_or("not found")?);
    assert_eq!((first.node, &first.reach), (b.id(), &home_reach));
    assert!(second.seq > first.seq);
    assert!(dialed.ok_or("not dialed")?.is_ok());
    Ok(())
}

// spec: LP-21-R35
#[tokio::test]
async fn a_listener_publishes_its_endpoint_key() -> Test {
    let a = node(1)?;
    let la = a.listen(RelayMap::empty()).await?;
    let client = la.reach(Mode::Client, true);
    assert_eq!(client.ep, ep(&a));
    assert!(!client.direct() && client.relays.is_empty());
    let off_curve = Resolved {
        reach: Reach {
            ep: (0..=255u8)
                .map(|b| [b; 32])
                .find(|ep| EndpointId::from_bytes(ep).is_err())
                .ok_or("every key decodes")?,
            ..client
        },
        ..check(
            &Publisher::new(Mode::Server, true).sign(&a, &server_reach(&a), NOW)?,
            &NET,
            true,
            NOW,
        )?
    };
    assert_eq!(
        la.connect_resolved(&off_curve).await.err(),
        Some(Error::Tls)
    );
    // A record the publisher refuses is never put.
    let refused = Publisher::new(Mode::Client, true)
        .publish(&a, &dht(&la, Mode::Client), &server_reach(&a))
        .await;
    assert_eq!(refused, Err(EndpointError::Invalid));
    Ok(())
}

// spec: LP-21-R43, LP-21-R44
// The "done when" of P1.NET.4: a peer is resolved and dialed with no Love
// DHT at all, through its Mainline copy on a local Mainline testnet.
#[tokio::test]
async fn a_peer_resolves_with_kademlia_disabled() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    let (la, lb) = (
        a.listen(RelayMap::empty()).await?,
        b.listen(RelayMap::empty()).await?,
    );
    let net = Testnet::new(12).await;
    let boot = net.bootstrap();
    let mut dht =
        Mainline::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), &[&boot], true).await?;
    let home_reach = Reach {
        ep: ep(&b),
        quic: vec![loopback(&lb)],
        ..Reach::default()
    };
    set_clock(MS);
    let mut publisher = Publisher::with_clock(Mode::Server, true, clock);
    let record = publisher.sign(&b, &home_reach, NOW)?;
    assert_eq!(
        publisher
            .publish_mainline(&b, &mut dht, &home_reach, NOW)
            .await,
        Ok(8)
    );
    // The copy's seq follows the record's.
    let record = check(&record, &NET, true, NOW)?;
    assert_eq!(net.holding(record.seq + 1), 8);
    // The dialer knows B's node ID and endpoint key, say from an invite.
    let mut resolver =
        Mainline::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), &[&boot], true).await?;
    let copy = resolver
        .resolve(&ep(&b), &NET, true, NOW)
        .await
        .ok_or("not found")?;
    assert_eq!(copy.reach, home_reach);
    let (a_id, b_id) = (a.id(), b.id());
    let wait = std::time::Duration::from_secs(10);
    let (dialed, accepted) = tokio::join!(
        la.connect_reach(&copy.reach, &b_id),
        tokio::time::timeout(wait, lb.accept_any())
    );
    dialed?;
    let (_, peer) = accepted??;
    assert_eq!(peer.endpoint, a.peer().endpoint);
    // The binding, not the copy, authenticates the node: pinning another
    // node ID fails.
    let (dialed, _) = tokio::join!(
        la.connect_reach(&copy.reach, &a_id),
        tokio::time::timeout(wait, lb.accept_any())
    );
    assert!(dialed.is_err());
    Ok(())
}

// spec: LP-21-R43
#[tokio::test]
async fn only_servers_publish_global_mainline_copies() -> Test {
    let b = node(2)?;
    let mut dht = Mainline::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), &[], true).await?;
    let lan = Reach {
        quic: vec![SocketAddr::from(([192, 168, 1, 2], 4433))],
        ..relays_only(&b)
    };
    assert_eq!(
        Publisher::new(Mode::Client, true)
            .publish_mainline(&b, &mut dht, &relays_only(&b), NOW)
            .await,
        Err(EndpointError::Invalid)
    );
    assert_eq!(
        Publisher::new(Mode::Server, false)
            .publish_mainline(&b, &mut dht, &lan, NOW)
            .await,
        Err(EndpointError::NonGlobal)
    );
    // With no Mainline node to reach, nobody stores it.
    assert_eq!(
        Publisher::new(Mode::Server, false)
            .publish_mainline(&b, &mut dht, &server_reach(&b), NOW)
            .await,
        Ok(0)
    );
    Ok(())
}

// spec: LP-21-R35
#[test]
fn a_sequence_never_goes_back() {
    let mut seq = Sequence::with_clock(clock);
    seq.take(10);
    assert_eq!(seq.last(), Some(10));
    seq.take(7);
    assert_eq!(seq.last(), Some(10));
    seq.take(12);
    assert_eq!(seq.last(), Some(12));
    assert_eq!(seq.peek(0), 13);
}

// spec: LP-21-R48, LP-21-R50, LP-21-R55
#[tokio::test]
async fn an_invite_alone_starts_a_node_over_quic() -> Test {
    use crate::bootstrap::{Entry, NoDns, NoMainline, Source, Sources, invite, read_invite};
    use crate::dht::Book;
    let (a, s) = (node(1)?, node(3)?);
    let (la, ls) = (
        a.listen(RelayMap::empty()).await?,
        s.listen(RelayMap::empty()).await?,
    );
    let client = dht(&la, Mode::Client).with_book(Book::new(NET));
    let anchor = dht(&ls, Mode::Server);
    let entry = Entry {
        node: s.id(),
        ep: ep(&s),
        addrs: vec![loopback(&ls)],
        wt: Vec::new(),
    };
    // A loopback anchor: an invite to a devnet.
    let text = invite(&NET, &[entry], None)?;
    let sources = Sources {
        net: NET,
        devnet: true,
        invite: Vec::new(),
        genesis: Vec::new(),
        lan: Vec::new(),
        seeds: Vec::new(),
        rendezvous: None,
    }
    .with_invite(&read_invite(&text, NOW, true)?);
    let report = serving(&anchor, client.start(&sources, &NoDns, &mut NoMainline)).await?;
    assert_eq!(report.used, vec![Source::Invite]);
    assert_eq!(report.answered, 1);
    // The book holds the anchor at the address it answered from, which
    // may be any of the host's own.
    let book = client.book().ok_or("no book")?.contacts();
    let want = contact(&s, &ls);
    assert_eq!(book.len(), 1);
    assert_eq!((book[0].node, book[0].ep), (want.node, want.ep));
    assert_eq!(book[0].addrs[0].port(), want.addrs[0].port());
    Ok(())
}
