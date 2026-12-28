//! The DHT on real QUIC endpoints over loopback.

use std::{future::Future, net::Ipv4Addr, pin::pin};

use love_crypto::sig::{
    CompositeAlg, CompositeSigningKey, Curve, MlDsaLevel, MlDsaSigningKey, SoftwareEcdsa,
};
use love_proto::{
    anchor::Caps,
    dht::{Request, Response},
    records::NodeId,
};

use super::*;
use crate::{
    Network, Node, RelayMap, SecretKey,
    dht::{NoAsn, NoRules},
};

type Test = Result<(), Box<dyn std::error::Error>>;

fn node(n: u8) -> Result<Node<SoftwareEcdsa>, Box<dyn std::error::Error>> {
    let signing = CompositeSigningKey::new(
        CompositeAlg::MlDsa65P384,
        MlDsaSigningKey::from_seed(MlDsaLevel::MlDsa65, &[n; 32]),
        SoftwareEcdsa::from_scalar(Curve::P384, &[n; 48])?,
    )?;
    Ok(Node::new(
        SecretKey::from_bytes(&[n; 32]),
        signing,
        Network::Other([42; 32]),
    )?)
}

/// The contact of `node`, listening on `listener`, at its loopback address.
fn contact<C: ClassicalSigner>(node: &Node<C>, listener: &Listener<'_, C>) -> Contact {
    let port = listener.endpoint.bound_sockets()[0].port();
    Contact {
        node: node.id(),
        ep: *node.peer().endpoint.as_bytes(),
        addrs: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))],
    }
}

fn dht<'a, C: ClassicalSigner>(
    listener: &'a Listener<'a, C>,
    mode: Mode,
) -> Driver<&'a Listener<'a, C>> {
    Driver::quic(listener, mode, Box::new(NoAsn), Box::new(NoRules))
}

/// Check that `got` is `expected` at the address its answer came from:
/// the dialled loopback address or another address of the same endpoint,
/// to which iroh may move the path.
fn assert_answered_from<C: ClassicalSigner>(
    got: &Contact,
    expected: &Contact,
    listener: &Listener<'_, C>,
) {
    assert_eq!(
        (got.node, got.ep, got.addrs.len()),
        (expected.node, expected.ep, 1)
    );
    let mut addresses = listener.addr().ip_addrs().copied().collect::<Vec<_>>();
    addresses.push(expected.addrs[0]);
    assert!(addresses.contains(&got.addrs[0]));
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

// spec: LP-21-R4, LP-21-R12, LP-21-R20, LP-21-R64
#[tokio::test]
async fn a_client_asks_a_server_and_admits_it_at_its_address() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    let (la, lb) = (
        a.listen(RelayMap::empty()).await?,
        b.listen(RelayMap::empty()).await?,
    );
    let (client, server) = (dht(&la, Mode::Client), dht(&lb, Mode::Server));
    // Loopback counts as evidence of reachability only on a devnet.
    server.set_devnet(true);
    let bob = contact(&b, &lb);
    let (pong, nodes) = serving(&server, async {
        (
            client.request(&bob, &Request::Ping).await,
            client.request(&bob, &Request::FindNode([7; 32])).await,
        )
    })
    .await?;
    assert_eq!(pong, Ok(Response::Pong));
    assert_eq!(nodes, Ok(Response::Nodes(vec![])));
    let admitted = client.closest(&[0; 32], 20);
    assert_eq!(admitted.len(), 1);
    assert_answered_from(&admitted[0], &bob, &lb);
    // The server never adds a node because it asked (LP-21-R4).
    assert!(server.is_empty());
    // It took the direct connections as evidence (LP-21-R64), one per
    // loopback address they came from, and both exchanged a message
    // (LP-21-R63).
    assert!(server.sources() >= 1);
    assert!(server.last_exchange().is_some() && client.last_exchange().is_some());
    Ok(())
}

// spec: LP-21-R16
#[tokio::test]
async fn a_lookup_crosses_servers() -> Test {
    let (a, b, c) = (node(1)?, node(2)?, node(3)?);
    let (la, lb, lc) = (
        a.listen(RelayMap::empty()).await?,
        b.listen(RelayMap::empty()).await?,
        c.listen(RelayMap::empty()).await?,
    );
    let (client, sb, sc) = (
        dht(&la, Mode::Client),
        dht(&lb, Mode::Server),
        dht(&lc, Mode::Server),
    );
    let (bob, carol) = (contact(&b, &lb), contact(&c, &lc));
    let found = serving(
        &sb,
        serving(&sc, async {
            // Bob learns of Carol by asking her; the client knows only Bob.
            assert!(sb.ping(&carol).await);
            assert_eq!(client.bootstrap(std::slice::from_ref(&bob)).await, 1);
            client.find_node(carol.node).await
        }),
    )
    .await??;
    assert_answered_from(&found[0], &carol, &lc);
    assert_eq!(client.len(), 2);
    Ok(())
}

// spec: LP-21-R17
#[tokio::test]
async fn a_client_mode_node_resets_dht_streams() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    let (la, lb) = (
        a.listen(RelayMap::empty()).await?,
        b.listen(RelayMap::empty()).await?,
    );
    let (client, phone) = (dht(&la, Mode::Client), dht(&lb, Mode::Client));
    let bob = contact(&b, &lb);
    let pong = serving(&phone, client.request(&bob, &Request::Ping)).await?;
    assert_eq!(pong, Err(Error::Io));
    assert!(client.is_empty());
    Ok(())
}

/// Open a stream to `to` on a fresh connection, send `bytes`, finish, and
/// return what comes back.
async fn raw<C: ClassicalSigner>(
    from: &Listener<'_, C>,
    to: &Contact,
    bytes: &[u8],
) -> Result<Vec<u8>, Error> {
    let addr = EndpointAddr::new(EndpointId::from_bytes(&to.ep).or(Err(Error::Tls))?)
        .with_ip_addr(to.addrs[0]);
    let (conn, _) = from.connect_node(addr, &to.node).await?;
    let (mut send, mut recv) = conn.open_bi().await.or(Err(Error::Io))?;
    send.write_all(bytes).await.or(Err(Error::Io))?;
    send.finish().or(Err(Error::Io))?;
    recv.read_to_end(1 << 20).await.or(Err(Error::Io))
}

// spec: LP-21-R9, LP-21-R20, LP-20-R10, LP-20-R11
#[tokio::test]
async fn a_server_resets_streams_it_cannot_answer() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    let (la, lb) = (
        a.listen(RelayMap::empty()).await?,
        b.listen(RelayMap::empty()).await?,
    );
    let server = dht(&lb, Mode::Server);
    let bob = contact(&b, &lb);
    let id = stream::protocol_frame(&b.protocol("dht", 1))?;
    let ping = stream::frame(&Request::Ping.encode(), MAX_REQUEST)?;
    let other = [
        stream::protocol_frame(&b.protocol("chat", 1))?,
        ping.clone(),
    ]
    .concat();
    let mut oversized = id.clone();
    oversized.extend_from_slice(&(MAX_REQUEST + 1).to_be_bytes());
    let garbage = [id.clone(), stream::frame(&[0xff], MAX_REQUEST)?].concat();
    let cases: [&[u8]; 5] = [&[], &[0], &other, &oversized, &garbage];
    let answers = serving(&server, async {
        let mut answers = Vec::new();
        for case in cases {
            answers.push(raw(&la, &bob, case).await);
        }
        answers.push(raw(&la, &bob, &[id, ping].concat()).await);
        answers
    })
    .await?;
    for answer in &answers[..5] {
        assert_eq!(answer, &Err(Error::Io));
    }
    let expected = stream::frame(&Response::Pong.encode(), MAX_RESPONSE)?;
    assert_eq!(answers[5], Ok(expected));
    Ok(())
}

// spec: LP-20-R3
#[tokio::test]
async fn a_dialer_pins_the_node_id_and_a_server_takes_any_node() -> Test {
    let (a, b, c) = (node(1)?, node(2)?, node(3)?);
    let (la, lb) = (
        a.listen(RelayMap::empty()).await?,
        b.listen(RelayMap::empty()).await?,
    );
    let bob = EndpointAddr::new(b.peer().endpoint).with_ip_addr(contact(&b, &lb).addrs[0]);
    let (bob_id, carol_id) = (b.id(), c.id());
    let (dialed, accepted) = tokio::join!(la.connect_node(bob.clone(), &bob_id), lb.accept_any());
    let ((_, peer), (_, client)) = (dialed?, accepted?);
    assert_eq!(peer.node, b.peer().node);
    assert_eq!(client.node, a.peer().node);
    assert_eq!(client.endpoint, a.peer().endpoint);
    // Another node's ID at Bob's endpoint fails the binding.
    let (dialed, accepted) = tokio::join!(la.connect_node(bob, &carol_id), lb.accept_any());
    assert!(matches!(dialed, Err(Error::Binding)));
    // Bob verified Alice before he sent his proof; only Alice refuses.
    drop(accepted);
    Ok(())
}

// spec: LP-21-R20
#[tokio::test]
async fn the_wire_refuses_bad_contacts_and_requests() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    let la = a.listen(RelayMap::empty()).await?;
    let lb = b.listen(RelayMap::empty()).await?;
    let server = dht(&lb, Mode::Server);
    let bob = contact(&b, &lb);
    // An endpoint key that is not a curve point.
    let mut bad = bob.clone();
    bad.ep = (0..=255u8)
        .map(|n| [n; 32])
        .find(|k| EndpointId::from_bytes(k).is_err())
        .ok_or(Error::Tls)?;
    let too_big = vec![0; usize::try_from(MAX_REQUEST)? + 1];
    // Another node's ID at Bob's endpoint and address.
    let impostor = Contact {
        node: [7; 32],
        ..bob.clone()
    };
    let (refused, oversized, other) = serving(&server, async {
        (
            la.send(&bad, &[0]).await,
            la.send(&bob, &too_big).await,
            la.send(&impostor, &[0]).await,
        )
    })
    .await?;
    assert_eq!(refused, Err(Error::Tls));
    assert_eq!(oversized, Err(Error::Binding));
    assert_eq!(other, Err(Error::Binding));
    Ok(())
}

// spec: LP-21-R64
#[tokio::test]
async fn the_wire_knows_where_it_may_have_sent() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    let la = a.listen(RelayMap::empty()).await?;
    let lb = b.listen(RelayMap::empty()).await?;
    let server = dht(&lb, Mode::Server);
    let bob = contact(&b, &lb);
    let bad = (0..=255u8)
        .map(|n| [n; 32])
        .find(|k| EndpointId::from_bytes(k).is_err())
        .ok_or(Error::Tls)?;
    assert!(la.known(&bob.ep).await.is_empty());
    assert!(la.known(&bad).await.is_empty());
    let pong = serving(&server, la.send(&bob, &Request::Ping.encode())).await?;
    assert!(pong.is_ok());
    // Every direct address the endpoint holds for Bob: the one dialled, or
    // another of his to which iroh moved the path.
    let mut his = lb.addr().ip_addrs().copied().collect::<Vec<_>>();
    his.push(bob.addrs[0]);
    let known = la.known(&bob.ep).await;
    assert!(!known.is_empty());
    assert!(known.iter().all(|at| his.contains(at)));
    Ok(())
}

// spec: LP-21-R8. The clock pauses once the server holds the connection,
// so the 10-second request timeout passes at once.
#[tokio::test]
async fn a_silent_server_times_out() -> Test {
    tokio::time::timeout(REQUEST_TIMEOUT * 2, async {
        let (a, b) = (node(1)?, node(2)?);
        let la = a.listen(RelayMap::empty()).await?;
        let lb = b.listen(RelayMap::empty()).await?;
        let bob = contact(&b, &lb);
        let ping = Request::Ping.encode();
        let (sent, held) = tokio::join!(la.send(&bob, &ping), async {
            let held = lb.accept_any().await;
            tokio::time::pause();
            held
        });
        assert_eq!(sent, Err(Error::Timeout));
        drop(held);
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn serving_ends_when_the_endpoint_closes() -> Test {
    let b = node(2)?;
    let lb = b.listen(RelayMap::empty()).await?;
    let server = dht(&lb, Mode::Server);
    let (stopped, ()) = tokio::join!(server.serve(), lb.endpoint.close());
    assert_eq!(stopped, Error::Io);
    let lb = b.listen(RelayMap::empty()).await?;
    let server = dht(&lb, Mode::Server);
    let (stopped, ()) = tokio::join!(server.serve_with(&[]), lb.endpoint.close());
    assert_eq!(stopped, Error::Io);
    Ok(())
}

#[tokio::test]
async fn a_server_serves_a_bounded_number_of_connections() -> Test {
    let (a, b, c) = (node(1)?, node(2)?, node(3)?);
    let (la, lb, lc) = (
        a.listen(RelayMap::empty()).await?,
        b.listen(RelayMap::empty()).await?,
        c.listen(RelayMap::empty()).await?,
    );
    let mut server = dht(&lb, Mode::Server);
    server.max_served = 1;
    let bob = contact(&b, &lb);
    let addr = EndpointAddr::new(b.peer().endpoint).with_ip_addr(bob.addrs[0]);
    let carol = dht(&lc, Mode::Client);
    let pong = serving(&server, async {
        // A connection that asks nothing holds the only place.
        let (held, _) = la.connect_node(addr, &b.id()).await?;
        let mut waiting = pin!(carol.request(&bob, &Request::Ping));
        let early = tokio::time::timeout(Duration::from_millis(500), &mut waiting).await;
        assert!(early.is_err());
        held.close(VarInt::from_u32(0), b"");
        Ok::<_, Error>(waiting.await)
    })
    .await??;
    assert_eq!(pong, Ok(Response::Pong));
    Ok(())
}

#[tokio::test]
async fn a_failed_handshake_does_not_stop_the_server() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    let la = a.listen(RelayMap::empty()).await?;
    let lb = b.listen(RelayMap::empty()).await?;
    let server = dht(&lb, Mode::Server);
    let bob = contact(&b, &lb);
    let stranger = iroh::Endpoint::builder(iroh::endpoint::presets::Empty)
        .crypto_provider(crate::provider())
        .alpns(vec![b.alpn.clone()])
        .relay_mode(iroh::RelayMode::Disabled)
        .bind()
        .await?;
    let pong = serving(&server, async {
        // TLS completes but no binding proof follows.
        let addr = EndpointAddr::new(b.peer().endpoint).with_ip_addr(bob.addrs[0]);
        if let Ok(conn) = stranger.connect(addr, &b.alpn).await {
            conn.close(VarInt::from_u32(0), b"");
        }
        la.send(&bob, &Request::Ping.encode()).await
    })
    .await?;
    assert_eq!(pong.map(|a| a.response), Ok(Response::Pong.encode()));
    Ok(())
}

#[test]
fn only_ip_paths_are_direct() -> Test {
    let relay = TransportAddr::Relay("https://relay.invalid".parse()?);
    assert_eq!(direct(&relay), None);
    let ip: SocketAddr = "192.0.2.1:7000".parse()?;
    assert_eq!(direct(&TransportAddr::Ip(ip)), Some(ip));
    Ok(())
}

#[test]
fn the_clock_is_the_system_time() {
    let system = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    assert!(super::now().abs_diff(system) <= 1);
}

/// Wait up to five seconds for `done`.
async fn eventually(done: impl Fn() -> bool) -> bool {
    for _ in 0..250 {
        if done() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    done()
}

// spec: LP-21-R21, LP-21-R4
#[tokio::test]
async fn a_server_checks_back_a_server_that_asked_it() -> Test {
    let (a, b, c) = (node(1)?, node(2)?, node(3)?);
    let (la, lb, lc) = (
        a.listen(RelayMap::empty()).await?,
        b.listen(RelayMap::empty()).await?,
        c.listen(RelayMap::empty()).await?,
    );
    let (phone, sb, sc) = (
        dht(&la, Mode::Client),
        dht(&lb, Mode::Server),
        dht(&lc, Mode::Server),
    );
    let (bob, carol) = (contact(&b, &lb), contact(&c, &lc));
    let (joined, phone_left_out) = serving(
        &sb,
        Box::pin(serving(
            &sc,
            serving(&phone, async {
                // Bob asks Carol; Carol pings him back and admits him.
                assert!(sb.ping(&carol).await);
                let joined = eventually(|| sc.len() == 1).await;
                // A phone that asks is checked back too, but resets the
                // ping (LP-21-R17), so it never joins.
                assert!(phone.ping(&carol).await);
                let phone_checked = eventually(|| !sc.check_back(a.id(), None)).await;
                tokio::time::sleep(Duration::from_millis(200)).await;
                (joined, phone_checked && sc.len() == 1)
            }),
        )),
    )
    .await???;
    assert!(joined && phone_left_out);
    assert_answered_from(&sc.closest(&[0; 32], 20)[0], &bob, &lb);
    // Bob was checked back within the hour, so not again.
    assert!(!sc.check_back(bob.node, None));
    Ok(())
}

#[tokio::test]
async fn idle_connections_from_one_group_do_not_hold_the_server() -> Test {
    let (a, b, c) = (node(1)?, node(2)?, node(3)?);
    let (la, lb, lc) = (
        a.listen(RelayMap::empty()).await?,
        b.listen(RelayMap::empty()).await?,
        c.listen(RelayMap::empty()).await?,
    );
    let mut server = dht(&lb, Mode::Server);
    // Loopback is exempt from the prefix groups; exempt and relayed
    // connections count as one group.
    server.max_served_per_prefix = 1;
    server.idle = Duration::from_millis(300);
    let bob = contact(&b, &lb);
    let addr = EndpointAddr::new(b.peer().endpoint).with_ip_addr(bob.addrs[0]);
    let carol = dht(&lc, Mode::Client);
    let (refused, pong) = serving(&server, async {
        // An idle connection holds the group's only place, so the server
        // refuses another, until the idle one times out.
        let (_held, _) = la.connect_node(addr, &b.id()).await?;
        let refused = carol.request(&bob, &Request::Ping).await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        Ok::<_, Error>((refused, carol.request(&bob, &Request::Ping).await))
    })
    .await??;
    assert!(refused.is_err());
    assert_eq!(pong, Ok(Response::Pong));
    Ok(())
}

#[tokio::test]
async fn a_connection_gets_a_bounded_number_of_answers() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    let (la, lb) = (
        a.listen(RelayMap::empty()).await?,
        b.listen(RelayMap::empty()).await?,
    );
    let mut server = dht(&lb, Mode::Server);
    server.max_streams = 1;
    let bob = contact(&b, &lb);
    let addr = EndpointAddr::new(b.peer().endpoint).with_ip_addr(bob.addrs[0]);
    let ping = Request::Ping.encode();
    let (first, second) = serving(&server, async {
        let (conn, _) = la.connect_node(addr, &b.id()).await?;
        let first = la.converse(&conn, &ping).await;
        Ok::<_, Error>((first, la.converse(&conn, &ping).await))
    })
    .await??;
    assert_eq!(first, Ok(Response::Pong.encode()));
    assert!(second.is_err());
    Ok(())
}

#[tokio::test]
async fn a_trickling_connection_ends_after_its_lifetime() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    let (la, lb) = (
        a.listen(RelayMap::empty()).await?,
        b.listen(RelayMap::empty()).await?,
    );
    let mut server = dht(&lb, Mode::Server);
    server.lifetime = Duration::from_millis(300);
    let bob = contact(&b, &lb);
    let addr = EndpointAddr::new(b.peer().endpoint).with_ip_addr(bob.addrs[0]);
    let id = stream::protocol_frame(&b.protocol("dht", 1))?;
    let closed = serving(&server, async {
        // Half a request, then nothing: the stream's own deadline is
        // 10 seconds, the connection's 300 milliseconds.
        let (conn, _) = la.connect_node(addr, &b.id()).await?;
        let (mut send, _recv) = conn.open_bi().await.or(Err(Error::Io))?;
        send.write_all(&id).await.or(Err(Error::Io))?;
        Ok::<_, Error>(timeout(Duration::from_secs(5), conn.closed()).await.is_ok())
    })
    .await??;
    assert!(closed);
    Ok(())
}

// spec: LP-20-R10
#[tokio::test]
async fn a_stream_of_another_protocol_is_reset_before_its_request() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    let (la, lb) = (
        a.listen(RelayMap::empty()).await?,
        b.listen(RelayMap::empty()).await?,
    );
    let server = dht(&lb, Mode::Server);
    let bob = contact(&b, &lb);
    let addr = EndpointAddr::new(b.peer().endpoint).with_ip_addr(bob.addrs[0]);
    let chat = stream::protocol_frame(&b.protocol("chat", 1))?;
    let reset = serving(&server, async {
        // The protocol ID alone, the stream left open: the server resets
        // it at once rather than wait for a request.
        let (conn, _) = la.connect_node(addr, &b.id()).await?;
        let (mut send, mut recv) = conn.open_bi().await.or(Err(Error::Io))?;
        send.write_all(&chat).await.or(Err(Error::Io))?;
        Ok::<_, Error>(timeout(Duration::from_secs(5), recv.read_to_end(1024)).await)
    })
    .await??;
    assert!(matches!(reset, Ok(Err(_))));
    Ok(())
}

/// Answers streams of its protocol of up to 16 bytes with the request,
/// whether its prefix group is exempt and the first byte of the peer's node
/// ID; nothing to an empty request, and 17 bytes to `long`.
struct Echo(&'static str);

impl Service for Echo {
    fn protocol(&self) -> (&str, u32) {
        (self.0, 1)
    }

    fn limits(&self) -> (u32, u32) {
        (16, 16)
    }

    fn answer(&self, request: &[u8], peer: &NodeId, from: Option<Prefix>) -> Option<Vec<u8>> {
        match request {
            [] => None,
            b"long" => Some(vec![0; 17]),
            _ => Some([request, &[u8::from(from.is_none()), peer[0]]].concat()),
        }
    }
}

// spec: LP-20-R10, LP-20-R11, LP-21-R17, LP-21-R68
#[tokio::test]
async fn a_server_answers_the_streams_of_its_service() -> Test {
    let (a, b, c) = (node(1)?, node(2)?, node(3)?);
    let (la, lb, lc) = (
        a.listen(RelayMap::empty()).await?,
        b.listen(RelayMap::empty()).await?,
        c.listen(RelayMap::empty()).await?,
    );
    let (server, leaf) = (dht(&lb, Mode::Server), dht(&lc, Mode::Client));
    let at = |n: &Node<SoftwareEcdsa>, l: &Listener<'_, SoftwareEcdsa>| {
        EndpointAddr::new(n.peer().endpoint).with_ip_addr(contact(n, l).addrs[0])
    };
    let (bob, carol) = (at(&b, &lb), at(&c, &lc));
    let echo = |conn: Connection, request: &'static [u8], protocol| {
        let la = &la;
        // Limits above the server's, so that the server's own apply.
        async move { la.exchange(&conn, protocol, request, (32, 32)).await }
    };
    let (answers, ping, leaf_answer) = tokio::select! {
        e = server.serve_with(&[&Echo("echo"), &Echo("other")]) => Err(e),
        e = leaf.serve_with(&[&Echo("echo")]) => Err(e),
        t = async {
            let (conn, _) = la.connect_node(bob, &b.id()).await?;
            let mut answers = Vec::new();
            for (request, protocol) in [
                (&b"hi"[..], ("echo", 1)),
                (b"yo", ("other", 1)),
                (b"", ("echo", 1)),
                (b"long", ("echo", 1)),
                (&[7; 17], ("echo", 1)),
                (b"hi", ("echo", 2)),
            ] {
                answers.push(echo(conn.clone(), request, protocol).await);
            }
            // The caps apply to a service's traffic: a response the month
            // cannot hold is withheld, and a request the rate refuses is
            // not answered.
            let big = 1 << 30;
            server.set_caps(Some(Caps { storage: big, rate: big, monthly: 2 }));
            answers.push(echo(conn.clone(), b"hi", ("echo", 1)).await);
            server.set_caps(Some(Caps { storage: big, rate: 0, monthly: big }));
            answers.push(echo(conn.clone(), b"hi", ("echo", 1)).await);
            server.set_caps(None);
            // A stream whose protocol ID is empty is reset.
            let (mut send, mut recv) = conn.open_bi().await.or(Err(Error::Io))?;
            send.write_all(&[0]).await.or(Err(Error::Io))?;
            let empty = timeout(Duration::from_secs(5), recv.read_to_end(64)).await;
            answers.push(match empty {
                Ok(Ok(bytes)) => Ok(bytes),
                _ => Err(Error::Binding),
            });
            // The DHT still answers on the same connection.
            let ping = la.converse(&conn, &Request::Ping.encode()).await;
            let (conn, _) = la.connect_node(carol, &c.id()).await?;
            Ok::<_, Error>((answers, ping, echo(conn, b"hi", ("echo", 1)).await))
        } => t,
    }?;
    // Loopback is exempt from prefix groups.
    assert_eq!(answers[0], Ok([&b"hi"[..], &[1, a.id()[0]]].concat()));
    assert_eq!(answers[1], Ok([&b"yo"[..], &[1, a.id()[0]]].concat()));
    assert!(answers[2..].iter().all(Result::is_err), "{answers:?}");
    assert_eq!(ping, Ok(Response::Pong.encode()));
    // A node in client mode resets them.
    assert!(leaf_answer.is_err());
    Ok(())
}

// spec: LP-21-R6
#[test]
fn connections_are_grouped_by_prefix() {
    let public = std::net::IpAddr::from([203, 0, 113, 9]);
    assert_eq!(super::prefix_of(public), Some(Prefix::V4([203, 0, 113])));
    assert_eq!(super::prefix_of(Ipv4Addr::LOCALHOST.into()), None);
}

// spec: LP-21-R48, LP-21-R49, LP-21-R50
#[tokio::test]
async fn a_node_joins_through_an_invite_and_a_wrong_key_only_fails_the_dial() -> Test {
    use love_proto::{
        bootstrap::{self, AddressBook},
        records::Invite,
    };
    let (a, b, c) = (node(1)?, node(2)?, node(3)?);
    let (la, lb, lc) = (
        a.listen(RelayMap::empty()).await?,
        b.listen(RelayMap::empty()).await?,
        c.listen(RelayMap::empty()).await?,
    );
    let (client, sb) = (dht(&la, Mode::Client), dht(&lb, Mode::Server));
    let net = [42; 32];
    let bob = bootstrap::Entry::from_contact(&contact(&b, &lb), true).ok_or("entry")?;
    // Carol's address with Bob's node ID, then Bob's address with Carol's
    // endpoint key: neither binds.
    let mut wrong_node = bootstrap::Entry::from_contact(&contact(&c, &lc), true).ok_or("entry")?;
    wrong_node.node = bob.node;
    wrong_node.ep = *b.peer().endpoint.as_bytes();
    let wrong_key = bootstrap::Entry {
        node: [9; 32],
        ep: *c.peer().endpoint.as_bytes(),
        ..bob.clone()
    };
    let link = bootstrap::invite_link(&Invite {
        net,
        anchors: vec![wrong_node.record(), wrong_key.record()],
        exp: None,
    });
    let wrong = bootstrap::parse_invite(&link, &net, true, 0)?;
    let link = bootstrap::invite_link(&Invite {
        net,
        anchors: vec![bob.record()],
        exp: None,
    });
    let good = bootstrap::parse_invite(&link, &net, true, 0)?;
    let mut book = AddressBook::new(net, true);
    let (failed, joined) = serving(&sb, async {
        let failed = client.join(&mut book, &wrong, &[]).await;
        (failed, client.join(&mut book, &good, &[]).await)
    })
    .await?;
    assert_eq!((failed, joined), (0, 1));
    assert_eq!(book.len(), 1);
    assert_eq!(book.entries()[0].0.node, b.id());
    Ok(())
}
