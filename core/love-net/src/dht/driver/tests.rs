use std::{error::Error, net::SocketAddr};

use futures_util::future::join_all;
use iroh::{Endpoint, RelayUrl, endpoint::presets::Empty};
use love_crypto::sig::{
    CompositeAlg, CompositeSigningKey, Curve, MlDsaLevel, MlDsaSigningKey, SoftwareEcdsa,
};
use love_proto::dht::{K, distance, node_id};
use tokio::io::{AsyncWriteExt, duplex};

use super::*;
use crate::{
    Network, Node, RelayMap, SecretKey,
    dht::{Accepted, NoAsn},
};

type Test = Result<(), Box<dyn Error>>;
type Simple = Driver<'static, SoftwareEcdsa>;

/// A nanosecond short of [`REFRESH`].
const ALMOST: Duration = REFRESH.saturating_sub(Duration::from_nanos(1));

/// Fail a test that hangs, as a mutated loop can, instead of waiting for it.
async fn within<T>(work: impl Future<Output = T>) -> Result<T, tokio::time::error::Elapsed> {
    timeout(Duration::from_mins(1), work).await
}

/// A node that lives for the rest of the test run, as a listener borrows it.
fn node(n: u8) -> Result<&'static Node<SoftwareEcdsa>, Box<dyn Error>> {
    let signing = CompositeSigningKey::new(
        CompositeAlg::MlDsa65P384,
        MlDsaSigningKey::from_seed(MlDsaLevel::MlDsa65, &[n; 32]),
        SoftwareEcdsa::from_scalar(Curve::P384, &[n; 48])?,
    )?;
    let node = Node::new(
        SecretKey::from_bytes(&[n; 32]),
        signing,
        Network::Other([42; 32]),
    )?;
    Ok(Box::leak(Box::new(node)))
}

fn id_of(node: &Node<SoftwareEcdsa>) -> NodeId {
    node_id(&composite_key(&node.signing.public_key()))
}

/// Test rules: the first byte of a value is its slot.
struct FirstByte;

impl Rules for FirstByte {
    fn check(&self, _: &Id, value: &[u8]) -> Option<Accepted> {
        Some(Accepted {
            slot: [*value.first()?; 32],
            seq: 0,
            expires: now() + 60,
        })
    }
}

/// An endpoint on 127.0.0.1 only, so every address is the loopback one.
async fn listener(
    node: &'static Node<SoftwareEcdsa>,
) -> Result<Listener<'static, SoftwareEcdsa>, Box<dyn Error>> {
    let local = SocketAddr::from(([127, 0, 0, 1], 0));
    Ok(node.listen_on(RelayMap::empty(), local).await?)
}

/// The DHT of node `n` and its contact.
async fn driver(n: u8, mode: Mode) -> Result<(Simple, Contact), Box<dyn Error>> {
    let listener = listener(node(n)?).await?;
    let addrs = listener.sockets();
    let driver = Driver::new(listener, mode, Box::new(NoAsn), Box::new(FirstByte));
    let contact = driver.contact(addrs);
    Ok((driver, contact))
}

/// Run `body` while `drivers` serve, then close their endpoints, which ends
/// each `serve`.
async fn serving<T>(drivers: &[&Simple], body: impl Future<Output = T>) -> T {
    let serve = join_all(drivers.iter().map(|d| d.serve()));
    let ((), out) = tokio::join!(
        async {
            serve.await;
        },
        async {
            let out = body.await;
            for d in drivers {
                d.listener.endpoint.close().await;
            }
            out
        }
    );
    out
}

/// Wait until `check` holds; [`within`] fails a test where it never does.
async fn eventually(check: impl Fn() -> bool) {
    while !check() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn table_has(driver: &Simple, node: &NodeId) -> bool {
    driver
        .dht()
        .table()
        .closest(node, K)
        .iter()
        .any(|c| c.node == *node)
}

/// An endpoint key that is not a point on the curve, so dialing a contact
/// with it fails at once.
fn bad_ep() -> [u8; 32] {
    (0..=u8::MAX)
        .map(|n| [n; 32])
        .find(|ep| EndpointId::from_bytes(ep).is_err())
        .unwrap_or_default()
}

// spec: LP-21-R20
#[test]
fn message_limits_fit_the_largest_messages() {
    assert_eq!((MAX_REQUEST, MAX_RESPONSE), (16_384, 262_144));
    let put = Request::Put([0; 32], vec![0; love_proto::dht::MAX_VALUE]).encode();
    assert!(put.len() <= MAX_REQUEST as usize);
    let full = Contact {
        node: [0; 32],
        ep: [0; 32],
        addrs: (0..4)
            .map(|p| SocketAddr::from(([0xfe; 16], 1 + p)))
            .collect(),
    };
    let values = vec![vec![0; love_proto::dht::MAX_VALUE]; love_proto::dht::MAX_VALUES];
    let get = Response::Values(vec![full; K], values).encode();
    assert!(get.len() <= MAX_RESPONSE as usize);
}

#[test]
fn frames_carry_a_four_byte_length() {
    assert_eq!(frame(&[7, 8, 9]), [0, 0, 0, 3, 7, 8, 9]);
}

// spec: LP-21-R20
#[tokio::test]
async fn messages_are_one_to_max_bytes() -> Test {
    for (len, ok) in [(0_u32, false), (1, true), (4, true), (5, false)] {
        let (mut x, mut y) = duplex(64);
        x.write_u32(len).await?;
        x.write_all(&[1; 5]).await?;
        let read = read_message(&mut y, 4).await;
        assert_eq!(read.is_some(), ok, "{len}");
        assert_eq!(read.map(|m| m.len()), ok.then_some(len as usize));
    }
    // A length without the message it announces.
    let (mut x, mut y) = duplex(64);
    x.write_u32(3).await?;
    x.write_all(&[1]).await?;
    drop(x);
    assert_eq!(read_message(&mut y, 4).await, None);
    // No length at all.
    let (x, mut y) = duplex(64);
    drop(x);
    assert_eq!(read_message(&mut y, 4).await, None);
    Ok(())
}

// spec: LP-21-R4
#[test]
fn only_ip_paths_are_direct() -> Test {
    let ip = SocketAddr::from(([192, 0, 2, 1], 7000));
    assert_eq!(direct_addr(&TransportAddr::Ip(ip)), Some(ip));
    let relay: RelayUrl = "https://relay.invalid".parse()?;
    assert_eq!(direct_addr(&TransportAddr::Relay(relay)), None);
    Ok(())
}

// spec: LP-21-R3
#[test]
fn refresh_ids_fall_in_their_bucket() {
    let own = [0x5a; 32];
    for b in 0..=u8::MAX {
        assert_eq!(bucket(&own, &random_in(&own, b)), Some(b));
    }
    // Bucket 9 keeps the first 9 bits, flips the tenth, and takes the rest
    // from the noise.
    let noise = [0xc3; 32];
    let mut want = [0xc3; 32];
    want[0] = 0x5a;
    want[1] = 0x5a ^ 0x40;
    want[1] = (want[1] & 0xc0) | (0xc3 & 0x3f);
    assert_eq!(in_bucket(&own, 9, &noise), want);
    let mut last = own;
    last[31] ^= 1;
    assert_eq!(in_bucket(&own, 255, &noise), last);
    let mut first = noise;
    first[0] = (0x5a ^ 0x80) & 0x80 | (0xc3 & 0x7f);
    assert_eq!(in_bucket(&own, 0, &noise), first);
}

#[test]
fn the_clock_is_past_2026() {
    assert!(now() > 1_767_225_600);
}

// spec: LP-21-R4
#[tokio::test]
async fn a_server_enters_the_table_only_after_it_answers() -> Test {
    within(Box::pin(async {
        let (a, _) = driver(1, Mode::Server).await?;
        let (b, b_at) = driver(2, Mode::Server).await?;
        serving(&[&a, &b], async {
            assert!(a.ping(&b_at).await);
            // The connection is kept for the next request.
            assert!(a.ping(&b_at).await);
            assert_eq!(lock(&a.conns).len(), 1);
            assert_eq!(a.dht().table().closest(&b.id(), K), vec![b_at.clone()]);
            // b admits a only once a has answered b's check (LP-21-R22).
            eventually(|| table_has(&b, &a.id())).await;
            assert_eq!(lock(&b.checked).len(), 1);
            assert_eq!(a.id(), id_of(a.listener.node));
            Ok::<_, Box<dyn Error>>(())
        })
        .await
    }))
    .await?
}

// spec: LP-21-R12
// spec: LP-21-R16
#[tokio::test]
async fn lookups_puts_and_gets_reach_the_closest_servers() -> Test {
    within(Box::pin(async {
        let mut nodes = Vec::new();
        for n in 10..18 {
            nodes.push(driver(n, Mode::Server).await?);
        }
        let drivers: Vec<&Simple> = nodes.iter().map(|(d, _)| d).collect();
        serving(&drivers, async {
            let seed = nodes[0].1.clone();
            assert_eq!(nodes[0].0.bootstrap(&[nodes[1].1.clone()]).await, 1);
            for (d, _) in &nodes[1..] {
                assert!(d.bootstrap(std::slice::from_ref(&seed)).await >= 1);
            }
            let (last, target) = (&nodes[7].0, &nodes[3].1);
            let found = last.find_node(target.node).await;
            assert_eq!(found.first(), Some(target));
            let mut sorted = found.clone();
            sorted.sort_by_key(|c| distance(&c.node, &target.node));
            assert_eq!(found, sorted);

            let key = [0x77; 32];
            assert!(nodes[5].0.get(key).await.is_empty());
            assert!(nodes[5].0.put(key, b"value".to_vec()).await >= 1);
            assert_eq!(nodes[2].0.get(key).await, vec![b"value".to_vec()]);
            // A value the rules refuse is stored nowhere.
            assert_eq!(nodes[5].0.put([0x78; 32], Vec::new()).await, 0);
            Ok::<_, Box<dyn Error>>(())
        })
        .await
    }))
    .await?
}

// spec: LP-21-R17
// spec: LP-21-R20
// spec: LP-21-R22
#[tokio::test]
async fn clients_answer_nothing_and_stay_out_of_tables() -> Test {
    within(Box::pin(async {
        let (server, server_at) = driver(20, Mode::Server).await?;
        let (client, client_at) = driver(21, Mode::Client).await?;
        let dialer = listener(node(74)?).await?;
        serving(&[&server, &client], async {
            assert_eq!(client.bootstrap(std::slice::from_ref(&server_at)).await, 1);
            assert!(server.dht().table().is_empty());
            assert!(!server.ping(&client_at).await);
            assert!(server.dht().table().is_empty());
            // A client refuses a DHT stream on its header, without waiting
            // for a request.
            let conn = dial(&dialer, &client_at).await?;
            let (mut send, mut recv) = conn.open_bi().await?;
            send.write_all(&client.header).await?;
            let refused = timeout(Duration::from_secs(2), recv.read_to_end(usize::MAX)).await;
            assert!(matches!(refused, Ok(Err(_))));
            // The client never checks the server back.
            assert!(lock(&client.checked).is_empty());
            Ok::<_, Box<dyn Error>>(())
        })
        .await
    }))
    .await?
}

/// Open a stream on `conn`, send `bytes`, and return what comes back before
/// the stream ends, or `None` if the server refused it.
async fn raw(conn: &Connection, bytes: &[u8]) -> Option<Vec<u8>> {
    let (mut send, mut recv) = conn.open_bi().await.ok()?;
    send.write_all(bytes).await.ok()?;
    send.finish().ok()?;
    recv.read_to_end(usize::MAX).await.ok()
}

// spec: LP-20-R10
// spec: LP-21-R9
// spec: LP-21-R20
#[tokio::test]
async fn servers_refuse_streams_that_break_the_framing() -> Test {
    within(Box::pin(async {
        let (server, at) = driver(22, Mode::Server).await?;
        let dialer = listener(node(23)?).await?;
        serving(&[&server], async {
            let conn = dial(&dialer, &at).await?;
            let header = server.header.clone();
            let with = |message: &[u8]| [header.clone(), frame(message)].concat();
            let ping = Request::Ping.encode();
            assert_eq!(
                raw(&conn, &with(&ping)).await,
                Some(frame(&Response::Pong.encode()))
            );
            let other = Network::Other([42; 32])
                .stream_header("other", 1)
                .unwrap_or_default();
            assert_eq!(raw(&conn, &[other, frame(&ping)].concat()).await, None);
            assert_eq!(raw(&conn, &with(&[])).await, None);
            assert_eq!(raw(&conn, &with(&[0xff])).await, None);
            // A stream that ends inside its header, or inside its request.
            assert_eq!(raw(&conn, &header[..1]).await, None);
            assert_eq!(
                raw(&conn, &[header.clone(), vec![0, 0, 0, 5, 1]].concat()).await,
                None
            );
            let mut long = header.clone();
            long.extend_from_slice(&(MAX_REQUEST + 1).to_be_bytes());
            assert_eq!(raw(&conn, &long).await, None);
            Ok::<_, Box<dyn Error>>(())
        })
        .await
    }))
    .await?
}

// A connection that never authenticates leaves the server serving others.
#[tokio::test]
async fn failed_handshakes_do_not_stop_a_server() -> Test {
    within(Box::pin(async {
        let (server, at) = driver(24, Mode::Server).await?;
        let (client, _) = driver(25, Mode::Server).await?;
        let raw_end = Endpoint::builder(Empty)
            .crypto_provider(crate::provider())
            .alpns(vec![server.listener.node.alpn.clone()])
            .relay_mode(iroh::RelayMode::Disabled)
            .bind()
            .await?;
        serving(&[&server], async {
            let id = EndpointId::from_bytes(&at.ep)?;
            let addr = EndpointAddr::from_parts(id, at.addrs.iter().map(|a| TransportAddr::Ip(*a)));
            let conn = raw_end.connect(addr, &server.listener.node.alpn).await?;
            conn.close(0_u32.into(), b"bye");
            assert!(client.ping(&at).await);
            Ok::<_, Box<dyn Error>>(())
        })
        .await
    }))
    .await?
}

// spec: LP-21-R8
// The clock pauses once the connection exists, so the 10-second deadline
// passes at once.
#[tokio::test]
async fn requests_to_a_silent_server_time_out() -> Test {
    within(Box::pin(async {
        let (client, _) = driver(26, Mode::Server).await?;
        let quiet_node = node(27)?;
        let quiet = listener(quiet_node).await?;
        let at = Contact {
            node: id_of(quiet_node),
            ep: *quiet_node.secret.public().as_bytes(),
            addrs: quiet.sockets(),
        };
        let (accepted, conn) = tokio::join!(quiet.accept_any(), client.connection(&at));
        assert!(accepted.is_ok() && conn.is_some());
        tokio::time::pause();
        assert!(!client.ping(&at).await);
        assert!(lock(&client.conns).is_empty());
        assert!(client.dht().table().is_empty());
        Ok::<_, Box<dyn Error>>(())
    }))
    .await?
}

// spec: LP-21-R21
#[tokio::test]
async fn servers_stop_waiting_for_a_request() -> Test {
    within(Box::pin(async {
        let (server, at) = driver(28, Mode::Server).await?;
        let dialer = listener(node(29)?).await?;
        serving(&[&server], async {
            let conn = dial(&dialer, &at).await?;
            let (mut send, mut recv) = conn.open_bi().await?;
            // The header makes the stream visible; the request never comes.
            send.write_all(&server.header).await?;
            tokio::time::pause();
            assert!(recv.read_to_end(usize::MAX).await.is_err());
            Ok::<_, Box<dyn Error>>(())
        })
        .await
    }))
    .await?
}

/// Two nodes after `from` whose IDs are in the same bucket of `own`'s ID.
fn same_bucket(own: &NodeId, from: u8) -> Result<(u8, u8, u8), Box<dyn Error>> {
    let mut seen: Vec<(u8, u8)> = Vec::new();
    for n in from..u8::MAX {
        let b = bucket(own, &id_of(node(n)?)).unwrap_or_default();
        if let Some((m, _)) = seen.iter().find(|(_, c)| *c == b) {
            return Ok((*m, n, b));
        }
        seen.push((n, b));
    }
    Err("no two nodes share a bucket".into())
}

/// Fill bucket `b` of `driver`'s table with contacts that cannot be dialed.
fn fill(driver: &Simple, b: u8, count: usize) {
    let mut dht = driver.dht();
    for i in 0..count {
        let fake = in_bucket(&driver.id(), b, &[u8::try_from(i).unwrap_or(0); 32]);
        let at = SocketAddr::from(([127, 0, 0, 1], 1000 + u16::try_from(i).unwrap_or(0)));
        assert_eq!(
            dht.table_mut().admit(fake, bad_ep(), at, &NoAsn),
            Admit::Added
        );
    }
}

// spec: LP-21-R5
#[tokio::test]
async fn a_full_bucket_drops_its_oldest_contact_only_if_it_fails_a_ping() -> Test {
    within(Box::pin(async {
        // The requesters do not serve, so they never check x or y back,
        // which would admit them behind the test's back.
        let (a, _) = driver(30, Mode::Server).await?;
        let (a2, _) = driver(30, Mode::Server).await?;
        let (x, y, b) = same_bucket(&a.id(), 31)?;
        let (x, x_at) = driver(x, Mode::Server).await?;
        let (y, y_at) = driver(y, Mode::Server).await?;
        serving(&[&x, &y], async {
            // The oldest contact cannot be dialed: x takes its place.
            fill(&a, b, K);
            let oldest = a.dht().table().bucket(b)[0].clone();
            assert!(a.ping(&x_at).await);
            assert!(table_has(&a, &x.id()));
            assert!(!table_has(&a, &oldest.node));
            assert_eq!(a.dht().table().bucket(b).len(), K);

            // The oldest contact, y, answers: it stays, now the most recent,
            // and x is not admitted.
            assert!(a2.ping(&y_at).await);
            fill(&a2, b, K - 1);
            assert!(a2.ping(&x_at).await);
            assert!(!table_has(&a2, &x.id()));
            assert_eq!(a2.dht().table().bucket(b).last(), Some(&y_at));
            Ok::<_, Box<dyn Error>>(())
        })
        .await
    }))
    .await?
}

// spec: LP-21-R8
#[tokio::test]
async fn buckets_are_refreshed_after_an_hour_without_a_lookup() -> Test {
    within(Box::pin(async {
        let (a, _) = driver(40, Mode::Server).await?;
        let (b, b_at) = driver(41, Mode::Server).await?;
        let bb = bucket(&a.id(), &b.id()).ok_or("same ID")?;
        serving(&[&a, &b], async {
            assert!(a.ping(&b_at).await);
            let looked = || lock(&a.looked_up).get(&bb).copied();
            assert_eq!(looked(), None);
            // Never looked up: refreshed now.
            a.refresh().await;
            let first = looked().ok_or("not refreshed")?;
            // Just looked up: left alone.
            a.refresh().await;
            assert_eq!(looked(), Some(first));
            assert_eq!(lock(&a.looked_up).len(), 1);
            Ok::<_, Box<dyn Error>>(())
        })
        .await
    }))
    .await?
}

// spec: LP-21-R8
#[tokio::test]
async fn a_bucket_is_stale_an_hour_after_its_last_lookup() -> Test {
    let (a, b_at) = driver(42, Mode::Server).await?;
    assert!(a.stale().is_empty());
    let far = in_bucket(&a.id(), 3, &[0; 32]);
    let at = SocketAddr::from(([127, 0, 0, 1], 9));
    a.dht().table_mut().admit(far, b_at.ep, at, &NoAsn);
    assert_eq!(a.stale(), [3]);
    tokio::time::pause();
    lock(&a.looked_up).insert(3, Instant::now());
    assert!(a.stale().is_empty());
    tokio::time::advance(ALMOST).await;
    assert!(a.stale().is_empty());
    tokio::time::advance(Duration::from_nanos(1)).await;
    assert_eq!(a.stale(), [3]);
    Ok(())
}

// spec: LP-21-R22
#[tokio::test]
async fn nodes_are_checked_at_most_once_an_hour() -> Test {
    let (a, _) = driver(50, Mode::Server).await?;
    let (b, b_at) = driver(51, Mode::Server).await?;
    let (c, _) = driver(52, Mode::Server).await?;
    tokio::time::pause();
    assert!(a.due(&b.id()));
    assert!(!a.due(&b.id()));
    // A node in the routing table is never due.
    let at = SocketAddr::from(([127, 0, 0, 1], 9));
    a.dht().table_mut().admit(c.id(), b_at.ep, at, &NoAsn);
    assert!(!a.due(&c.id()));
    // An hour later the node is due again.
    tokio::time::advance(ALMOST).await;
    assert!(!a.due(&b.id()));
    tokio::time::advance(Duration::from_nanos(1)).await;
    assert!(a.due(&b.id()));
    // A full memory of checks starts over.
    let mut checked = lock(&a.checked);
    checked.clear();
    for i in 0..MAX_CHECKED {
        let mut id = [0; 32];
        id[..8].copy_from_slice(&u64::try_from(i)?.to_be_bytes());
        checked.insert(id, Instant::now());
    }
    let full = checked.len();
    drop(checked);
    assert_eq!(full, MAX_CHECKED);
    assert!(a.due(&c.id().map(|x| !x)));
    assert_eq!(lock(&a.checked).len(), 1);
    Ok(())
}

/// Dial `at` from `dialer` without a driver.
async fn dial(
    dialer: &Listener<'static, SoftwareEcdsa>,
    at: &Contact,
) -> Result<Connection, Box<dyn Error>> {
    let id = EndpointId::from_bytes(&at.ep)?;
    let addr = EndpointAddr::from_parts(id, at.addrs.iter().map(|a| TransportAddr::Ip(*a)));
    Ok(dialer.connect_node(addr, &at.node).await?)
}

/// A node without a driver, as a contact.
async fn bare(n: u8) -> Result<(Listener<'static, SoftwareEcdsa>, Contact), Box<dyn Error>> {
    let node = node(n)?;
    let listener = listener(node).await?;
    let at = Contact {
        node: id_of(node),
        ep: *node.secret.public().as_bytes(),
        addrs: listener.sockets(),
    };
    Ok((listener, at))
}

// spec: LP-21-R11
// spec: LP-21-R16
#[tokio::test]
async fn answers_that_break_the_rules_and_dead_servers_fail() -> Test {
    within(Box::pin(async {
        let (client, _) = driver(60, Mode::Server).await?;
        let (broken, at) = bare(61).await?;
        // A ping answered with something that is not a pong.
        let answer = async {
            let (conn, _) = broken.accept_any().await?;
            let (mut send, mut recv) = conn.accept_bi().await?;
            recv.read_to_end(usize::MAX).await?;
            send.write_all(&frame(&[0xff])).await?;
            send.finish()?;
            conn.closed().await;
            Ok::<_, Box<dyn Error>>(())
        };
        let ping = async {
            let pinged = client.ping(&at).await;
            client.listener.endpoint.close().await;
            pinged
        };
        let (answered, pinged) = tokio::join!(answer, ping);
        answered?;
        assert!(!pinged);
        assert!(client.dht().table().is_empty());

        // A lookup goes past a contact that fails.
        let (server, server_at) = driver(62, Mode::Server).await?;
        let (seeker, _) = driver(63, Mode::Server).await?;
        serving(&[&server], async {
            let dead = in_bucket(&seeker.id(), 0, &[1; 32]);
            let at = SocketAddr::from(([127, 0, 0, 1], 9));
            seeker.dht().table_mut().admit(dead, bad_ep(), at, &NoAsn);
            assert!(seeker.ping(&server_at).await);
            let found = seeker.find_node(server.id()).await;
            assert_eq!(found, vec![server_at.clone()]);
            Ok::<_, Box<dyn Error>>(())
        })
        .await
    }))
    .await?
}

#[tokio::test]
async fn a_closed_connection_carries_no_request() -> Test {
    within(Box::pin(async {
        let (server, at) = driver(64, Mode::Server).await?;
        let (dialer, _) = bare(65).await?;
        serving(&[&server], async {
            let conn = dial(&dialer, &at).await?;
            conn.close(0_u32.into(), b"done");
            assert_eq!(ask_on(&conn, &server.header).await, None);
            Ok::<_, Box<dyn Error>>(())
        })
        .await
    }))
    .await?
}

#[tokio::test]
async fn servers_refuse_connections_past_their_limit() -> Test {
    within(Box::pin(async {
        let (mut server, at) = driver(66, Mode::Server).await?;
        server.limits.inbound = 1;
        let (first, _) = driver(67, Mode::Client).await?;
        let (second, _) = driver(68, Mode::Client).await?;
        serving(&[&server], async {
            // The first client keeps its connection open; the second is
            // refused.
            assert!(first.ping(&at).await);
            assert!(!second.ping(&at).await);
            Ok::<_, Box<dyn Error>>(())
        })
        .await
    }))
    .await?
}

#[tokio::test]
async fn servers_close_idle_connections() -> Test {
    within(Box::pin(async {
        let (mut server, at) = driver(69, Mode::Server).await?;
        server.limits.idle = Duration::from_millis(100);
        let (client, _) = driver(70, Mode::Client).await?;
        serving(&[&server], async {
            assert!(client.ping(&at).await);
            let conn = lock(&client.conns)
                .values()
                .next()
                .cloned()
                .ok_or("no connection")?;
            conn.closed().await;
            // The next request opens a new connection.
            assert!(client.ping(&at).await);
            Ok::<_, Box<dyn Error>>(())
        })
        .await
    }))
    .await?
}

#[tokio::test]
async fn nodes_keep_a_bounded_number_of_connections() -> Test {
    within(Box::pin(async {
        let (mut client, _) = driver(71, Mode::Client).await?;
        client.limits.outbound = 1;
        let (a, a_at) = driver(72, Mode::Server).await?;
        let (b, b_at) = driver(73, Mode::Server).await?;
        serving(&[&a, &b], async {
            assert!(client.ping(&a_at).await);
            let to_a = lock(&client.conns)
                .values()
                .next()
                .cloned()
                .ok_or("no connection")?;
            assert!(client.ping(&b_at).await);
            assert!(to_a.close_reason().is_some());
            assert_eq!(lock(&client.conns).len(), 1);
            Ok::<_, Box<dyn Error>>(())
        })
        .await
    }))
    .await?
}
