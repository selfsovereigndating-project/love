//! The Mainline client against a local testnet of minimal BEP 44 nodes on
//! loopback, and against nodes that answer badly.

use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use love_crypto::{
    ed25519::{self, SigningKey},
    hash,
};
use love_proto::endpoint::Reach;
use tokio::task::JoinHandle;

use super::{
    krpc::{Value, dict},
    *,
};

const NET: NetworkId = [42; 32];
const NOW: u64 = 1_800_000_000;
const QUICK: Duration = Duration::from_millis(300);

type Store = Arc<Mutex<HashMap<[u8; 20], Item>>>;
type Node = ([u8; 20], SocketAddr);
/// How a [`responder`] answers a query: datagrams, each flagged `true` to
/// go out from its second socket. Not generic, so one instantiation covers it.
type Answer = Box<dyn Fn(&Value) -> Vec<(bool, Vec<u8>)> + Send>;

fn bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}

/// A response to the query with transaction ID `tid`.
fn response(tid: &[u8], r: Value) -> Vec<u8> {
    krpc::encode(&dict([(b"r", r), (b"t", bytes(tid)), (b"y", bytes(b"r"))]))
}

/// The compact form of `nodes`: 26 bytes per IPv4 node (BEP 5), 38 per
/// IPv6 node (BEP 32).
fn compact(nodes: &[Node]) -> Vec<u8> {
    let mut out = Vec::new();
    for (id, addr) in nodes {
        out.extend_from_slice(id);
        match addr.ip() {
            IpAddr::V4(ip) => out.extend_from_slice(&ip.octets()),
            IpAddr::V6(ip) => out.extend_from_slice(&ip.octets()),
        }
        out.extend_from_slice(&addr.port().to_be_bytes());
    }
    out
}

/// The write token a test node hands to `from`.
fn token(from: SocketAddr) -> Vec<u8> {
    hash::sha1(from.to_string().as_bytes())[..8].to_vec()
}

/// A local Mainline testnet: nodes on one loopback address that all know
/// each other and store BEP 44 items as a Mainline node does.
pub(crate) struct Testnet {
    pub(crate) addrs: Vec<SocketAddr>,
    stores: Vec<Store>,
    tasks: Vec<JoinHandle<()>>,
}

impl Testnet {
    pub(crate) async fn new(n: usize) -> Self {
        Self::on(Ipv4Addr::LOCALHOST.into(), n).await
    }

    /// A testnet of `n` nodes on `ip`.
    pub(crate) async fn on(ip: IpAddr, n: usize) -> Self {
        let mut sockets = Vec::new();
        for _ in 0..n {
            sockets.push(UdpSocket::bind((ip, 0)).await.unwrap());
        }
        let addrs: Vec<SocketAddr> = sockets.iter().map(|s| s.local_addr().unwrap()).collect();
        let peers: Vec<Node> = addrs
            .iter()
            .map(|a| (hash::sha1(a.to_string().as_bytes()), *a))
            .collect();
        let mut stores = Vec::new();
        let mut tasks = Vec::new();
        for (socket, (id, _)) in sockets.into_iter().zip(&peers) {
            let store = Store::default();
            stores.push(Arc::clone(&store));
            tasks.push(tokio::spawn(serve(socket, *id, peers.clone(), store)));
        }
        Self {
            addrs,
            stores,
            tasks,
        }
    }

    pub(crate) fn bootstrap(&self) -> String {
        self.addrs[0].to_string()
    }

    /// How many nodes hold an item with sequence number `seq`.
    pub(crate) fn holding(&self, seq: u64) -> usize {
        self.stores
            .iter()
            .filter(|s| s.lock().unwrap().values().any(|i| i.seq == seq))
            .count()
    }
}

impl Drop for Testnet {
    fn drop(&mut self) {
        self.tasks.iter().for_each(JoinHandle::abort);
    }
}

async fn serve(socket: UdpSocket, id: [u8; 20], peers: Vec<Node>, store: Store) {
    let mut buf = [0; MAX_DATAGRAM];
    loop {
        let (len, from) = socket.recv_from(&mut buf).await.unwrap();
        let query = krpc::decode(&buf[..len]).unwrap();
        let answer = answer(&query, &id, &peers, &store, from);
        socket.send_to(&answer, from).await.unwrap();
    }
}

/// What a test node answers: the client only ever sends well-formed `get`
/// and `put` queries.
fn answer(
    query: &Value,
    id: &[u8; 20],
    peers: &[Node],
    store: &Store,
    from: SocketAddr,
) -> Vec<u8> {
    let tid = query.get(b"t").and_then(Value::bytes).unwrap();
    let args = query.get(b"a").unwrap();
    assert_eq!(query.int(b"ro"), Some(1), "the client is read-only");
    if query.get(b"q").and_then(Value::bytes) == Some(b"get") {
        let target: [u8; 20] = args.fixed(b"target").unwrap();
        let mut closest = peers.to_vec();
        closest.sort_by_key(|(p, _)| distance(p, &target));
        closest.truncate(K);
        // Nodes of the query's address family, as BEP 32 says.
        let key = if from.is_ipv6() { "nodes6" } else { "nodes" };
        let mut r = BTreeMap::from([
            (b"id".to_vec(), bytes(id)),
            (key.as_bytes().to_vec(), bytes(&compact(&closest))),
            (b"token".to_vec(), bytes(&token(from))),
        ]);
        if let Some(item) = store.lock().unwrap().get(&target) {
            r.insert(b"k".to_vec(), bytes(&item.k));
            r.insert(b"seq".to_vec(), Value::Int(item.seq.try_into().unwrap()));
            r.insert(b"sig".to_vec(), bytes(&item.sig));
            r.insert(b"v".to_vec(), bytes(&item.v));
        }
        return response(tid, Value::Dict(r));
    }
    match put(args, store, from) {
        Ok(()) => response(tid, dict([(b"id", bytes(id))])),
        Err(code) => krpc::encode(&dict([
            (b"e", Value::List(vec![Value::Int(code), bytes(b"refused")])),
            (b"t", bytes(tid)),
            (b"y", bytes(b"e")),
        ])),
    }
}

/// Stores a put as BEP 44 says, or returns its error code.
fn put(args: &Value, store: &Store, from: SocketAddr) -> Result<(), i64> {
    if args.get(b"token").and_then(Value::bytes) != Some(&token(from)) {
        return Err(203);
    }
    let k: [u8; 32] = args.fixed(b"k").unwrap();
    let salt = args.get(b"salt").and_then(Value::bytes).unwrap();
    let seq = u64::try_from(args.int(b"seq").unwrap()).unwrap();
    let sig: [u8; 64] = args.fixed(b"sig").unwrap();
    let v = args.get(b"v").unwrap();
    ed25519::verify(&k, &mainline::signable(salt, seq, &krpc::encode(v)), &sig).or(Err(206))?;
    let mut data = k.to_vec();
    data.extend_from_slice(salt);
    let target = hash::sha1(&data);
    let mut store = store.lock().unwrap();
    if store.get(&target).is_some_and(|old| old.seq >= seq) {
        return Err(302);
    }
    let v = v.bytes().unwrap().to_vec();
    store.insert(target, Item { k, seq, v, sig });
    Ok(())
}

/// A node that answers each query with what `answer` makes of it, sending
/// each datagram flagged `true` from a second socket; it counts queries.
async fn responder(answer: Answer) -> (SocketAddr, Arc<AtomicUsize>, JoinHandle<()>) {
    responder_on(Ipv4Addr::LOCALHOST.into(), answer).await
}

/// A [`responder`] on `ip`.
async fn responder_on(
    ip: IpAddr,
    answer: Answer,
) -> (SocketAddr, Arc<AtomicUsize>, JoinHandle<()>) {
    let socket = UdpSocket::bind((ip, 0)).await.unwrap();
    let side = UdpSocket::bind((ip, 0)).await.unwrap();
    let addr = socket.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&count);
    let task = tokio::spawn(async move {
        let mut buf = [0; MAX_DATAGRAM];
        loop {
            let (len, from) = socket.recv_from(&mut buf).await.unwrap();
            counter.fetch_add(1, Ordering::SeqCst);
            for (from_side, datagram) in answer(&krpc::decode(&buf[..len]).unwrap()) {
                let out = if from_side { &side } else { &socket };
                out.send_to(&datagram, from).await.unwrap();
            }
        }
    });
    (addr, count, task)
}

fn tid_of(query: &Value) -> Vec<u8> {
    query.get(b"t").and_then(Value::bytes).unwrap().to_vec()
}

async fn client(bootstrap: &[&str], local: bool) -> Mainline {
    client_on(Ipv4Addr::LOCALHOST.into(), bootstrap, local).await
}

async fn client_on(ip: IpAddr, bootstrap: &[&str], local: bool) -> Mainline {
    Mainline::bind(SocketAddr::new(ip, 0), bootstrap, local)
        .await
        .unwrap()
        .with_timeout(QUICK)
}

fn server_reach() -> Reach {
    Reach {
        relays: vec!["https://relay.example.org/".to_owned()],
        quic: vec![SocketAddr::from(([127, 0, 0, 1], 4433))],
        ..Reach::default()
    }
}

#[test]
fn only_nodes_with_a_port_and_a_global_address_are_followed() {
    let global = SocketAddr::from(([203, 0, 113, 1], 6881));
    let lan = SocketAddr::from(([192, 168, 1, 1], 6881));
    assert!(followable(global, false, false));
    assert!(!followable(lan, false, false));
    assert!(followable(lan, true, false));
    assert!(!followable(
        SocketAddr::from(([203, 0, 113, 1], 0)),
        true,
        false
    ));
    // BEP 32: an IPv6 client follows IPv6 nodes, under the same rules, and
    // neither family follows the other's.
    let global6: SocketAddr = "[2a01:4f8::1]:6881".parse().unwrap();
    let ula: SocketAddr = "[fd00::1]:6881".parse().unwrap();
    assert!(followable(global6, false, true));
    assert!(!followable(ula, false, true));
    assert!(followable(ula, true, true));
    assert!(!followable("[2a01:4f8::1]:0".parse().unwrap(), true, true));
    assert!(!followable(global6, true, false));
    assert!(!followable(global, true, true));
    // An IPv4-mapped address is neither family's: it would take the IPv6
    // client into the IPv4 DHT.
    let mapped: SocketAddr = "[::ffff:203.0.113.1]:6881".parse().unwrap();
    assert!(!followable(mapped, true, true));
    assert!(!followable(mapped, true, false));
    // IPv6 addresses that lead to an IPv4 one are followed only when that
    // one is global; the local-use NAT64 prefix and site-local never are.
    for (addr, global) in [
        ("64:ff9b::c0a8:101", false),
        ("64:ff9b::cb00:7101", true),
        ("64:ff9b:1::cb00:7101", false),
        ("2002:c0a8:101::1", false),
        ("2002:cb00:7101::1", true),
        ("::c0a8:101", false),
        ("::cb00:7101", true),
        ("::ffff:0:c0a8:101", false),
        ("::ffff:0:cb00:7101", true),
        ("2001:db8::5efe:c0a8:101", false),
        ("2001:db8::200:5efe:c0a8:101", false),
        ("2001:db8::5efe:cb00:7101", true),
        // Teredo: the server's address, then the client's with every bit
        // flipped (192.168.1.1 is 3f57:fefe, 203.0.113.1 is 34ff:8efe).
        ("2001:0:c0a8:101::3f57:fefe", false),
        ("2001:0:cb00:7101::3f57:fefe", false),
        ("2001:0:cb00:7101::34ff:8efe", true),
        // An address in several forms is checked in each.
        ("2002:c0a8:101::5efe:cb00:7101", false),
        ("2002:cb00:7101::5efe:c0a8:101", false),
        ("2002:cb00:7101::5efe:cb00:7101", true),
        ("2001:0:c0a8:101:0:5efe:cb00:7101", false),
        ("2001:0:cb00:7101:0:5efe:c0a8:101", false),
        ("2001:0:cb00:7101:0:5efe:34ff:8efe", true),
        ("fec0::1", false),
        ("fe00::1", true),
    ] {
        let addr = SocketAddr::new(addr.parse().unwrap(), 6881);
        assert_eq!(followable(addr, false, true), global, "{addr}");
        assert!(followable(addr, true, true), "{addr}");
    }
    assert!(!wraps_non_global(IpAddr::from([192, 168, 1, 1])));
}

#[test]
fn the_constants_are_pinned() {
    assert_eq!((K, ALPHA, MAX_QUERIES), (8, 3, 64));
    assert_eq!(TIMEOUT, Duration::from_secs(2));
    assert_eq!(MAX_DATAGRAM, 1500);
    assert!(BOOTSTRAP.iter().all(|b| b.rsplit_once(':').is_some()));
    assert_eq!(distance(&[1; 20], &[3; 20]), [2; 20]);
}

#[tokio::test]
async fn a_client_starts_from_the_routers_of_its_address_family() {
    let routers = ["127.0.0.1:6881", "[::1]:6881", "not an address"];
    let ml = Mainline::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), &routers, false)
        .await
        .unwrap();
    assert_eq!(
        ml.bootstrap(),
        ["127.0.0.1:6881".parse::<SocketAddr>().unwrap()]
    );
    let v6 = Mainline::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, 0)), &routers, false)
        .await
        .unwrap();
    assert_eq!(
        v6.bootstrap(),
        ["[::1]:6881".parse::<SocketAddr>().unwrap()]
    );
    assert!(format!("{v6:?}").contains("ipv6: true"));
    assert_eq!(ml.timeout, TIMEOUT);
    let foreign = Mainline::bind("192.0.2.1:0".parse().unwrap(), &[], false).await;
    assert!(foreign.is_err());
}

// spec: LP-21-R43, LP-21-R44
#[tokio::test]
async fn a_copy_is_put_and_resolved_on_a_local_testnet() {
    let net = Testnet::new(20).await;
    let boot = net.bootstrap();
    let mut publisher = client(&[&boot], true).await;
    let key = SigningKey::from_seed(&[7; 32]);
    let ep = key.public_key();
    let first = mainline::sign(&key, &NET, true, &server_reach(), 1, NOW + 3600).unwrap();
    // Written to the K closest nodes that handed out a token.
    assert_eq!(publisher.put(&NET, &first).await, K);
    assert_eq!(net.holding(1), K);
    let mut resolver = client(&[&boot], true).await;
    let found = resolver.resolve(&ep, &NET, true, NOW).await.unwrap();
    assert_eq!(found.seq, 1);
    assert_eq!(found.reach.ep, ep);
    assert_eq!(found.reach.relays, server_reach().relays);
    assert_eq!(found.reach.quic, server_reach().quic);
    // A republished copy replaces the old one; an older one is refused.
    let second = mainline::sign(&key, &NET, true, &server_reach(), 2, NOW + 3600).unwrap();
    assert_eq!(publisher.put(&NET, &second).await, K);
    assert_eq!(publisher.put(&NET, &first).await, 0);
    assert_eq!(resolver.resolve(&ep, &NET, true, NOW).await.unwrap().seq, 2);
    // Another key, another network or a non-devnet finds nothing valid.
    assert_eq!(resolver.resolve(&[1; 32], &NET, true, NOW).await, None);
    assert_eq!(resolver.resolve(&ep, &[43; 32], true, NOW).await, None);
    assert_eq!(resolver.resolve(&ep, &NET, false, NOW).await, None);
    // The lookup itself returns the closest nodes with their tokens.
    let lookup = resolver.get(&mainline::target(&ep, &NET)).await;
    assert_eq!(lookup.closest.len(), K);
    assert_eq!(lookup.items.len(), K);
    let mut ids: Vec<[u8; 20]> = net
        .addrs
        .iter()
        .map(|a| hash::sha1(a.to_string().as_bytes()))
        .collect();
    let target = mainline::target(&ep, &NET);
    ids.sort_by_key(|id| distance(id, &target));
    let closest: Vec<[u8; 20]> = lookup
        .closest
        .iter()
        .map(|(a, _)| hash::sha1(a.to_string().as_bytes()))
        .collect();
    assert_eq!(closest, ids[..K]);
    let me = resolver.socket.local_addr().unwrap();
    assert!(lookup.closest.iter().all(|(_, t)| *t == token(me)));
}

// spec: LP-21-R43, LP-21-R44
#[tokio::test]
async fn a_copy_is_put_and_resolved_on_an_ipv6_testnet() {
    // Only IPv6 nodes, which answer with BEP 32 `nodes6`.
    let net = Testnet::on(Ipv6Addr::LOCALHOST.into(), 20).await;
    let boot = net.bootstrap();
    let mut publisher = client_on(Ipv6Addr::LOCALHOST.into(), &[&boot], true).await;
    let key = SigningKey::from_seed(&[7; 32]);
    let item = mainline::sign(&key, &NET, true, &server_reach(), 1, NOW + 3600).unwrap();
    assert_eq!(publisher.put(&NET, &item).await, K);
    assert_eq!(net.holding(1), K);
    let mut resolver = client_on(Ipv6Addr::LOCALHOST.into(), &[&boot], true).await;
    let found = resolver.resolve(&key.public_key(), &NET, true, NOW).await;
    assert_eq!(found.unwrap().seq, 1);
    let lookup = resolver
        .get(&mainline::target(&key.public_key(), &NET))
        .await;
    assert!(lookup.closest.iter().all(|(a, _)| a.is_ipv6()));
    // An IPv4 client cannot reach an IPv6 router, so it finds nothing.
    let mut v4 = client(&[&boot], true).await;
    assert!(v4.bootstrap().is_empty());
    assert_eq!(v4.resolve(&key.public_key(), &NET, true, NOW).await, None);
}

// spec: LP-21-R44
#[tokio::test]
async fn ipv6_nodes_at_non_global_addresses_are_not_followed() {
    // IPv6 loopback stands for a LAN address: it is not global.
    let lo: IpAddr = Ipv6Addr::LOCALHOST.into();
    let (lan_addr, lan_asked, lan_task) = responder_on(lo, Box::new(|_| Vec::new())).await;
    let (node, asked, task) = responder_on(
        lo,
        Box::new(move |query| {
            let r = dict([
                (b"id", bytes(&[9; 20])),
                (b"nodes6", bytes(&compact(&[([1; 20], lan_addr)]))),
                (b"token", bytes(b"tok")),
            ]);
            vec![(false, response(&tid_of(query), r))]
        }),
    )
    .await;
    let boot = node.to_string();
    let lookup = client_on(lo, &[&boot], false).await.get(&[0; 20]).await;
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert_eq!(lan_asked.load(Ordering::SeqCst), 0);
    assert_eq!(lookup.closest, [(node, b"tok".to_vec())]);
    // On a devnet it is followed.
    client_on(lo, &[&boot], true).await.get(&[0; 20]).await;
    assert_eq!(lan_asked.load(Ordering::SeqCst), 1);
    task.abort();
    lan_task.abort();
}

#[tokio::test]
async fn a_test_node_refuses_bad_puts() {
    let net = Testnet::new(1).await;
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let me = socket.local_addr().unwrap();
    let key = SigningKey::from_seed(&[7; 32]);
    let item = mainline::sign(&key, &NET, true, &server_reach(), 5, NOW).unwrap();
    let salt = mainline::salt(&NET);
    let mut forged = item.clone();
    forged.sig[0] ^= 1;
    let mut buf = [0; MAX_DATAGRAM];
    for (token, item, code) in [
        (b"wrong".to_vec(), &item, 203),
        (token(me), &forged, 206),
        (token(me), &item, 0),
        (token(me), &item, 302),
    ] {
        let put = krpc::put(*b"zz", &[1; 20], &token, &salt, item);
        socket.send_to(&put, net.addrs[0]).await.unwrap();
        let (len, _) = tokio::time::timeout(TIMEOUT, socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let answer = krpc::decode(&buf[..len]).unwrap();
        let got = match answer.get(b"e") {
            Some(Value::List(e)) => e[0].clone(),
            _ => Value::Int(0),
        };
        assert_eq!(got, Value::Int(code));
    }
}

#[tokio::test]
async fn a_lookup_stops_at_its_query_budget() {
    // Each node lists the next eight, each closer to the target than the
    // last, so the lookup always has someone new to ask.
    const N: usize = 200;
    let target = [0; 20];
    let id = |j: usize| {
        let mut id = [0; 20];
        id[18..].copy_from_slice(&u16::try_from(1000 - j).unwrap().to_be_bytes());
        id
    };
    let mut sockets = Vec::new();
    for _ in 0..N {
        sockets.push(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    }
    let addrs: Vec<SocketAddr> = sockets.iter().map(|s| s.local_addr().unwrap()).collect();
    let count = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    for (j, socket) in sockets.into_iter().enumerate() {
        let next: Vec<Node> = (j + 1..N.min(j + 9)).map(|i| (id(i), addrs[i])).collect();
        let counter = Arc::clone(&count);
        tasks.push(tokio::spawn(async move {
            let mut buf = [0; MAX_DATAGRAM];
            loop {
                let (len, from) = socket.recv_from(&mut buf).await.unwrap();
                counter.fetch_add(1, Ordering::SeqCst);
                let query = krpc::decode(&buf[..len]).unwrap();
                let r = dict([(b"id", bytes(&id(j))), (b"nodes", bytes(&compact(&next)))]);
                socket
                    .send_to(&response(&tid_of(&query), r), from)
                    .await
                    .unwrap();
            }
        }));
    }
    let boot = addrs[0].to_string();
    let lookup = client(&[&boot], true).await.get(&target).await;
    assert_eq!(count.load(Ordering::SeqCst), MAX_QUERIES);
    // Nobody handed out a token.
    assert!(lookup.closest.is_empty());
    tasks.iter().for_each(JoinHandle::abort);
}

#[tokio::test]
async fn an_answer_counts_only_for_its_own_query_from_its_own_node() {
    // One node answers only from its second socket; another answers each
    // query with the transaction ID of the query before.
    let good = || dict([(b"id", bytes(&[9; 20])), (b"token", bytes(b"tok"))]);
    let (elsewhere, _, a) = responder(Box::new(move |query| {
        vec![(true, response(&tid_of(query), good()))]
    }))
    .await;
    let last = Arc::new(Mutex::new(None::<Vec<u8>>));
    let (stale, _, b) = responder(Box::new(move |query| {
        let previous = last.lock().unwrap().replace(tid_of(query));
        previous
            .map(|tid| (false, response(&tid, good())))
            .into_iter()
            .collect()
    }))
    .await;
    let mut ml = client(&[&elsewhere.to_string()], true).await;
    assert!(ml.get(&[0; 20]).await.closest.is_empty());
    let mut ml = client(&[&stale.to_string()], true).await;
    assert!(ml.get(&[0; 20]).await.closest.is_empty());
    assert!(ml.get(&[0; 20]).await.closest.is_empty());
    a.abort();
    b.abort();
}

#[tokio::test]
async fn each_lookup_uses_a_fresh_node_id() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let (node, _, task) = responder(Box::new(move |query| {
        let id: [u8; 20] = query.get(b"a").unwrap().fixed(b"id").unwrap();
        log.lock().unwrap().push((id, tid_of(query)));
        let r = dict([(b"id", bytes(&[9; 20])), (b"token", bytes(b"tok"))]);
        vec![(false, response(&tid_of(query), r))]
    }))
    .await;
    let boot = node.to_string();
    let mut ml = client(&[&boot], true).await;
    ml.get(&[0; 20]).await;
    ml.get(&[0; 20]).await;
    let item = mainline::sign(
        &SigningKey::from_seed(&[7; 32]),
        &NET,
        true,
        &server_reach(),
        1,
        NOW,
    )
    .unwrap();
    // A put's lookup and its writes share one ID.
    assert_eq!(ml.put(&NET, &item).await, 1);
    // Lookup n takes its ID and the start of its transaction IDs from
    // keyed BLAKE3 of n under the secret, not from the last lookup's, so
    // neither links the lookups. A put's writes share its lookup's ID.
    let fresh = |n: u64, query: u16| {
        let out = hash::blake3_keyed(&ml.secret, &n.to_be_bytes());
        let id: [u8; 20] = out[..20].try_into().unwrap();
        let tid = u16::from_be_bytes([out[20], out[21]]).wrapping_add(query);
        (id, tid.to_be_bytes().to_vec())
    };
    let want = [fresh(1, 1), fresh(2, 1), fresh(3, 1), fresh(3, 2)];
    assert_eq!(*seen.lock().unwrap(), want);
    assert_ne!(want[0].0, want[1].0);
    // The secret behind the IDs links them, so the client never prints it.
    let shown = format!("{ml:?}");
    assert!(shown.starts_with("Mainline {") && shown.contains("lookups: 3"));
    assert!(!shown.contains("secret") && shown.ends_with(", .. }"));
    task.abort();
}

// spec: LP-21-R44
#[tokio::test]
async fn bad_answers_are_ignored() {
    let net = Testnet::new(3).await;
    let honest = net.addrs[0];
    // A node on loopback stands for one on a LAN: neither is global.
    let (lan_addr, lan_asked, lan_task) = responder(Box::new(|_| Vec::new())).await;
    let lan: Node = ([1; 20], lan_addr);
    let unbound: Node = ([2; 20], SocketAddr::from(([203, 0, 113, 9], 0)));
    let (noisy, asked, task) = responder(Box::new(move |query| {
        let tid = tid_of(query);
        let good = dict([
            (b"id", bytes(&[9; 20])),
            (
                b"nodes",
                bytes(&compact(&[lan, unbound, ([3; 20], honest)])),
            ),
            (b"token", bytes(b"tok")),
        ]);
        vec![
            (false, b"garbage".to_vec()),
            (false, response(b"no", good.clone())),
            (true, response(&tid, good.clone())),
            (false, response(&tid, good.clone())),
            (false, response(&tid, good)),
        ]
    }))
    .await;
    let (silent, _, quiet) = responder(Box::new(|_| Vec::new())).await;
    let boot = [noisy.to_string(), silent.to_string()];
    let boot: Vec<&str> = boot.iter().map(String::as_str).collect();
    // Not local: the LAN node is never followed, nor one without a port.
    let lookup = client(&boot, false).await.get(&[0; 20]).await;
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert_eq!(lan_asked.load(Ordering::SeqCst), 0);
    assert_eq!(lookup.closest, [(noisy, b"tok".to_vec())]);
    // Local: the LAN node and the honest testnet node are followed, and the
    // silent nodes fail.
    let lookup = client(&boot, true).await.get(&[0; 20]).await;
    assert_eq!(lan_asked.load(Ordering::SeqCst), 1);
    assert!(lookup.closest.iter().any(|(a, _)| *a == honest));
    assert!(
        lookup
            .closest
            .iter()
            .all(|(a, _)| *a != silent && *a != lan_addr)
    );
    [task, quiet, lan_task].iter().for_each(JoinHandle::abort);
}
