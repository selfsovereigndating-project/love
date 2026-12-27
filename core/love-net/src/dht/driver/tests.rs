//! The driver over an in-memory wire: admission, pings, lookups, puts,
//! gets, bootstrap and refresh.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use love_proto::dht::{Contact, Id, K, Prefix, Request, Response, bucket};

use super::*;
use crate::dht::{Accepted, Book, Mode, NoAsn, NoRules, Rules};

const NOW: u64 = 1_800_000_000;

/// What a server on the in-memory wire does with a request.
enum Server {
    /// Answers as its DHT does, from `from` (`None`: over a relay).
    Honest(Box<Mutex<Dht>>, Option<SocketAddr>),
    /// Sends these bytes, whatever the request.
    Says(Vec<u8>),
}

/// Servers by node ID and address; any other claim fails to connect.
#[derive(Default)]
struct Net {
    servers: HashMap<(Id, SocketAddr), Server>,
    asked: Mutex<Vec<Id>>,
}

/// Rules that store any value in one slot per key, for an hour.
struct Keep;

impl Rules for Keep {
    fn check(&self, _: &Id, value: &[u8], _: u64) -> Option<Accepted> {
        Some(Accepted {
            slot: [0; 32],
            seq: u64::from(value[0]),
            expires: NOW + 3600,
        })
    }
}

impl Wire for Net {
    async fn send(&self, to: &Contact, request: &[u8]) -> Result<Answer, Error> {
        lock(&self.asked).push(to.node);
        match self.servers.get(&(to.node, to.addrs[0])) {
            Some(Server::Honest(dht, from)) => {
                let response = lock(dht).handle(request, &Keep, NOW).ok_or(Error::Io)?;
                Ok(Answer {
                    response,
                    from: *from,
                })
            }
            Some(Server::Says(bytes)) => Ok(Answer {
                response: bytes.clone(),
                from: Some(to.addrs[0]),
            }),
            None => Err(Error::Tls),
        }
    }
}

impl Net {
    fn honest(&mut self, contact: &Contact, mode: Mode, from: Option<SocketAddr>) {
        let dht = Dht::new(contact.node, mode);
        self.servers.insert(
            (contact.node, contact.addrs[0]),
            Server::Honest(Box::new(Mutex::new(dht)), from),
        );
    }

    /// Give server `of` a routing table entry for `contact`.
    fn knows(&self, of: &Contact, contact: &Contact) {
        if let Some(Server::Honest(dht, _)) = self.servers.get(&(of.node, of.addrs[0])) {
            lock(dht)
                .table_mut()
                .admit(contact.node, contact.ep, contact.addrs[0], &NoAsn);
        }
    }

    fn says(&mut self, contact: &Contact, bytes: Vec<u8>) {
        self.servers
            .insert((contact.node, contact.addrs[0]), Server::Says(bytes));
    }

    fn stored(&self, contact: &Contact, key: &Id) -> Vec<Vec<u8>> {
        match self.servers.get(&(contact.node, contact.addrs[0])) {
            Some(Server::Honest(dht, _)) => {
                let request = Request::Get(*key).encode();
                let answer = lock(dht).handle(&request, &Keep, NOW).unwrap_or_default();
                match Response::decode(Op::Get, &answer) {
                    Ok(Response::Values(_, values)) => values,
                    _ => Vec::new(),
                }
            }
            _ => Vec::new(),
        }
    }
}

/// Server `n`: node ID `[n, ...]`, address 60.n.1.1, a /16 of its own.
fn server(n: u8) -> Contact {
    let mut node = [0x80; 32];
    node[1] = n;
    Contact {
        node,
        ep: [n; 32],
        addrs: vec![SocketAddr::from(([60, n, 1, 1], 7000))],
    }
}

const OWN: Id = [0; 32];

fn clock(time: &Arc<AtomicU64>) -> Box<dyn Fn() -> u64 + Send + Sync> {
    let time = Arc::clone(time);
    Box::new(move || time.load(Ordering::Relaxed))
}

fn driver(net: Net, mode: Mode) -> Driver<Net> {
    let time = Arc::new(AtomicU64::new(NOW));
    Driver::new(
        net,
        OWN,
        mode,
        Box::new(NoAsn),
        Box::new(Keep),
        clock(&time),
    )
}

// spec: LP-21-R4, LP-21-R55
#[tokio::test]
async fn only_a_direct_valid_answer_admits_a_server() {
    let (direct, relayed, garbage, gone) = (server(1), server(2), server(3), server(4));
    let mut net = Net::default();
    net.honest(&direct, Mode::Server, Some(direct.addrs[0]));
    net.honest(&relayed, Mode::Server, None);
    net.says(&garbage, Response::Stored(true).encode());
    let d = driver(net, Mode::Client).with_book(Book::new([5; 32]));
    assert!(d.is_empty());
    assert_eq!(d.request(&direct, &Request::Ping).await, Ok(Response::Pong));
    assert!(d.ping(&relayed).await);
    assert_eq!(
        d.request(&garbage, &Request::Ping).await,
        Err(Error::Binding)
    );
    assert!(!d.ping(&gone).await);
    // Only the server that answered directly joined, at the address its
    // answer came from.
    assert_eq!(d.closest(&OWN, K), vec![direct.clone()]);
    assert_eq!(d.len(), 1);
    assert!(!d.is_empty());
    // So did its address book (LP-21-R55).
    assert_eq!(d.book().map(|b| b.contacts()), Some(vec![direct]));
}

// spec: LP-21-R4
#[tokio::test]
async fn the_answering_address_is_the_one_admitted() {
    let s = server(1);
    let elsewhere = SocketAddr::from(([61, 1, 1, 1], 9000));
    let mut net = Net::default();
    net.honest(&s, Mode::Server, Some(elsewhere));
    let d = driver(net, Mode::Client);
    assert!(d.ping(&s).await);
    assert_eq!(d.closest(&OWN, K)[0].addrs, vec![elsewhere]);
}

/// A full bucket 0 of `OWN` (servers 1 to 20) and a 21st server.
fn full_bucket(oldest: Option<Server>) -> (Driver<Net>, Contact) {
    let mut net = Net::default();
    for n in 1..=20 {
        net.honest(&server(n), Mode::Server, Some(server(n).addrs[0]));
    }
    let newcomer = server(21);
    net.honest(&newcomer, Mode::Server, Some(newcomer.addrs[0]));
    match oldest {
        Some(behaviour) => {
            net.servers
                .insert((server(1).node, server(1).addrs[0]), behaviour);
        }
        None => {
            net.servers.remove(&(server(1).node, server(1).addrs[0]));
        }
    }
    let d = driver(net, Mode::Client);
    for n in 1..=20 {
        let c = server(n);
        let admitted = d.dht().table_mut().admit(c.node, c.ep, c.addrs[0], &NoAsn);
        assert_eq!(admitted, Admit::Added);
    }
    (d, newcomer)
}

// spec: LP-21-R5
#[tokio::test]
async fn a_full_bucket_takes_a_newcomer_only_when_its_oldest_fails_a_ping() {
    // The oldest answers its ping: it stays, now the most recent, and the
    // newcomer stays out.
    let alive = Server::Honest(
        Box::new(Mutex::new(Dht::new(server(1).node, Mode::Server))),
        Some(server(1).addrs[0]),
    );
    let (d, newcomer) = full_bucket(Some(alive));
    assert!(d.ping(&newcomer).await);
    let bucket = d.dht().table().bucket(0);
    assert_eq!(bucket.len(), K);
    assert_eq!(bucket.last(), Some(&server(1)));
    assert!(!bucket.contains(&newcomer));

    // The oldest is gone: the newcomer takes its place.
    let (d, newcomer) = full_bucket(None);
    assert!(d.ping(&newcomer).await);
    let bucket = d.dht().table().bucket(0);
    assert!(!bucket.contains(&server(1)));
    assert_eq!(bucket.last(), Some(&newcomer));

    // An oldest that answers a ping with something else has failed it.
    let wrong = Server::Says(Response::Stored(false).encode());
    let (d, newcomer) = full_bucket(Some(wrong));
    assert!(d.ping(&newcomer).await);
    assert!(!d.dht().table().bucket(0).contains(&server(1)));
}

// spec: LP-21-R17
#[test]
fn only_a_server_answers() {
    let ping = Request::Ping.encode();
    let server = driver(Net::default(), Mode::Server);
    assert_eq!(server.answer(&ping), Some(Response::Pong.encode()));
    assert_eq!(server.answer(&[0xff]), None);
    let client = driver(Net::default(), Mode::Client);
    assert_eq!(client.answer(&ping), None);
}

/// Servers 1 to `n`, each knowing every other, and a driver that knows
/// server 1.
async fn network(n: u8) -> Driver<Net> {
    let mut net = Net::default();
    for i in 1..=n {
        net.honest(&server(i), Mode::Server, Some(server(i).addrs[0]));
    }
    for i in 1..=n {
        for j in 1..=n {
            net.knows(&server(i), &server(j));
        }
    }
    let d = driver(net, Mode::Client);
    assert_eq!(d.bootstrap(&[server(1), server(99)]).await, 1);
    d
}

// spec: LP-21-R16
#[tokio::test]
async fn bootstrap_and_lookups_reach_the_closest_servers() {
    let d = network(30).await;
    // The bootstrap's own lookup filled the table: every server is in
    // bucket 0 of the driver's own ID, which holds `k`.
    assert_eq!(d.len(), K);
    let target = server(17).node;
    let found = d.find_node(target).await;
    assert_eq!(found.len(), K);
    assert_eq!(found[0], server(17));
}

// spec: LP-21-R16
#[tokio::test]
async fn a_put_stores_on_the_lookup_result_and_a_get_finds_it() {
    let d = network(30).await;
    let key = server(5).node;
    assert_eq!(d.put(key, vec![1, 2, 3]).await, K);
    for contact in d.find_node(key).await {
        assert_eq!(d.wire.stored(&contact, &key), vec![vec![1, 2, 3]]);
    }
    assert_eq!(d.get(key).await, vec![vec![1, 2, 3]]);
    // A server that refuses the value is not counted: the slot holds a
    // higher sequence number.
    assert_eq!(d.put(key, vec![0]).await, 0);
}

#[tokio::test]
async fn a_lookup_fails_servers_that_do_not_answer_in_kind() {
    let mut net = Net::default();
    let (good, bad) = (server(1), server(2));
    net.honest(&good, Mode::Server, Some(good.addrs[0]));
    net.says(&bad, Response::Pong.encode());
    let d = driver(net, Mode::Client);
    for c in [&good, &bad] {
        d.dht().table_mut().admit(c.node, c.ep, c.addrs[0], &NoAsn);
    }
    assert_eq!(d.find_node(bad.node).await, vec![good]);
    assert_eq!(lock(&d.wire.asked).len(), 2);
}

// spec: LP-21-R3
#[test]
fn random_ids_fall_in_the_bucket_asked_for() {
    let own: Id = std::array::from_fn(|i| u8::try_from(i * 37 % 256).unwrap_or(0));
    for b in 0..=255u8 {
        for random in [[0; 32], [0xff; 32], own] {
            assert_eq!(bucket(&own, &in_bucket(&own, b, random)), Some(b));
        }
    }
    let random = [0x5a; 32];
    let id = in_bucket(&own, 9, random);
    // The bits below the bucket's are the random ones.
    assert_eq!(id[1] & 0x3f, random[1] & 0x3f);
    assert_eq!(id[2..], random[2..]);
}

// spec: LP-21-R8
#[tokio::test]
async fn refresh_looks_up_buckets_idle_for_an_hour() {
    let time = Arc::new(AtomicU64::new(NOW));
    let mut net = Net::default();
    // Server 1 is in bucket 0; the deepest bucket with a contact is 3.
    let mut deep = server(2);
    deep.node[0] = 0x10;
    for c in [server(1), deep.clone()] {
        net.honest(&c, Mode::Server, Some(c.addrs[0]));
    }
    let d = Driver::new(
        net,
        OWN,
        Mode::Client,
        Box::new(NoAsn),
        Box::new(NoRules),
        clock(&time),
    );
    // An empty table has nothing to refresh.
    time.store(NOW + REFRESH_AFTER, Ordering::Relaxed);
    assert_eq!(d.refresh().await, 0);
    for c in [server(1), deep] {
        d.dht().table_mut().admit(c.node, c.ep, c.addrs[0], &NoAsn);
    }
    time.store(NOW + REFRESH_AFTER - 1, Ordering::Relaxed);
    assert_eq!(d.refresh().await, 0);
    time.store(NOW + REFRESH_AFTER, Ordering::Relaxed);
    assert_eq!(d.refresh().await, 4);
    // Each refresh was a lookup that asked the table's servers.
    assert!(!lock(&d.wire.asked).is_empty());
    assert_eq!(d.refresh().await, 0);
    // A lookup of the node's own ID marks no bucket.
    d.find_node(OWN).await;
    time.store(NOW + 2 * REFRESH_AFTER, Ordering::Relaxed);
    assert_eq!(d.refresh().await, 4);
}

#[test]
fn asn_tables_reach_the_driver() {
    struct One;
    impl AsnTable for One {
        fn asn(&self, _: IpAddr) -> Option<u32> {
            Some(1)
        }
    }
    let time = Arc::new(AtomicU64::new(NOW));
    let d = Driver::new(
        Net::default(),
        OWN,
        Mode::Client,
        Box::new(One),
        Box::new(NoRules),
        clock(&time),
    );
    // Six servers of one ASN in one bucket: the sixth is refused (LP-21-R7).
    let admitted: Vec<Admit> = (1..=6)
        .map(|n| {
            let c = server(n);
            d.dht().table_mut().admit(c.node, c.ep, c.addrs[0], &*d.asn)
        })
        .collect();
    assert_eq!(admitted[5], Admit::Refused);
}

// spec: LP-21-R8, LP-21-R20
#[test]
fn limits_are_the_specified_ones() {
    assert_eq!(MAX_REQUEST, 16_384);
    assert_eq!(MAX_RESPONSE, 196_608);
    assert_eq!(REFRESH_AFTER, 3_600);
}

// spec: LP-21-R21
#[test]
fn a_node_is_checked_back_at_most_once_an_hour() {
    let time = Arc::new(AtomicU64::new(NOW));
    let mut d = Driver::new(
        Net::default(),
        OWN,
        Mode::Server,
        Box::new(NoAsn),
        Box::new(NoRules),
        clock(&time),
    );
    d.max_checked = 3;
    d.max_checked_per_prefix = 2;
    let (p, q) = (
        Some(Prefix::V4([203, 0, 113])),
        Some(Prefix::V4([198, 51, 100])),
    );
    assert!(d.check_back([1; 32], p));
    assert!(!d.check_back([1; 32], p));
    assert!(d.check_back([2; 32], p));
    // The prefix group has its two: no third from it, one from elsewhere.
    assert!(!d.check_back([3; 32], p));
    assert!(d.check_back([3; 32], q));
    // Three remembered: no fourth until they expire, from anywhere.
    assert!(!d.check_back([4; 32], None));
    time.store(NOW + REFRESH_AFTER - 1, Ordering::Relaxed);
    assert!(!d.check_back([1; 32], p));
    time.store(NOW + REFRESH_AFTER, Ordering::Relaxed);
    assert!(d.check_back([4; 32], None));
    assert!(d.check_back([1; 32], p));
    assert_eq!((MAX_CHECKED, MAX_CHECKED_PER_PREFIX), (4096, 32));
}

// spec: LP-21-R21
#[test]
fn relayed_and_exempt_nodes_share_one_check_back_group() {
    let time = Arc::new(AtomicU64::new(NOW));
    let mut d = Driver::new(
        Net::default(),
        OWN,
        Mode::Server,
        Box::new(NoAsn),
        Box::new(NoRules),
        clock(&time),
    );
    d.max_checked_per_prefix = 1;
    assert!(d.check_back([1; 32], None));
    assert!(!d.check_back([2; 32], None));
    assert!(d.check_back([2; 32], Some(Prefix::V4([203, 0, 113]))));
}

#[test]
fn a_prefix_group_holds_at_most_its_share_of_connections() {
    let mut d = driver(Net::default(), Mode::Server);
    d.max_served_per_prefix = 2;
    let p = Some(Prefix::V4([203, 0, 113]));
    let (a, b) = (d.slot(p), d.slot(p));
    assert!(a.is_some() && b.is_some());
    assert!(d.slot(p).is_none());
    assert!(d.slot(Some(Prefix::V4([198, 51, 100]))).is_some());
    // Relayed and exempt connections are one group, with the same cap.
    let lan = (d.slot(None), d.slot(None));
    assert!(lan.0.is_some() && lan.1.is_some());
    assert!(d.slot(None).is_none());
    drop(a);
    // The group keeps its other connection, the exempt one its own.
    assert_eq!(lock(&d.serving).values().sum::<usize>(), 3);
    assert!(d.slot(p).is_some());
    drop((b, lan));
    assert!(lock(&d.serving).is_empty());
    assert_eq!((MAX_SERVED_PER_PREFIX, MAX_STREAMS), (16, 64));
}
