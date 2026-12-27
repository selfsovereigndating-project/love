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

use love_proto::{
    anchor::{Caps, Service},
    dht::{Contact, Id, K, Prefix, Request, Response, bucket},
};

use super::*;
use crate::dht::{Accepted, Mode, NoAsn, NoRules, Rules};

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
    /// Other addresses the wire learned, by endpoint key.
    known: HashMap<[u8; 32], Vec<SocketAddr>>,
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

    async fn known(&self, ep: &[u8; 32]) -> Vec<SocketAddr> {
        self.known.get(ep).cloned().unwrap_or_default()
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

// spec: LP-21-R4, LP-21-R73
#[tokio::test]
async fn only_a_direct_valid_answer_admits_a_server() {
    let (direct, relayed, garbage, gone) = (server(1), server(2), server(3), server(4));
    let mut net = Net::default();
    net.honest(&direct, Mode::Server, Some(direct.addrs[0]));
    net.honest(&relayed, Mode::Server, None);
    net.says(&garbage, Response::Stored(true).encode());
    let d = driver(net, Mode::Client);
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
    assert_eq!(d.closest(&OWN, K), vec![direct]);
    assert_eq!(d.len(), 1);
    assert!(!d.is_empty());
}

// spec: LP-21-R4, LP-21-R73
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

/// A network of servers 1 to `n` that all know each other, and a client
/// that has not joined it.
fn unjoined(n: u8) -> Driver<Net> {
    let mut net = Net::default();
    for i in 1..=n {
        net.honest(&server(i), Mode::Server, Some(server(i).addrs[0]));
    }
    for i in 1..=n {
        for j in 1..=n {
            net.knows(&server(i), &server(j));
        }
    }
    driver(net, Mode::Client)
}

/// The entry of a server, as its contact lists it.
fn entry(c: &Contact) -> Entry {
    Entry {
        node: c.node,
        ep: c.ep,
        quic: c.addrs.clone(),
        wt: Vec::new(),
    }
}

fn entries(ns: &[u8]) -> Vec<Entry> {
    ns.iter().map(|&n| entry(&server(n))).collect()
}

const NET_ID: [u8; 32] = [7; 32];

fn asked(d: &Driver<Net>, n: u8) -> usize {
    lock(&d.wire.asked)
        .iter()
        .filter(|id| **id == server(n).node)
        .count()
}

use love_proto::bootstrap::{AddressBook, Entry, MIN_ANSWERED};

// spec: LP-21-R49
#[tokio::test]
async fn a_cold_start_works_from_any_one_source_alone() {
    // From the genesis list alone, from an invite alone and from the
    // address book alone; servers 98 and 99 are not on the network.
    let alone = entries(&[98, 5, 99]);
    for (invite, genesis) in [(&[][..], &alone[..]), (&alone[..], &[][..])] {
        let d = unjoined(30);
        let mut book = AddressBook::new(NET_ID, false);
        assert_eq!(d.join(&mut book, invite, genesis).await, 1);
        assert_eq!(d.len(), K);
        assert_eq!(d.find_node(server(17).node).await[0], server(17));
    }
    let d = unjoined(30);
    let mut book = AddressBook::new(NET_ID, false);
    for e in &alone {
        assert!(book.learn(e.clone(), NOW - 60, &|_| None));
    }
    assert_eq!(d.join(&mut book, &[], &[]).await, 1);
    assert_eq!(d.len(), K);
    // Nothing answers: the bootstrap fails and the book is unchanged.
    let d = unjoined(30);
    let mut empty = AddressBook::new(NET_ID, false);
    let dead = entries(&[98, 99]);
    assert_eq!(d.join(&mut empty, &dead, &dead).await, 0);
    assert!(empty.is_empty());
}

// spec: LP-21-R49
#[tokio::test]
async fn the_genesis_list_goes_first_and_the_invite_only_when_needed() {
    // The genesis list's server 41 and the book's three answer: the invite
    // is not tried. Servers 40 and 41 are alive but outside the network,
    // so only a ping from their entries reaches them.
    let mut net = Net::default();
    for i in 1..=30 {
        net.honest(&server(i), Mode::Server, Some(server(i).addrs[0]));
    }
    for i in 1..=30 {
        for j in 1..=30 {
            net.knows(&server(i), &server(j));
        }
    }
    net.honest(&server(40), Mode::Server, Some(server(40).addrs[0]));
    net.honest(&server(41), Mode::Server, Some(server(41).addrs[0]));
    let d = driver(net, Mode::Client);
    let mut book = AddressBook::new(NET_ID, false);
    for (n, seen) in [(1, 10), (2, 20), (3, 30)] {
        book.learn(entry(&server(n)), seen, &|_| None);
    }
    assert_eq!(d.join(&mut book, &entries(&[40]), &entries(&[41])).await, 4);
    assert_eq!(asked(&d, 40), 0);
    // The genesis list's server entered the table first and stays there,
    // full as its bucket is; so it is in the book too.
    assert_eq!(d.len(), K);
    assert!(d.closest(&OWN, K).contains(&server(41)));
    assert!(
        book.entries()
            .iter()
            .any(|(e, _)| e.node == server(41).node)
    );
    // Joining again, after a book filled from other sources, the same.
    let again = d.join(&mut book, &[], &entries(&[41])).await;
    assert!(again >= 1);
    assert!(d.closest(&OWN, K).contains(&server(41)));
}

// spec: LP-21-R49
#[tokio::test]
async fn the_invite_is_tried_while_fewer_than_three_entries_answered() {
    let mut net = Net::default();
    for i in [1, 2, 3, 4] {
        net.honest(&server(i), Mode::Server, Some(server(i).addrs[0]));
    }
    let d = driver(net, Mode::Client);
    let mut book = AddressBook::new(NET_ID, false);
    book.learn(entry(&server(1)), 10, &|_| None);
    book.learn(entry(&server(99)), 20, &|_| None);
    // The genesis list's one and one of the book's two answer; the invite
    // adds two more.
    assert_eq!(
        d.join(&mut book, &entries(&[2, 3]), &entries(&[4])).await,
        4
    );
    // Lookups ask the servers again, so count only that each was asked.
    assert!(asked(&d, 2) > 0 && asked(&d, 3) > 0 && asked(&d, 4) > 0);
}

// spec: LP-21-R49
#[tokio::test]
async fn three_answers_are_enough_to_skip_the_invite() {
    let mut net = Net::default();
    for i in [1, 2, 3, 4] {
        net.honest(&server(i), Mode::Server, Some(server(i).addrs[0]));
    }
    let d = driver(net, Mode::Client);
    let mut book = AddressBook::new(NET_ID, false);
    book.learn(entry(&server(1)), 10, &|_| None);
    book.learn(entry(&server(2)), 20, &|_| None);
    // The genesis list's one and the book's two answer: exactly three.
    assert_eq!(MIN_ANSWERED, 3);
    assert_eq!(d.join(&mut book, &entries(&[4]), &entries(&[3])).await, 3);
    assert_eq!(asked(&d, 4), 0);
}

// spec: LP-21-R49
#[tokio::test]
async fn no_entry_is_pinged_twice_nor_one_of_the_node_itself() {
    let mut net = Net::default();
    net.honest(&server(1), Mode::Server, Some(server(1).addrs[0]));
    let d = driver(net, Mode::Client);
    let mut book = AddressBook::new(NET_ID, false);
    book.learn(entry(&server(99)), 10, &|_| None);
    let own = Entry {
        node: OWN,
        ..entry(&server(98))
    };
    let dead = entries(&[99, 97]);
    let genesis = [&dead[..], &entries(&[1])].concat();
    let got = d.join(&mut book, &[own, dead[0].clone()], &genesis).await;
    assert_eq!(got, 1);
    assert_eq!((asked(&d, 99), asked(&d, 97), asked(&d, 98)), (1, 1, 0));
    assert!(!lock(&d.wire.asked).contains(&OWN));
    // An entry for browsers only gives a native node nothing to ping.
    let mut net = Net::default();
    net.honest(&server(1), Mode::Server, Some(server(1).addrs[0]));
    let d = driver(net, Mode::Client);
    let wt = Entry {
        wt: entry(&server(1)).quic,
        quic: Vec::new(),
        ..entry(&server(1))
    };
    assert_eq!(
        d.join(&mut AddressBook::new(NET_ID, false), &[wt], &[])
            .await,
        0
    );
    assert!(lock(&d.wire.asked).is_empty());
}

// spec: LP-21-R51
#[tokio::test]
async fn the_servers_that_answered_go_into_the_book() {
    let d = unjoined(30);
    let mut book = AddressBook::new(NET_ID, false);
    assert_eq!(d.join(&mut book, &entries(&[5]), &[]).await, 1);
    // Every server is in its own /16, so the book takes all `k` the table
    // holds, seen now.
    assert_eq!(book.len(), K);
    assert!(book.entries().iter().all(|(_, seen)| *seen == NOW));
    let table = d.closest(&OWN, usize::MAX);
    for (e, _) in book.entries() {
        assert!(table.contains(&e.contact().unwrap()));
    }
    // Learning again adds nothing new but refreshes each entry.
    assert_eq!(d.learn(&mut book), K);
    assert_eq!(book.len(), K);
    // Outside a devnet a server at a local address is not kept.
    let local = Contact {
        addrs: vec![SocketAddr::from(([10, 0, 0, 1], 7000))],
        ..server(50)
    };
    let mut net = Net::default();
    net.honest(&local, Mode::Server, Some(local.addrs[0]));
    let d = driver(net, Mode::Client);
    let devnet_entry = Entry::from_contact(&local, true).unwrap();
    let mut book = AddressBook::new(NET_ID, false);
    assert_eq!(
        d.join(&mut book, std::slice::from_ref(&devnet_entry), &[])
            .await,
        1
    );
    assert!(book.is_empty());
    let mut devnet = AddressBook::new(NET_ID, true);
    d.learn(&mut devnet);
    assert_eq!(devnet.len(), 1);
}

// spec: LP-21-R51
#[tokio::test]
async fn learning_uses_the_nodes_ip_to_asn_table() {
    // One AS for every 60.x address: at most 4 of them in the book.
    struct OneAs;
    impl AsnTable for OneAs {
        fn asn(&self, _: IpAddr) -> Option<u32> {
            Some(64_500)
        }
    }
    let mut net = Net::default();
    for i in 1..=10 {
        net.honest(&server(i), Mode::Server, Some(server(i).addrs[0]));
    }
    let time = Arc::new(AtomicU64::new(NOW));
    let d = Driver::new(
        net,
        OWN,
        Mode::Client,
        Box::new(OneAs),
        Box::new(Keep),
        clock(&time),
    );
    let mut book = AddressBook::new(NET_ID, false);
    assert_eq!(
        d.join(&mut book, &entries(&[1, 2, 3, 4, 5, 6]), &[]).await,
        6
    );
    assert_eq!(book.len(), 4);
}

// spec: LP-21-R51
#[tokio::test]
async fn the_book_takes_when_each_server_last_answered() {
    let mut net = Net::default();
    for i in 1..=3 {
        net.honest(&server(i), Mode::Server, Some(server(i).addrs[0]));
    }
    let time = Arc::new(AtomicU64::new(NOW));
    let d = Driver::new(
        net,
        OWN,
        Mode::Client,
        Box::new(NoAsn),
        Box::new(Keep),
        clock(&time),
    );
    let mut book = AddressBook::new(NET_ID, false);
    assert_eq!(d.join(&mut book, &entries(&[1, 2, 3]), &[]).await, 3);
    let seen = |book: &AddressBook, n: u8| {
        book.entries()
            .iter()
            .find(|(e, _)| e.node == server(n).node)
            .map(|(_, s)| *s)
    };
    assert_eq!(seen(&book, 1), Some(NOW));
    // A day later only server 2 answers again: learning moves it alone.
    time.store(NOW + 86_400, Ordering::Relaxed);
    assert!(d.ping(&server(2)).await);
    assert_eq!(d.learn(&mut book), 3);
    assert_eq!(seen(&book, 2), Some(NOW + 86_400));
    assert_eq!((seen(&book, 1), seen(&book, 3)), (Some(NOW), Some(NOW)));
    assert_eq!(book.entries()[0].0.node, server(2).node);
}

// spec: LP-21-R51
#[tokio::test]
async fn the_book_takes_servers_that_answered_but_are_not_in_the_table() {
    // A full bucket whose oldest answers keeps the newcomer out of the
    // table, yet the newcomer answered at a direct address: it goes into
    // the book all the same.
    let alive = Server::Honest(
        Box::new(Mutex::new(Dht::new(server(1).node, Mode::Server))),
        Some(server(1).addrs[0]),
    );
    let (d, newcomer) = full_bucket(Some(alive));
    assert!(d.ping(&newcomer).await);
    assert!(!d.dht().table().bucket(0).contains(&newcomer));
    let mut book = AddressBook::new(NET_ID, false);
    d.learn(&mut book);
    assert!(book.entries().iter().any(|(e, _)| e.node == newcomer.node));
}

// spec: LP-21-R51
#[tokio::test]
async fn the_driver_keeps_the_latest_answers() {
    let mut net = Net::default();
    for i in 1..=7 {
        net.honest(&server(i), Mode::Server, Some(server(i).addrs[0]));
    }
    let time = Arc::new(AtomicU64::new(NOW));
    let mut d = Driver::new(
        net,
        OWN,
        Mode::Client,
        Box::new(NoAsn),
        Box::new(Keep),
        clock(&time),
    );
    d.max_answered = 3;
    // Six answers, a second apart: at twice `max_answered` the record is
    // kept whole.
    for i in 1..=6 {
        time.store(NOW + u64::from(i), Ordering::Relaxed);
        assert!(d.ping(&server(i)).await);
    }
    assert_eq!(lock(&d.answered_at).len(), 6);
    // A seventh takes it past: it keeps the three latest.
    time.store(NOW + 7, Ordering::Relaxed);
    assert!(d.ping(&server(7)).await);
    let mut kept: Vec<_> = lock(&d.answered_at).keys().copied().collect();
    kept.sort_unstable();
    let mut latest = [server(5).node, server(6).node, server(7).node];
    latest.sort_unstable();
    assert_eq!(kept, latest);
}

// spec: LP-21-R51
#[tokio::test]
async fn the_book_takes_the_address_a_server_answered_from() {
    // Server 1 is dialled at its listed address but answers from another.
    let from = SocketAddr::from(([61, 1, 1, 1], 7001));
    let mut net = Net::default();
    net.honest(&server(1), Mode::Server, Some(from));
    let d = driver(net, Mode::Client);
    assert!(d.ping(&server(1)).await);
    let mut book = AddressBook::new(NET_ID, false);
    assert_eq!(d.learn(&mut book), 1);
    assert_eq!(book.entries()[0].0.quic, [from]);
    // An answer reported from the IPv4-mapped form of an address is
    // recorded at the IPv4 address, which the book accepts.
    let mapped: SocketAddr = "[::ffff:61.2.1.1]:7002".parse().unwrap_or(from);
    let mut net = Net::default();
    net.honest(&server(2), Mode::Server, Some(mapped));
    let d = driver(net, Mode::Client);
    assert!(d.ping(&server(2)).await);
    let mut book = AddressBook::new(NET_ID, false);
    assert_eq!(d.learn(&mut book), 1);
    assert_eq!(
        book.entries()[0].0.quic,
        [SocketAddr::from(([61, 2, 1, 1], 7002))]
    );
}

// spec: LP-21-R51
#[tokio::test]
async fn a_relayed_answer_to_an_eviction_ping_does_not_count_for_the_book() {
    let relayed = Server::Honest(
        Box::new(Mutex::new(Dht::new(server(1).node, Mode::Server))),
        None,
    );
    let (d, newcomer) = full_bucket(Some(relayed));
    lock(&d.answered_at).clear();
    assert!(d.ping(&newcomer).await);
    // The oldest stays, as LP-21-R5 says, but its answer came over a relay.
    // (The newcomer answered directly, so it is in the record.)
    assert!(d.dht().table().bucket(0).contains(&server(1)));
    assert!(!lock(&d.answered_at).contains_key(&server(1).node));
    let direct = Server::Honest(
        Box::new(Mutex::new(Dht::new(server(1).node, Mode::Server))),
        Some(server(1).addrs[0]),
    );
    let (d, newcomer) = full_bucket(Some(direct));
    lock(&d.answered_at).clear();
    assert!(d.ping(&newcomer).await);
    assert!(lock(&d.answered_at).contains_key(&server(1).node));
}

/// TXT records by name, and the names asked.
#[derive(Default)]
struct Dns(HashMap<String, Vec<Vec<u8>>>, Mutex<Vec<String>>);

impl crate::bootstrap::Txt for Dns {
    async fn txt(&self, name: &str) -> Vec<Vec<u8>> {
        lock(&self.1).push(name.to_owned());
        self.0.get(name).cloned().unwrap_or_default()
    }
}

impl Dns {
    fn seed(mut self, name: &str, ns: &[u8]) -> Self {
        let mut records: Vec<Vec<u8>> = entries(ns)
            .iter()
            .map(|e| love_proto::bootstrap::seed(e).into_bytes())
            .collect();
        // Records that hold no entry are ignored.
        records.push(b"v=spf1 -all".to_vec());
        records.push(b"love-entry=!!".to_vec());
        self.0.insert(name.to_owned(), records);
        self
    }
}

/// Rendezvous items by target, and how many lookups were made.
#[derive(Default)]
struct Ml(
    HashMap<[u8; 20], Vec<love_proto::endpoint::mainline::Item>>,
    usize,
);

impl crate::bootstrap::Rendezvous for Ml {
    async fn items(&mut self, target: &[u8; 20]) -> Vec<love_proto::endpoint::mainline::Item> {
        self.1 += 1;
        self.0.get(target).cloned().unwrap_or_default()
    }
}

fn rendezvous_key() -> love_crypto::ed25519::SigningKey {
    love_crypto::ed25519::SigningKey::from_seed(&[0x44; 32])
}

/// A Mainline holding a valid list of `ns`, and an expired one with a
/// higher `seq` that is ignored.
fn listing(
    ns: &[u8],
) -> Result<(Ml, love_proto::endpoint::mainline::Item), love_proto::bootstrap::BootstrapError> {
    use love_proto::bootstrap::{sign_list, target};
    let key = rendezvous_key();
    let item = sign_list(&key, &NET_ID, &entries(ns), 5, NOW + 3600)?;
    let stale = sign_list(&key, &NET_ID, &entries(ns), 9, NOW)?;
    let mut ml = Ml::default();
    ml.0.insert(
        target(&key.public_key(), &NET_ID),
        vec![stale, item.clone()],
    );
    Ok((ml, item))
}

// spec: LP-21-R49, LP-21-R53
#[tokio::test]
async fn dns_seeds_alone_are_enough() {
    use crate::bootstrap::{Fallback, NoMainline};
    let d = unjoined(30);
    let mut book = AddressBook::new(NET_ID, false);
    let dns = Dns::default().seed("seed.example.org", &[98, 5]);
    // A local name is never looked up (LP-21-R53).
    let seeds = [
        "printer.local".to_owned(),
        "gone.example.org".to_owned(),
        "seed.example.org".to_owned(),
    ];
    let fallback = Fallback {
        seeds: &seeds,
        dns: &dns,
        rendezvous: None,
        mainline: &mut NoMainline,
    };
    let joined = d.join_with(&mut book, &[], &[], fallback).await;
    assert_eq!(joined.answered, 1);
    assert_eq!(joined.list, None);
    assert_eq!(d.len(), K);
    assert!(!book.is_empty());
    assert_eq!(
        *lock(&dns.1),
        ["gone.example.org".to_owned(), "seed.example.org".to_owned()]
    );
}

// spec: LP-21-R49, LP-21-R55
#[tokio::test]
async fn the_rendezvous_list_alone_is_enough() -> Result<(), love_proto::bootstrap::BootstrapError>
{
    use crate::bootstrap::{Fallback, NoDns};
    let d = unjoined(30);
    let mut book = AddressBook::new(NET_ID, false);
    let (mut ml, item) = listing(&[98, 5])?;
    let fallback = Fallback {
        seeds: &[],
        dns: &NoDns,
        rendezvous: Some((NET_ID, rendezvous_key().public_key())),
        mainline: &mut ml,
    };
    let joined = d.join_with(&mut book, &[], &[], fallback).await;
    assert_eq!(joined.answered, 1);
    assert_eq!(joined.list, Some(item));
    assert_eq!(d.len(), K);
    // Under another key, or with none to find, nothing is taken.
    let d = unjoined(30);
    let mut book = AddressBook::new(NET_ID, false);
    let (mut ml, _) = listing(&[5])?;
    let fallback = Fallback {
        seeds: &[],
        dns: &NoDns,
        rendezvous: Some((NET_ID, [1; 32])),
        mainline: &mut ml,
    };
    let joined = d.join_with(&mut book, &[], &[], fallback).await;
    assert_eq!(joined, crate::bootstrap::Joined::default());
    Ok(())
}

// spec: LP-21-R49
#[tokio::test]
async fn seeds_and_the_rendezvous_list_wait_for_fewer_than_three_answers()
-> Result<(), love_proto::bootstrap::BootstrapError> {
    use crate::bootstrap::Fallback;
    let key = rendezvous_key().public_key();
    // Three genesis entries answer: no seed and no list is asked.
    let d = unjoined(30);
    let mut book = AddressBook::new(NET_ID, false);
    let dns = Dns::default().seed("a.example.org", &[4, 5, 6]);
    let (mut ml, _) = listing(&[7])?;
    let seeds = ["a.example.org".to_owned(), "b.example.org".to_owned()];
    let fallback = Fallback {
        seeds: &seeds,
        dns: &dns,
        rendezvous: Some((NET_ID, key)),
        mainline: &mut ml,
    };
    let joined = d
        .join_with(&mut book, &[], &entries(&[1, 2, 3]), fallback)
        .await;
    assert_eq!(joined.answered, 3);
    assert!(lock(&dns.1).is_empty());
    assert_eq!(ml.1, 0);
    // One answers: the first seed adds three, so the second seed and the
    // list are not asked.
    let d = unjoined(30);
    let mut book = AddressBook::new(NET_ID, false);
    let (mut ml, _) = listing(&[7])?;
    let fallback = Fallback {
        seeds: &seeds,
        dns: &dns,
        rendezvous: Some((NET_ID, key)),
        mainline: &mut ml,
    };
    let joined = d.join_with(&mut book, &[], &entries(&[1]), fallback).await;
    assert_eq!(joined.answered, 4);
    assert_eq!(*lock(&dns.1), vec!["a.example.org".to_owned()]);
    assert_eq!((ml.1, joined.list), (0, None));
    // Seeds that give fewer leave the list to be asked.
    let d = unjoined(30);
    let mut book = AddressBook::new(NET_ID, false);
    let few = Dns::default().seed("a.example.org", &[1]);
    let (mut ml, item) = listing(&[7])?;
    let fallback = Fallback {
        seeds: &seeds,
        dns: &few,
        rendezvous: Some((NET_ID, key)),
        mainline: &mut ml,
    };
    let joined = d.join_with(&mut book, &[], &entries(&[1]), fallback).await;
    assert_eq!(joined.answered, 2);
    assert_eq!(lock(&few.1).len(), 2);
    assert_eq!((ml.1, joined.list), (1, Some(item)));
    // A list asked for but not found adds nothing.
    let d = unjoined(30);
    let mut book = AddressBook::new(NET_ID, false);
    let mut none = Ml::default();
    let fallback = Fallback {
        seeds: &seeds,
        dns: &few,
        rendezvous: Some((NET_ID, key)),
        mainline: &mut none,
    };
    let joined = d.join_with(&mut book, &[], &entries(&[1]), fallback).await;
    assert_eq!((joined.answered, none.1, joined.list), (1, 1, None));
    Ok(())
}

// spec: LP-21-R17, LP-21-R67
#[test]
fn mode_switches_with_the_role() {
    let d = driver(Net::default(), Mode::Client);
    let ping = Request::Ping.encode();
    assert_eq!(d.mode(), Mode::Client);
    assert_eq!(d.answer(&ping), None);
    d.set_mode(Mode::Server);
    assert_eq!(d.mode(), Mode::Server);
    assert_eq!(d.answer(&ping), Some(Response::Pong.encode()));
    d.set_mode(Mode::Client);
    assert_eq!(d.answer(&ping), None);
}

/// A wire on which every request fails.
struct Down;

impl Wire for Down {
    async fn send(&self, _: &Contact, _: &[u8]) -> Result<Answer, Error> {
        Err(Error::Io)
    }
}

/// A wire whose requests fail once it is opened.
#[derive(Default)]
struct Gate(tokio::sync::Notify);

impl Wire for Gate {
    async fn send(&self, _: &Contact, _: &[u8]) -> Result<Answer, Error> {
        self.0.notified().await;
        Err(Error::Io)
    }
}

// spec: LP-21-R64
#[tokio::test]
async fn a_request_in_flight_talks_to_its_endpoint() {
    use futures_util::FutureExt;
    let d = Driver::new(
        Gate::default(),
        OWN,
        Mode::Client,
        Box::new(NoAsn),
        Box::new(Keep),
        Box::new(|| NOW),
    );
    let s = server(1);
    let request = d.request(&s, &Request::Ping);
    tokio::pin!(request);
    assert_eq!((&mut request).now_or_never(), None);
    assert!(lock(&d.health.talking).contains_key(&s.ep));
    d.wire.0.notify_one();
    assert_eq!(request.await, Err(Error::Io));
    assert!(lock(&d.health.talking).is_empty());
}

/// The endpoint key of a peer that connects.
const PEER: [u8; 32] = [0x55; 32];

// spec: LP-21-R63, LP-21-R64
#[tokio::test]
async fn requests_and_connections_feed_the_evidence() {
    let (a, b) = (server(1), server(2));
    let moved = SocketAddr::from(([61, 2, 1, 1], 7000));
    let mut net = Net::default();
    net.honest(&a, Mode::Server, Some(a.addrs[0]));
    // b answers from another address than the one asked: path validation
    // sent packets there too.
    net.honest(&b, Mode::Server, Some(moved));
    // The wire learned other addresses of b, and of a server that never
    // answers, and may have sent to all of them.
    let (learned, unanswered) = (
        SocketAddr::from(([61, 3, 1, 1], 7000)),
        SocketAddr::from(([61, 4, 1, 1], 7000)),
    );
    let gone = server(9);
    net.known.insert(b.ep, vec![learned]);
    net.known.insert(gone.ep, vec![unanswered]);
    let time = Arc::new(AtomicU64::new(NOW));
    let d = Driver::new(
        net,
        OWN,
        Mode::Client,
        Box::new(NoAsn),
        Box::new(Keep),
        clock(&time),
    );
    assert_eq!(d.last_exchange(), None);
    assert!(d.request(&a, &Request::Ping).await.is_ok());
    assert_eq!(d.last_exchange(), Some(NOW));
    // The servers it asked cannot vouch for it, at either address; others
    // can.
    assert!(!d.accepted(a.addrs[0].ip(), true));
    assert!(d.request(&b, &Request::Ping).await.is_ok());
    assert!(!d.accepted(moved.ip(), true));
    assert!(!d.accepted(learned.ip(), true));
    assert_eq!(d.request(&gone, &Request::Ping).await, Err(Error::Tls));
    assert!(!d.accepted(unanswered.ip(), true));
    assert!(!d.accepted(IpAddr::from([198, 51, 100, 1]), false));
    assert!(d.accepted(IpAddr::from([198, 51, 100, 1]), true));
    d.sent(IpAddr::from([203, 0, 113, 1]));
    assert!(!d.accepted(IpAddr::from([203, 0, 113, 1]), true));
    assert_eq!(d.sources(), 1);
    assert!(!d.reachable());
    assert!(d.accepted(IpAddr::from([192, 0, 2, 1]), true));
    assert!(d.accepted(IpAddr::from([100, 0, 0, 1]), true));
    assert!(d.reachable());
    // A connection is an exchange too, and the latest one counts, even
    // after a clock that jumped ahead is set back.
    time.store(NOW + 50, Ordering::Relaxed);
    d.accepted(IpAddr::from([10, 0, 0, 1]), true);
    assert_eq!(d.last_exchange(), Some(NOW + 50));
    time.store(NOW + 10, Ordering::Relaxed);
    d.accepted(IpAddr::from([10, 0, 0, 1]), true);
    assert_eq!(d.last_exchange(), Some(NOW + 10));
    // An inbound connection over a relay is an exchange, not evidence,
    // even once it moves to a direct path: this node's own packets may
    // have opened that path. Later connections from there do not count
    // either.
    time.store(NOW + 60, Ordering::Relaxed);
    let punched = SocketAddr::from(([100, 2, 0, 1], 7000));
    assert!(!d.inbound(&PEER, None, None));
    assert!(!d.inbound(&PEER, None, Some(punched)));
    assert_eq!(d.last_exchange(), Some(NOW + 60));
    assert!(!d.inbound(&PEER, Some(punched), Some(punched)));
    // A connection that arrived directly counts once; the node answers it.
    let direct = SocketAddr::from(([100, 1, 0, 1], 7000));
    assert!(d.inbound(&PEER, Some(direct), Some(punched)));
    assert!(!d.accepted(direct.ip(), true));
    // A connection from an endpoint this node talks to is no evidence,
    // until every request to it and connection from it has ended: path
    // validation may be writing to its addresses meanwhile.
    let (busy, again) = (
        SocketAddr::from(([100, 4, 0, 1], 7000)),
        SocketAddr::from(([100, 5, 0, 1], 7000)),
    );
    let (first, second) = (d.talk(PEER), d.talk(PEER));
    assert!(!d.inbound(&PEER, Some(busy), None));
    assert!(!d.accepted(busy.ip(), true));
    drop(first);
    assert!(!d.inbound(&PEER, Some(again), None));
    drop(second);
    assert!(lock(&d.health.talking).is_empty());
    let later = SocketAddr::from(([100, 6, 0, 1], 7000));
    assert!(d.inbound(&PEER, Some(later), None));
    // What it wrote to while serving a connection counts as sent.
    let served = SocketAddr::from(([100, 3, 0, 1], 7000));
    d.wrote(None);
    d.wrote(Some(served));
    assert!(!d.accepted(served.ip(), true));
    // Exempt addresses count on a devnet only; switching forgets.
    assert!(!d.accepted(IpAddr::from([127, 0, 0, 1]), true));
    d.set_devnet(true);
    assert_eq!(d.sources(), 0);
    assert!(d.accepted(IpAddr::from([127, 0, 0, 1]), true));
    // A failed request with no address still sends nothing anywhere.
    let down = Driver::new(
        Down,
        OWN,
        Mode::Client,
        Box::new(NoAsn),
        Box::new(Keep),
        clock(&time),
    );
    let nowhere = Contact {
        addrs: vec![],
        ..server(2)
    };
    assert_eq!(down.request(&nowhere, &Request::Ping).await, Err(Error::Io));
    assert_eq!(down.last_exchange(), None);
    // A request that got no answer was still sent to the address asked.
    let silent = server(3);
    assert_eq!(down.request(&silent, &Request::Ping).await, Err(Error::Io));
    assert!(!down.accepted(silent.addrs[0].ip(), true));
    assert!(down.accepted(IpAddr::from([198, 51, 100, 1]), true));
}

// spec: LP-21-R68
#[test]
fn caps_apply_before_a_put_is_stored() {
    let time = Arc::new(AtomicU64::new(NOW));
    let d = Driver::new(
        Net::default(),
        OWN,
        Mode::Server,
        Box::new(NoAsn),
        Box::new(Keep),
        clock(&time),
    );
    let put = Request::Put([7; 32], vec![1]).encode();
    let big = 1 << 30;
    // A value above the storage cap is refused.
    d.set_caps(Some(Caps {
        storage: 0,
        rate: big,
        monthly: big,
    }));
    assert_eq!(d.answer(&put), Some(Response::Stored(false).encode()));
    // A request the rate refuses is not handled at all.
    d.set_caps(Some(Caps {
        storage: big,
        rate: 0,
        monthly: big,
    }));
    assert_eq!(d.answer(&put), None);
    // Nothing was stored: the same value is new.
    d.set_caps(None);
    assert_eq!(d.answer(&put), Some(Response::Stored(true).encode()));
    // A response the month cannot hold is withheld.
    let ping = Request::Ping.encode();
    d.set_caps(Some(Caps {
        storage: big,
        rate: big,
        monthly: u64::try_from(ping.len()).unwrap(),
    }));
    assert_eq!(d.answer(&ping), None);
    assert_eq!(
        d.used().map(|u| u.total()),
        Some(u64::try_from(ping.len()).unwrap())
    );
    // In client mode the node serves nobody: nothing is counted.
    d.set_caps(Some(Caps {
        storage: big,
        rate: big,
        monthly: big,
    }));
    d.set_mode(Mode::Client);
    assert_eq!(d.answer(&ping), None);
    assert_eq!(
        d.used().map(|u| u.total()),
        Some(u64::try_from(ping.len()).unwrap())
    );
}

// spec: LP-21-R68
#[test]
fn caps_resume_the_month_counted() {
    let time = Arc::new(AtomicU64::new(NOW));
    let d = Driver::new(
        Net::default(),
        OWN,
        Mode::Server,
        Box::new(NoAsn),
        Box::new(Keep),
        clock(&time),
    );
    let caps = Caps {
        storage: 0,
        rate: 1 << 30,
        monthly: 100,
    };
    // A restart keeps a full month full, and the storage cap applies.
    let month = love_proto::anchor::month_start(NOW);
    d.resume_caps(caps, Usage::resume(month, 100, 40, NOW));
    assert!(d.full());
    assert_eq!(d.used(), Some(Usage::resume(month, 100, 40, NOW)));
    let put = Request::Put([7; 32], vec![1]).encode();
    d.resume_caps(
        Caps {
            monthly: 1 << 30,
            ..caps
        },
        Usage::new(NOW),
    );
    assert_eq!(d.answer(&put), Some(Response::Stored(false).encode()));
}

// spec: LP-21-R68
#[test]
fn caps_bound_what_the_server_answers() {
    let time = Arc::new(AtomicU64::new(NOW));
    let d = Driver::new(
        Net::default(),
        OWN,
        Mode::Server,
        Box::new(NoAsn),
        Box::new(Keep),
        clock(&time),
    );
    let ping = Request::Ping.encode();
    let size = u64::try_from(ping.len() + Response::Pong.encode().len()).unwrap();
    assert_eq!(d.used(), None);
    assert!(!d.full());
    assert_eq!(d.charge(Service::Relay, u64::MAX), Ok(()));
    d.set_caps(Some(Caps {
        storage: 0,
        rate: size,
        monthly: 3 * size,
    }));
    let used = |d: &Driver<Net>| d.used().map(|u| (u.total(), u.relayed()));
    assert_eq!(used(&d), Some((0, 0)));
    assert!(d.answer(&ping).is_some());
    // The rate allows one answer every second, over ten.
    assert_eq!(used(&d), Some((size, 0)));
    assert!(d.answer(&ping).is_some());
    // New caps keep the month's count.
    d.set_caps(Some(Caps {
        storage: 0,
        rate: size,
        monthly: 2 * size,
    }));
    assert_eq!(used(&d), Some((2 * size, 0)));
    assert!(d.answer(&ping).is_none());
    assert!(d.full());
    d.set_caps(None);
    assert!(d.answer(&ping).is_some());
    assert!(!d.full());
}
