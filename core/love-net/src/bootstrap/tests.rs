//! Cold starts over an in-memory wire: each source alone, the order of
//! the sources, the address book first and the genesis pings.

use std::{collections::HashMap, net::SocketAddr, sync::Mutex};

use love_crypto::ed25519::SigningKey;
use love_proto::{
    dht::Id,
    records::{AlgPolicy, AnchorRules, CompositeKey, Genesis, NodeId, TrustSigners},
    schema::Bytes,
};

use super::*;
use crate::dht::{Answer, Book, Dht, Mode, NoAsn, NoRules};

const NET: NetworkId = [9; 32];
const NOW: u64 = 1_800_000_000;
const OWN: Id = [0; 32];

/// Servers by node ID and address, each knowing every other; a server in
/// `relayed` answers over a relay only.
#[derive(Default)]
struct Net {
    servers: HashMap<(NodeId, SocketAddr), Mutex<Dht>>,
    relayed: Vec<NodeId>,
    asked: Mutex<Vec<NodeId>>,
}

impl Wire for Net {
    async fn send(&self, to: &Contact, request: &[u8]) -> Result<Answer, crate::Error> {
        self.asked.lock().unwrap().push(to.node);
        let dht = self
            .servers
            .get(&(to.node, to.addrs[0]))
            .ok_or(crate::Error::Tls)?;
        let response = dht
            .lock()
            .unwrap()
            .handle(request, &NoRules, NOW)
            .ok_or(crate::Error::Io)?;
        let from = (!self.relayed.contains(&to.node)).then_some(to.addrs[0]);
        Ok(Answer { response, from })
    }
}

fn entry(n: u8, ip: [u8; 4]) -> Entry {
    let mut node = [0x80; 32];
    node[1] = n;
    Entry {
        node,
        ep: [n; 32],
        addrs: vec![SocketAddr::from((ip, 7000))],
        wt: Vec::new(),
    }
}

/// Server `n` at 60.n.1.1, a /16 of its own.
fn server(n: u8) -> Entry {
    entry(n, [60, n, 1, 1])
}

/// Server `n` on the LAN.
fn lan(n: u8) -> Entry {
    entry(n, [192, 168, 1, n])
}

/// A network of these servers, each with every other in its table.
fn net(servers: &[Entry]) -> Net {
    let mut net = Net::default();
    for s in servers {
        let mut dht = Dht::new(s.node, Mode::Server);
        for o in servers.iter().filter(|o| o.node != s.node) {
            dht.table_mut().admit(o.node, o.ep, o.addrs[0], &NoAsn);
        }
        net.servers.insert((s.node, s.addrs[0]), Mutex::new(dht));
    }
    net
}

fn driver(net: Net, book: Book) -> Driver<Net> {
    Driver::new(
        net,
        OWN,
        Mode::Client,
        Box::new(NoAsn),
        Box::new(NoRules),
        Box::new(|| NOW),
    )
    .with_book(book)
}

fn sources() -> Sources {
    Sources {
        net: NET,
        devnet: false,
        invite: Vec::new(),
        genesis: Vec::new(),
        lan: Vec::new(),
        seeds: Vec::new(),
        rendezvous: None,
    }
}

/// TXT records by name.
#[derive(Default)]
struct Dns(HashMap<String, Vec<Vec<u8>>>, Mutex<Vec<String>>);

impl Txt for Dns {
    async fn txt(&self, name: &str) -> Vec<Vec<u8>> {
        self.1.lock().unwrap().push(name.to_owned());
        self.0.get(name).cloned().unwrap_or_default()
    }
}

/// Mainline items by target.
#[derive(Default)]
struct Ml(HashMap<[u8; 20], Vec<Item>>, usize);

impl Rendezvous for Ml {
    async fn items(&mut self, target: &[u8; 20]) -> Vec<Item> {
        self.1 += 1;
        self.0.get(target).cloned().unwrap_or_default()
    }
}

fn key() -> SigningKey {
    SigningKey::from_seed(&[0x33; 32])
}

fn all() -> Vec<Entry> {
    (1..=6).map(server).collect()
}

async fn cold(sources: &Sources, dns: &Dns, ml: &mut Ml) -> (Driver<Net>, Report) {
    let d = driver(net(&all()), Book::new(NET));
    let report = d.start(sources, dns, ml).await;
    (d, report)
}

// spec: LP-21-R48
#[tokio::test]
async fn the_genesis_list_alone_is_enough() {
    let s = Sources {
        genesis: vec![server(1)],
        ..sources()
    };
    let (d, report) = cold(&s, &Dns::default(), &mut Ml::default()).await;
    assert_eq!(report.used, vec![Source::Genesis]);
    assert_eq!(report.answered, 1);
    assert_eq!(report.pinged, 0);
    // The lookup of its own ID reached every server.
    assert_eq!(d.len(), 6);
    assert_eq!(d.book().unwrap().len(), 6);
}

// spec: LP-21-R48
// spec: LP-21-R50
#[tokio::test]
async fn an_invite_alone_is_enough() {
    let text = invite(&NET, &[server(2)], None).unwrap();
    let checked = read_invite(&text, NOW, false).unwrap();
    let s = sources().with_invite(&checked);
    assert_eq!(s.invite, vec![server(2)]);
    let (d, report) = cold(&s, &Dns::default(), &mut Ml::default()).await;
    assert_eq!(report.used, vec![Source::Invite]);
    assert_eq!(d.len(), 6);
    // An invite to another network adds nothing.
    let other = read_invite(&invite(&[8; 32], &[server(2)], None).unwrap(), NOW, false).unwrap();
    assert!(sources().with_invite(&other).invite.is_empty());
    // An invite read as a devnet's brings no LAN anchor into a network
    // that is not one; a devnet keeps it.
    let mixed = invite(&NET, &[server(2), lan(3)], None).unwrap();
    let read = read_invite(&mixed, NOW, true).unwrap();
    assert_eq!(sources().with_invite(&read).invite, vec![server(2)]);
    let dev = Sources {
        devnet: true,
        ..sources()
    };
    assert_eq!(dev.with_invite(&read).invite, vec![server(2), lan(3)]);
}

// spec: LP-21-R48
// spec: LP-21-R54
#[tokio::test]
async fn the_lan_alone_is_enough() {
    let servers: Vec<Entry> = (1..=4).map(lan).collect();
    let found: Vec<_> = vec![lan(1).to_record(), server(9).to_record()];
    let s = sources().with_lan(&found);
    // Only servers at exempt addresses count as found on the LAN.
    assert_eq!(s.lan, vec![lan(1)]);
    let d = driver(net(&servers), Book::new(NET));
    let report = d.start(&s, &Dns::default(), &mut Ml::default()).await;
    assert_eq!(report.used, vec![Source::Lan]);
    assert_eq!(d.len(), 4);
}

// spec: LP-21-R48
// spec: LP-21-R51
#[tokio::test]
async fn dns_seeds_alone_are_enough() {
    let mut dns = Dns::default();
    dns.0.insert(
        "a.example.org".to_owned(),
        vec![b"v=spf1".to_vec(), seed(&server(3)).into_bytes()],
    );
    dns.0.insert(
        "b.example.org".to_owned(),
        vec![seed(&server(3)).into_bytes(), seed(&server(4)).into_bytes()],
    );
    let s = Sources {
        seeds: vec![
            "a.example.org".into(),
            "b.example.org".into(),
            "c.example.org".into(),
        ],
        ..sources()
    };
    let (d, report) = cold(&s, &dns, &mut Ml::default()).await;
    assert_eq!(report.used, vec![Source::Dns]);
    // Server 3, listed twice, is asked once.
    assert_eq!(report.answered, 2);
    assert_eq!(d.len(), 6);
    assert_eq!(dns.1.lock().unwrap().len(), 3);
    let asked = d.wire.asked.lock().unwrap();
    assert_eq!(asked.iter().filter(|n| **n == server(3).node).count(), 2);
}

// spec: LP-21-R48
// spec: LP-21-R53
#[tokio::test]
async fn the_rendezvous_key_alone_is_enough() {
    let k = key().public_key();
    let good = sign_list(&key(), &NET, &[server(5)], 2, NOW + 3600).unwrap();
    let old = sign_list(&key(), &NET, &[server(6)], 1, NOW + 3600).unwrap();
    let mut forged = sign_list(&key(), &NET, &[server(1)], 9, NOW + 3600).unwrap();
    forged.sig[0] ^= 1;
    let mut ml = Ml::default();
    ml.0.insert(target(&k, &NET), vec![old, forged, good.clone()]);
    let s = Sources {
        rendezvous: Some(k),
        ..sources()
    };
    let (d, report) = cold(&s, &Dns::default(), &mut ml).await;
    assert_eq!(report.used, vec![Source::Rendezvous]);
    assert_eq!(report.list, Some(good));
    assert_eq!(d.len(), 6);
    // Without a key, Mainline is not asked; with a key and no item, the
    // start finds nothing.
    let mut ml = Ml::default();
    let (_, report) = cold(&sources(), &Dns::default(), &mut ml).await;
    assert_eq!((report, ml.1), (Report::default(), 0));
    let (d, report) = cold(&s, &Dns::default(), &mut ml).await;
    assert_eq!((report, ml.1, d.len()), (Report::default(), 1, 0));
}

// spec: LP-21-R56
#[tokio::test]
async fn sources_are_tried_in_order_until_three_answer() {
    let mut dns = Dns::default();
    dns.0
        .insert("a.example.org".into(), vec![seed(&server(4)).into_bytes()]);
    let mut ml = Ml::default();
    let s = Sources {
        // Server 7 does not exist.
        invite: vec![server(1), entry(7, [61, 7, 1, 1])],
        genesis: vec![server(2)],
        lan: Vec::new(),
        seeds: vec!["a.example.org".into()],
        rendezvous: Some(key().public_key()),
        ..sources()
    };
    let (_, report) = cold(&s, &dns, &mut ml).await;
    assert_eq!(
        report.used,
        vec![Source::Invite, Source::Genesis, Source::Dns]
    );
    assert_eq!(report.answered, 3);
    // Three answered, so Mainline was never asked.
    assert_eq!(ml.1, 0);
    // Three from the invite: nothing else is tried, and the genesis
    // anchors are pinged.
    let s = Sources {
        invite: vec![server(1), server(2), server(3)],
        genesis: vec![entry(8, [61, 8, 1, 1]), server(4), server(5), server(6)],
        ..s
    };
    let (d, report) = cold(&s, &dns, &mut ml).await;
    assert_eq!(report.used, vec![Source::Invite]);
    assert_eq!(report.pinged, 2);
    assert_eq!(dns.1.lock().unwrap().len(), 1);
    // The dead anchor was asked too.
    assert!(
        d.wire
            .asked
            .lock()
            .unwrap()
            .contains(&entry(8, [61, 8, 1, 1]).node)
    );
}

// spec: LP-21-R55
// spec: LP-21-R56
#[tokio::test]
async fn a_node_starts_from_its_book() {
    // A first start fills the book, which is stored.
    let s = Sources {
        genesis: vec![server(1), server(2)],
        ..sources()
    };
    let (d, _) = cold(&s, &Dns::default(), &mut Ml::default()).await;
    let stored = d.book().unwrap().encode();
    // Started again, it bootstraps from the book alone and still pings
    // two genesis anchors.
    let book = Book::decode(&stored, NET, NOW, &NoAsn);
    assert_eq!(book.len(), 6);
    let d = driver(net(&all()), book);
    let report = d.start(&s, &Dns::default(), &mut Ml::default()).await;
    assert_eq!(report.used, vec![Source::Book]);
    assert_eq!(report.answered, 6);
    assert_eq!(report.pinged, 2);
    // A book whose servers are all gone falls back to the sources.
    let mut gone = Book::new(NET);
    gone.admit(
        [1; 32],
        [1; 32],
        SocketAddr::from(([62, 0, 0, 1], 1)),
        NOW,
        &NoAsn,
    );
    let d2 = driver(net(&[server(1), server(2)]), gone);
    let report = d2.start(&s, &Dns::default(), &mut Ml::default()).await;
    assert_eq!(report.used, vec![Source::Book, Source::Genesis]);
    assert_eq!(report.answered, 2);
}

// spec: LP-21-R55
#[tokio::test]
async fn only_direct_answers_enter_the_book() {
    let mut n = net(&all());
    n.relayed = vec![server(2).node];
    let d = driver(n, Book::new(NET));
    let s = Sources {
        genesis: vec![server(1), server(2)],
        ..sources()
    };
    d.start(&s, &Dns::default(), &mut Ml::default()).await;
    let book = d.book().unwrap();
    assert_eq!(book.len(), 5);
    assert!(book.contacts().iter().all(|c| c.node != server(2).node));
    // A driver without a book keeps none.
    let plain = Driver::new(
        net(&all()),
        OWN,
        Mode::Client,
        Box::new(NoAsn),
        Box::new(NoRules),
        Box::new(|| NOW),
    );
    assert!(plain.ping(&server(1).contact()).await);
    assert!(plain.book().is_none());
}

fn genesis(kind: u64, seeds: &[&str]) -> Genesis {
    Genesis {
        v: 1,
        name: "test".into(),
        kind,
        created: NOW,
        trust_list: Vec::new(),
        proving_keys: Vec::new(),
        budgets: Vec::new(),
        anchors: AnchorRules {
            any: kind == 2,
            min_uptime: 950,
        },
        reset: None,
        bootstrap: vec![server(1).to_record(), lan(2).to_record()],
        seeds: seeds.iter().map(|s| (*s).to_owned()).collect(),
        rendezvous: Some([4; 32]),
        algs: vec![AlgPolicy {
            alg: -50,
            sunset: None,
        }],
        epoch_offset: 0,
        epoch: 60,
        registration: 1,
        browser_signup: false,
        signers: TrustSigners {
            th: 1,
            keys: vec![CompositeKey {
                alg: -50,
                pk: Bytes(vec![1]),
            }],
        },
    }
}

// spec: LP-21-R47
// spec: LP-21-R51
#[test]
fn a_genesis_gives_its_sources() {
    let s = Sources::of(NET, &genesis(0, &["seed.example.org"]));
    assert!(!s.devnet);
    assert_eq!(s.net, NET);
    assert_eq!(s.genesis, vec![server(1)]);
    assert_eq!(s.seeds, vec!["seed.example.org".to_owned()]);
    assert_eq!(s.rendezvous, Some([4; 32]));
    assert!(s.invite.is_empty() && s.lan.is_empty());
    let d = Sources::of(NET, &genesis(2, &[]));
    assert!(d.devnet);
    assert_eq!(d.genesis, vec![server(1), lan(2)]);
    // Seeds that break LP-21-R51 are dropped together.
    let bad = Sources::of(NET, &genesis(1, &["seed.example.org", "seed.local"]));
    assert!(bad.seeds.is_empty());
    assert!(!bad.devnet);
}

#[tokio::test]
async fn browsers_have_no_dns_or_mainline() {
    assert!(NoDns.txt("seed.example.org").await.is_empty());
    assert!(NoMainline.items(&[0; 20]).await.is_empty());
}

/// A resolver whose TXT records hold one entry split over two strings.
#[derive(Clone, Debug)]
struct Split(String);

type BoxFuture<T> = std::pin::Pin<Box<dyn Future<Output = T> + Send + 'static>>;

impl iroh::dns::Resolver for Split {
    fn lookup_ipv4(
        &self,
        _: String,
    ) -> BoxFuture<Result<iroh::dns::BoxIter<std::net::Ipv4Addr>, iroh::dns::DnsError>> {
        Box::pin(std::future::ready(Err(n0_error::e!(
            iroh::dns::DnsError::NoResponse
        ))))
    }

    fn lookup_ipv6(
        &self,
        _: String,
    ) -> BoxFuture<Result<iroh::dns::BoxIter<std::net::Ipv6Addr>, iroh::dns::DnsError>> {
        Box::pin(std::future::ready(Err(n0_error::e!(
            iroh::dns::DnsError::NoResponse
        ))))
    }

    fn lookup_txt(
        &self,
        host: String,
    ) -> BoxFuture<Result<iroh::dns::BoxIter<iroh::dns::TxtRecordData>, iroh::dns::DnsError>> {
        let result = if host == "seed.example.org" {
            let (a, b) = self.0.split_at(10);
            let record = iroh::dns::TxtRecordData::from(vec![a.to_owned(), b.to_owned()]);
            let records: iroh::dns::BoxIter<_> = Box::new(vec![record].into_iter());
            Ok(records)
        } else {
            Err(n0_error::e!(iroh::dns::DnsError::NoResponse))
        };
        Box::pin(std::future::ready(result))
    }

    fn clear_cache(&self) {}

    fn reset(&self) -> Box<dyn iroh::dns::Resolver> {
        Box::new(self.clone())
    }
}

// spec: LP-21-R51
#[tokio::test]
async fn the_system_resolver_joins_character_strings() {
    let text = seed(&server(1));
    let resolver = iroh::dns::DnsResolver::custom(Split(text.clone()));
    let records = resolver.txt("seed.example.org").await;
    assert_eq!(records, vec![text.into_bytes()]);
    assert!(resolver.txt("gone.example.org").await.is_empty());
}

// spec: LP-21-R52
// spec: LP-21-R53
#[tokio::test]
async fn the_rendezvous_item_is_put_and_found_on_mainline() {
    let testnet = crate::mainline::tests::Testnet::new(8).await;
    let boot = testnet.bootstrap();
    let mut client = crate::mainline::Mainline::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &[boot.as_str()],
        true,
    )
    .await
    .unwrap();
    let item = sign_list(&key(), &NET, &[server(1)], 7, NOW + 3600).unwrap();
    let stored = client
        .put_salted(&love_proto::bootstrap::salt(&NET), &item)
        .await;
    assert!(stored > 0);
    let k = key().public_key();
    let items = client.items(&target(&k, &NET)).await;
    let (list, found) = best_list(&items, &k, &NET, false, NOW).unwrap();
    assert_eq!(found, item);
    assert_eq!(list.anchors, vec![server(1)]);
}

// spec: LP-21-R56
#[tokio::test]
async fn a_server_found_twice_counts_once() {
    // The book holds two servers that answer; the genesis list names both
    // and a third that is down. Two distinct servers answered, so the LAN
    // is still used.
    let mut n = net(&[server(1), server(2)]);
    let l = lan(5);
    n.servers.insert(
        (l.node, l.addrs[0]),
        Mutex::new(Dht::new(l.node, Mode::Server)),
    );
    let mut book = Book::new(NET);
    for s in [server(1), server(2)] {
        book.admit(s.node, s.ep, s.addrs[0], NOW, &NoAsn);
    }
    let d = driver(n, book);
    let s = Sources {
        genesis: vec![server(1), server(2), server(3)],
        lan: vec![l],
        ..sources()
    };
    let report = d.start(&s, &Dns::default(), &mut Ml::default()).await;
    assert_eq!(
        report.used,
        vec![Source::Book, Source::Genesis, Source::Lan]
    );
    assert_eq!(report.answered, 3);
    // A server listed twice in one source counts once too.
    let d = driver(net(&[server(1)]), Book::new(NET));
    assert_eq!(
        d.bootstrap(&[server(1).contact(), server(1).contact()])
            .await,
        1
    );
}

// spec: LP-21-R56
#[tokio::test]
async fn a_book_of_another_network_is_not_used() {
    let mut book = Book::new([4; 32]);
    let s1 = server(1);
    book.admit(s1.node, s1.ep, s1.addrs[0], NOW, &NoAsn);
    let d = driver(net(&[server(1), server(2)]), book);
    let s = Sources {
        genesis: vec![server(1), server(2)],
        ..sources()
    };
    let report = d.start(&s, &Dns::default(), &mut Ml::default()).await;
    assert_eq!(report.used, vec![Source::Genesis]);
    assert_eq!(d.book().unwrap().net(), NET);
    // A driver that keeps no book starts from the sources.
    let plain = Driver::new(
        net(&[server(1), server(2)]),
        OWN,
        Mode::Client,
        Box::new(NoAsn),
        Box::new(NoRules),
        Box::new(|| NOW),
    );
    let report = plain.start(&s, &Dns::default(), &mut Ml::default()).await;
    assert_eq!(report.used, vec![Source::Genesis]);
    assert!(plain.book().is_none());
}

// spec: LP-21-R55
#[tokio::test]
async fn a_running_node_drops_silent_servers() {
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    };
    // Three servers of one /24, of which a book holds at most two.
    let same: Vec<Entry> = (11..=13).map(|n| entry(n, [60, 9, 1, n])).collect();
    let clock = Arc::new(AtomicU64::new(NOW));
    let time = Arc::clone(&clock);
    let d = Driver::new(
        net(&same),
        OWN,
        Mode::Client,
        Box::new(NoAsn),
        Box::new(NoRules),
        Box::new(move || time.load(Ordering::Relaxed)),
    )
    .with_book(Book::new(NET));
    assert!(d.ping(&same[0].contact()).await);
    assert!(d.ping(&same[1].contact()).await);
    assert!(d.ping(&same[2].contact()).await);
    assert_eq!(d.book().unwrap().len(), 2);
    // 30 days later the two are dropped before the third is admitted.
    clock.store(NOW + crate::dht::BOOK_STALE + 1, Ordering::Relaxed);
    assert!(d.ping(&same[2].contact()).await);
    let book = d.book().unwrap();
    assert_eq!(book.len(), 1);
    assert_eq!(book.contacts()[0].node, same[2].node);
    // Silent servers leave the copy the node stores, too.
    clock.store(NOW + 2 * crate::dht::BOOK_STALE + 2, Ordering::Relaxed);
    assert!(d.book().unwrap().is_empty());
    assert!(d.book_of(&NET).is_empty());
}
