//! The runtime over an in-memory DHT and a local Mainline testnet:
//! restarts, the address book, publishing on schedule, the Mainline fallback and the
//! rendezvous list, and the IPv6 client's address.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use love_crypto::{
    ed25519::SigningKey,
    sig::{CompositeAlg, CompositeSigningKey, Curve, MlDsaLevel, MlDsaSigningKey, SoftwareEcdsa},
};
use love_proto::{bootstrap::Entry, endpoint::mainline::Item};

use super::*;
use crate::{
    Network, SecretKey,
    bootstrap::{NoDns, NoMainline},
    dht::{Answer, Contact, Dht, NoAsn},
    endpoint::EndpointRules,
    mainline::{
        HostV6, Mainline, V6, choose_v6, eui64, if_inet6, source_v6, temporary_v6, tests::Testnet,
        v6_of,
    },
};

const NET: NetworkId = [42; 32];
const NOW: u64 = 1_800_000_000;

type Test = Result<(), Box<dyn std::error::Error>>;

/// Servers by node ID and address, each knowing every other and storing
/// endpoint records.
#[derive(Default)]
struct Net {
    servers: HashMap<(NodeId, SocketAddr), Mutex<Dht>>,
}

/// One network shared by several nodes' drivers.
#[derive(Clone)]
struct Shared(Arc<Net>);

impl Wire for Shared {
    async fn send(&self, to: &Contact, request: &[u8]) -> Result<Answer, crate::Error> {
        let dht = self
            .0
            .servers
            .get(&(to.node, to.addrs[0]))
            .ok_or(crate::Error::Tls)?;
        let response = dht
            .lock()
            .map_err(|_| crate::Error::Io)?
            .handle(request, &EndpointRules::new(NET, true), NOW)
            .ok_or(crate::Error::Io)?;
        Ok(Answer {
            response,
            from: Some(to.addrs[0]),
        })
    }
}

fn server(n: u8) -> Entry {
    let mut node = [0x80; 32];
    node[1] = n;
    Entry {
        node,
        ep: [n; 32],
        quic: vec![SocketAddr::from(([60, n, 1, 1], 7000))],
        wt: Vec::new(),
    }
}

fn net() -> Shared {
    let servers: Vec<Entry> = (1..=4).map(server).collect();
    let mut net = Net::default();
    for s in &servers {
        let mut dht = Dht::new(s.node, Mode::Server);
        for o in servers.iter().filter(|o| o.node != s.node) {
            dht.table_mut().admit(o.node, o.ep, o.quic[0], &NoAsn);
        }
        net.servers.insert((s.node, s.quic[0]), Mutex::new(dht));
    }
    Shared(Arc::new(net))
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

/// Storage in memory, shared between runtimes so a restart finds what the
/// last one stored; `full` refuses every write.
#[derive(Clone, Default)]
struct Memory {
    values: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    full: bool,
}

impl Storage for Memory {
    fn load(&self, key: &str) -> Option<Vec<u8>> {
        self.values.lock().ok()?.get(key).cloned()
    }

    fn store(&mut self, key: &str, value: &[u8]) -> bool {
        !self.full
            && self
                .values
                .lock()
                .map(|mut v| v.insert(key.to_owned(), value.to_vec()))
                .is_ok()
    }
}

impl Memory {
    fn seq(&self) -> Option<u64> {
        self.load(SEQ_KEY).and_then(|b| stored_seq(&b))
    }
}

fn sources() -> Start {
    Start {
        devnet: true,
        genesis: vec![server(1)],
        ..Start::default()
    }
}

fn driver(net: &Shared, clock: &Arc<AtomicU64>) -> Driver<Shared> {
    let clock = Arc::clone(clock);
    Driver::new(
        net.clone(),
        [1; 32],
        Mode::Client,
        Box::new(NoAsn),
        Box::new(EndpointRules::new(NET, true)),
        Box::new(move || clock.load(Ordering::Relaxed)),
    )
}

fn reach(ep: [u8; 32], relay: &str) -> Reach {
    Reach {
        ep,
        relays: vec![relay.to_owned()],
        quic: Vec::new(),
        wt: Vec::new(),
    }
}

const RELAY: &str = "https://relay.example.org/";

// spec: LP-21-R35, LP-21-R36
#[tokio::test]
async fn a_restart_resumes_above_the_stored_seq_whatever_the_clock() -> Test {
    let a = node(1)?;
    let ep = *a.peer().endpoint.as_bytes();
    let storage = Memory::default();
    let clock = Arc::new(AtomicU64::new(NOW));
    let n = net();
    let mut rt = Runtime::with_clock(
        &a,
        driver(&n, &clock),
        storage.clone(),
        Mode::Client,
        sources(),
        || NOW * 1000,
    );
    assert_eq!(rt.publisher().last(), None);
    rt.start(&NoDns, &mut NoMainline).await;
    assert!(rt.publish(&reach(ep, RELAY)).await? > 0);
    let first = storage.seq().ok_or("no seq")?;
    assert_eq!(rt.publisher().last(), Some(first));
    // Started again with the clock a day behind: the next seq is still
    // above, one more than the stored one.
    let mut rt = Runtime::with_clock(
        &a,
        driver(&n, &clock),
        storage.clone(),
        Mode::Client,
        sources(),
        || (NOW - 86_400) * 1000,
    );
    assert_eq!(rt.publisher().last(), Some(first));
    rt.start(&NoDns, &mut NoMainline).await;
    assert!(rt.publish(&reach(ep, RELAY)).await? > 0);
    assert_eq!(storage.seq(), Some(first + 1));
    // The DHT holds the newer record.
    let resolved = rt
        .dht()
        .resolve(&NET, true, &a.id())
        .await
        .ok_or("no record")?;
    assert_eq!(resolved.seq, first + 1);
    // A stored seq that is not eight bytes is ignored.
    let mut bad = storage.clone();
    bad.store(SEQ_KEY, &[1, 2, 3]);
    let rt = Runtime::new(&a, driver(&n, &clock), bad, Mode::Client, sources());
    assert_eq!(rt.publisher().last(), None);
    assert!(format!("{rt:?}").contains("Runtime"));
    Ok(())
}

// spec: LP-21-R35
#[tokio::test]
async fn nothing_is_put_when_the_seq_cannot_be_stored() -> Test {
    let a = node(1)?;
    let ep = *a.peer().endpoint.as_bytes();
    let clock = Arc::new(AtomicU64::new(NOW));
    let n = net();
    let full = Memory {
        full: true,
        ..Memory::default()
    };
    let mut rt = Runtime::new(&a, driver(&n, &clock), full, Mode::Server, sources());
    rt.start(&NoDns, &mut NoMainline).await;
    assert_eq!(
        rt.publish(&reach(ep, RELAY)).await,
        Err(RuntimeError::Storage)
    );
    assert_eq!(rt.dht().resolve(&NET, true, &a.id()).await, None);
    assert!(!rt.save_book().1);
    assert!(rt.due(&reach(ep, RELAY)));
    // A client may not list a direct address.
    let mut rt = Runtime::new(
        &a,
        driver(&n, &clock),
        Memory::default(),
        Mode::Client,
        sources(),
    );
    let direct = Reach {
        quic: vec![SocketAddr::from(([203, 0, 113, 1], 1))],
        ..reach(ep, RELAY)
    };
    assert_eq!(
        rt.publish(&direct).await,
        Err(RuntimeError::Endpoint(EndpointError::Invalid))
    );
    assert_eq!(RuntimeError::Storage.to_string(), "runtime: storage");
    assert_eq!(
        RuntimeError::Endpoint(EndpointError::Invalid).to_string(),
        "runtime: invalid"
    );
    Ok(())
}

// spec: LP-21-R51, LP-21-R52
#[tokio::test]
async fn a_restart_starts_from_the_stored_book() -> Test {
    let a = node(1)?;
    let storage = Memory::default();
    let clock = Arc::new(AtomicU64::new(NOW));
    let n = net();
    let mut rt = Runtime::new(
        &a,
        driver(&n, &clock),
        storage.clone(),
        Mode::Client,
        sources(),
    );
    assert_eq!(rt.start(&NoDns, &mut NoMainline).await.answered, 1);
    // The genesis server and those the lookup reached are in the book.
    assert_eq!(rt.book().len(), 4);
    assert!(storage.load(BOOK_KEY).is_some());
    // Started again with no genesis list: the stored book is enough.
    let mut rt = Runtime::new(
        &a,
        driver(&n, &clock),
        storage.clone(),
        Mode::Client,
        Start {
            devnet: true,
            ..Start::default()
        },
    );
    assert_eq!(rt.book().len(), 4);
    assert_eq!(rt.start(&NoDns, &mut NoMainline).await.answered, 4);
    // A stored book of another network is not used.
    let mut other = storage.clone();
    let foreign = love_proto::bootstrap::AddressBook::new([9; 32], true);
    other.store(BOOK_KEY, &foreign.encode());
    let rt = Runtime::new(&a, driver(&n, &clock), other, Mode::Client, sources());
    assert!(rt.book().is_empty());
    assert!(rt.storage().load(BOOK_KEY).is_some());
    Ok(())
}

/// Server 6 in an autonomous system of its own, all others in one.
struct FiveInOneAsn;

impl crate::dht::AsnTable for FiveInOneAsn {
    fn asn(&self, ip: IpAddr) -> Option<u32> {
        Some(if ip == server(6).quic[0].ip() {
            6
        } else {
            64_500
        })
    }
}

// spec: LP-21-R50, LP-21-R52
#[test]
fn a_stored_book_is_held_to_the_limits_of_the_node_asn_table() -> Test {
    let a = node(1)?;
    let mut book = love_proto::bootstrap::AddressBook::new(NET, false);
    for n in 1..=6 {
        assert!(book.learn(server(n), NOW, &|_| None));
    }
    let mut storage = Memory::default();
    storage.store(BOOK_KEY, &book.encode());
    let clock = Arc::new(AtomicU64::new(NOW));
    let dht = Driver::new(
        net(),
        [1; 32],
        Mode::Client,
        Box::new(FiveInOneAsn),
        Box::new(EndpointRules::new(NET, false)),
        Box::new(move || clock.load(Ordering::Relaxed)),
    );
    let rt = Runtime::new(&a, dht, storage, Mode::Client, Start::default());
    // Five servers of one autonomous system: four stay, with the sixth.
    assert_eq!(rt.book().len(), 5);
    assert!(
        rt.book()
            .entries()
            .iter()
            .any(|(e, _)| e.node == server(6).node)
    );
    Ok(())
}

// spec: LP-21-R36
#[tokio::test]
async fn records_are_due_on_change_and_every_30_minutes() -> Test {
    let a = node(1)?;
    let ep = *a.peer().endpoint.as_bytes();
    let clock = Arc::new(AtomicU64::new(NOW));
    let n = net();
    let mut rt = Runtime::new(
        &a,
        driver(&n, &clock),
        Memory::default(),
        Mode::Client,
        sources(),
    );
    rt.start(&NoDns, &mut NoMainline).await;
    let r = reach(ep, RELAY);
    assert!(rt.due(&r));
    let tick = rt.tick(&r, None).await?;
    assert!(tick.published.is_some_and(|n| n > 0));
    assert_eq!((tick.copied, tick.reput), (None, None));
    assert!(!rt.due(&r));
    assert_eq!(rt.tick(&r, None).await?.published, None);
    // Another relay: due at once.
    assert!(rt.due(&reach(ep, "https://other.example.org/")));
    clock.store(NOW + REPUBLISH - 1, Ordering::Relaxed);
    assert!(!rt.due(&r));
    clock.store(NOW + REPUBLISH, Ordering::Relaxed);
    assert!(rt.due(&r));
    // Servers that answered went into the book.
    assert_eq!(rt.book().len(), 4);
    // A failed publish fails the tick.
    let full = Memory {
        full: true,
        ..Memory::default()
    };
    let mut rt = Runtime::new(&a, driver(&n, &clock), full, Mode::Client, sources());
    assert_eq!(rt.tick(&r, None).await, Err(RuntimeError::Storage));
    Ok(())
}

/// Mainline items by target, as [`crate::bootstrap::Rendezvous`] asks.
#[derive(Default)]
struct Items(HashMap<[u8; 20], Vec<Item>>);

impl Rendezvous for Items {
    async fn items(&mut self, target: &[u8; 20]) -> Vec<Item> {
        self.0.get(target).cloned().unwrap_or_default()
    }
}

// spec: LP-21-R38, LP-21-R44
#[tokio::test]
async fn resolving_falls_back_to_mainline_under_a_known_key() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    let ep_b = *b.peer().endpoint.as_bytes();
    let clock = Arc::new(AtomicU64::new(NOW));
    let n = net();
    let mut rt = Runtime::new(
        &a,
        driver(&n, &clock),
        Memory::default(),
        Mode::Client,
        sources(),
    );
    rt.start(&NoDns, &mut NoMainline).await;
    // Node B published in the DHT: resolved there.
    let mut rb = Runtime::new(
        &b,
        driver(&n, &clock),
        Memory::default(),
        Mode::Server,
        sources(),
    );
    rb.start(&NoDns, &mut NoMainline).await;
    let listed = reach(ep_b, RELAY);
    rb.publish(&listed).await?;
    assert_eq!(
        rt.resolve(&b.id(), &mut Items::default()).await,
        Some(listed.clone())
    );
    // A node it knows nothing of is not looked up on Mainline.
    assert_eq!(rt.resolve(&[7; 32], &mut Items::default()).await, None);
    // A's DHT loses B's record; B's copy on Mainline is found under the
    // key A learned from the record.
    let mut rt2 = Runtime::new(
        &a,
        driver(&n, &clock),
        Memory::default(),
        Mode::Client,
        sources(),
    );
    rt2.known.insert(b.id(), ep_b);
    let copy = rb.publisher.sign_mainline(&b, &listed, NOW)?;
    let mut items = Items::default();
    items.0.insert(mainline::target(&ep_b, &NET), vec![copy]);
    let found = rt2.resolve(&b.id(), &mut items).await.ok_or("not found")?;
    assert_eq!(found.relays, listed.relays);
    // Or under the key of a server in its book or routing table.
    let s = server(2);
    let mut rt3 = Runtime::new(
        &a,
        driver(&n, &clock),
        Memory::default(),
        Mode::Client,
        sources(),
    );
    // No rendezvous list to find: none is kept.
    assert!(
        rt3.start(&NoDns, &mut Items::default())
            .await
            .list
            .is_none()
    );
    assert_eq!(rt3.known_ep(&s.node), Some(s.ep));
    assert_eq!(rt3.resolve(&s.node, &mut Items::default()).await, None);
    let empty = Runtime::new(
        &a,
        driver(&n, &clock),
        Memory::default(),
        Mode::Client,
        sources(),
    );
    assert_eq!(empty.known_ep(&s.node), None);
    Ok(())
}

// spec: LP-21-R43, LP-21-R55
#[tokio::test]
async fn a_server_copies_its_record_and_puts_the_list_again() -> Test {
    let s = node(3)?;
    let ep = *s.peer().endpoint.as_bytes();
    let testnet = Testnet::new(8).await;
    let boot = testnet.bootstrap();
    let mut client = Mainline::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &[boot.as_str()],
        true,
    )
    .await?;
    let key = SigningKey::from_seed(&[0x44; 32]);
    let list = love_proto::bootstrap::sign_list(&key, &NET, &[server(1)], 1, NOW + 3 * REPUT)?;
    let mut items = Items::default();
    items.0.insert(
        love_proto::bootstrap::target(&key.public_key(), &NET),
        vec![list],
    );
    let clock = Arc::new(AtomicU64::new(NOW));
    let n = net();
    let src = Start {
        devnet: true,
        rendezvous: Some(key.public_key()),
        ..Start::default()
    };
    let storage = Memory::default();
    let mut rt = Runtime::new(&s, driver(&n, &clock), storage.clone(), Mode::Server, src);
    assert!(rt.start(&NoDns, &mut items).await.list.is_some());
    assert_eq!(rt.list().map(|i| i.seq), Some(1));
    let r = Reach {
        quic: vec![SocketAddr::from(([127, 0, 0, 1], 4433))],
        ..reach(ep, RELAY)
    };
    let tick = rt.tick(&r, Some(&mut client)).await?;
    assert!(tick.published.is_some());
    assert!(tick.copied.is_some_and(|n| n > 0));
    assert!(tick.reput.is_some_and(|n| n > 0));
    // The copy and the record share one increasing seq, stored each time.
    let copy = client
        .resolve(&ep, &NET, true, NOW)
        .await
        .ok_or("no copy")?;
    assert_eq!(Some(copy.seq), storage.seq());
    // Within the hour, the list is not put again.
    clock.store(NOW + REPUT - 1, Ordering::Relaxed);
    assert_eq!(rt.tick(&r, Some(&mut client)).await?.reput, None);
    // A newer list signed since is found and put instead.
    let newer = love_proto::bootstrap::sign_list(&key, &NET, &[server(2)], 2, NOW + 2 * REPUT)?;
    assert!(
        client
            .put_salted(&love_proto::bootstrap::salt(&NET), &newer)
            .await
            > 0
    );
    clock.store(NOW + REPUT, Ordering::Relaxed);
    let tick = rt.tick(&r, Some(&mut client)).await?;
    assert!(tick.reput.is_some());
    assert_eq!(rt.list(), Some(&newer));
    // The record is not due yet, so neither is its copy.
    assert_eq!((tick.published, tick.copied), (None, None));
    // Once no valid item is left, nothing is put and none is held.
    clock.store(NOW + 2 * REPUT, Ordering::Relaxed);
    assert_eq!(rt.tick(&r, Some(&mut client)).await?.reput, None);
    assert_eq!(rt.list(), None);
    // A client copies nothing and puts nothing again.
    let a = node(1)?;
    let mut rc = Runtime::new(
        &a,
        driver(&n, &clock),
        Memory::default(),
        Mode::Client,
        sources(),
    );
    let tick = rc
        .tick(
            &reach(*a.peer().endpoint.as_bytes(), RELAY),
            Some(&mut client),
        )
        .await?;
    assert_eq!((tick.copied, tick.reput), (None, None));
    // A client never signs a copy.
    assert!(matches!(
        rc.publish_mainline(&mut client, &reach(*a.peer().endpoint.as_bytes(), RELAY))
            .await,
        Err(RuntimeError::Endpoint(_))
    ));
    // A copy whose seq cannot be stored is not put.
    let full = Memory {
        full: true,
        ..Memory::default()
    };
    let mut rf = Runtime::new(&s, driver(&n, &clock), full, Mode::Server, sources());
    assert_eq!(
        rf.publish_mainline(&mut client, &r).await,
        Err(RuntimeError::Storage)
    );
    Ok(())
}

fn v6(s: &str) -> Ipv6Addr {
    s.parse().unwrap_or(Ipv6Addr::UNSPECIFIED)
}

// spec: LP-21-R56
#[test]
fn linux_lists_addresses_with_their_flags() {
    let text = "\
20010db8000000001234567890abcdef 02 40 00 01 eth0
20010db800000000021122fffe334455 02 40 00 00 eth0
20010db8000000000000000000000077 02 40 00 21 eth0
fe800000000000000000000000000001 02 40 20 80 eth0
short 02 40 00 01 eth0
20010db8000000001234567890abcdeg 02 40 00 01 eth0
20010db8000000001234567890abcdef 02 40 00 zz eth0
20010db8000000001234567890abcdef 02 40 00
";
    let host = if_inet6(text);
    assert_eq!(
        host,
        vec![
            HostV6 {
                addr: v6("2001:db8::1234:5678:90ab:cdef"),
                temporary: true,
                unusable: false
            },
            HostV6 {
                addr: v6("2001:db8::211:22ff:fe33:4455"),
                temporary: false,
                unusable: false
            },
            HostV6 {
                addr: v6("2001:db8::77"),
                temporary: true,
                unusable: true
            },
            HostV6 {
                addr: v6("fe80::1"),
                temporary: false,
                unusable: false
            },
        ]
    );
    for (flags, unusable) in [("08", true), ("20", true), ("40", true), ("80", false)] {
        let line = format!("20010db8000000000000000000000001 02 40 00 {flags} eth0");
        assert_eq!(if_inet6(&line)[0].unusable, unusable, "{flags}");
    }
    assert!(eui64(&v6("2001:db8::211:22ff:fe33:4455")));
    assert!(!eui64(&v6("2001:db8::211:22ff:fd33:4455")));
    assert!(!eui64(&v6("2001:db8::211:22fe:fe33:4455")));
}

// spec: LP-21-R56
#[test]
fn the_mainline_client_binds_a_temporary_address() {
    let temp = HostV6 {
        addr: v6("2001:db8:1::1234:5678:90ab:cdef"),
        temporary: true,
        unusable: false,
    };
    let other_temp = HostV6 {
        addr: v6("2001:db8:1::aaaa:bbbb:cccc:dddd"),
        ..temp
    };
    let stable = HostV6 {
        addr: v6("2001:db8:1::211:22ff:fe33:4455"),
        temporary: false,
        unusable: false,
    };
    let old = HostV6 {
        unusable: true,
        ..other_temp
    };
    let local = HostV6 {
        addr: v6("fd00::1234:5678:90ab:cdef"),
        ..temp
    };
    // Listed: a usable temporary address, the source if it is one.
    let list = [stable, other_temp, temp];
    assert_eq!(choose_v6(temp.addr, Some(&list)), Some(temp.addr));
    assert_eq!(choose_v6(stable.addr, Some(&list)), Some(other_temp.addr));
    assert_eq!(choose_v6(stable.addr, Some(&[stable, old, local])), None);
    assert_eq!(choose_v6(stable.addr, Some(&[])), None);
    // Never one of another prefix, which another link or a tunnel may
    // route, nor one whose interface ID looks like EUI-64.
    let elsewhere = HostV6 {
        addr: v6("2001:db8:2::1234:5678:90ab:cdef"),
        ..temp
    };
    let eui = HostV6 {
        addr: v6("2001:db8:1::1234:56ff:fe78:cdef"),
        ..temp
    };
    assert_eq!(choose_v6(stable.addr, Some(&[elsewhere, eui])), None);
    assert_eq!(
        choose_v6(elsewhere.addr, Some(&[elsewhere, temp])),
        Some(elsewhere.addr)
    );
    // From the listing's text, and the source.
    let listing = "\
20010db8000100001234567890abcdef 02 40 00 01 eth0
20010db800010000021122fffe334455 02 40 00 00 eth0
";
    assert_eq!(
        temporary_v6(Some(stable.addr), Some(listing)),
        Some(temp.addr)
    );
    assert_eq!(temporary_v6(None, Some(listing)), None);
    assert_eq!(temporary_v6(Some(temp.addr), None), Some(temp.addr));
    assert_eq!(temporary_v6(Some(stable.addr), None), None);
    // Unlisted: the source unless it is local or EUI-64.
    assert_eq!(choose_v6(temp.addr, None), Some(temp.addr));
    assert_eq!(choose_v6(stable.addr, None), None);
    assert_eq!(choose_v6(local.addr, None), None);
    assert_eq!(choose_v6(Ipv6Addr::LOCALHOST, None), None);
}

// spec: LP-21-R56
#[tokio::test]
async fn the_source_towards_a_probe_is_read_without_sending() -> Test {
    let probe = SocketAddr::from((Ipv6Addr::LOCALHOST, 6881));
    assert_eq!(source_v6(probe), Some(Ipv6Addr::LOCALHOST));
    // Loopback is never a temporary global address.
    assert_eq!(temporary_v6(source_v6(probe), None), None);
    // A probe the host cannot route to gives none.
    assert_eq!(source_v6(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))), None);
    assert_eq!(
        source_v6(SocketAddr::from((IpAddr::from([127, 0, 0, 1]), 1))),
        None
    );
    assert_eq!(v6_of(SocketAddr::from(([127, 0, 0, 1], 1))), None);
    assert_eq!(
        v6_of(SocketAddr::from((Ipv6Addr::LOCALHOST, 1))),
        Some(Ipv6Addr::LOCALHOST)
    );
    Ok(())
}

// spec: LP-21-R56
#[tokio::test]
async fn the_ipv6_client_is_bound_again_when_its_address_changes() -> Test {
    let mut client = V6::new(&["127.0.0.1:1"], true);
    assert!(
        client
            .refresh(SocketAddr::from((Ipv6Addr::LOCALHOST, 6881)))
            .await
            .is_none()
    );
    let port = |c: Option<&mut Mainline>| c.and_then(|m| m.local_port());
    let first = port(client.bind(Some(Ipv6Addr::LOCALHOST)).await).ok_or("not bound")?;
    assert_ne!(first, 0);
    // The same address keeps the same client and port.
    assert_eq!(
        port(client.bind(Some(Ipv6Addr::LOCALHOST)).await),
        Some(first)
    );
    // Another address binds a new client; no address drops it.
    let unspecified = port(client.bind(Some(Ipv6Addr::UNSPECIFIED)).await).ok_or("not bound")?;
    assert_ne!(unspecified, first);
    assert!(client.bind(None).await.is_none());
    // An address the host does not have binds nothing.
    assert!(client.bind(Some(v6("2001:db8::1"))).await.is_none());
    assert!(format!("{client:?}").contains("V6"));
    // A refresh that finds no temporary address drops the client.
    assert!(client.bind(Some(Ipv6Addr::LOCALHOST)).await.is_some());
    assert!(!format!("{client:?}").contains("client: None"));
    let probe = SocketAddr::from((Ipv6Addr::LOCALHOST, 6881));
    assert!(client.refresh(probe).await.is_none());
    assert!(format!("{client:?}").contains("client: None"));
    Ok(())
}
