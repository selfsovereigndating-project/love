use std::net::{IpAddr, SocketAddr};

use super::*;
use crate::dht::NoAsn;

const NET: NetworkId = [3; 32];
const NOW: u64 = 1_800_000_000;

/// Every address in AS 64500 unless its first byte is 99.
struct OneAs;

impl AsnTable for OneAs {
    fn asn(&self, ip: IpAddr) -> Option<u32> {
        match ip {
            IpAddr::V4(v4) if v4.octets()[0] == 99 => None,
            _ => Some(64500),
        }
    }
}

fn node(n: u16) -> NodeId {
    let mut id = [0; 32];
    id[..2].copy_from_slice(&n.to_be_bytes());
    id
}

/// Address of server `n`: a /24 of its own, in a /16 of its own.
fn addr(n: u16) -> SocketAddr {
    let [hi, lo] = n.to_be_bytes();
    SocketAddr::from(([20 + hi, lo, 7, 1], 4433))
}

fn admit(book: &mut Book, n: u16, now: u64) -> bool {
    book.admit(node(n), [1; 32], addr(n), now, &NoAsn)
}

// spec: LP-21-R55
#[test]
fn answers_enter_and_refresh_the_book() {
    let mut book = Book::new(NET);
    assert!(book.is_empty());
    assert_eq!(book.net(), NET);
    assert!(admit(&mut book, 1, NOW));
    assert!(admit(&mut book, 2, NOW + 5));
    assert_eq!(book.len(), 2);
    assert!(!book.is_empty());
    // Most recent first.
    assert_eq!(book.contacts()[0].node, node(2));
    // Answering again refreshes, never back in time.
    assert!(admit(&mut book, 1, NOW + 10));
    assert_eq!(book.contacts()[0].node, node(1));
    assert!(admit(&mut book, 1, NOW));
    assert_eq!(book.contacts()[0].node, node(1));
    assert_eq!(book.len(), 2);
    let c = &book.contacts()[0];
    assert_eq!((c.ep, c.addrs.clone()), ([1; 32], vec![addr(1)]));
    // A new address or key replaces the entry.
    let moved = SocketAddr::from(([1, 2, 3, 4], 9));
    assert!(book.admit(node(1), [2; 32], moved, NOW + 11, &NoAsn));
    assert_eq!(book.len(), 2);
    assert_eq!(book.contacts()[0].addrs, vec![moved]);
    assert_eq!(book.contacts()[0].ep, [2; 32]);
    // An IPv4-mapped address counts as the IPv4 address.
    let mapped: SocketAddr = "[::ffff:1.2.3.4]:9".parse().unwrap();
    assert!(book.admit(node(1), [2; 32], mapped, NOW + 12, &NoAsn));
    assert_eq!(book.contacts()[0].addrs, vec![moved]);
}

// spec: LP-21-R55
#[test]
fn the_book_holds_few_servers_of_one_group() {
    let mut book = Book::new(NET);
    let at = |a: [u8; 4]| SocketAddr::from((a, 4433));
    // Two per /24.
    assert!(book.admit(node(1), [1; 32], at([60, 1, 1, 1]), NOW, &NoAsn));
    assert!(book.admit(node(2), [1; 32], at([60, 1, 1, 2]), NOW, &NoAsn));
    assert!(!book.admit(node(3), [1; 32], at([60, 1, 1, 3]), NOW, &NoAsn));
    // A refused move keeps the old entry.
    assert!(book.admit(node(4), [1; 32], at([61, 1, 1, 1]), NOW, &NoAsn));
    assert!(!book.admit(node(4), [1; 32], at([60, 1, 1, 4]), NOW + 1, &NoAsn));
    assert!(
        book.contacts()
            .iter()
            .any(|c| c.addrs == vec![at([61, 1, 1, 1])])
    );
    assert_eq!(book.len(), 3);
    // A server may move within its own group.
    assert!(book.admit(node(2), [1; 32], at([60, 1, 1, 9]), NOW + 1, &NoAsn));
    // Eight per ASN group.
    let mut book = Book::new(NET);
    for i in 0..8 {
        assert!(book.admit(
            node(i),
            [1; 32],
            at([70, u8::try_from(i).unwrap(), 0, 1]),
            NOW,
            &OneAs
        ));
    }
    assert!(!book.admit(node(8), [1; 32], at([70, 8, 0, 1]), NOW, &OneAs));
    // Outside the table, the /16 is the group: these share 99.1.
    assert!(book.admit(node(9), [1; 32], at([99, 1, 0, 1]), NOW, &OneAs));
    assert!(book.admit(node(10), [1; 32], at([99, 1, 1, 1]), NOW, &OneAs));
    // Exempt addresses, from the LAN or the host, count as one group
    // of their own: whoever shares the LAN keeps 2 entries, and the ASN
    // limit does not apply to them.
    let lan = |i: u16| at([192, 168, 1, u8::try_from(i).unwrap()]);
    assert!(book.admit(node(20), [1; 32], lan(20), NOW, &OneAs));
    assert!(book.admit(node(21), [1; 32], at([127, 0, 0, 1]), NOW, &OneAs));
    assert!(!book.admit(node(22), [1; 32], lan(22), NOW, &OneAs));
    assert_eq!(book.len(), 12);
    // Nor can they push global servers out of a full book.
    let mut full = Book::new(NET);
    for i in 0..u16::try_from(BOOK_SIZE).unwrap() {
        assert!(full.admit(node(i), [1; 32], addr(i), NOW, &NoAsn));
    }
    for i in 0..3 {
        full.admit(node(1000 + i), [1; 32], lan(i + 1), NOW + 1, &NoAsn);
    }
    assert_eq!(full.len(), BOOK_SIZE);
    let exempt = full
        .contacts()
        .iter()
        .filter(|c| matches!(c.addrs[0].ip(), std::net::IpAddr::V4(v) if v.is_private()))
        .count();
    assert_eq!(exempt, 2);
}

// spec: LP-21-R55
#[test]
fn a_full_book_replaces_the_least_recent_server() {
    let mut book = Book::new(NET);
    for i in 0..u16::try_from(BOOK_SIZE).unwrap() {
        assert!(admit(&mut book, i, NOW + u64::from(i)));
    }
    assert_eq!(book.len(), BOOK_SIZE);
    // Not by a server that answered no later than the oldest.
    assert!(!admit(&mut book, 1000, NOW));
    assert_eq!(book.len(), BOOK_SIZE);
    // By one that answered later: server 0 goes.
    assert!(admit(&mut book, 1000, NOW + 1));
    assert_eq!(book.len(), BOOK_SIZE);
    assert!(book.contacts().iter().all(|c| c.node != node(0)));
    // The server it replaces frees its place in its group.
    let mut tight = Book::new(NET);
    let at = |a: [u8; 4]| SocketAddr::from((a, 4433));
    assert!(tight.admit(node(1), [1; 32], at([60, 1, 1, 1]), NOW, &NoAsn));
    assert!(tight.admit(node(2), [1; 32], at([60, 1, 1, 2]), NOW + 1, &NoAsn));
    for i in 3..=u16::try_from(BOOK_SIZE).unwrap() {
        assert!(admit(&mut tight, i, NOW + 2));
    }
    assert_eq!(tight.len(), BOOK_SIZE);
    assert!(tight.admit(node(5000), [1; 32], at([60, 1, 1, 3]), NOW + 3, &NoAsn));
    assert!(tight.contacts().iter().all(|c| c.node != node(1)));
    // Server 2 is now the oldest, and goes for another of its /24.
    assert!(tight.admit(node(5001), [1; 32], at([60, 1, 1, 4]), NOW + 4, &NoAsn));
    assert!(tight.contacts().iter().all(|c| c.node != node(2)));
    // The oldest is now outside that /24, so a third is refused, and a
    // refused move into a full book keeps the old entry.
    assert!(!tight.admit(node(5002), [1; 32], at([60, 1, 1, 5]), NOW + 5, &NoAsn));
    assert!(!tight.admit(node(4), [1; 32], at([60, 1, 1, 6]), NOW + 5, &NoAsn));
    assert!(
        tight
            .contacts()
            .iter()
            .any(|c| c.node == node(4) && c.addrs == vec![addr(4)])
    );
    assert_eq!(tight.len(), BOOK_SIZE);
}

// spec: LP-21-R55
#[test]
fn servers_silent_for_30_days_go() {
    // 30 days, in seconds.
    assert_eq!(BOOK_STALE, 2_592_000);
    let mut book = Book::new(NET);
    admit(&mut book, 1, NOW);
    admit(&mut book, 2, NOW + 1);
    book.expire(NOW + BOOK_STALE);
    assert_eq!(book.len(), 2);
    book.expire(NOW + BOOK_STALE + 1);
    assert_eq!(book.len(), 1);
    assert_eq!(book.contacts()[0].node, node(2));
    // A clock behind the book drops nothing.
    book.expire(0);
    assert_eq!(book.len(), 1);
}

// spec: LP-21-R56
#[test]
fn a_stored_book_comes_back() {
    let mut book = Book::new(NET);
    admit(&mut book, 1, NOW);
    admit(&mut book, 2, NOW + 1);
    let bytes = book.encode();
    let stored = AddressBook::decode(&bytes).unwrap();
    assert_eq!(stored.v, 1);
    assert_eq!(stored.net, NET);
    assert_eq!(stored.servers.len(), 2);
    assert_eq!(stored.servers[0].seen, NOW);
    let back = Book::decode(&bytes, NET, NOW + 2, &NoAsn);
    assert_eq!(back.contacts(), book.contacts());
    // Another network's book, another version or garbage give an empty one.
    assert!(Book::decode(&bytes, [4; 32], NOW, &NoAsn).is_empty());
    let v2 = AddressBook {
        v: 2,
        ..stored.clone()
    }
    .encode();
    assert!(Book::decode(&v2, NET, NOW, &NoAsn).is_empty());
    assert!(Book::decode(b"junk", NET, NOW, &NoAsn).is_empty());
    assert_eq!(Book::decode(b"junk", NET, NOW, &NoAsn).net(), NET);
}

// spec: LP-21-R56
#[test]
fn a_loaded_book_meets_the_limits_again() {
    let entry = |n: u16, a: [u8; 4], seen: u64| BookEntry {
        node: node(n),
        ep: [1; 32],
        addr: Bytes(sock_addr(SocketAddr::from((a, 4433)))),
        seen,
    };
    let stored = AddressBook {
        v: 1,
        net: NET,
        servers: vec![
            // Three in one /24: the two most recent stay.
            entry(1, [60, 1, 1, 1], NOW - 10),
            entry(2, [60, 1, 1, 2], NOW - 5),
            entry(3, [60, 1, 1, 3], NOW - 1),
            // Seen in the future: taken as now.
            entry(4, [61, 1, 1, 1], NOW + 999),
            // Stale.
            entry(5, [62, 1, 1, 1], NOW - BOOK_STALE - 1),
            // Listed twice: the most recent counts.
            entry(6, [63, 1, 1, 1], NOW - 3),
            entry(6, [64, 1, 1, 1], NOW - 2),
            // Not a sock-addr.
            BookEntry {
                addr: Bytes(vec![1, 2, 3]),
                ..entry(7, [65, 1, 1, 1], NOW)
            },
        ],
    };
    let book = Book::decode(&stored.encode(), NET, NOW, &NoAsn);
    let nodes: Vec<NodeId> = book.contacts().iter().map(|c| c.node).collect();
    assert_eq!(nodes, vec![node(4), node(3), node(6), node(2)]);
    assert_eq!(
        book.contacts()[2].addrs,
        vec![SocketAddr::from(([64, 1, 1, 1], 4433))]
    );
    let mut later = book.clone();
    // Server 4 counts as seen now: a refresh at now keeps it first.
    assert!(admit(&mut later, 100, NOW));
    assert_eq!(later.contacts()[0].node, node(4));
    // Exactly 30 days old is still kept.
    let edge = AddressBook {
        v: 1,
        net: NET,
        servers: vec![entry(8, [66, 1, 1, 1], NOW - BOOK_STALE)],
    };
    assert_eq!(Book::decode(&edge.encode(), NET, NOW, &NoAsn).len(), 1);
}
