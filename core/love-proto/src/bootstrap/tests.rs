//! Bootstrap entries, invites and the address book (LP-21 §6).

use super::*;
use crate::codec;

const NET: NetworkId = [7; 32];
const NOW: Timestamp = 1_800_000_000;

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn record(node: u8, quic: &[&str], wt: &[&str]) -> BootstrapEntry {
    let list = |l: &[&str]| l.iter().map(|a| Bytes(dht::sock_addr(addr(a)))).collect();
    BootstrapEntry {
        node: [node; 32],
        ep: [node.wrapping_add(100); 32],
        quic: list(quic),
        wt: list(wt),
    }
}

fn entry(node: u8, quic: &str) -> Entry {
    Entry::check(&record(node, &[quic], &[]), false).unwrap()
}

fn no_asn(_: IpAddr) -> Option<u32> {
    None
}

fn invite(net: NetworkId, anchors: Vec<BootstrapEntry>, exp: Option<Timestamp>) -> String {
    invite_link(&Invite { net, anchors, exp })
}

fn nodes(book: &AddressBook) -> Vec<(u8, Timestamp)> {
    book.entries()
        .iter()
        .map(|(e, s)| (e.node[0], *s))
        .collect()
}

#[test]
fn an_entry_lists_one_to_four_distinct_addresses_of_each_kind() {
    // spec: LP-21-R47
    let ok = record(
        1,
        &["203.0.113.1:443", "[2001:db8::1]:443"],
        &["203.0.113.1:4433"],
    );
    let e = Entry::check(&ok, false).unwrap();
    assert_eq!(e.quic, [addr("203.0.113.1:443"), addr("[2001:db8::1]:443")]);
    assert_eq!(e.wt, [addr("203.0.113.1:4433")]);
    assert_eq!(e.record(), ok);
    // Only WebTransport, for browsers, is enough too.
    assert!(Entry::check(&record(1, &[], &["203.0.113.1:443"]), false).is_ok());
    let four = [
        "203.0.113.1:1",
        "203.0.113.1:2",
        "203.0.113.1:3",
        "203.0.113.1:4",
    ];
    assert!(Entry::check(&record(1, &four, &four), false).is_ok());
    let five = [&four[..], &["203.0.113.1:5"]].concat();
    for bad in [
        record(1, &[], &[]),
        record(1, &five, &[]),
        record(1, &[], &five),
        record(1, &["203.0.113.1:443", "203.0.113.1:443"], &[]),
        record(1, &[], &["203.0.113.1:443", "203.0.113.1:443"]),
    ] {
        assert_eq!(Entry::check(&bad, true), Err(BootstrapError::Invalid));
    }
    // Each address a sock-addr of LP-21-R10: 6 or 18 bytes, port not 0,
    // no IPv4-mapped form.
    for bytes in [
        vec![203, 0, 113, 1, 1],
        vec![203, 0, 113, 1, 0, 0],
        [&[0; 10][..], &[0xff, 0xff, 203, 0, 113, 1, 1, 187]].concat(),
    ] {
        let mut bad = record(1, &[], &[]);
        bad.quic = vec![Bytes(bytes.clone())];
        assert_eq!(Entry::check(&bad, true), Err(BootstrapError::Invalid));
        bad.quic = Vec::new();
        bad.wt = vec![Bytes(bytes)];
        assert_eq!(Entry::check(&bad, true), Err(BootstrapError::Invalid));
    }
}

#[test]
fn outside_a_devnet_an_entry_lists_only_global_addresses() {
    // spec: LP-21-R47
    for local in [
        "10.0.0.1:443",
        "127.0.0.1:443",
        "192.168.1.1:443",
        "224.0.0.1:443",
        "[fe80::1]:443",
        "[::1]:443",
        // NAT64 of a LAN address (LP-21-R45).
        "[64:ff9b::a00:1]:443",
    ] {
        let quic = record(1, &["203.0.113.1:443", local], &[]);
        assert_eq!(Entry::check(&quic, false), Err(BootstrapError::NonGlobal));
        let wt = record(1, &["203.0.113.1:443"], &[local]);
        assert_eq!(Entry::check(&wt, false), Err(BootstrapError::NonGlobal));
        assert!(Entry::check(&quic, true).is_ok());
        assert!(Entry::check(&wt, true).is_ok());
    }
}

#[test]
fn a_node_ignores_an_entry_that_breaks_the_rules_and_uses_the_others() {
    // spec: LP-21-R47
    let list = [
        record(1, &["10.0.0.1:443"], &[]),
        record(2, &["203.0.113.2:443"], &[]),
        record(3, &[], &[]),
        record(4, &["203.0.113.4:443"], &[]),
    ];
    let kept: Vec<u8> = entries(&list, false).iter().map(|e| e.node[0]).collect();
    assert_eq!(kept, [2, 4]);
    let kept: Vec<u8> = entries(&list, true).iter().map(|e| e.node[0]).collect();
    assert_eq!(kept, [1, 2, 4]);
}

#[test]
fn a_native_node_dials_an_entry_at_its_quic_addresses_pinned_to_its_keys() {
    // spec: LP-21-R48
    let e = Entry::check(
        &record(1, &["203.0.113.1:443"], &["203.0.113.1:4433"]),
        false,
    )
    .unwrap();
    assert_eq!(
        e.contact(),
        Some(Contact {
            node: [1; 32],
            ep: [101; 32],
            addrs: vec![addr("203.0.113.1:443")],
        })
    );
    // An entry for browsers only gives a native node nothing to dial.
    let wt = Entry::check(&record(1, &[], &["203.0.113.1:4433"]), false).unwrap();
    assert_eq!(wt.contact(), None);
}

#[test]
fn an_entry_from_a_contact_lists_its_addresses_as_quic_addresses() {
    // spec: LP-21-R51
    let contact = Contact {
        node: [1; 32],
        ep: [2; 32],
        addrs: vec![addr("203.0.113.1:443"), addr("[2001:db8::1]:443")],
    };
    let e = Entry::from_contact(&contact, false).unwrap();
    assert_eq!(e.contact(), Some(contact.clone()));
    assert!(e.wt.is_empty());
    let local = Contact {
        addrs: vec![addr("10.0.0.1:443")],
        ..contact
    };
    assert_eq!(Entry::from_contact(&local, false), None);
    assert!(Entry::from_contact(&local, true).is_some());
}

#[test]
fn the_minimum_answered_is_three() {
    // spec: LP-21-R49
    assert_eq!(MIN_ANSWERED, 3);
}

#[test]
fn an_invite_link_is_base64url_of_canonical_cbor() {
    // spec: LP-21-R50
    let anchors = vec![
        record(1, &["203.0.113.1:443"], &[]),
        record(2, &["203.0.113.2:443"], &[]),
    ];
    let link = invite(NET, anchors.clone(), Some(NOW + 1));
    assert!(link.starts_with("love://invite/"));
    let text = &link[LINK.len()..];
    assert!(
        text.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );
    let bytes = URL_SAFE_NO_PAD.decode(text).unwrap();
    assert_eq!(
        Invite::decode(&bytes).unwrap(),
        Invite {
            net: NET,
            anchors: anchors.clone(),
            exp: Some(NOW + 1),
        }
    );
    let got = parse_invite(&link, &NET, false, NOW).unwrap();
    assert_eq!(got, entries(&anchors, false));
    // Without `exp` an invite does not expire.
    assert!(parse_invite(&invite(NET, anchors, None), &NET, false, u64::MAX).is_ok());
}

#[test]
fn a_node_refuses_a_malformed_invite_link() {
    // spec: LP-21-R50
    use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE};
    // An invite whose CBOR length is not a multiple of 3, so the last
    // character of its link carries unused bits.
    let link = [None, Some(1), Some(1000)]
        .into_iter()
        .map(|exp| invite(NET, vec![record(1, &["203.0.113.1:443"], &[])], exp))
        .find(|l| URL_SAFE_NO_PAD.decode(&l[LINK.len()..]).unwrap().len() % 3 != 0)
        .unwrap();
    let text = &link[LINK.len()..];
    let cbor = URL_SAFE_NO_PAD.decode(text).unwrap();
    let padded = format!("{LINK}{}", URL_SAFE.encode(&cbor));
    assert!(padded.ends_with('='));
    let standard = format!("{LINK}{}", STANDARD_NO_PAD.encode([0xfb; 40]));
    assert!(standard.contains('+') || standard.contains('/'));
    // The same bytes with an unused bit of the last character set.
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let last = alphabet
        .iter()
        .position(|&c| c == *text.as_bytes().last().unwrap())
        .unwrap();
    assert_eq!(last & 1, 0);
    let trailing = format!(
        "{LINK}{}{}",
        &text[..text.len() - 1],
        char::from(alphabet[last | 1])
    );
    // Not canonical CBOR: the map's first key with a two-byte length.
    let long = [&[cbor[0], 0x78, cbor[1] & 0x1f][..], &cbor[2..]].concat();
    assert_eq!(codec::decode(&long), Err(crate::DecodeError::NonMinimal));
    let noncanonical = format!("{LINK}{}", URL_SAFE_NO_PAD.encode(&long));
    for bad in [
        format!("https://invite/{text}"),
        format!("LOVE://invite/{text}"),
        format!("{LINK} {text}"),
        format!("{LINK}{text}\n"),
        padded,
        standard,
        trailing,
        noncanonical,
        format!("{LINK}{}", URL_SAFE_NO_PAD.encode([0xa0])),
        LINK.to_owned(),
    ] {
        assert_eq!(
            parse_invite(&bad, &NET, false, NOW),
            Err(BootstrapError::Malformed),
            "{bad}"
        );
    }
}

#[test]
fn an_invite_link_has_at_most_2048_characters() {
    // spec: LP-21-R50
    // Eight anchors with an IPv6 QUIC and an IPv6 WebTransport address
    // each fit; a link past 2048 characters does not.
    let anchors: Vec<_> = (1..=8)
        .map(|n| record(n, &["[2001:db8::1]:443"], &["[2001:db8::1]:4433"]))
        .collect();
    let link = invite(NET, anchors, Some(NOW + 1));
    assert!(link.len() <= MAX_LINK, "{}", link.len());
    assert_eq!(parse_invite(&link, &NET, false, NOW).unwrap().len(), 8);
    let long = format!("{link}{}", "A".repeat(MAX_LINK + 1 - link.len()));
    assert_eq!(long.len(), MAX_LINK + 1);
    assert_eq!(
        parse_invite(&long, &NET, false, NOW),
        Err(BootstrapError::Malformed)
    );
}

#[test]
fn a_node_refuses_an_invite_for_another_network_or_past_its_exp() {
    // spec: LP-21-R50
    let anchors = vec![record(1, &["203.0.113.1:443"], &[])];
    let other = invite([8; 32], anchors.clone(), None);
    assert_eq!(
        parse_invite(&other, &NET, false, NOW),
        Err(BootstrapError::WrongNetwork)
    );
    let at = invite(NET, anchors.clone(), Some(NOW));
    assert_eq!(
        parse_invite(&at, &NET, false, NOW),
        Err(BootstrapError::Expired)
    );
    let after = invite(NET, anchors, Some(NOW + 1));
    assert_eq!(parse_invite(&after, &NET, false, NOW).unwrap().len(), 1);
}

#[test]
fn an_invite_holds_at_most_eight_anchors_of_distinct_nodes() {
    // spec: LP-21-R50
    let nine: Vec<_> = (1..=9)
        .map(|n| record(n, &["203.0.113.1:443"], &[]))
        .collect();
    let link = invite(NET, nine.clone(), None);
    assert_eq!(
        parse_invite(&link, &NET, false, NOW),
        Err(BootstrapError::Invalid)
    );
    let eight = invite(NET, nine[..8].to_vec(), None);
    assert_eq!(parse_invite(&eight, &NET, false, NOW).unwrap().len(), 8);
    let twice = vec![
        record(1, &["203.0.113.1:443"], &[]),
        record(2, &["203.0.113.2:443"], &[]),
        record(1, &["203.0.113.3:443"], &[]),
    ];
    let link = invite(NET, twice, None);
    assert_eq!(
        parse_invite(&link, &NET, false, NOW),
        Err(BootstrapError::Invalid)
    );
    // Entries that break LP-21-R47 are ignored, the rest used.
    let mixed = vec![
        record(1, &["10.0.0.1:443"], &[]),
        record(2, &["203.0.113.2:443"], &[]),
    ];
    let got = parse_invite(&invite(NET, mixed.clone(), None), &NET, false, NOW).unwrap();
    assert_eq!(got, entries(&mixed[1..], false));
    let got = parse_invite(&invite(NET, mixed, None), &NET, true, NOW).unwrap();
    assert_eq!(got.len(), 2);
}

#[test]
fn the_book_keeps_servers_latest_first_one_entry_per_node() {
    // spec: LP-21-R51
    let mut book = AddressBook::new(NET, false);
    assert!(book.is_empty());
    assert!(book.learn(entry(1, "203.0.113.1:443"), 10, &no_asn));
    assert!(book.learn(entry(2, "198.51.100.1:443"), 30, &no_asn));
    assert!(book.learn(entry(3, "192.0.2.1:443"), 20, &no_asn));
    assert_eq!(nodes(&book), [(2, 30), (3, 20), (1, 10)]);
    // The same node again replaces its entry, even with an older time.
    assert!(book.learn(entry(2, "198.51.100.2:443"), 5, &no_asn));
    assert_eq!(nodes(&book), [(3, 20), (1, 10), (2, 5)]);
    assert_eq!(book.entries()[2].0.quic, [addr("198.51.100.2:443")]);
    assert_eq!(book.len(), 3);
}

#[test]
fn the_book_holds_at_most_two_entries_of_one_prefix_group() {
    // spec: LP-21-R51
    let mut book = AddressBook::new(NET, false);
    assert!(book.learn(entry(1, "203.0.113.1:443"), 10, &no_asn));
    assert!(book.learn(entry(2, "203.0.113.2:443"), 20, &no_asn));
    // A third in the /24 seen earlier than both is not added.
    assert!(!book.learn(entry(3, "203.0.113.3:443"), 10, &no_asn));
    assert_eq!(nodes(&book), [(2, 20), (1, 10)]);
    // Seen later, it replaces the one seen longest ago.
    assert!(book.learn(entry(3, "203.0.113.3:443"), 30, &no_asn));
    assert_eq!(nodes(&book), [(3, 30), (2, 20)]);
    // Another /24 is not in competition.
    assert!(book.learn(entry(4, "203.0.114.1:443"), 1, &no_asn));
    assert_eq!(book.len(), 3);
    // IPv6: the first 48 bits.
    assert!(book.learn(entry(5, "[2001:db8:1:1::1]:443"), 1, &no_asn));
    assert!(book.learn(entry(6, "[2001:db8:1:2::1]:443"), 2, &no_asn));
    assert!(!book.learn(entry(7, "[2001:db8:1:3::1]:443"), 1, &no_asn));
    assert!(book.learn(entry(7, "[2001:db8:2::1]:443"), 1, &no_asn));
}

#[test]
fn the_group_of_an_entry_is_that_of_its_first_address() {
    // spec: LP-21-R51
    let mut book = AddressBook::new(NET, false);
    let first = |n, a, b| Entry::check(&record(n, &[a], &[b]), false).unwrap();
    assert!(book.learn(first(1, "203.0.113.1:443", "198.51.100.1:443"), 10, &no_asn));
    assert!(book.learn(first(2, "203.0.113.2:443", "198.51.100.2:443"), 10, &no_asn));
    // Its WebTransport address is in the full /24, its QUIC one is not.
    assert!(book.learn(first(3, "192.0.2.1:443", "203.0.113.3:443"), 1, &no_asn));
    // With no QUIC address, the first WebTransport address counts.
    let wt = Entry::check(&record(4, &[], &["203.0.113.4:443"]), false).unwrap();
    assert!(!book.learn(wt, 1, &no_asn));
}

#[test]
fn the_book_holds_at_most_four_entries_of_one_asn_group() {
    // spec: LP-21-R51
    let mut book = AddressBook::new(NET, false);
    // Without a table entry the ASN group is the /16.
    for (n, a) in [
        (1, "198.51.1.1:443"),
        (2, "198.51.2.1:443"),
        (3, "198.51.3.1:443"),
        (4, "198.51.4.1:443"),
    ] {
        assert!(book.learn(entry(n, a), u64::from(n) * 10, &no_asn));
    }
    assert!(!book.learn(entry(5, "198.51.5.1:443"), 10, &no_asn));
    assert!(book.learn(entry(5, "198.51.5.1:443"), 50, &no_asn));
    assert_eq!(nodes(&book), [(5, 50), (4, 40), (3, 30), (2, 20)]);
    // With a table, one AS spans several /16s.
    let one_as =
        |ip: IpAddr| matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 100).then_some(64_500);
    let mut book = AddressBook::new(NET, false);
    for (n, a) in [
        (1, "100.1.0.1:443"),
        (2, "100.200.0.1:443"),
        (3, "100.150.0.1:443"),
        (4, "100.180.0.1:443"),
    ] {
        assert!(book.learn(entry(n, a), 10, &one_as));
    }
    assert!(!book.learn(entry(5, "100.190.0.1:443"), 10, &one_as));
    assert!(book.learn(entry(5, "100.190.0.1:443"), 10, &no_asn));
    // When both limits are reached, it competes with its own /24 only.
    let mut book = AddressBook::new(NET, false);
    for (n, a, s) in [
        (1, "198.51.1.1:443", 1),
        (2, "198.51.1.2:443", 50),
        (3, "198.51.3.1:443", 30),
        (4, "198.51.4.1:443", 40),
    ] {
        assert!(book.learn(entry(n, a), s, &no_asn));
    }
    assert!(book.learn(entry(5, "198.51.1.3:443"), 60, &no_asn));
    assert_eq!(nodes(&book), [(5, 60), (2, 50), (4, 40), (3, 30)]);
}

#[test]
fn the_book_holds_at_most_64_entries() {
    // spec: LP-21-R51
    let mut book = AddressBook::new(NET, false);
    let ip = |n: u8| format!("203.{n}.0.1:443");
    for n in 0..64 {
        assert!(book.learn(entry(n, &ip(n)), 100 + u64::from(n), &no_asn));
    }
    assert_eq!(book.len(), MAX_BOOK);
    // A 65th replaces the one seen longest ago, if seen later.
    assert!(!book.learn(entry(64, &ip(64)), 100, &no_asn));
    assert!(book.learn(entry(64, &ip(64)), 101, &no_asn));
    assert_eq!(book.len(), MAX_BOOK);
    assert!(!book.entries().iter().any(|(e, _)| e.node == [0; 32]));
    assert_eq!(book.entries()[0].0.node, [63; 32]);
}

#[test]
fn on_a_devnet_the_book_has_no_group_limits() {
    // spec: LP-21-R51
    let mut book = AddressBook::new(NET, true);
    let local = |n: u8| Entry::check(&record(n, &[&format!("10.0.0.{n}:443")], &[]), true).unwrap();
    for n in 0..64 {
        assert!(book.learn(local(n), 10, &no_asn));
    }
    assert!(!book.learn(local(64), 10, &no_asn));
    assert!(book.learn(local(64), 11, &no_asn));
    // Nor for global addresses on a devnet.
    let mut book = AddressBook::new(NET, true);
    for n in 0..5 {
        assert!(book.learn(entry(n, &format!("203.0.113.{n}:443")), 10, &no_asn));
    }
    assert_eq!(book.len(), 5);
}

#[test]
fn the_book_is_kept_across_restarts() {
    // spec: LP-21-R51
    let mut book = AddressBook::new(NET, false);
    book.learn(entry(1, "203.0.113.1:443"), NOW - 10, &no_asn);
    book.learn(entry(2, "198.51.100.1:443"), NOW - 5, &no_asn);
    let bytes = book.encode();
    let stored = StoredBook::decode(&bytes).unwrap();
    assert_eq!(stored.v, 1);
    assert_eq!(stored.net, NET);
    assert_eq!(stored.entries.len(), 2);
    assert_eq!(AddressBook::load(&bytes, NET, false, NOW, &no_asn), book);
}

#[test]
fn a_node_ignores_a_stored_book_of_another_version_or_network() {
    // spec: LP-21-R52
    let mut book = AddressBook::new(NET, false);
    book.learn(entry(1, "203.0.113.1:443"), NOW, &no_asn);
    let mut stored = StoredBook::decode(&book.encode()).unwrap();
    assert!(AddressBook::load(&stored.encode(), [8; 32], false, NOW, &no_asn).is_empty());
    stored.v = 2;
    assert!(AddressBook::load(&stored.encode(), NET, false, NOW, &no_asn).is_empty());
    assert!(AddressBook::load(&[0xa0], NET, false, NOW, &no_asn).is_empty());
    assert!(AddressBook::load(&[], NET, false, NOW, &no_asn).is_empty());
}

#[test]
fn a_node_drops_stored_entries_that_break_the_rules_or_are_stale() {
    // spec: LP-21-R52
    let stored = |entries: Vec<(BootstrapEntry, Timestamp)>| {
        StoredBook {
            v: 1,
            net: NET,
            entries: entries
                .into_iter()
                .map(|(entry, seen)| BookEntry { entry, seen })
                .collect(),
        }
        .encode()
    };
    let bytes = stored(vec![
        (record(1, &["203.0.113.1:443"], &[]), NOW - 100),
        // Breaks LP-21-R47 outside a devnet.
        (record(2, &["10.0.0.1:443"], &[]), NOW),
        // More than 30 days old, then exactly 30 days old.
        (record(3, &["198.51.100.1:443"], &[]), NOW - MAX_AGE - 1),
        (record(4, &["192.0.2.1:443"], &[]), NOW - MAX_AGE),
        // In the future.
        (record(5, &["192.0.3.1:443"], &[]), NOW + 1),
        // A second entry of node 1.
        (record(1, &["192.0.4.1:443"], &[]), NOW),
        // A third entry of one /24, against the two before it.
        (record(6, &["203.0.113.6:443"], &[]), NOW - 50),
        (record(7, &["203.0.113.7:443"], &[]), NOW - 40),
        (record(8, &["192.0.5.1:443"], &[]), NOW - 1),
    ]);
    let book = AddressBook::load(&bytes, NET, false, NOW, &no_asn);
    // Tried latest first.
    assert_eq!(
        nodes(&book),
        [
            (8, NOW - 1),
            (6, NOW - 50),
            (1, NOW - 100),
            (4, NOW - MAX_AGE)
        ]
    );
    let devnet = AddressBook::load(&bytes, NET, true, NOW, &no_asn);
    assert_eq!(
        nodes(&devnet),
        [
            (2, NOW),
            (8, NOW - 1),
            (7, NOW - 40),
            (6, NOW - 50),
            (1, NOW - 100),
            (4, NOW - MAX_AGE)
        ]
    );
}

#[test]
fn an_entry_that_no_single_removal_fits_is_not_added() {
    // spec: LP-21-R51
    // Its /24 holds two entries of AS 1, and AS 2, its own, holds four in
    // other /24s: removing any one entry fixes only one limit.
    let table = |ip: IpAddr| match ip {
        IpAddr::V4(v4) if v4.octets()[..3] == [203, 0, 113] && v4.octets()[3] < 9 => Some(1),
        _ => Some(2),
    };
    let mut book = AddressBook::new(NET, false);
    assert!(book.learn(entry(1, "203.0.113.1:443"), 10, &table));
    assert!(book.learn(entry(2, "203.0.113.2:443"), 10, &table));
    for n in 3..7 {
        assert!(book.learn(entry(n, &format!("198.51.{n}.1:443")), 10, &table));
    }
    assert!(!book.learn(entry(9, "203.0.113.9:443"), 99, &table));
    assert_eq!(book.len(), 6);
}

#[test]
fn errors_display_their_codes() {
    assert_eq!(BootstrapError::WrongNetwork.to_string(), "wrong-network");
    assert_eq!(BootstrapError::Expired.to_string(), "expired");
}

#[test]
fn entries_last_thirty_days_in_a_book_that_knows_its_network_kind() {
    // spec: LP-21-R52
    assert_eq!(MAX_AGE, 30 * 24 * 60 * 60);
    let mut book = AddressBook::new(NET, false);
    assert!(!book.devnet());
    assert!(AddressBook::new(NET, true).devnet());
    book.learn(entry(1, "203.0.113.1:443"), NOW - 2 * 86_400, &no_asn);
    assert!(!book.is_empty());
    let loaded = AddressBook::load(&book.encode(), NET, false, NOW, &no_asn);
    assert_eq!(loaded.len(), 1);
    assert!(!loaded.devnet());
}

#[test]
fn a_rejected_entry_leaves_the_book_as_it_was() {
    // spec: LP-21-R51
    let table = |ip: IpAddr| match ip {
        IpAddr::V4(v4) if v4.octets()[..3] == [203, 0, 113] && v4.octets()[3] < 9 => Some(1),
        IpAddr::V4(v4) if v4.octets()[..3] == [192, 0, 2] => Some(3),
        _ => Some(2),
    };
    let mut book = AddressBook::new(NET, false);
    assert!(book.learn(entry(1, "203.0.113.1:443"), 10, &table));
    assert!(book.learn(entry(2, "203.0.113.2:443"), 10, &table));
    for n in 3..7 {
        assert!(book.learn(entry(n, &format!("198.51.{n}.1:443")), 10, &table));
    }
    assert!(book.learn(entry(7, "192.0.2.7:443"), 10, &table));
    let before = book.clone();
    // Server 7 moves to an address no single removal fits, its own old
    // entry included: it keeps that entry.
    assert!(!book.learn(entry(7, "203.0.113.9:443"), 99, &table));
    assert_eq!(book, before);
    // Into a full /24, seen earlier than the entries there: likewise.
    assert!(!book.learn(entry(7, "203.0.113.3:443"), 5, &table));
    assert_eq!(book, before);
}
