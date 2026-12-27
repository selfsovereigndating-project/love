use std::net::SocketAddr;

use love_crypto::ed25519::SigningKey;

use super::*;

const NET: NetworkId = [42; 32];
const NOW: u64 = 1_800_000_000;
/// How many anchors with one IPv4 address a bootstrap list holds.
const FIT: u8 = 10;

fn key() -> SigningKey {
    SigningKey::from_seed(&[7; 32])
}

fn v4(a: [u8; 4], port: u16) -> SocketAddr {
    SocketAddr::from((a, port))
}

fn entry(n: u8) -> Entry {
    Entry {
        node: [n; 32],
        ep: [n.wrapping_add(1); 32],
        addrs: vec![v4([203, 0, 113, n], 4433)],
        wt: vec![v4([203, 0, 113, n], 4434)],
    }
}

fn record(addrs: &[SocketAddr], wt: &[SocketAddr]) -> BootstrapEntry {
    Entry {
        node: [1; 32],
        ep: [2; 32],
        addrs: addrs.to_vec(),
        wt: wt.to_vec(),
    }
    .to_record()
}

// spec: LP-21-R47
#[test]
fn entries_list_one_to_four_distinct_addresses() {
    let a = |i: u8| v4([203, 0, 113, i], 443);
    let ok =
        |addrs: &[SocketAddr], wt: &[SocketAddr]| Entry::check(&record(addrs, wt), Scope::Global);
    assert!(ok(&[a(1)], &[]).is_ok());
    assert!(ok(&[a(1), a(2), a(3), a(4)], &[a(1), a(2), a(3), a(4)]).is_ok());
    assert_eq!(ok(&[], &[a(1)]), Err(BootstrapError::Invalid));
    assert_eq!(
        ok(&[a(1), a(2), a(3), a(4), a(5)], &[]),
        Err(BootstrapError::Invalid)
    );
    assert_eq!(
        ok(&[a(1)], &[a(1), a(2), a(3), a(4), a(5)]),
        Err(BootstrapError::Invalid)
    );
    assert_eq!(ok(&[a(1), a(1)], &[]), Err(BootstrapError::Invalid));
    assert_eq!(ok(&[a(1)], &[a(2), a(2)]), Err(BootstrapError::Invalid));
    // Not a sock-addr: 5 bytes.
    let mut bad = record(&[a(1)], &[]);
    bad.addrs.push(Bytes(vec![1, 2, 3, 4, 5]));
    assert_eq!(
        Entry::check(&bad, Scope::Global),
        Err(BootstrapError::Invalid)
    );
    let mut bad = record(&[a(1)], &[]);
    bad.wt.push(Bytes(vec![1, 2, 3, 4, 0, 0]));
    assert_eq!(
        Entry::check(&bad, Scope::Global),
        Err(BootstrapError::Invalid)
    );
    // The record form round-trips.
    let e = ok(&[a(1)], &[a(2)]).unwrap();
    assert_eq!(e.addrs, vec![a(1)]);
    assert_eq!(e.wt, vec![a(2)]);
    assert_eq!((e.node, e.ep), ([1; 32], [2; 32]));
    assert_eq!(Entry::check(&e.to_record(), Scope::Global), Ok(e.clone()));
    let c = e.contact();
    assert_eq!((c.node, c.ep, c.addrs), (e.node, e.ep, e.addrs.clone()));
    // A browser dials the WebTransport addresses, and cannot dial an
    // entry that lists none.
    let b = e.browser_contact().unwrap();
    assert_eq!((b.node, b.ep, b.addrs), (e.node, e.ep, e.wt.clone()));
    let quic_only = ok(&[a(1)], &[]).unwrap();
    assert_eq!(quic_only.browser_contact(), None);
}

// spec: LP-21-R47
// spec: LP-21-R54
#[test]
fn scopes_decide_the_addresses_an_entry_may_list() {
    let global = v4([203, 0, 113, 1], 443);
    let lan = v4([192, 168, 1, 2], 443);
    let nat64: SocketAddr = "[64:ff9b::c0a8:102]:443".parse().unwrap();
    let multicast = v4([224, 0, 0, 1], 443);
    for (addrs, wt, g, d, l) in [
        (vec![global], vec![], true, true, false),
        (vec![lan], vec![], false, true, true),
        (vec![lan], vec![global], false, true, false),
        (vec![global], vec![lan], false, true, false),
        (vec![nat64], vec![], false, true, false),
        (vec![multicast], vec![], false, true, false),
    ] {
        let r = record(&addrs, &wt);
        let res = |s| {
            Entry::check(&r, s)
                .map(|_| ())
                .map_err(BootstrapError::code)
        };
        let want = |ok| if ok { Ok(()) } else { Err("non-global") };
        assert_eq!(res(Scope::Global), want(g), "{addrs:?} {wt:?}");
        assert_eq!(res(Scope::Devnet), want(d), "{addrs:?} {wt:?}");
        assert_eq!(res(Scope::Lan), want(l), "{addrs:?} {wt:?}");
    }
    assert_eq!(Scope::of(true), Scope::Devnet);
    assert_eq!(Scope::of(false), Scope::Global);
    // `entries` keeps the valid ones in order and skips the rest.
    let list = [
        record(&[global], &[]),
        record(&[lan], &[]),
        record(&[], &[]),
    ];
    assert_eq!(entries(&list, Scope::Global).len(), 1);
    assert_eq!(entries(&list, Scope::Devnet).len(), 2);
    assert_eq!(entries(&list, Scope::Lan)[0].addrs, vec![lan]);
}

#[test]
fn base32_follows_rfc4648() {
    // RFC 4648 §10, without padding.
    for (plain, coded) in [
        ("", ""),
        ("f", "MY"),
        ("fo", "MZXQ"),
        ("foo", "MZXW6"),
        ("foob", "MZXW6YQ"),
        ("fooba", "MZXW6YTB"),
        ("foobar", "MZXW6YTBOI"),
    ] {
        assert_eq!(base32(plain.as_bytes()), coded);
        assert_eq!(from_base32(coded).as_deref(), Some(plain.as_bytes()));
        assert_eq!(
            from_base32(&coded.to_lowercase()).as_deref(),
            Some(plain.as_bytes())
        );
    }
    let all: Vec<u8> = (0..=255).collect();
    assert_eq!(from_base32(&base32(&all)), Some(all));
    // Lengths no encoding has, trailing bits, characters outside the
    // alphabet and padding are refused.
    for bad in [
        "M", "A", "MZX", "MZXW6Y", "MZ", "MC", "MZXR", "MZXW7", "MZXW6YR", "MY1", "MY==", "M!",
    ] {
        assert_eq!(from_base32(bad), None, "{bad}");
    }
}

// spec: LP-21-R49
#[test]
fn invites_have_one_text_form() {
    let text = invite(&NET, &[entry(1), entry(2)], Some(NOW)).unwrap();
    let body = text.strip_prefix("LOVE:I/").unwrap();
    // Every character is in the QR alphanumeric set.
    let alnum = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
    assert!(text.chars().all(|c| alnum.contains(c)));
    let record = Invite::decode(&from_base32(body).unwrap()).unwrap();
    assert_eq!(record.v, 1);
    assert_eq!(record.net, NET);
    assert_eq!(record.exp, Some(NOW));
    assert_eq!(
        record.anchors,
        vec![entry(1).to_record(), entry(2).to_record()]
    );
    assert_eq!(base32(&record.encode()), body);
    assert_eq!(invite(&NET, &[], None), Err(BootstrapError::Invalid));
    let four: Vec<_> = (1..=4).map(entry).collect();
    assert!(invite(&NET, &four, None).is_ok());
    let five: Vec<_> = (1..=5).map(entry).collect();
    assert_eq!(invite(&NET, &five, None), Err(BootstrapError::Invalid));
}

fn raw_invite(v: u64, anchors: Vec<BootstrapEntry>, exp: Option<u64>) -> String {
    let r = Invite {
        v,
        net: NET,
        anchors,
        exp,
    };
    format!("LOVE:I/{}", base32(&r.encode()))
}

// spec: LP-21-R49
// spec: LP-21-R50
#[test]
fn readers_check_invites() {
    let text = invite(&NET, &[entry(1)], Some(NOW)).unwrap();
    let checked = read_invite(&text, NOW, false).unwrap();
    assert_eq!(checked.net, NET);
    assert_eq!(checked.anchors, vec![entry(1)]);
    assert_eq!(checked.exp, Some(NOW));
    assert_eq!(invite_net(&text), Ok(NET));
    // Either case.
    assert_eq!(
        read_invite(&text.to_lowercase(), NOW, false),
        Ok(checked.clone())
    );
    assert_eq!(
        read_invite(&text, NOW + 1, false),
        Err(BootstrapError::Expired)
    );
    let forever = invite(&NET, &[entry(1)], None).unwrap();
    assert!(read_invite(&forever, u64::MAX, false).is_ok());
    for bad in [
        "",
        "LOVE:I",
        "LOVE:X/AAAA",
        "LOVE:I/!!",
        "LOVE:I/AE",
        "LOVE:I/Ä",
        "Ä",
    ] {
        assert_eq!(
            read_invite(bad, NOW, true),
            Err(BootstrapError::Malformed),
            "{bad}"
        );
        assert_eq!(invite_net(bad), Err(BootstrapError::Malformed), "{bad}");
    }
    // Not canonical: the map's keys out of order cannot decode.
    let mut bytes = from_base32(text.strip_prefix("LOVE:I/").unwrap()).unwrap();
    bytes.push(0);
    let trailing = format!("LOVE:I/{}", base32(&bytes));
    assert_eq!(
        read_invite(&trailing, NOW, false),
        Err(BootstrapError::Malformed)
    );
    assert_eq!(
        read_invite(&raw_invite(2, vec![entry(1).to_record()], None), NOW, false),
        Err(BootstrapError::Invalid)
    );
    let four = (1..=4).map(|n| entry(n).to_record()).collect();
    assert!(read_invite(&raw_invite(1, four, None), NOW, false).is_ok());
    let five = (1..=5).map(|n| entry(n).to_record()).collect();
    assert_eq!(
        read_invite(&raw_invite(1, five, None), NOW, false),
        Err(BootstrapError::Invalid)
    );
    // An anchor on the LAN only on a devnet (or a network the reader has
    // no genesis for).
    let mut lan = entry(1);
    lan.addrs = vec![v4([10, 0, 0, 1], 4433)];
    let text = invite(&NET, &[lan], None).unwrap();
    assert_eq!(
        read_invite(&text, NOW, false),
        Err(BootstrapError::NonGlobal)
    );
    assert!(read_invite(&text, NOW, true).is_ok());
    // An entry with no QUIC address does not decode.
    let bad = raw_invite(1, vec![record(&[], &[])], None);
    assert_eq!(read_invite(&bad, NOW, true), Err(BootstrapError::Malformed));
    let mut dup = entry(1).to_record();
    dup.wt = dup.addrs.clone();
    dup.wt.push(dup.addrs[0].clone());
    let bad = raw_invite(1, vec![dup], None);
    assert_eq!(read_invite(&bad, NOW, true), Err(BootstrapError::Invalid));
}

// spec: LP-21-R51
#[test]
fn seeds_hold_one_entry_per_txt_record() {
    let text = seed(&entry(1));
    let body = text.strip_prefix("LOVE:B/").unwrap();
    assert_eq!(
        BootstrapEntry::decode(&from_base32(body).unwrap()).unwrap(),
        entry(1).to_record()
    );
    let lan = Entry {
        addrs: vec![v4([10, 0, 0, 1], 4433)],
        ..entry(2)
    };
    let records: Vec<Vec<u8>> = vec![
        b"v=spf1 -all".to_vec(),
        text.clone().into_bytes(),
        text.to_lowercase().into_bytes(),
        b"LOVE:B/!!".to_vec(),
        b"LOVE:B/AE".to_vec(),
        vec![0xff, 0xfe],
        seed(&lan).into_bytes(),
        format!("LOVE:B/{}", base32(&record(&[], &[]).encode())).into_bytes(),
    ];
    assert_eq!(
        seed_entries(&records, Scope::Global),
        vec![entry(1), entry(1)]
    );
    assert_eq!(
        seed_entries(&records, Scope::Devnet),
        vec![entry(1), entry(1), lan]
    );
    // At most 16 from one seed.
    let many: Vec<String> = (1..=20).map(|n| seed(&entry(n))).collect();
    let taken = seed_entries(&many, Scope::Global);
    assert_eq!(taken.len(), 16);
    assert_eq!(taken[15], entry(16));
}

// spec: LP-21-R51
#[test]
fn genesis_seeds_are_dns_names() {
    let names = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    assert!(seeds_valid(&[]));
    assert!(seeds_valid(&names(&[
        "seed.example.org",
        "a-b.example.net"
    ])));
    let eight: Vec<String> = (0..8).map(|i| format!("s{i}.example.org")).collect();
    assert!(seeds_valid(&eight));
    let nine: Vec<String> = (0..9).map(|i| format!("s{i}.example.org")).collect();
    assert!(!seeds_valid(&nine));
    for bad in [
        "Seed.example.org",
        "seed",
        "seed.local",
        "x.home.arpa",
        "203.0.113.1",
        "seed.example.org:53",
        "seed.example.org/x",
        "",
        "-a.example.org",
    ] {
        assert!(!seeds_valid(&names(&[bad])), "{bad}");
    }
}

/// An item over any value, signed as BEP 44 says.
fn raw_item(key: &SigningKey, seq: u64, v: Vec<u8>) -> Item {
    let sig = key.sign(&mainline::signable(
        &salt(&NET),
        seq,
        &mainline::bencode(&v),
    ));
    Item {
        k: key.public_key(),
        seq,
        v,
        sig,
    }
}

fn list_value(v: u64, exp: u64, anchors: Vec<BootstrapEntry>) -> Vec<u8> {
    BootstrapList { v, exp, anchors }.encode()
}

// spec: LP-21-R52
#[test]
fn the_rendezvous_item_follows_bep44() {
    let s = salt(&NET);
    assert_eq!(s.len(), 41);
    assert_eq!(&s[..9], b"love/boot");
    assert_eq!(&s[9..], &NET);
    let k = [5; 32];
    let mut data = k.to_vec();
    data.extend_from_slice(&s);
    assert_eq!(target(&k, &NET), hash::sha1(&data));
    assert_ne!(target(&k, &NET), mainline::target(&k, &NET));
    let item = sign_list(&key(), &NET, &[entry(1)], 9, NOW + 60).unwrap();
    assert_eq!(item.k, key().public_key());
    assert_eq!(item.seq, 9);
    let list = BootstrapList::decode(&item.v).unwrap();
    assert_eq!(list.v, 1);
    assert_eq!(list.exp, NOW + 60);
    // No WebTransport address goes to Mainline.
    assert!(list.anchors[0].wt.is_empty());
    assert_eq!(list.anchors[0].addrs, entry(1).to_record().addrs);
    assert_eq!(item, raw_item(&key(), 9, item.v.clone()));
    assert_eq!(
        sign_list(&key(), &NET, &[], 1, NOW),
        Err(BootstrapError::Invalid)
    );
    assert_eq!(
        sign_list(&key(), &NET, &[entry(1)], mainline::MAX_SEQ + 1, NOW),
        Err(BootstrapError::Invalid)
    );
    assert!(sign_list(&key(), &NET, &[entry(1)], mainline::MAX_SEQ, NOW).is_ok());
    // FIT entries of one IPv4 address fit in 1000 bytes, one more does not.
    let fits: Vec<_> = (1..=FIT).map(entry).collect();
    let item = sign_list(&key(), &NET, &fits, 1, NOW).unwrap();
    assert!(mainline::bencode(&item.v).len() <= 1000);
    let big: Vec<_> = (1..=FIT + 1).map(entry).collect();
    assert_eq!(
        sign_list(&key(), &NET, &big, 1, NOW),
        Err(BootstrapError::Invalid)
    );
}

// spec: LP-21-R52
// spec: LP-21-R53
#[test]
fn rendezvous_items_are_checked() {
    let k = key().public_key();
    let item = sign_list(&key(), &NET, &[entry(1)], 3, NOW + 60).unwrap();
    let list = check_list(&item, &k, &NET, false, NOW).unwrap();
    assert_eq!(
        list,
        List {
            seq: 3,
            exp: NOW + 60,
            anchors: vec![Entry {
                wt: vec![],
                ..entry(1)
            }]
        }
    );
    // Another key, or the item read on another network.
    assert_eq!(
        check_list(&item, &[1; 32], &NET, false, NOW),
        Err(BootstrapError::WrongKey)
    );
    assert_eq!(
        check_list(&item, &k, &[43; 32], false, NOW),
        Err(BootstrapError::Signature)
    );
    let mut forged = item.clone();
    forged.sig[0] ^= 1;
    assert_eq!(
        check_list(&forged, &k, &NET, false, NOW),
        Err(BootstrapError::Signature)
    );
    // Expiry: after now, at most 30 days after it.
    assert_eq!(LIST_TTL, 2_592_000);
    assert_eq!(
        check_list(&item, &k, &NET, false, NOW + 60),
        Err(BootstrapError::Expired)
    );
    assert!(check_list(&item, &k, &NET, false, NOW + 59).is_ok());
    let far = sign_list(&key(), &NET, &[entry(1)], 3, NOW + LIST_TTL).unwrap();
    assert!(check_list(&far, &k, &NET, false, NOW).is_ok());
    let too_far = sign_list(&key(), &NET, &[entry(1)], 3, NOW + LIST_TTL + 1).unwrap();
    assert_eq!(
        check_list(&too_far, &k, &NET, false, NOW),
        Err(BootstrapError::Expired)
    );
}

// spec: LP-21-R52
// spec: LP-21-R53
#[test]
fn rendezvous_items_with_bad_values_are_refused() {
    let k = key().public_key();
    let item = sign_list(&key(), &NET, &[entry(1)], 3, NOW + 60).unwrap();
    // Malformed, wrong version, WebTransport addresses, too long, seq.
    let bad = raw_item(&key(), 1, vec![0xa0]);
    assert_eq!(
        check_list(&bad, &k, &NET, false, NOW),
        Err(BootstrapError::Malformed)
    );
    let v2 = raw_item(
        &key(),
        1,
        list_value(2, NOW + 60, vec![entry(1).to_record()]),
    );
    assert_eq!(
        check_list(&v2, &k, &NET, false, NOW),
        Err(BootstrapError::Invalid)
    );
    let wt = raw_item(
        &key(),
        1,
        list_value(1, NOW + 60, vec![entry(1).to_record()]),
    );
    assert_eq!(
        check_list(&wt, &k, &NET, false, NOW),
        Err(BootstrapError::Invalid)
    );
    let anchors = (1..=FIT + 1)
        .map(|n| {
            Entry {
                wt: vec![],
                ..entry(n)
            }
            .to_record()
        })
        .collect();
    let long = raw_item(&key(), 1, list_value(1, NOW + 60, anchors));
    assert_eq!(
        check_list(&long, &k, &NET, false, NOW),
        Err(BootstrapError::Invalid)
    );
    let mut high = item.clone();
    high.seq = mainline::MAX_SEQ + 1;
    assert_eq!(
        check_list(&high, &k, &NET, false, NOW),
        Err(BootstrapError::Invalid)
    );
    // A LAN anchor only on a devnet; an invalid anchor never.
    let lan = Entry {
        addrs: vec![v4([10, 0, 0, 1], 1)],
        wt: vec![],
        ..entry(1)
    };
    let item = sign_list(&key(), &NET, &[lan], 1, NOW + 60).unwrap();
    assert_eq!(
        check_list(&item, &k, &NET, false, NOW),
        Err(BootstrapError::NonGlobal)
    );
    assert!(check_list(&item, &k, &NET, true, NOW).is_ok());
    let mut dup = Entry {
        wt: vec![],
        ..entry(1)
    }
    .to_record();
    dup.addrs.push(dup.addrs[0].clone());
    let dup = raw_item(&key(), 1, list_value(1, NOW + 60, vec![dup]));
    assert_eq!(
        check_list(&dup, &k, &NET, true, NOW),
        Err(BootstrapError::Invalid)
    );
}

// spec: LP-21-R53
#[test]
fn the_highest_valid_seq_wins() {
    let k = key().public_key();
    let low = sign_list(&key(), &NET, &[entry(1)], 3, NOW + 60).unwrap();
    let high = sign_list(&key(), &NET, &[entry(2)], 4, NOW + 60).unwrap();
    let mut forged = sign_list(&key(), &NET, &[entry(3)], 9, NOW + 60).unwrap();
    forged.sig[0] ^= 1;
    let (list, item) = best_list(
        &[low.clone(), forged.clone(), high.clone()],
        &k,
        &NET,
        false,
        NOW,
    )
    .unwrap();
    assert_eq!(list.seq, 4);
    assert_eq!(item, high);
    let (list, _) = best_list(&[high, low.clone()], &k, &NET, false, NOW).unwrap();
    assert_eq!(list.seq, 4);
    assert_eq!(best_list(&[forged], &k, &NET, false, NOW), None);
    assert_eq!(best_list(&[], &k, &NET, false, NOW), None);
    assert!(best_list(&[low], &k, &NET, false, NOW).is_some());
}

#[test]
fn errors_have_vector_codes() {
    use BootstrapError::*;
    for (e, code) in [
        (Malformed, "malformed"),
        (Invalid, "invalid"),
        (NonGlobal, "non-global"),
        (Expired, "expired"),
        (WrongKey, "wrong-node"),
        (Signature, "signature"),
    ] {
        assert_eq!(e.code(), code);
        assert_eq!(e.to_string(), code);
    }
}
