use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

use love_proto::dht::{Contact, Id, K, Op, Request, Response};

use super::{
    Accepted, Admit, AsnTable, Dht, Lookup, Mode, NoAsn, NoRules, Rules, Store, Table,
    table::{LIMITS, Limits},
};

const OWN: Id = [0; 32];

/// An ID in bucket 0 of `OWN`, distinct per `n`.
fn far(n: u8) -> Id {
    let mut id = [0; 32];
    id[0] = 0x80;
    id[1] = n;
    id
}

fn addr(a: [u8; 4]) -> SocketAddr {
    SocketAddr::from((a, 7000))
}

fn contact(node: Id, a: [u8; 4]) -> Contact {
    Contact {
        node,
        ep: [9; 32],
        addrs: vec![addr(a)],
    }
}

/// An IP-to-ASN table that gives every address the same answer.
struct Fixed(Option<u32>);

impl AsnTable for Fixed {
    fn asn(&self, _: IpAddr) -> Option<u32> {
        self.0
    }
}

/// An IP-to-ASN table that knows IPv4 only: 20.0.0.0/8 is AS 64500.
struct V4Only;

impl AsnTable for V4Only {
    fn asn(&self, ip: IpAddr) -> Option<u32> {
        match ip {
            IpAddr::V4(v4) if v4.octets()[0] == 20 => Some(64_500),
            _ => None,
        }
    }
}

/// `a` as an IPv4-mapped IPv6 address.
fn mapped(a: [u8; 4]) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::from(a).to_ipv6_mapped(), 7000))
}

/// A table the caller fills through `admit`, all with endpoint key 9.
fn admit(t: &mut Table, node: Id, a: [u8; 4], asn: Option<u32>) -> Admit {
    t.admit(node, [9; 32], addr(a), &Fixed(asn))
}

// ------------------------------------------------------------ table

// spec: LP-21-R3, LP-21-R4
#[test]
fn table_refuses_own_id_and_keeps_the_answering_address() {
    let mut t = Table::new(OWN);
    assert!(t.is_empty());
    assert_eq!(admit(&mut t, OWN, [11, 0, 0, 1], None), Admit::Refused);
    assert_eq!(admit(&mut t, far(1), [11, 0, 0, 1], None), Admit::Added);
    assert_eq!(t.len(), 1);
    assert!(!t.is_empty());
    assert_eq!(t.bucket(0), vec![contact(far(1), [11, 0, 0, 1])]);
    // The same contact from a new address is admitted afresh at that address.
    assert_eq!(admit(&mut t, far(1), [12, 0, 0, 1], None), Admit::Added);
    assert_eq!(t.bucket(0), vec![contact(far(1), [12, 0, 0, 1])]);
    assert!(!t.remove(&OWN));
    assert!(!t.remove(&far(2)));
    assert!(t.remove(&far(1)));
    assert!(t.is_empty());
}

// spec: LP-21-R5
#[test]
fn full_bucket_keeps_old_contacts_until_a_ping_fails() {
    let mut t = Table::new(OWN);
    for n in 0..20 {
        assert_eq!(admit(&mut t, far(n), [11 + n, 0, 0, 1], None), Admit::Added);
    }
    // Answering again makes contact 0 the most recent, so 1 is now oldest.
    assert_eq!(admit(&mut t, far(0), [11, 0, 0, 1], None), Admit::Seen);
    assert_eq!(t.bucket(0)[19].node, far(0));
    assert_eq!(
        admit(&mut t, far(20), [40, 0, 0, 1], None),
        Admit::Full(contact(far(1), [12, 0, 0, 1]))
    );
    assert_eq!(t.len(), 20);
    // Contact 1 failed its ping.
    assert!(t.remove(&far(1)));
    assert_eq!(admit(&mut t, far(20), [40, 0, 0, 1], None), Admit::Added);
    assert_eq!(t.bucket(0).len(), 20);
}

// spec: LP-21-R6, LP-21-R7
#[test]
fn diversity_limits_per_bucket() {
    let mut t = Table::new(OWN);
    // Two per /24 in a bucket.
    assert_eq!(admit(&mut t, far(1), [11, 0, 0, 1], None), Admit::Added);
    assert_eq!(admit(&mut t, far(2), [11, 0, 0, 2], None), Admit::Added);
    assert_eq!(admit(&mut t, far(3), [11, 0, 0, 3], None), Admit::Refused);
    // Another /24 of the same fallback /16 passes the prefix limit.
    assert_eq!(admit(&mut t, far(3), [11, 0, 1, 3], None), Admit::Added);
    // A known contact whose new address breaks a limit keeps its old entry,
    // in its place.
    assert_eq!(admit(&mut t, far(1), [11, 0, 1, 1], None), Admit::Added);
    assert_eq!(admit(&mut t, far(2), [11, 0, 1, 2], None), Admit::Refused);
    assert_eq!(
        t.bucket(0),
        vec![
            contact(far(2), [11, 0, 0, 2]),
            contact(far(3), [11, 0, 1, 3]),
            contact(far(1), [11, 0, 1, 1])
        ]
    );
    // Its group still counts: 11.0.0/24 holds one place, 11.0.1/24 two.
    assert_eq!(admit(&mut t, far(9), [11, 0, 1, 9], None), Admit::Refused);
    assert_eq!(admit(&mut t, far(1), [11, 0, 0, 1], None), Admit::Added);
    // Five per ASN group in a bucket: /16 fallback, then a table's ASN.
    assert_eq!(admit(&mut t, far(4), [11, 0, 2, 1], None), Admit::Added);
    assert_eq!(admit(&mut t, far(5), [11, 0, 3, 1], None), Admit::Added);
    assert_eq!(admit(&mut t, far(6), [11, 0, 4, 1], None), Admit::Refused);
    for n in 0..5 {
        assert_eq!(
            admit(&mut t, far(10 + n), [20 + n, 0, 0, 1], Some(64_500)),
            Admit::Added
        );
    }
    assert_eq!(
        admit(&mut t, far(15), [30, 0, 0, 1], Some(64_500)),
        Admit::Refused
    );
    assert_eq!(
        admit(&mut t, far(15), [30, 0, 0, 1], Some(64_501)),
        Admit::Added
    );
    // The same limits in another bucket count separately.
    let mut near = [0; 32];
    near[0] = 0x40;
    assert_eq!(admit(&mut t, near, [11, 0, 0, 9], None), Admit::Added);
}

// spec: LP-21-R7
#[test]
fn diversity_limit_per_table() {
    let mut t = Table::new(OWN);
    let in_bucket = |b: usize| {
        let mut id = [0; 32];
        id[b / 8] = 0x80 >> (b % 8);
        id
    };
    for b in 0..10 {
        assert_eq!(
            admit(&mut t, in_bucket(b), [11, 0, 0, 1], None),
            Admit::Added
        );
    }
    assert_eq!(
        admit(&mut t, in_bucket(10), [11, 0, 0, 2], None),
        Admit::Refused
    );
    // Moving one away from the /24 frees a place in it.
    assert_eq!(
        admit(&mut t, in_bucket(9), [12, 0, 0, 1], None),
        Admit::Added
    );
    assert_eq!(
        admit(&mut t, in_bucket(10), [11, 0, 0, 2], None),
        Admit::Added
    );
    // Removing one frees a place too.
    assert!(t.remove(&in_bucket(0)));
    assert_eq!(
        admit(&mut t, in_bucket(11), [11, 0, 0, 3], None),
        Admit::Added
    );
    assert_eq!(
        admit(&mut t, in_bucket(12), [11, 0, 0, 4], None),
        Admit::Refused
    );
    // A removed group leaves no count behind.
    assert!(t.remove(&in_bucket(9)));
    assert_eq!(
        admit(&mut t, in_bucket(9), [12, 0, 0, 1], None),
        Admit::Added
    );
}

// spec: LP-21-R7
#[test]
fn a_kept_entry_still_counts_against_the_table_limit() {
    let mut t = Table::new(OWN);
    let in_bucket = |b: usize| {
        let mut id = [0; 32];
        id[b / 8] = 0x80 >> (b % 8);
        id
    };
    assert_eq!(admit(&mut t, far(1), [12, 0, 0, 1], None), Admit::Added);
    assert_eq!(admit(&mut t, far(2), [12, 0, 0, 2], None), Admit::Added);
    assert_eq!(admit(&mut t, far(3), [11, 0, 0, 3], None), Admit::Added);
    for b in 1..10 {
        assert_eq!(
            admit(&mut t, in_bucket(b), [11, 0, 0, 1], None),
            Admit::Added
        );
    }
    // 12.0.0/24 is full in bucket 0, so far(3) stays at 11.0.0.3, and the
    // table still holds ten of 11.0.0/24.
    assert_eq!(admit(&mut t, far(3), [12, 0, 0, 3], None), Admit::Refused);
    assert_eq!(
        admit(&mut t, in_bucket(10), [11, 0, 0, 5], None),
        Admit::Refused
    );
    // An entry at an exempt address is kept the same way.
    assert_eq!(admit(&mut t, far(4), [192, 168, 0, 4], None), Admit::Added);
    assert_eq!(admit(&mut t, far(4), [12, 0, 0, 4], None), Admit::Refused);
    assert!(t.bucket(0).contains(&contact(far(4), [192, 168, 0, 4])));
}

// spec: LP-21-R6
#[test]
fn addresses_that_are_not_global_are_exempt() {
    let mut t = Table::new(OWN);
    for n in 0..20 {
        assert_eq!(admit(&mut t, far(n), [192, 168, 1, n], None), Admit::Added);
    }
    assert!(matches!(
        admit(&mut t, far(20), [192, 168, 1, 20], None),
        Admit::Full(_)
    ));
    let mut v6 = Table::new(OWN);
    for n in 0..3 {
        let a: SocketAddr = format!("[fe80::{n}]:1").parse().unwrap();
        assert_eq!(v6.admit(far(n), [9; 32], a, &NoAsn), Admit::Added);
    }
    assert!(v6.remove(&far(0)));
    assert_eq!(v6.len(), 2);
}

// spec: LP-21-R6, LP-21-R7
#[test]
fn a_mapped_address_counts_as_the_ipv4_address_it_carries() {
    let mut t = Table::new(OWN);
    for n in 0..5 {
        assert_eq!(
            t.admit(far(n), [9; 32], mapped([20, n, 0, 1]), &V4Only),
            Admit::Added
        );
    }
    // All five are in AS 64500, so a sixth from it is refused...
    assert_eq!(
        t.admit(far(5), [9; 32], mapped([20, 5, 0, 1]), &V4Only),
        Admit::Refused
    );
    // ...and each is kept at its IPv4 address.
    assert_eq!(t.closest(&far(0), 1), vec![contact(far(0), [20, 0, 0, 1])]);
}

#[test]
fn closest_contacts_in_order() {
    let mut t = Table::new(OWN);
    for n in 0..30u8 {
        let mut id = [0; 32];
        id[0] = n.wrapping_mul(37) | 1;
        admit(&mut t, id, [11 + n, 0, 0, 1], None);
    }
    let target = [0x40; 32];
    let closest = t.closest(&target, 5);
    assert_eq!(closest.len(), 5);
    for pair in closest.windows(2) {
        assert!(
            love_proto::dht::distance(&pair[0].node, &target)
                < love_proto::dht::distance(&pair[1].node, &target)
        );
    }
    let all = t.closest(&target, 100);
    assert_eq!(all.len(), t.len());
    assert_eq!(all[..5], closest[..]);
}

// ------------------------------------------------------------ store

/// Test rules: byte 0 is the slot (0xff refuses), byte 1 the sequence number
/// and bytes 2..10 the big-endian expiry.
struct TestRules;

impl Rules for TestRules {
    fn check(&self, _: &Id, value: &[u8], _: u64) -> Option<Accepted> {
        (value[0] != 0xff).then(|| Accepted {
            slot: [value[0]; 32],
            seq: u64::from(value[1]),
            expires: u64::from_be_bytes(value[2..10].try_into().unwrap()),
        })
    }
}

fn value(slot: u8, seq: u8, expires: u64) -> Vec<u8> {
    let mut v = vec![slot, seq];
    v.extend_from_slice(&expires.to_be_bytes());
    v
}

const NOW: u64 = 1_000_000;
const DAY: u64 = 86_400;

// spec: LP-21-R18
#[test]
fn paired_rules_take_what_either_accepts_first() {
    struct Other;
    impl Rules for Other {
        fn check(&self, _: &Id, _: &[u8], _: u64) -> Option<Accepted> {
            Some(Accepted {
                slot: [9; 32],
                seq: 9,
                expires: NOW + 9,
            })
        }
    }
    let v = value(1, 2, NOW + 10);
    let accepted = TestRules.check(&[1; 32], &v, NOW);
    assert!(accepted.is_some());
    assert_eq!((NoRules, TestRules).check(&[1; 32], &v, NOW), accepted);
    assert_eq!((TestRules, NoRules).check(&[1; 32], &v, NOW), accepted);
    assert_eq!((NoRules, NoRules).check(&[1; 32], &v, NOW), None);
    // The first set's answer wins.
    assert_eq!((TestRules, Other).check(&[1; 32], &v, NOW), accepted);
    let mut s = Store::default();
    assert!(s.put(&(NoRules, TestRules), [1; 32], v.clone(), NOW));
    assert_eq!(s.get(&[1; 32], NOW), vec![v]);
}

// spec: LP-21-R18
#[test]
fn store_takes_only_what_the_rules_accept() {
    let mut s = Store::default();
    assert!(!s.put(&NoRules, [1; 32], value(1, 1, NOW + 10), NOW));
    assert!(!s.put(&TestRules, [1; 32], value(0xff, 1, NOW + 10), NOW));
    assert!(s.is_empty());
    assert!(s.put(&TestRules, [1; 32], value(1, 1, NOW + 10), NOW));
    assert!(!s.is_empty());
    assert_eq!(s.get(&[1; 32], NOW), vec![value(1, 1, NOW + 10)]);
    assert_eq!(s.get(&[2; 32], NOW), Vec::<Vec<u8>>::new());
    assert_eq!(s.len(), 1);
}

// spec: LP-21-R19
#[test]
fn store_slots_sequence_numbers_and_expiry() {
    let mut s = Store::default();
    let k = [1; 32];
    assert!(!s.put(&TestRules, k, value(1, 1, NOW), NOW));
    assert!(!s.put(&TestRules, k, value(1, 1, NOW - 1), NOW));
    assert!(!s.put(&TestRules, k, value(1, 1, NOW + DAY + 1), NOW));
    assert!(s.put(&TestRules, k, value(1, 5, NOW + DAY), NOW));
    // One value per slot; only a higher sequence number replaces it.
    assert!(!s.put(&TestRules, k, value(1, 5, NOW + 20), NOW));
    assert!(!s.put(&TestRules, k, value(1, 4, NOW + 20), NOW));
    assert!(s.put(&TestRules, k, value(1, 6, NOW + 20), NOW));
    assert_eq!(s.get(&k, NOW), vec![value(1, 6, NOW + 20)]);
    // At most 20 values per key.
    for slot in 2..=20 {
        assert!(s.put(&TestRules, k, value(slot, 0, NOW + 10), NOW));
    }
    assert!(!s.put(&TestRules, k, value(21, 0, NOW + 30), NOW));
    // A slot may still be replaced in a full key.
    assert!(s.put(&TestRules, k, value(2, 1, NOW + 30), NOW));
    // Expired values free their places and are never returned.
    assert!(s.put(&TestRules, k, value(21, 0, NOW + 30), NOW + 10));
    assert_eq!(s.get(&k, NOW + 10).len(), 3);
    assert_eq!(
        s.get(&k, NOW + 20),
        vec![value(2, 1, NOW + 30), value(21, 0, NOW + 30)]
    );
    assert!(s.put(&TestRules, [2; 32], value(1, 0, NOW + 40), NOW));
    s.expire(NOW + 30);
    assert_eq!(s.len(), 1);
    assert_eq!(s.get(&[2; 32], NOW + 30).len(), 1);
    s.expire(NOW + 40);
    assert!(s.is_empty());
}

// spec: LP-21-R19
#[test]
fn store_has_a_cap_over_all_keys() {
    let mut s = Store::with_cap(2);
    assert!(s.put(&TestRules, [1; 32], value(1, 0, NOW + 10), NOW));
    assert!(s.put(&TestRules, [2; 32], value(1, 0, NOW + 20), NOW));
    // Full: a new key or slot is refused and leaves nothing behind...
    assert!(!s.put(&TestRules, [3; 32], value(1, 0, NOW + 20), NOW));
    assert!(!s.put(&TestRules, [2; 32], value(2, 0, NOW + 20), NOW));
    assert_eq!(s.len(), 2);
    // ...but a slot may still be replaced,
    assert!(s.put(&TestRules, [2; 32], value(1, 1, NOW + 20), NOW));
    // and a value that expires under the same key frees its place.
    assert!(s.put(&TestRules, [1; 32], value(2, 0, NOW + 20), NOW + 10));
    assert_eq!(s.get(&[1; 32], NOW + 10), vec![value(2, 0, NOW + 20)]);
    // A key whose values have all expired is gone after a get.
    assert!(s.get(&[1; 32], NOW + 20).is_empty());
    assert!(s.get(&[2; 32], NOW + 20).is_empty());
    assert!(s.is_empty());
}

// spec: LP-21-R19
#[test]
fn expired_values_under_other_keys_free_the_cap() {
    let mut s = Store::with_cap(2);
    assert!(s.put(&TestRules, [1; 32], value(1, 0, NOW + 10), NOW));
    assert!(s.put(&TestRules, [2; 32], value(1, 0, NOW + 10), NOW));
    // Both expire under keys nobody asks for again: they are dropped, and a
    // new key fits.
    assert!(s.put(&TestRules, [3; 32], value(1, 0, NOW + 20), NOW + 10));
    assert_eq!(s.len(), 1);
}

// spec: LP-21-R68
#[test]
fn store_holds_values_within_its_storage_cap() {
    let mut s = Store::default();
    s.set_max_bytes(30);
    assert!(s.put(&TestRules, [1; 32], value(1, 0, NOW + 10), NOW));
    assert!(s.put(&TestRules, [2; 32], value(1, 0, NOW + 20), NOW));
    assert_eq!(s.bytes(), 20);
    // A value that just fits leaves expired ones in the count.
    assert!(s.put(&TestRules, [3; 32], value(1, 0, NOW + 20), NOW + 10));
    assert_eq!(s.len(), 3);
    // Full: a new value is refused and nothing accepted is evicted, but an
    // expired one frees its bytes.
    assert!(!s.put(&TestRules, [4; 32], value(1, 0, NOW + 20), NOW + 5));
    assert_eq!(s.len(), 3);
    assert!(s.put(&TestRules, [4; 32], value(1, 0, NOW + 20), NOW + 10));
    assert_eq!((s.len(), s.bytes()), (3, 30));
    // A replacement of the same size fits; a longer one does not.
    assert!(s.put(&TestRules, [4; 32], value(1, 1, NOW + 20), NOW + 10));
    let mut long = value(1, 2, NOW + 20);
    long.push(0);
    assert!(!s.put(&TestRules, [4; 32], long, NOW + 10));
    // A lower cap keeps what is held and refuses even a replacement.
    s.set_max_bytes(5);
    assert!(!s.put(&TestRules, [4; 32], value(1, 3, NOW + 20), NOW + 10));
    assert_eq!(s.len(), 3);
    // Values that expire give their bytes back, however they go.
    assert!(s.get(&[2; 32], NOW + 20).is_empty());
    assert_eq!(s.bytes(), 20);
    s.expire(NOW + 20);
    assert_eq!((s.len(), s.bytes()), (0, 0));
    // So do values that expire under the key a put goes to.
    s.set_max_bytes(u64::MAX);
    assert!(s.put(&TestRules, [5; 32], value(1, 0, NOW + 30), NOW + 20));
    assert!(s.put(&TestRules, [5; 32], value(2, 0, NOW + 40), NOW + 30));
    assert_eq!((s.len(), s.bytes()), (1, 10));
}

// ------------------------------------------------------------ requests

fn ask(dht: &mut Dht, request: &Request) -> Option<Response> {
    dht.handle(&request.encode(), &TestRules, NOW)
        .map(|bytes| Response::decode(request.op(), &bytes).unwrap())
}

// spec: LP-21-R17
#[test]
fn client_mode_answers_nothing() {
    let mut dht = Dht::new(OWN, Mode::Client);
    assert_eq!(dht.handle(&Request::Ping.encode(), &TestRules, NOW), None);
    assert_eq!(
        dht.handle(&Request::FindNode([1; 32]).encode(), &TestRules, NOW),
        None
    );
}

// spec: LP-21-R9, LP-21-R12
#[test]
fn server_answers_each_operation() {
    let mut dht = Dht::new(OWN, Mode::Server);
    for n in 0..30 {
        admit(dht.table_mut(), far(n), [11 + n, 0, 0, 1], None);
    }
    assert_eq!(dht.table().len(), 20);
    assert_eq!(ask(&mut dht, &Request::Ping), Some(Response::Pong));
    let target = far(3);
    let expected = dht.table().closest(&target, K);
    assert_eq!(expected.len(), K);
    assert_eq!(
        ask(&mut dht, &Request::FindNode(target)),
        Some(Response::Nodes(expected.clone()))
    );
    let v = value(1, 1, NOW + 10);
    assert_eq!(
        ask(&mut dht, &Request::Put(target, v.clone())),
        Some(Response::Stored(true))
    );
    assert_eq!(
        ask(&mut dht, &Request::Put(target, value(0xff, 1, NOW + 10))),
        Some(Response::Stored(false))
    );
    assert_eq!(
        ask(&mut dht, &Request::Get(target)),
        Some(Response::Values(expected, vec![v]))
    );
    // Invalid and malformed requests get no answer.
    let ping_with_key = love_proto::records::DhtRequest {
        op: 0,
        key: Some([0; 32]),
        value: None,
    };
    assert_eq!(
        dht.handle(&love_proto::Record::encode(&ping_with_key), &TestRules, NOW),
        None
    );
    assert_eq!(dht.handle(&[0xff], &TestRules, NOW), None);
}

// spec: LP-21-R13
#[test]
fn dht_lookup_starts_from_the_closest_contacts() {
    let mut dht = Dht::new(OWN, Mode::Client);
    for n in 0..30 {
        admit(dht.table_mut(), far(n), [11 + n, 0, 0, 1], None);
    }
    let mut lookup = dht.lookup(far(0), &NoAsn);
    let asked = lookup.requests();
    assert_eq!(asked.len(), 8);
    assert!(
        asked
            .iter()
            .all(|c| dht.table().closest(&far(0), K).contains(c))
    );
}

// ------------------------------------------------------------ lookups

/// An ID at distance `d` (in its last byte) from the zero target.
fn at(d: u8) -> Id {
    let mut id = [0; 32];
    id[31] = d;
    id
}

/// A contact at distance `d`, with its own /16.
fn cand(d: u8) -> Contact {
    contact(at(d), [11 + d, 0, 0, 1])
}

const TARGET: Id = [0; 32];
const ME: Id = [0xee; 32];

// spec: LP-21-R13, LP-21-R15
#[test]
fn seeds_go_to_paths_by_rank() {
    let seeds: Vec<Contact> = [7, 3, 1, 8, 2, 6, 4, 5, 9].map(cand).to_vec();
    let mut l = Lookup::new(&ME, TARGET, seeds, &NoAsn);
    // Ranks 0..8 by distance: paths 0, 1, 2, 3, 0, 1, 2, 3, 0. Each path
    // asks its two closest.
    let asked: Vec<Id> = l.requests().into_iter().map(|c| c.node).collect();
    assert_eq!(asked, [1, 5, 2, 6, 3, 7, 4, 8].map(at));
    // Two requests are outstanding on every path.
    assert!(l.requests().is_empty());
    assert!(!l.done());
    l.answered(&at(1), vec![], vec![], &NoAsn);
    assert_eq!(l.requests(), vec![cand(9)]);
}

// spec: LP-21-R14
#[test]
fn paths_never_share_a_node() {
    let seeds = vec![cand(10), cand(20), cand(30), cand(40), cand(50)];
    let mut l = Lookup::new(&ME, TARGET, seeds.clone(), &NoAsn);
    // Own ID and duplicate seeds are skipped.
    let mine = contact(ME, [12, 0, 0, 1]);
    let again = Lookup::new(
        &ME,
        TARGET,
        [seeds.clone(), seeds.clone(), vec![mine.clone()]].concat(),
        &NoAsn,
    );
    assert_eq!(again.clone().requests().len(), 5);
    assert_eq!(l.requests().len(), 5);
    // Path 0 (10, 50) hears of 1 and of 20, which path 1 already has, and of
    // the lookup's own node.
    l.answered(
        &at(10),
        vec![cand(1), cand(20), mine, cand(10)],
        vec![],
        &NoAsn,
    );
    // 1 joins path 0 and is asked; 20 is not asked again on any path.
    assert_eq!(l.requests(), vec![cand(1)]);
    l.answered(&at(20), vec![cand(1), cand(2)], vec![], &NoAsn);
    // Path 1 asks 2; 1 already belongs to path 0.
    assert_eq!(l.requests(), vec![cand(2)]);
    // A node is asked once: answering for it again changes nothing.
    l.answered(&at(20), vec![cand(3)], vec![], &NoAsn);
    assert!(l.requests().is_empty());
}

// spec: LP-21-R14
#[test]
fn claims_at_one_address_are_each_tried() {
    let victim = [60, 0, 0, 1];
    let at_victim = |d: u8| contact(at(d), victim);
    let mut l = Lookup::with(&ME, TARGET, vec![cand(9)], &NoAsn, 1, K);
    assert_eq!(l.requests(), vec![cand(9)]);
    // Made-up node IDs at one address are distinct claims, but one claim
    // repeated in IPv4-mapped form is the same.
    let in_mapped_form = Contact {
        node: at(3),
        ep: [9; 32],
        addrs: vec![mapped(victim)],
    };
    l.answered(
        &at(9),
        vec![at_victim(3), at_victim(2), in_mapped_form, at_victim(4)],
        vec![],
        &NoAsn,
    );
    assert_eq!(l.requests(), vec![at_victim(2), at_victim(3)]);
    l.failed(&at(2));
    l.failed(&at(3));
    assert_eq!(l.requests(), vec![at_victim(4)]);
}

// spec: LP-21-R14
#[test]
fn a_false_claim_does_not_hide_a_node() {
    let real = contact(at(1), [11, 0, 0, 1]);
    let bogus = contact(at(1), [45, 0, 0, 1]);
    // Seeds 10 and 11 start paths 0 and 1.
    let mut l = Lookup::with(&ME, TARGET, vec![cand(10), cand(11)], &NoAsn, 2, K);
    assert_eq!(l.requests(), vec![cand(10), cand(11)]);
    // An honest server on path 1 lists node 1 at its address; a Sybil on
    // path 0 claims node 1 at another.
    l.answered(&at(11), vec![real.clone()], vec![], &NoAsn);
    l.answered(&at(10), vec![bogus.clone()], vec![], &NoAsn);
    // One request to a node at a time: path 1 waits for the claim on path 0.
    assert_eq!(l.requests(), vec![bogus]);
    assert!(l.requests().is_empty());
    assert!(!l.done());
    // The false claim fails, and path 1 asks the real node.
    l.failed(&at(1));
    assert_eq!(l.requests(), vec![real.clone()]);
    l.answered(&at(1), vec![], vec![], &NoAsn);
    assert!(l.done());
    assert_eq!(l.result(), vec![real, cand(10), cand(11)]);
}

// spec: LP-21-R14
#[test]
fn an_answer_drops_the_nodes_other_claims() {
    let real = contact(at(1), [11, 0, 0, 1]);
    let bogus = contact(at(1), [45, 0, 0, 1]);
    let mut l = Lookup::with(&ME, TARGET, vec![cand(10), cand(11)], &NoAsn, 2, K);
    assert_eq!(l.requests(), vec![cand(10), cand(11)]);
    l.answered(&at(10), vec![real.clone(), cand(5)], vec![], &NoAsn);
    l.answered(&at(11), vec![bogus.clone()], vec![], &NoAsn);
    // Path 0 asks the real node; the claim on path 1 waits...
    assert_eq!(l.requests(), vec![real.clone(), cand(5)]);
    // ...and is dropped once the node answers, as are later claims.
    l.answered(&at(1), vec![bogus], vec![], &NoAsn);
    assert!(l.requests().is_empty());
    assert!(!l.done());
    l.answered(&at(5), vec![], vec![], &NoAsn);
    assert!(l.done());
    assert_eq!(l.result(), vec![real, cand(5), cand(10), cand(11)]);
}

// spec: LP-21-R14
#[test]
fn exempt_addresses_are_dialled_only_when_listed_from_one() {
    let lan = |d: u8| contact(at(d), [10, 0, 0, d]);
    let mut l = Lookup::with(&ME, TARGET, vec![cand(9), lan(8)], &NoAsn, 1, K);
    assert_eq!(l.requests(), vec![lan(8), cand(9)]);
    // A server at a global address cannot point the lookup at a LAN...
    l.answered(&at(9), vec![lan(3), cand(4)], vec![], &NoAsn);
    // ...but one at a LAN address can.
    l.answered(&at(8), vec![lan(2)], vec![], &NoAsn);
    assert_eq!(l.requests(), vec![lan(2), cand(4)]);
}

// spec: LP-21-R14, LP-21-R45
#[test]
fn addresses_that_lead_to_a_lan_count_as_local() {
    // 64:ff9b::a00:d is 10.0.0.d through NAT64: a global server cannot
    // point the lookup at it, a LAN server can, and it is not exempt from
    // the group limit, so it has a group.
    let nat64 = |d: u8| Contact {
        node: at(d),
        ep: [9; 32],
        addrs: vec![SocketAddr::new(
            format!("64:ff9b::a00:{d}").parse().unwrap(),
            4433,
        )],
    };
    let lan = contact(at(8), [10, 0, 0, 8]);
    let mut l = Lookup::with(&ME, TARGET, vec![cand(9), lan], &NoAsn, 1, K);
    l.requests();
    l.answered(&at(9), vec![nat64(3)], vec![], &NoAsn);
    assert!(l.requests().is_empty());
    l.answered(&at(8), vec![nat64(2)], vec![], &NoAsn);
    assert_eq!(l.requests(), vec![nat64(2)]);
    // Anyone with a global prefix can form such an address, so a server
    // asked at one may list neither LAN contacts nor others like it.
    let mut l = Lookup::with(&ME, TARGET, vec![nat64(7)], &NoAsn, 1, K);
    assert_eq!(l.requests(), vec![nat64(7)]);
    let lan = contact(at(1), [10, 0, 0, 1]);
    l.answered(&at(7), vec![lan, nat64(2), cand(4)], vec![], &NoAsn);
    assert_eq!(l.requests(), vec![cand(4)]);
}

// spec: LP-21-R15
#[test]
fn failures_and_the_group_limit_shape_each_path() {
    // One path, so every seed and answer lands on it.
    let same_asn = |d: u8| contact(at(d), [11, 0, d, 1]);
    let seeds = vec![same_asn(1), same_asn(2), same_asn(3), cand(9)];
    // 3 is skipped while 1 and 2 hold its group's places: answering 1 sends
    // the next request to 9.
    let mut skip = Lookup::with(&ME, TARGET, seeds.clone(), &NoAsn, 1, 2);
    assert_eq!(skip.requests(), vec![same_asn(1), same_asn(2)]);
    skip.answered(&at(1), vec![], vec![], &NoAsn);
    assert_eq!(skip.requests(), vec![cand(9)]);
    let mut l = Lookup::with(&ME, TARGET, seeds, &NoAsn, 1, 2);
    // 1 and 2 share the /16 fallback ASN group with 3, which waits.
    assert_eq!(l.requests(), vec![same_asn(1), same_asn(2)]);
    l.failed(&at(1));
    // The failure frees a place in the group and an outstanding request.
    assert_eq!(l.requests(), vec![same_asn(3)]);
    l.answered(&at(2), vec![], vec![], &NoAsn);
    assert_eq!(l.requests(), vec![cand(9)]);
    // Failing or answering a node that was not asked changes nothing.
    l.failed(&at(1));
    l.failed(&at(77));
    l.answered(&at(77), vec![cand(4)], vec![], &NoAsn);
    assert!(l.requests().is_empty());
    l.answered(&at(3), vec![], vec![], &NoAsn);
    assert!(!l.done());
    l.answered(&at(9), vec![], vec![], &NoAsn);
    assert!(l.done());
    assert_eq!(l.result(), vec![same_asn(2), same_asn(3), cand(9)]);
}

// spec: LP-21-R15, LP-21-R16
#[test]
fn a_path_ends_when_its_selection_has_answered() {
    let seeds: Vec<Contact> = (1..=25).map(cand).collect();
    let mut l = Lookup::with(&ME, TARGET, seeds, &NoAsn, 1, 2);
    let mut asked = Vec::new();
    loop {
        let next = l.requests();
        if next.is_empty() {
            break;
        }
        for c in next {
            assert!(!asked.contains(&c.node), "asked twice");
            asked.push(c.node);
            l.answered(
                &c.node,
                vec![],
                vec![b"v".to_vec(), vec![c.node[31]]],
                &NoAsn,
            );
        }
    }
    // Only the 20 closest were asked; the path then ended.
    assert_eq!(asked, (1..=20).map(at).collect::<Vec<_>>());
    assert!(l.done());
    assert_eq!(l.result().len(), K);
    assert_eq!(l.result()[0], cand(1));
    // Distinct values from every answer.
    assert_eq!(l.values().len(), 21);
    assert_eq!(l.values()[0], b"v".to_vec());
}

// spec: LP-21-R15
#[test]
fn a_candidate_is_dialled_at_its_first_address_only() {
    let many = Contact {
        node: at(1),
        ep: [1; 32],
        addrs: vec![addr([11, 0, 0, 1]), addr([45, 0, 0, 1])],
    };
    let mut l = Lookup::new(&ME, TARGET, vec![many], &NoAsn);
    let first = Contact {
        node: at(1),
        ep: [1; 32],
        addrs: vec![addr([11, 0, 0, 1])],
    };
    assert_eq!(l.requests(), vec![first]);
    // An exempt first address counts in no group, whatever follows it.
    let lan = Contact {
        node: at(2),
        ep: [9; 32],
        addrs: vec![addr([192, 168, 0, 1]), addr([11, 0, 0, 1])],
    };
    let mut l = Lookup::with(&ME, TARGET, vec![lan.clone()], &NoAsn, 1, 0);
    assert_eq!(l.requests(), vec![contact(at(2), [192, 168, 0, 1])]);
}

// spec: LP-21-R6, LP-21-R15
#[test]
fn a_mapped_address_is_in_its_ipv4_asn_group_in_a_lookup() {
    let at_mapped = |d: u8| Contact {
        node: at(d),
        ep: [9; 32],
        addrs: vec![mapped([20, d, 0, 1])],
    };
    let seeds = vec![at_mapped(1), at_mapped(2), at_mapped(3), cand(40)];
    let mut l = Lookup::with(&ME, TARGET, seeds, &V4Only, 1, 2);
    assert_eq!(l.requests(), vec![at_mapped(1), at_mapped(2)]);
    // 3 shares AS 64500 with 1 and 2, so it waits and 40 goes next.
    l.answered(&at(1), vec![], vec![], &V4Only);
    assert_eq!(l.requests(), vec![cand(40)]);
}

#[test]
fn contacts_without_addresses_have_no_group() {
    let bare = Contact {
        node: at(1),
        ep: [0; 32],
        addrs: vec![],
    };
    let mut l = Lookup::with(&ME, TARGET, vec![bare.clone()], &NoAsn, 1, 0);
    assert_eq!(l.requests(), vec![bare]);
    // Asked at no address, it is not a global server either.
    let lan = contact(at(2), [10, 0, 0, 2]);
    l.answered(&at(1), vec![lan.clone()], vec![], &NoAsn);
    assert_eq!(l.requests(), vec![lan]);
}

#[test]
fn empty_lookup_is_done() {
    let l = Lookup::new(&ME, TARGET, vec![], &NoAsn);
    assert!(l.done());
    assert!(l.result().is_empty());
    assert!(NoAsn.asn(IpAddr::from([1, 1, 1, 1])).is_none());
}

// ------------------------------------------------------------ eclipse

/// splitmix64, for a reproducible simulated network.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn id(&mut self) -> Id {
        std::array::from_fn(|_| self.next().to_le_bytes()[0])
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }

    fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            items.swap(i, self.below(i + 1));
        }
    }
}

/// The ASNs of the simulation: one per honest /16, one for every Sybil.
struct SimAsn;

const SYBIL_ASN: u32 = 64_666;

impl AsnTable for SimAsn {
    fn asn(&self, ip: IpAddr) -> Option<u32> {
        match ip {
            IpAddr::V4(v4) if v4.octets()[0] == 45 => Some(SYBIL_ASN),
            IpAddr::V4(v4) => Some(u32::from(v4) >> 16),
            IpAddr::V6(_) => None,
        }
    }
}

struct Sim {
    honest: Vec<(Contact, Dht)>,
    sybils: Vec<Contact>,
    target: Id,
    /// Whether Sybil answers also claim the target's node at a Sybil
    /// address, and a made-up node at the target's address.
    poison: bool,
}

impl Sim {
    /// `honest` servers with addresses in distinct /16s, and `sybils` Sybil
    /// servers in one ASN, spread over 40 /24s, with IDs sharing their first
    /// 24 bits with honest server 0, the target. Every honest server hears
    /// from every server, Sybils included, in random order.
    fn new(rng: &mut Rng, honest: usize, sybils: usize, limits: Limits) -> Self {
        let honest: Vec<Contact> = (0..honest)
            .map(|i| {
                let hi = u8::try_from(i / 200).unwrap();
                let lo = u8::try_from(i % 200).unwrap();
                contact(rng.id(), [60 + hi, lo, 1, 1])
            })
            .collect();
        let target = honest[0].node;
        let sybils: Vec<Contact> = (0..sybils)
            .map(|i| {
                let mut id = rng.id();
                id[..3].copy_from_slice(&target[..3]);
                let net = u8::try_from(i % 40).unwrap();
                let host = u8::try_from(i / 40 + 1).unwrap();
                contact(id, [45, 0, net, host])
            })
            .collect();
        let everyone: Vec<Contact> = honest.iter().chain(&sybils).cloned().collect();
        let honest = honest
            .into_iter()
            .map(|me| {
                let mut dht = Dht::new(me.node, Mode::Server);
                *dht.table_mut() = Table::with_limits(me.node, limits);
                let mut order = everyone.clone();
                rng.shuffle(&mut order);
                for c in order {
                    // A full bucket's oldest contact always answers its ping.
                    dht.table_mut().admit(c.node, c.ep, c.addrs[0], &SimAsn);
                }
                (me, dht)
            })
            .collect();
        Self {
            honest,
            sybils,
            target,
            poison: false,
        }
    }

    /// Run a find-node from honest server `from` and say whether it found
    /// the target. Sybils answer with the Sybils closest to the target.
    fn finds_target(&mut self, from: usize, paths: usize, per_group: usize) -> bool {
        let index: HashMap<Id, usize> = self
            .honest
            .iter()
            .enumerate()
            .map(|(i, (c, _))| (c.node, i))
            .collect();
        let (me, dht) = &self.honest[from];
        let seeds = dht.table().closest(&self.target, K);
        let mut lookup = Lookup::with(&me.node, self.target, seeds, &SimAsn, paths, per_group);
        let request = Request::FindNode(self.target).encode();
        let mut sybils = self.sybils.clone();
        sybils.sort_by_key(|c| love_proto::dht::distance(&c.node, &self.target));
        let held: HashSet<(Id, SocketAddr)> = sybils.iter().map(|c| (c.node, c.addrs[0])).collect();
        let mut made_up = self.target;
        made_up[31] ^= 1;
        let claims = [
            contact(self.target, [45, 0, 200, 1]),
            Contact {
                node: made_up,
                ..self.honest[0].0.clone()
            },
        ];
        // Each Sybil answer lists the next Sybils this lookup has not yet
        // heard of, closest first, to spread over every path.
        let mut cursor = 0;
        let mut dialled = HashSet::new();
        loop {
            let asked = lookup.requests();
            if asked.is_empty() {
                break;
            }
            for c in asked {
                // No claim is asked twice (LP-21-R14).
                assert!(dialled.insert((c.node, c.addrs[0])));
                let honest = index
                    .get(&c.node)
                    .filter(|&&i| self.honest[i].0.addrs == c.addrs);
                let answer = if let Some(&i) = honest {
                    self.honest[i].1.handle(&request, &NoRules, NOW).unwrap()
                } else if !held.contains(&(c.node, c.addrs[0])) || c.node[31] % 8 == 0 {
                    // A claim that the address cannot prove fails, and some
                    // Sybils answer with garbage, which fails them too.
                    Response::Pong.encode()
                } else {
                    let n = if self.poison { K - claims.len() } else { K };
                    let mut next: Vec<Contact> = sybils
                        .iter()
                        .cycle()
                        .skip(cursor)
                        .take(n)
                        .cloned()
                        .collect();
                    cursor = (cursor + n) % sybils.len();
                    if self.poison {
                        next.extend(claims.iter().cloned());
                    }
                    Response::Nodes(next).encode()
                };
                match Response::decode(Op::FindNode, &answer) {
                    Ok(Response::Nodes(nodes)) => {
                        lookup.answered(&c.node, nodes, vec![], &SimAsn);
                    }
                    _ => lookup.failed(&c.node),
                }
            }
        }
        assert!(lookup.done());
        lookup.result().iter().any(|c| c.node == self.target)
    }
}

/// How many of `n` honest servers find the target.
fn found(sim: &mut Sim, n: usize, paths: usize, per_group: usize) -> usize {
    (1..=n)
        .filter(|&from| sim.finds_target(from, paths, per_group))
        .count()
}

// The P1.NET.2 eclipse scenario in memory: Sybils whose IDs surround the
// target try to answer every lookup for it, so that nobody finds it. With
// the diversity limits and the lookup rules, every lookup still does; with
// either alone, most do not.
// spec: LP-21-R7, LP-21-R14, LP-21-R15
#[test]
fn eclipse_attempt_fails_to_isolate_the_target() {
    let mut rng = Rng(2026);
    let mut sim = Sim::new(&mut rng, 300, 300, LIMITS);
    // No bucket of any honest table holds more than 5 Sybils.
    for (me, dht) in &sim.honest {
        for b in 0..=255u8 {
            let sybils = dht
                .table()
                .bucket(b)
                .iter()
                .filter(|c| c.addrs[0].ip().to_string().starts_with("45."))
                .count();
            assert!(sybils <= 5, "{:?} bucket {b}", me.node);
        }
    }
    assert_eq!(SimAsn.asn("2001:db8::1".parse().unwrap()), None);
    // The simulation is deterministic; LP-21's security considerations
    // quote these counts.
    assert_eq!(found(&mut sim, 100, super::PATHS, 2), 100);
    // One path without the group limit: the table limits alone.
    assert_eq!(found(&mut sim, 100, 1, usize::MAX), 24);
    // Sybils that also claim the target's node at their own address, and a
    // made-up node at the target's address, do not hide it either.
    sim.poison = true;
    assert_eq!(found(&mut sim, 100, super::PATHS, 2), 100);
}

// Without the table limits the same attack isolates the target, even with
// disjoint paths, so the scenario above measures the defences.
#[test]
fn eclipse_succeeds_without_the_diversity_limits() {
    let mut rng = Rng(2026);
    let none = Limits {
        bucket_prefix: usize::MAX,
        bucket_asn: usize::MAX,
        table_prefix: usize::MAX,
    };
    let mut sim = Sim::new(&mut rng, 300, 300, none);
    // LP-21's security considerations quote these counts too.
    assert_eq!(found(&mut sim, 100, super::PATHS, 2), 50);
    assert_eq!(found(&mut sim, 100, super::PATHS, usize::MAX), 4);
    // Plain Kademlia: one path, no limits.
    assert_eq!(found(&mut sim, 100, 1, usize::MAX), 3);
}
