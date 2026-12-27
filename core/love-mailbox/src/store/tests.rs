use love_proto::{Record, dht::Prefix};

use super::*;
use crate::{
    testing::{NET, NOW, envelope, inbox},
    wire::{Op, Signer, id},
};

const OWN: NodeId = [0xa1; 32];

struct Closed;

impl Admission for Closed {
    fn admit(&self, _: &MailboxEnvelope, _: Timestamp) -> bool {
        false
    }
}

fn store(m: &mut Mailboxes, e: &MailboxEnvelope, from: Option<Prefix>, now: Timestamp) -> Response {
    let answer = m
        .handle(&Request::Store(e.clone()).encode(), from, &Open, now)
        .unwrap();
    Response::decode(Op::Store, &answer).unwrap()
}

fn fetch(m: &mut Mailboxes, key: &dyn Signer, now: Timestamp) -> Response {
    let auth = key.auth(&OWN, now).unwrap();
    let answer = m
        .handle(&Request::Fetch(auth).encode(), None, &Open, now)
        .unwrap();
    Response::decode(Op::Fetch, &answer).unwrap()
}

fn ack(m: &mut Mailboxes, key: &dyn Signer, ids: Vec<EnvelopeId>, now: Timestamp) -> Response {
    let auth = key.auth(&OWN, now).unwrap();
    let answer = m
        .handle(&Request::Ack(auth, ids).encode(), None, &Open, now)
        .unwrap();
    Response::decode(Op::Ack, &answer).unwrap()
}

fn mailboxes() -> Mailboxes {
    Mailboxes::new(NET, OWN, Limits::default())
}

#[test]
fn defaults() {
    // spec: LP-51-R16
    assert_eq!(
        Limits::default(),
        Limits {
            envelopes: 256,
            inbox_bytes: 16_777_216,
            capacity: 2_147_483_648,
            group_bytes: 67_108_864,
        }
    );
    assert!(Open.admit(&envelope([0; 32], 0, 0, 0), 0));
}

#[test]
fn invalid_requests_get_no_answer() {
    // spec: LP-51-R9
    let mut m = mailboxes();
    assert_eq!(m.handle(b"junk", None, &Open, NOW), None);
    let empty_ack = love_proto::records::MailboxRequest {
        op: 2,
        auth: Some(love_proto::schema::Bytes(vec![1])),
        ids: Some(Vec::new()),
        envelope: None,
    };
    assert_eq!(m.handle(&empty_ack.encode(), None, &Open, NOW), None);
}

#[test]
fn store_then_fetch_then_ack() {
    // spec: LP-51-R12, LP-51-R13, LP-51-R14
    let key = inbox(1);
    let mut m = mailboxes();
    assert!(m.is_empty());
    let a = envelope(key.address(), NOW + 100, 2048, 1);
    let b = envelope(key.address(), NOW + 200, 8192, 2);
    assert_eq!(store(&mut m, &a, None, NOW), Response::Stored(id(&a)));
    assert_eq!(store(&mut m, &b, None, NOW), Response::Stored(id(&b)));
    assert_eq!((m.len(), m.bytes(), m.is_empty()), (2, 10240, false));
    // Oldest first; a fetch deletes nothing.
    let both = Response::Envelopes(vec![a.clone(), b.clone()], false);
    assert_eq!(fetch(&mut m, &key, NOW), both);
    assert_eq!(fetch(&mut m, &key, NOW), both);
    // Another inbox sees nothing.
    assert_eq!(
        fetch(&mut m, &inbox(2), NOW),
        Response::Envelopes(Vec::new(), false)
    );
    // An ack deletes the listed envelopes it holds, ignoring others.
    assert_eq!(
        ack(&mut m, &key, vec![id(&a), [9; 32]], NOW),
        Response::Deleted(1)
    );
    assert_eq!((m.len(), m.bytes(), m.remembered()), (1, 8192, 1));
    assert_eq!(
        fetch(&mut m, &key, NOW),
        Response::Envelopes(vec![b.clone()], false)
    );
    assert_eq!(ack(&mut m, &key, vec![id(&b)], NOW), Response::Deleted(1));
    assert!(m.is_empty());
    assert_eq!(m.bytes(), 0);
    // Acks for an inbox it holds nothing for.
    assert_eq!(ack(&mut m, &key, vec![id(&b)], NOW), Response::Deleted(0));
    assert_eq!(m.remembered(), 2);
}

#[test]
fn a_store_of_a_held_or_acked_envelope_changes_nothing() {
    // spec: LP-51-R12, LP-51-R14
    let key = inbox(1);
    let mut m = mailboxes();
    let a = envelope(key.address(), NOW + 100, 2048, 1);
    assert_eq!(store(&mut m, &a, None, NOW), Response::Stored(id(&a)));
    assert_eq!(store(&mut m, &a, None, NOW), Response::Stored(id(&a)));
    assert_eq!(m.len(), 1);
    ack(&mut m, &key, vec![id(&a)], NOW);
    // A replay after the ack is answered as stored, and not stored.
    assert_eq!(store(&mut m, &a, None, NOW + 50), Response::Stored(id(&a)));
    assert!(m.is_empty());
    // The ID is remembered until the envelope's exp.
    m.expire(NOW + 99);
    assert_eq!(m.remembered(), 1);
    m.expire(NOW + 100);
    assert_eq!(m.remembered(), 0);
}

#[test]
fn invalid_or_refused_envelopes() {
    // spec: LP-51-R5, LP-51-R12
    let key = inbox(1);
    let mut m = mailboxes();
    for e in [
        envelope(key.address(), NOW + 100, 2047, 1),
        envelope(key.address(), NOW, 2048, 1),
        envelope(key.address(), NOW + 2_592_301, 2048, 1),
    ] {
        assert_eq!(store(&mut m, &e, None, NOW), Response::Refused);
    }
    let e = envelope(key.address(), NOW + 100, 2048, 1);
    let answer = m
        .handle(&Request::Store(e).encode(), None, &Closed, NOW)
        .unwrap();
    assert_eq!(Response::decode(Op::Store, &answer), Ok(Response::Refused));
    assert!(m.is_empty());
}

#[test]
fn unauthorized_fetch_and_ack() {
    // spec: LP-51-R10
    let key = inbox(1);
    let mut m = mailboxes();
    let a = envelope(key.address(), NOW + 100, 2048, 1);
    store(&mut m, &a, None, NOW);
    let other_anchor = key.auth(&[0xa2; 32], NOW).unwrap();
    for request in [
        Request::Fetch(other_anchor.clone()),
        Request::Ack(other_anchor, vec![id(&a)]),
        Request::Fetch(key.auth(&OWN, NOW - 301).unwrap()),
    ] {
        let answer = m.handle(&request.encode(), None, &Open, NOW).unwrap();
        assert_eq!(
            Response::decode(request.op(), &answer),
            Ok(Response::Unauthorized)
        );
    }
    assert_eq!(m.len(), 1);
}

#[test]
fn a_fetch_fits_its_limit() {
    // spec: LP-51-R13
    let key = inbox(1);
    let mut m = mailboxes();
    let all: Vec<_> = (0..5)
        .map(|i| envelope(key.address(), NOW + 100, 131_072, i))
        .collect();
    for e in &all {
        store(&mut m, e, None, NOW);
    }
    // Three encoded envelopes fit in 524288 bytes, four do not.
    let size = all[0].encode().len();
    assert!(3 * size <= crate::MAX_FETCH && 4 * size > crate::MAX_FETCH);
    assert_eq!(
        fetch(&mut m, &key, NOW),
        Response::Envelopes(all[..3].to_vec(), true)
    );
    ack(&mut m, &key, all[..3].iter().map(id).collect(), NOW);
    assert_eq!(
        fetch(&mut m, &key, NOW),
        Response::Envelopes(all[3..].to_vec(), false)
    );
    // Exactly at the limit: 256 envelopes of 2048 bytes.
    let mut m = mailboxes();
    let small = envelope(key.address(), NOW + 100, 2048, 0);
    let fit = crate::MAX_FETCH / small.encode().len();
    let many: Vec<_> = (0..=fit)
        .map(|i| envelope(key.address(), NOW + 100 + i as u64, 2048, 0))
        .collect();
    for e in &many {
        store(&mut m, e, None, NOW);
    }
    let Response::Envelopes(got, more) = fetch(&mut m, &key, NOW) else {
        panic!("not a fetch");
    };
    assert_eq!((got.len(), more), (fit, true));
}

#[test]
fn a_fetch_may_fill_its_limit_exactly() {
    // spec: LP-51-R13
    // Near 2^32 an `exp` takes 5 or 9 bytes, which lets envelopes of 2048
    // and 8192 bytes add up to exactly 524288 encoded bytes.
    let key = inbox(1);
    let now = (1 << 32) - 1000;
    let mut m = mailboxes();
    let mut all = Vec::new();
    for (count, len, exp) in [
        (11, 2048, now + 500),
        (140, 2048, now + 1500),
        (25, 8192, now + 500),
        (1, 2048, now + 600),
    ] {
        for i in 0..count {
            let fill = u8::try_from(all.len() % 256).unwrap();
            all.push(envelope(key.address(), exp + i, len, fill));
        }
    }
    for e in &all {
        assert!(matches!(store(&mut m, e, None, now), Response::Stored(_)));
    }
    let sizes: usize = all[..176].iter().map(|e| e.encode().len()).sum();
    assert_eq!(sizes, crate::MAX_FETCH);
    assert_eq!(
        fetch(&mut m, &key, now),
        Response::Envelopes(all[..176].to_vec(), true)
    );
}

#[test]
fn expired_envelopes_are_dropped() {
    // spec: LP-51-R15
    let key = inbox(1);
    let mut m = mailboxes();
    let a = envelope(key.address(), NOW + 100, 2048, 1);
    let b = envelope(key.address(), NOW + 200, 2048, 2);
    let c = envelope(inbox(2).address(), NOW + 100, 2048, 3);
    for e in [&a, &b, &c] {
        store(&mut m, e, None, NOW);
    }
    assert_eq!(
        fetch(&mut m, &key, NOW + 99),
        Response::Envelopes(vec![a, b.clone()], false)
    );
    assert_eq!(
        fetch(&mut m, &key, NOW + 100),
        Response::Envelopes(vec![b], false)
    );
    assert_eq!((m.len(), m.bytes()), (1, 2048));
    m.expire(NOW + 200);
    assert!(m.is_empty());
    assert_eq!(m.bytes(), 0);
}

#[test]
fn limits_refuse_rather_than_evict() {
    // spec: LP-51-R15, LP-51-R16
    let key = inbox(1);
    let other = inbox(2);
    let limits = Limits {
        envelopes: 2,
        inbox_bytes: 10240,
        capacity: 20480,
        group_bytes: 30720,
    };
    let mut m = Mailboxes::new(NET, OWN, limits);
    let e = |to: &dyn Signer, len, fill| envelope(to.address(), NOW + 100, len, fill);
    // Per inbox: at most two envelopes.
    assert!(matches!(
        store(&mut m, &e(&key, 2048, 1), None, NOW),
        Response::Stored(_)
    ));
    assert!(matches!(
        store(&mut m, &e(&key, 2048, 2), None, NOW),
        Response::Stored(_)
    ));
    assert_eq!(store(&mut m, &e(&key, 2048, 3), None, NOW), Response::Full);
    // Per inbox: at most 10240 bytes of bodies.
    assert!(matches!(
        store(&mut m, &e(&other, 8192, 1), None, NOW),
        Response::Stored(_)
    ));
    assert_eq!(
        store(&mut m, &e(&other, 8192, 2), None, NOW),
        Response::Full
    );
    assert!(matches!(
        store(&mut m, &e(&other, 2048, 3), None, NOW),
        Response::Stored(_)
    ));
    assert_eq!(m.bytes(), 14336);
    // In all: at most 20480 bytes.
    let third = inbox(3);
    assert!(matches!(
        store(&mut m, &e(&third, 2048, 1), None, NOW),
        Response::Stored(_)
    ));
    assert!(matches!(
        store(&mut m, &e(&third, 2048, 2), None, NOW),
        Response::Stored(_)
    ));
    assert_eq!(m.bytes(), 18432);
    let fourth = inbox(4);
    assert!(matches!(
        store(&mut m, &e(&fourth, 2048, 1), None, NOW),
        Response::Stored(_)
    ));
    assert_eq!(
        store(&mut m, &e(&fourth, 2048, 2), None, NOW),
        Response::Full
    );
    assert_eq!(m.len(), 7);
}

#[test]
fn remembered_ids_count_against_the_capacity() {
    // spec: LP-51-R14, LP-51-R16
    let key = inbox(1);
    let limits = Limits {
        capacity: 4096 + REMEMBERED_COST - 1,
        ..Limits::default()
    };
    let mut m = Mailboxes::new(NET, OWN, limits);
    let e = |fill| envelope(key.address(), NOW + 100, 2048, fill);
    store(&mut m, &e(1), None, NOW);
    ack(&mut m, &key, vec![id(&e(1))], NOW);
    assert_eq!((m.bytes(), m.remembered()), (0, 1));
    assert!(matches!(
        store(&mut m, &e(2), None, NOW),
        Response::Stored(_)
    ));
    assert_eq!(store(&mut m, &e(3), None, NOW), Response::Full);
    // Once the ID is forgotten at its exp, the room comes back.
    m.expire(NOW + 100);
    assert_eq!((m.bytes(), m.remembered()), (0, 0));
    let later = envelope(key.address(), NOW + 300, 2048, 4);
    assert!(matches!(
        store(&mut m, &later, None, NOW + 100),
        Response::Stored(_)
    ));
    let more = envelope(key.address(), NOW + 300, 2048, 5);
    assert!(matches!(
        store(&mut m, &more, None, NOW + 100),
        Response::Stored(_)
    ));
}

#[test]
fn each_prefix_group_has_an_hourly_budget() {
    // spec: LP-51-R16
    let limits = Limits {
        group_bytes: 4096,
        ..Limits::default()
    };
    let mut m = Mailboxes::new(NET, OWN, limits);
    let group = Some(Prefix::V4([10, 0, 0]));
    let e = |seed, fill, exp| envelope(inbox(seed).address(), exp, 2048, fill);
    let hour = NOW - NOW % 3600;
    assert!(matches!(
        store(&mut m, &e(1, 1, hour + 9000), group, hour),
        Response::Stored(_)
    ));
    assert!(matches!(
        store(&mut m, &e(1, 2, hour + 9000), group, hour),
        Response::Stored(_)
    ));
    assert_eq!(
        store(&mut m, &e(2, 3, hour + 9000), group, hour + 3599),
        Response::Full
    );
    // Another group, and relayed connections, count apart.
    assert!(matches!(
        store(&mut m, &e(2, 4, hour + 9000), None, hour),
        Response::Stored(_)
    ));
    assert!(matches!(
        store(
            &mut m,
            &e(2, 5, hour + 9000),
            Some(Prefix::V4([10, 0, 1])),
            hour
        ),
        Response::Stored(_)
    ));
    // The next hour starts afresh.
    assert!(matches!(
        store(&mut m, &e(2, 6, hour + 9000), group, hour + 3600),
        Response::Stored(_)
    ));
}
