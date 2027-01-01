//! Registry carriage between anchors (LP-31-R31 to R39): an in-process
//! simulation of 100 anchors, and the requests one anchor serves.

use std::collections::BTreeMap;

use love_crypto::hash::blake3;
use love_crypto::sig::{CompositeAlg, CompositeSigningKey, MlDsaSigningKey, SoftwareEcdsa};
use love_proto::{
    Record, cose,
    dht::node_id,
    records::{
        CompositeKey, Digest, Header, NetworkId, Proof, Registration, RegistryRequest,
        RegistryResponse,
    },
    schema::Bytes,
};
use love_zk::{
    carriage::{
        self, Anchor, FETCH_WHOLE, ID_BITS, MAX_REQUEST, MAX_RESPONSE, Outgoing, RECONCILE, halves,
        in_range, op, registration_id, status, sum, valid_request, valid_response,
    },
    epoch::{AnchorSet, EpochError, Finality, Root},
    registry::{
        COOLDOWN, Entry, MAX_CATCH_UP, MAX_CATCH_UP_PER_DOC, NEVER, Registry, RegistryError,
    },
    smt::{self, End},
};

const NET: NetworkId = [5; 32];
const E: u64 = 16;

/// The most requests one delivery may carry: 100 anchors need about
/// 13000, and an anchor that never stops sending fails the test.
const DELIVERIES: usize = 100_000;

/// A node key of the anchor set (ML-DSA-65 + P-384).
#[cfg(test)]
fn key(seed: u16) -> CompositeKey {
    let alg = CompositeAlg::MlDsa65P384;
    let [hi, lo] = seed.to_be_bytes();
    let mut ml = [lo; 32];
    ml[0] = hi;
    let mut scalar = [lo; 48];
    scalar[0] = 1;
    scalar[1] = hi;
    let k = CompositeSigningKey::new(
        alg,
        MlDsaSigningKey::from_seed(alg.level(), &ml),
        SoftwareEcdsa::from_scalar(alg.curve(), &scalar).unwrap(),
    )
    .unwrap();
    CompositeKey {
        alg: cose::sig_alg_id(alg),
        pk: Bytes(k.public_key().as_bytes().to_vec()),
    }
}

/// A stand-in `epoch-root` record: the anchor, epoch, root, count and
/// trust in the clear. Real signatures are tested in `tests/epoch.rs`;
/// checking 100 anchors' votes for real would take minutes here.
#[cfg(test)]
fn fake_record(anchor: &Digest, epoch: u64, r: Root) -> Vec<u8> {
    [
        &anchor[..],
        &epoch.to_be_bytes(),
        &r.root,
        &r.count.to_be_bytes(),
        &r.trust.to_be_bytes(),
        // The base plus one, 0 for none.
        &r.base.map_or(0, |b| b + 1).to_be_bytes(),
        &r.state,
    ]
    .concat()
}

#[cfg(test)]
fn fake_check(
    set: &AnchorSet,
    _: &NetworkId,
    env: &[u8],
) -> Result<(u64, Digest, Root), EpochError> {
    let [a @ .., e0, e1, e2, e3, e4, e5, e6, e7] = env.get(..40).ok_or(EpochError::Malformed)?
    else {
        return Err(EpochError::Malformed);
    };
    let anchor: Digest = a.try_into().map_err(|_| EpochError::Malformed)?;
    let rest = env.get(40..128).ok_or(EpochError::Malformed)?;
    if !set.contains(&anchor) {
        return Err(EpochError::Stranger);
    }
    let u = |b: &[u8]| u64::from_be_bytes(b.try_into().unwrap_or_default());
    Ok((
        u64::from_be_bytes([*e0, *e1, *e2, *e3, *e4, *e5, *e6, *e7]),
        anchor,
        Root {
            root: rest[..32].try_into().unwrap_or_default(),
            count: u(&rest[32..40]),
            trust: u(&rest[40..48]),
            base: u(&rest[48..56]).checked_sub(1),
            state: rest[56..88].try_into().unwrap_or_default(),
        },
    ))
}

/// A registration whose proof the stand-in verifier accepts.
#[cfg(test)]
fn reg(n: u32, epoch: u64) -> Registration {
    let d = |tag: u8| {
        let mut x = [tag; 32];
        x[..4].copy_from_slice(&n.to_be_bytes());
        x
    };
    Registration {
        hdr: Header {
            v: 1,
            net: NET,
            seq: 0,
            exp: None,
        },
        epoch,
        n_doc: d(1),
        c: d(2),
        issuer: None,
        reg: Proof {
            sys: 0,
            pi: Bytes(Vec::new()),
        },
    }
}

/// A registration whose canonical encoding is `len` bytes long, past 65 KiB.
#[cfg(test)]
fn sized(n: u32, epoch: u64, len: usize) -> Registration {
    let mut r = reg(n, epoch);
    r.reg.pi = Bytes(vec![0; 70_000]);
    let base = r.encode().len() - 70_000;
    r.reg.pi = Bytes(vec![0; len - base]);
    assert_eq!(r.encode().len(), len);
    r
}

#[cfg(test)]
fn entry_of(r: &Registration) -> Entry {
    Entry {
        n_doc: r.n_doc,
        c: r.c,
        epoch: r.epoch,
        exp: NEVER,
        issuer: r.issuer,
    }
}

/// An anchor with the stand-in verifier and signer, trust state 3.
#[cfg(test)]
fn anchor(me: Digest, all: &[Digest], set: &AnchorSet) -> Anchor {
    anchor_with(me, all, set, BTreeMap::new(), true)
}

/// As [`anchor`], restarted with the signing record `signed`, and with a
/// signer that fails unless `signs`.
#[cfg(test)]
fn anchor_with(
    me: Digest,
    all: &[Digest],
    set: &AnchorSet,
    signed: BTreeMap<u64, Root>,
    signs: bool,
) -> Anchor {
    Anchor::new(
        me,
        all.to_vec(),
        Registry::new(E).unwrap(),
        Finality::with_check(set.clone(), NET, fake_check),
        signed,
        1,
        (
            // Valid only when verified at the start of the epoch it names:
            // anchors must all verify at that time, whenever they see it
            // (LP-31-R9, R16).
            Box::new(|r: &Registration, at| {
                (r.reg.sys == 0 && at == r.epoch * E).then(|| entry_of(r))
            }),
            Box::new(move |epoch, r| signs.then(|| fake_record(&me, epoch, r))),
            Box::new(|_| 3),
        ),
    )
}

/// A small deterministic generator for shuffling and loss.
#[cfg(test)]
struct Rng(u64);

#[cfg(test)]
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }
}

/// Delivers `out` (requests from `from`) in shuffled order, dropping some
/// and all between anchors `cut` separates, until no request is left.
#[cfg(test)]
fn deliver(
    anchors: &mut BTreeMap<Digest, Anchor>,
    mut out: Vec<(Digest, Outgoing)>,
    now: u64,
    rng: &mut Rng,
    loss: u64,
    cut: &dyn Fn(&Digest, &Digest) -> bool,
) {
    // Delivery ends: an anchor that kept sending would fail here.
    let mut left = DELIVERIES;
    while !out.is_empty() {
        left = left.checked_sub(1).expect("delivery never ends");
        let (from, (to, req)) = out.swap_remove(rng.below(out.len()));
        if rng.next() % 100 < loss || cut(&from, &to) {
            continue;
        }
        let (resp, forwards) = anchors.get_mut(&to).unwrap().handle(&req, now);
        out.extend(forwards.into_iter().map(|f| (to, f)));
        let Some(resp) = resp else { continue };
        if rng.next() % 100 < loss {
            continue;
        }
        let more = anchors.get_mut(&from).unwrap().answer(to, &req, &resp, now);
        out.extend(more.into_iter().map(|m| (from, m)));
    }
}

#[test]
fn a_hundred_anchors_reach_the_same_final_root_after_shuffled_arrival() {
    // spec: LP-31-R31, LP-31-R33, LP-31-R34, LP-31-R35, LP-31-R36, LP-31-R37
    let keys: Vec<CompositeKey> = (0..100).map(key).collect();
    let set = AnchorSet::new(&keys);
    let ids: Vec<Digest> = keys.iter().map(node_id).collect();
    let mut anchors: BTreeMap<Digest, Anchor> = ids
        .iter()
        .map(|id| (*id, anchor(*id, &ids, &set)))
        .collect();
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    // 300 registrations for epochs 1 and 2, each submitted by a client at a
    // random time of the epoch before, to one random anchor.
    let mut arrivals: Vec<(u64, Registration)> = (0..300)
        .map(|n| {
            let epoch = 1 + u64::from(n % 2);
            let at = (epoch - 1) * E + rng.next() % E;
            (at, reg(n, epoch))
        })
        .collect();
    arrivals.sort_by_key(|(at, _)| *at);
    for now in 0..4 * E {
        let mut out = Vec::new();
        for (_, r) in arrivals.iter().filter(|(at, _)| *at == now) {
            let to = ids[rng.below(ids.len())];
            let submit = RegistryRequest {
                reg: Some(r.clone()),
                ..empty(op::SUBMIT)
            };
            let (resp, forwards) = anchors.get_mut(&to).unwrap().handle(&submit, now);
            assert_eq!(resp.map(|r| r.status), Some(status::OK));
            out.extend(forwards.into_iter().map(|f| (to, f)));
        }
        for (id, a) in &mut anchors {
            out.extend(a.poll(now).into_iter().map(|o| (*id, o)));
        }
        deliver(&mut anchors, out, now, &mut rng, 5, &|_, _| false);
    }
    for epoch in [1, 2] {
        let mut all = Registry::new(E).unwrap();
        for (_, r) in arrivals.iter().filter(|(_, r)| r.epoch <= epoch) {
            all.insert(entry_of(r)).unwrap();
        }
        let expected = all.tree(epoch).unwrap().root();
        for (id, a) in &anchors {
            let root = a.final_root(epoch).map(|r| r.root);
            assert_eq!(root, Some(expected), "anchor {id:?}, epoch {epoch}");
            assert_eq!(a.registrations(epoch).map(BTreeMap::len), Some(150));
        }
    }
}

#[cfg(test)]
fn empty(op: u64) -> RegistryRequest {
    RegistryRequest {
        op,
        reg: None,
        epoch: None,
        prefix: None,
        bits: None,
        after: None,
        as_of: None,
        vote: None,
        key: None,
    }
}

/// `n` anchors of one set, and their IDs in set order.
#[cfg(test)]
fn net(n: u16) -> (Vec<Digest>, AnchorSet, BTreeMap<Digest, Anchor>) {
    let keys: Vec<CompositeKey> = (0..n).map(key).collect();
    let set = AnchorSet::new(&keys);
    let ids: Vec<Digest> = keys.iter().map(node_id).collect();
    let anchors = ids
        .iter()
        .map(|id| (*id, anchor(*id, &ids, &set)))
        .collect();
    (ids, set, anchors)
}

#[cfg(test)]
fn submit(r: &Registration) -> RegistryRequest {
    RegistryRequest {
        reg: Some(r.clone()),
        ..empty(op::SUBMIT)
    }
}

#[cfg(test)]
fn range(op: u64, epoch: u64, prefix: Digest, bits: u64) -> RegistryRequest {
    RegistryRequest {
        epoch: Some(epoch),
        prefix: Some(prefix),
        bits: Some(bits),
        ..empty(op)
    }
}

#[cfg(test)]
fn ok() -> RegistryResponse {
    RegistryResponse {
        status: status::OK,
        count: None,
        sum: None,
        regs: None,
        more: None,
        votes: None,
        siblings: None,
        leaf_key: None,
        leaf_value: None,
    }
}

#[test]
fn ids_sums_and_ranges_follow_the_spec() {
    // spec: LP-31-R32, LP-31-R34
    let r = reg(7, 1);
    let id = registration_id(&r);
    assert_eq!(
        id,
        blake3(&[&b"love/v1/registration"[..], &r.encode()].concat())
    );
    assert_ne!(id, registration_id(&reg(8, 1)));
    assert_eq!(sum([]), blake3(b"love/v1/registry-sum"));
    let (a, b) = ([1; 32], [2; 32]);
    assert_eq!(
        sum([&a, &b]),
        blake3(&[&b"love/v1/registry-sum"[..], &a, &b].concat())
    );
    let mut p = [0; 32];
    p[0] = 0b1010_0000;
    assert!(in_range(&[0b1011_1111; 32], &p, 3));
    assert!(!in_range(&[0b1001_1111; 32], &p, 3));
    assert!(in_range(&[0xff; 32], &p, 0));
    assert!(in_range(&p, &p, 300));
    let [lo, hi] = halves(&p, 3).unwrap();
    assert_eq!((lo[0], hi[0]), (0b1010_0000, 0b1011_0000));
    let [_, last] = halves(&[0; 32], 255).unwrap();
    assert_eq!(last[31], 1);
    assert_eq!(halves(&[0; 32], ID_BITS), None);
    assert_eq!(halves(&[0; 32], u64::MAX), None);
}

#[test]
fn requests_with_the_wrong_fields_are_reset() {
    // spec: LP-31-R31
    let full = RegistryRequest {
        op: op::FETCH,
        reg: Some(reg(1, 1)),
        epoch: Some(1),
        prefix: Some([0; 32]),
        bits: Some(0),
        after: Some([0; 32]),
        as_of: None,
        vote: Some(Bytes(vec![1])),
        key: Some([0; 32]),
    };
    let good = [
        submit(&reg(1, 1)),
        range(op::SUM, 1, [0; 32], 0),
        range(op::FETCH, 1, [0; 32], 0),
        RegistryRequest {
            after: Some([9; 32]),
            as_of: None,
            ..range(op::FETCH, 1, [0; 32], 0)
        },
        RegistryRequest {
            epoch: Some(1),
            ..empty(op::ROOTS)
        },
        RegistryRequest {
            vote: Some(Bytes(vec![1])),
            ..empty(op::VOTE)
        },
        RegistryRequest {
            epoch: Some(1),
            key: Some([0; 32]),
            ..empty(op::PROVE)
        },
        range(op::SUM, 1, [0xff; 32], 256),
    ];
    for r in &good {
        assert!(valid_request(r), "{r:?}");
    }
    // `as-of` only on a fetch, at or after the epoch it names.
    let as_of = |op, a| RegistryRequest {
        as_of: Some(a),
        ..range(op, 1, [0; 32], 0)
    };
    assert!(valid_request(&as_of(op::FETCH, 1)));
    assert!(!valid_request(&as_of(op::FETCH, 0)));
    assert!(!valid_request(&as_of(op::SUM, 2)));
    let mut p = [0; 32];
    p[0] = 0b0100_0000;
    let bad = [
        empty(op::SUBMIT),
        RegistryRequest {
            epoch: Some(1),
            ..submit(&reg(1, 1))
        },
        range(op::SUM, 1, [0; 32], 257),
        range(op::SUM, 1, p, 1),
        RegistryRequest {
            after: Some([9; 32]),
            as_of: None,
            ..range(op::SUM, 1, [0; 32], 0)
        },
        RegistryRequest {
            op: op::ROOTS,
            ..full.clone()
        },
        RegistryRequest {
            op: op::VOTE,
            ..full.clone()
        },
        RegistryRequest {
            op: op::PROVE,
            ..full.clone()
        },
        full,
        RegistryRequest {
            prefix: None,
            ..range(op::SUM, 1, [0; 32], 0)
        },
    ];
    let (ids, _, mut anchors) = net(1);
    let a = anchors.get_mut(&ids[0]).unwrap();
    for r in &bad {
        assert!(!valid_request(r), "{r:?}");
        assert!(a.handle(r, 0).0.is_none());
    }
}

#[test]
fn responses_with_the_wrong_fields_are_failures() {
    // spec: LP-31-R31
    let sum = RegistryResponse {
        count: Some(1),
        sum: Some([0; 32]),
        ..ok()
    };
    let fetch = RegistryResponse {
        regs: Some(Vec::new()),
        more: Some(false),
        ..ok()
    };
    let roots = RegistryResponse {
        votes: Some(Vec::new()),
        ..ok()
    };
    let prove = RegistryResponse {
        siblings: Some(Vec::new()),
        ..roots.clone()
    };
    let leaf = RegistryResponse {
        leaf_key: Some([1; 32]),
        leaf_value: Some([2; 32]),
        ..prove.clone()
    };
    for (o, r) in [
        (op::SUM, &sum),
        (op::FETCH, &fetch),
        (op::ROOTS, &roots),
        (op::PROVE, &prove),
        (op::PROVE, &leaf),
        (op::SUBMIT, &ok()),
        (op::VOTE, &ok()),
    ] {
        assert!(valid_response(o, r), "{o} {r:?}");
    }
    let busy = RegistryResponse {
        status: status::BUSY,
        ..ok()
    };
    assert!(valid_response(op::SUM, &busy));
    let half = RegistryResponse {
        leaf_value: None,
        ..leaf.clone()
    };
    let busy_sum = RegistryResponse {
        status: status::BUSY,
        ..sum.clone()
    };
    let leaf_busy = RegistryResponse {
        status: status::NOT_FINAL,
        leaf_key: Some([1; 32]),
        ..ok()
    };
    let busy_leaf = RegistryResponse {
        status: status::NOT_FINAL,
        leaf_key: Some([1; 32]),
        leaf_value: Some([2; 32]),
        ..ok()
    };
    assert!(!valid_response(op::PROVE, &busy_leaf));
    let roots_leaf = RegistryResponse {
        leaf_key: Some([1; 32]),
        leaf_value: Some([2; 32]),
        ..roots.clone()
    };
    for (o, r) in [
        (op::SUM, &fetch),
        (op::FETCH, &sum),
        (op::ROOTS, &prove),
        (op::PROVE, &roots),
        (op::PROVE, &half),
        (op::SUM, &busy_sum),
        (op::PROVE, &leaf_busy),
        (op::ROOTS, &roots_leaf),
        (op::VOTE, &roots),
    ] {
        assert!(!valid_response(o, r), "{o} {r:?}");
    }
}

#[test]
fn a_submit_is_stored_once_and_passed_on() {
    // spec: LP-31-R33
    let (ids, _, mut anchors) = net(5);
    let a = anchors.get_mut(&ids[0]).unwrap();
    let r = reg(1, 1);
    let (resp, out) = a.handle(&submit(&r), 3);
    assert_eq!(resp.map(|r| r.status), Some(status::OK));
    let to: Vec<Digest> = out.iter().map(|(p, _)| *p).collect();
    assert_eq!(to.len(), carriage::FORWARD);
    assert!(to.iter().all(|p| *p != ids[0] && ids.contains(p)));
    assert!(to.windows(2).all(|w| w[0] != w[1]));
    assert!(out.iter().all(|(_, q)| q.reg == Some(r.clone())));
    let (resp, out) = a.handle(&submit(&r), 4);
    assert_eq!((resp.map(|r| r.status), out.len()), (Some(status::OK), 0));
    // Held, it is answered 0 even once its epoch could no longer take it.
    let (resp, out) = a.handle(&submit(&r), 100 * E);
    assert_eq!((resp.map(|r| r.status), out.len()), (Some(status::OK), 0));
    assert_eq!(a.registrations(1).map(BTreeMap::len), Some(1));
    // The next one goes on to the next peers in turn; the largest allowed
    // registration is kept.
    let (resp, out) = a.handle(&submit(&sized(6, 1, carriage::MAX_REGISTRATION)), 4);
    assert_eq!(resp.map(|r| r.status), Some(status::OK));
    let next: Vec<Digest> = out.iter().map(|(p, _)| *p).collect();
    assert_eq!(next[1..], to[..2]);
    assert!(!to.contains(&next[0]));
    assert_eq!(a.registrations(1).map(BTreeMap::len), Some(2));
    // Another registration of the same entry is answered 0, but passed on
    // only if it is now the one held, with the lower ID.
    let copy = |b: u8| {
        let mut c = r.clone();
        c.reg.pi = Bytes(vec![b]);
        c
    };
    let rid = registration_id(&r);
    let (hi, lo) = (
        (1..=255)
            .map(copy)
            .find(|c| registration_id(c) > rid)
            .unwrap(),
        (1..=255)
            .map(copy)
            .find(|c| registration_id(c) < rid)
            .unwrap(),
    );
    for (c, passed) in [(hi, 0), (lo.clone(), carriage::FORWARD)] {
        let (resp, out) = a.handle(&submit(&c), 4);
        assert_eq!(
            (resp.map(|r| r.status), out.len()),
            (Some(status::OK), passed)
        );
    }
    let held = a.registrations(1).unwrap();
    assert_eq!(held.len(), 2);
    assert!(held.contains_key(&registration_id(&lo)));
    let mut forged = reg(2, 1);
    forged.reg.sys = 1;
    let huge = sized(5, 1, carriage::MAX_REGISTRATION + 1);
    let late = reg(3, 0);
    let early = reg(4, 2);
    for bad in [forged, late, early, huge] {
        let (resp, out) = a.handle(&submit(&bad), 5);
        assert_eq!(
            (resp.map(|r| r.status), out.len()),
            (Some(status::REFUSED), 0)
        );
    }
    assert_eq!(a.registrations(2), None);
    assert!(format!("{a:?}").starts_with("Anchor"));
}

#[test]
fn sums_and_fetches_page_through_a_range() {
    // spec: LP-31-R34
    let (ids, _, mut anchors) = net(1);
    let a = anchors.get_mut(&ids[0]).unwrap();
    let mut held = Vec::new();
    for n in 0..6 {
        let mut r = reg(n, 1);
        r.reg.pi = Bytes(vec![0; 250_000]);
        a.handle(&submit(&r), 0);
        held.push(registration_id(&r));
    }
    held.sort_unstable();
    let p = held[3];
    let s = a.handle(&range(op::SUM, 1, [0; 32], 0), 0).0.unwrap();
    assert_eq!((s.count, s.sum), (Some(6), Some(sum(&held))));
    let mut one = [0; 32];
    one[0] = p[0] & 0x80;
    let inside: Vec<&Digest> = held.iter().filter(|id| in_range(id, &one, 1)).collect();
    let s = a.handle(&range(op::SUM, 1, one, 1), 0).0.unwrap();
    assert_eq!(
        (s.count, s.sum),
        (Some(inside.len() as u64), Some(sum(inside.clone())))
    );
    let mut got = Vec::new();
    let mut after = None;
    loop {
        let f = a
            .handle(
                &RegistryRequest {
                    after,
                    ..range(op::FETCH, 1, [0; 32], 0)
                },
                0,
            )
            .0
            .unwrap();
        assert!(f.encode().len() <= MAX_RESPONSE);
        let regs = f.regs.unwrap();
        assert!(!regs.is_empty());
        // Each page starts after the last: the paging ends.
        assert!(after.is_none_or(|a| registration_id(&regs[0]) > a));
        got.extend(regs.iter().map(registration_id));
        after = got.last().copied();
        if f.more != Some(true) {
            break;
        }
    }
    assert_eq!(got, held);
    let f = a.handle(&range(op::FETCH, 1, one, 1), 0).0.unwrap();
    let ids: Vec<Digest> = f.regs.unwrap().iter().map(registration_id).collect();
    assert_eq!(ids, inside.into_iter().copied().collect::<Vec<_>>());
    let f = a.handle(&range(op::FETCH, 2, [0; 32], 0), 0).0.unwrap();
    assert_eq!((f.regs, f.more), (Some(Vec::new()), Some(false)));
}

/// The size of a page that holds registrations of `sizes`.
#[cfg(test)]
fn page_of(sizes: &[usize]) -> Option<usize> {
    let (ids, _, mut anchors) = net(1);
    let a = anchors.get_mut(&ids[0]).unwrap();
    let mut held = Vec::new();
    for (n, len) in (0..).zip(sizes) {
        let r = sized(n, 1, *len);
        a.handle(&submit(&r), 0);
        held.push(registration_id(&r));
    }
    held.sort_unstable();
    let f = a.handle(&range(op::FETCH, 1, [0; 32], 0), 0).0.unwrap();
    let got: Vec<Digest> = f
        .regs
        .as_ref()
        .unwrap()
        .iter()
        .map(registration_id)
        .collect();
    assert_eq!(got, held[..got.len()]);
    assert_eq!(f.more, Some(got.len() < held.len()));
    assert!(f.encode().len() <= MAX_RESPONSE);
    (got.len() == held.len()).then(|| f.encode().len())
}

#[test]
fn a_page_holds_registrations_up_to_its_limit() {
    // spec: LP-31-R34
    // The response without registrations, and room for its array header to
    // grow by 2 bytes.
    let empty = RegistryResponse {
        regs: Some(Vec::new()),
        more: Some(true),
        ..ok()
    };
    let room = MAX_RESPONSE - empty.encode().len() - 2;
    let full = [230_000, 230_000, 230_000, 230_000, room - 920_000];
    // Exactly full: every registration fits.
    assert!(page_of(&full).is_some());
    // One byte over: the last one waits for the next page.
    let mut over = full;
    over[4] += 1;
    assert_eq!(page_of(&over), None);
}

/// Polls every anchor and delivers what they send, from `from` to `to`.
#[cfg(test)]
fn run(
    anchors: &mut BTreeMap<Digest, Anchor>,
    times: core::ops::Range<u64>,
    rng: &mut Rng,
    cut: &dyn Fn(&Digest, &Digest) -> bool,
) {
    for now in times {
        let mut out = Vec::new();
        for (id, a) in anchors.iter_mut() {
            out.extend(a.poll(now).into_iter().map(|o| (*id, o)));
        }
        deliver(anchors, out, now, rng, 0, cut);
    }
}

/// A registration of `epoch` whose ID's first bit is `high`.
#[cfg(test)]
fn reg_with_bit(epoch: u64, high: bool, from: u32) -> Registration {
    (from..from + 100)
        .map(|n| reg(n, epoch))
        .find(|r| (registration_id(r)[0] >= 0x80) == high)
        .unwrap()
}

#[test]
fn reconciliation_splits_large_differing_ranges() {
    // spec: LP-31-R34
    let (ids, _, mut anchors) = net(2);
    let peer = ids[1];
    let a = anchors.get_mut(&ids[0]).unwrap();
    let whole = range(op::SUM, 1, [0; 32], 0);
    let said = |count: u64, s: Digest| RegistryResponse {
        count: Some(count),
        sum: Some(s),
        ..ok()
    };
    let out = a.answer(peer, &whole, &said(FETCH_WHOLE + 1, [7; 32]), 0);
    let mut high = [0; 32];
    high[0] = 0x80;
    assert_eq!(
        out,
        vec![
            (peer, range(op::SUM, 1, [0; 32], 1)),
            (peer, range(op::SUM, 1, high, 1))
        ]
    );
    let out = a.answer(peer, &whole, &said(FETCH_WHOLE, [7; 32]), 0);
    assert_eq!(out, vec![(peer, range(op::FETCH, 1, [0; 32], 0))]);
    let last = range(op::SUM, 1, [0; 32], ID_BITS);
    let out = a.answer(peer, &last, &said(FETCH_WHOLE + 1, [7; 32]), 0);
    assert_eq!(out, vec![(peer, range(op::FETCH, 1, [0; 32], ID_BITS))]);
    assert!(a.answer(peer, &whole, &said(0, [7; 32]), 0).is_empty());
    assert!(a.answer(peer, &whole, &said(3, sum([])), 0).is_empty());
    let busy = RegistryResponse {
        status: status::BUSY,
        ..ok()
    };
    assert!(a.answer(peer, &whole, &busy, 0).is_empty());
    assert!(a.answer(peer, &whole, &ok(), 0).is_empty());
    assert!(a.answer(peer, &empty(op::VOTE), &ok(), 0).is_empty());
    assert!(a.answer(peer, &submit(&reg(1, 1)), &ok(), 0).is_empty());
    fetches_keep_only_sound_pages(a, peer);
}

/// A fetch of the low half: a page out of order, before `after`, or with
/// a registration of another epoch, outside the range or too large is
/// refused; of a sound page only what verifies is kept, and only a page
/// that all verifies leads to the next.
#[cfg(test)]
fn fetches_keep_only_sound_pages(a: &mut Anchor, peer: Digest) {
    let low = range(op::FETCH, 1, [0; 32], 1);
    let whole = range(op::FETCH, 1, [0; 32], 0);
    let page = |regs: Vec<Registration>| RegistryResponse {
        regs: Some(regs),
        more: Some(true),
        ..ok()
    };
    let by_id = |mut regs: Vec<Registration>| {
        regs.sort_by_key(registration_id);
        regs
    };
    let good = reg_with_bit(1, false, 0);
    let other = reg_with_bit(1, false, 500);
    let mut forged = reg_with_bit(1, false, 100);
    forged.reg.pi = Bytes(vec![1]);
    forged.reg.sys = 1;
    let mut reversed = by_id(vec![good.clone(), other.clone()]);
    reversed.reverse();
    let past = RegistryRequest {
        after: Some(registration_id(&good)),
        as_of: None,
        ..whole.clone()
    };
    let unsound = [
        (&low, vec![reg_with_bit(2, false, 200)]),
        (&low, vec![reg_with_bit(1, true, 300)]),
        (&whole, vec![sized(400, 1, carriage::MAX_REGISTRATION + 1)]),
        (&whole, reversed),
        (&past, vec![good.clone()]),
    ];
    for (req, regs) in unsound {
        assert!(a.answer(peer, req, &page(regs), 0).is_empty());
    }
    assert_eq!(a.registrations(1), None);
    assert_eq!(a.registrations(2), None);
    let out = a.answer(peer, &low, &page(by_id(vec![good.clone(), forged])), 0);
    assert!(out.is_empty());
    let next = RegistryRequest {
        after: Some(registration_id(&other)),
        as_of: None,
        ..low.clone()
    };
    let out = a.answer(peer, &low, &page(vec![other.clone()]), 0);
    assert_eq!(out, vec![(peer, next)]);
    let held = a.registrations(1).unwrap();
    assert_eq!(
        held.keys().copied().collect::<Vec<_>>(),
        by_id(vec![good.clone(), other])
            .iter()
            .map(registration_id)
            .collect::<Vec<_>>()
    );
    assert!(a.answer(peer, &low, &page(Vec::new()), 0).is_empty());
    // Other registrations of an entry already held, with other proof
    // bytes: only the one with the lowest ID is held.
    let copies: Vec<Registration> = (1..=255)
        .map(|b| {
            let mut r = good.clone();
            r.reg.pi = Bytes(vec![b]);
            r
        })
        .filter(|r| registration_id(r)[0] < 0x80)
        .collect();
    let gid = registration_id(&good);
    let higher = copies.iter().find(|r| registration_id(r) > gid).unwrap();
    let lower = copies.iter().find(|r| registration_id(r) < gid).unwrap();
    for copy in [higher, lower] {
        a.answer(peer, &low, &page(vec![copy.clone()]), 0);
    }
    let held = a.registrations(1).unwrap();
    assert_eq!(held.len(), 2);
    assert!(held.contains_key(&registration_id(lower)));
    assert!(!held.contains_key(&gid));
}

#[test]
fn an_anchor_signs_once_half_an_epoch_in() {
    // spec: LP-31-R35
    let (ids, set, mut anchors) = net(4);
    let a = anchors.get_mut(&ids[0]).unwrap();
    let ops = |out: &[Outgoing]| out.iter().map(|(_, q)| q.op).collect::<Vec<_>>();
    // Epoch 0 is before the network's first: no roots are asked for it.
    // Each open epoch is reconciled with up to RECONCILE other anchors.
    let sums = 2 * RECONCILE.min(ids.len() - 1);
    assert_eq!(ops(&a.poll(E + E / 2 - 1)), vec![op::SUM; sums]);
    assert!(a.signed().is_empty());
    let out = a.poll(E + E / 2);
    let votes: Vec<&Outgoing> = out.iter().filter(|(_, q)| q.op == op::VOTE).collect();
    assert_eq!(votes.len(), 3);
    assert!(votes.iter().all(|(p, _)| *p != ids[0]));
    assert_eq!(a.signed().keys().copied().collect::<Vec<_>>(), vec![1]);
    // Signed, not final: the epoch stays open (LP-31-R29), and a
    // registration of it fetched now is taken, for the next epoch's tree.
    assert_eq!(a.registry().sealed(), None);
    let late = RegistryResponse {
        regs: Some(vec![reg(7, 1)]),
        more: Some(false),
        ..ok()
    };
    a.answer(ids[1], &range(op::FETCH, 1, [0; 32], 0), &late, E + E / 2);
    assert_eq!(a.registrations(1).map(BTreeMap::len), Some(1));
    // Signed: no more votes for epoch 1, but sums and roots until final.
    let out = a.poll(E + E / 2 + 1);
    let mut want = vec![op::SUM; sums];
    want.push(op::ROOTS);
    assert_eq!(ops(&out), want);
    let epochs: Vec<Option<u64>> = out.iter().map(|(_, q)| q.epoch).collect();
    let mut want = vec![Some(2); sums / 2];
    want.extend(vec![Some(1); sums / 2]);
    want.push(Some(1));
    assert_eq!(epochs, want);
    // Restarted with its signing record, it does not sign epoch 1 again.
    let signed = a.signed().clone();
    let mut again = anchor_with(ids[0], &ids, &set, signed.clone(), true);
    let out = again.poll(E + E / 2);
    assert!(out.iter().all(|(_, q)| q.op != op::VOTE));
    assert_eq!(again.signed(), &signed);
    // A signer that fails signs nothing.
    let mut broken = anchor_with(ids[0], &ids, &set, BTreeMap::new(), false);
    assert!(broken.poll(E + E / 2).iter().all(|(_, q)| q.op != op::VOTE));
    assert!(broken.signed().is_empty());
    // Epoch 1 ended unsigned there: its roots are asked for all the same.
    let out = broken.poll(2 * E + 1);
    assert!(
        out.iter()
            .any(|(_, q)| q.op == op::ROOTS && q.epoch == Some(1))
    );
}

#[test]
fn votes_and_roots_make_a_root_final() {
    // spec: LP-31-R36
    let (ids, _, mut anchors) = net(4);
    let mut rng = Rng(7);
    run(&mut anchors, 0..E + E / 2, &mut rng, &|_, _| true);
    let mut records = Vec::new();
    for id in &ids[..3] {
        let a = anchors.get_mut(id).unwrap();
        let out = a.poll(E + E / 2);
        records.extend(out.into_iter().filter(|(_, q)| q.op == op::VOTE).take(1));
    }
    let d = anchors.get_mut(&ids[3]).unwrap();
    let now = E + E / 2;
    for (_, v) in &records[..2] {
        assert_eq!(d.handle(v, now).0.map(|r| r.status), Some(status::OK));
        assert_eq!(d.handle(v, now).0.map(|r| r.status), Some(status::OK));
    }
    assert_eq!(d.final_root(1), None);
    let garbage = RegistryRequest {
        vote: Some(Bytes(vec![1, 2])),
        ..empty(op::VOTE)
    };
    assert_eq!(
        d.handle(&garbage, now).0.map(|r| r.status),
        Some(status::REFUSED)
    );
    assert_eq!(
        d.handle(&records[2].1, E - 1).0.map(|r| r.status),
        Some(status::REFUSED)
    );
    let roots = RegistryRequest {
        epoch: Some(1),
        ..empty(op::ROOTS)
    };
    let held = d.handle(&roots, now).0.unwrap();
    assert_eq!(held.votes.as_ref().map(Vec::len), Some(2));
    let c = anchors.get_mut(&ids[2]).unwrap();
    let mut theirs = c.handle(&roots, now).0.unwrap();
    theirs
        .votes
        .as_mut()
        .unwrap()
        .push(records[2].1.vote.clone().unwrap());
    let d = anchors.get_mut(&ids[3]).unwrap();
    assert!(d.answer(ids[2], &roots, &theirs, now).is_empty());
    assert_eq!(d.final_root(1).map(|r| r.count), Some(0));
    // spec: LP-31-R24
    // A revocation that comes after an epoch is final still takes effect
    // from the epoch the trust list says.
    // Final: no longer reconciled (LP-31-R34).
    let out = d.poll(now);
    assert!(
        out.iter()
            .all(|(_, q)| !(q.op == op::SUM && q.epoch == Some(1)))
    );
    assert_eq!(d.registry().sealed(), Some(1));
    assert_eq!(d.revoke([9; 32], 0), Ok(()));
}

/// Four anchors; registrations for epochs 1 and 2 reach every anchor but
/// the last, which is cut off until both epochs are signed.
#[cfg(test)]
fn partitioned() -> (
    Vec<Digest>,
    BTreeMap<Digest, Anchor>,
    Vec<Registration>,
    Rng,
) {
    let (ids, _, mut anchors) = net(4);
    let mut rng = Rng(11);
    let regs: Vec<Registration> = (0..8).map(|n| reg(n, 1 + u64::from(n % 2))).collect();
    let d = ids[3];
    let cut = move |a: &Digest, b: &Digest| *a == d || *b == d;
    for r in &regs {
        let at = (r.epoch - 1) * E;
        let a = anchors.get_mut(&ids[0]).unwrap();
        assert_eq!(
            a.handle(&submit(r), at).0.map(|r| r.status),
            Some(status::OK)
        );
    }
    run(&mut anchors, 0..2 * E + E / 2 + 1, &mut rng, &cut);
    (ids, anchors, regs, rng)
}

#[test]
fn a_final_root_comes_with_a_quorum_and_a_proof() {
    // spec: LP-31-R38
    let (ids, mut anchors, regs, _) = partitioned();
    let a = anchors.get_mut(&ids[0]).unwrap();
    let prove = |key: Digest, epoch: u64| RegistryRequest {
        epoch: Some(epoch),
        key: Some(key),
        ..empty(op::PROVE)
    };
    let root = a.final_root(2).unwrap();
    for (k, held) in [(regs[1].n_doc, true), ([0xee; 32], false)] {
        let p = a.handle(&prove(k, 2), 3 * E).0.unwrap();
        assert!(valid_response(op::PROVE, &p));
        let votes = p.votes.unwrap();
        assert_eq!(votes.len(), 3);
        let set = AnchorSet::new(&(0..4).map(key).collect::<Vec<_>>());
        let mut f = Finality::with_check(set, NET, fake_check);
        for v in &votes {
            f.add(&v.0, 2).unwrap();
        }
        assert_eq!(f.final_root(2, 3), Some(root));
        let end = match (p.leaf_key, p.leaf_value) {
            (Some(key), Some(value)) => End::Leaf { key, value },
            _ => End::Empty,
        };
        let proof = smt::Proof {
            siblings: p.siblings.unwrap(),
            end,
        };
        let got = proof.verify(&root.root, &k).unwrap();
        assert_eq!(got.is_some(), held);
    }
    let not_final = a.handle(&prove(regs[1].n_doc, 3), 3 * E).0.unwrap();
    assert_eq!(not_final.status, status::NOT_FINAL);
    // The cut-off anchor holds the final root, not the tree it names.
    let d = anchors.get_mut(&ids[3]).unwrap();
    let out = d.poll(2 * E + E / 2 + 1);
    let roots = RegistryRequest {
        epoch: Some(2),
        ..empty(op::ROOTS)
    };
    assert!(out.iter().any(|(_, q)| *q == roots));
    let a = anchors.get_mut(&ids[0]).unwrap();
    let held = a.handle(&roots, 3 * E).0.unwrap();
    let d = anchors.get_mut(&ids[3]).unwrap();
    d.answer(ids[0], &roots, &held, 3 * E);
    assert_eq!(d.final_root(2), Some(root));
    let p = d.handle(&prove(regs[1].n_doc, 2), 3 * E).0.unwrap();
    assert_eq!(p.status, status::NOT_FINAL);
}

/// Brings `to` the votes the anchors `from` hold for epochs 0 to 2.
#[cfg(test)]
fn bring_votes(anchors: &mut BTreeMap<Digest, Anchor>, from: &[Digest], to: Digest, now: u64) {
    bring_votes_of(anchors, from, to, now, &[0, 1, 2]);
}

/// Brings `to` the votes the anchors `from` hold for `epochs`.
#[cfg(test)]
fn bring_votes_of(
    anchors: &mut BTreeMap<Digest, Anchor>,
    from: &[Digest],
    to: Digest,
    now: u64,
    epochs: &[u64],
) {
    for id in from {
        let roots = |e| RegistryRequest {
            epoch: Some(e),
            ..empty(op::ROOTS)
        };
        for &e in epochs {
            let held = anchors
                .get_mut(id)
                .unwrap()
                .handle(&roots(e), now)
                .0
                .unwrap();
            anchors
                .get_mut(&to)
                .unwrap()
                .answer(*id, &roots(e), &held, now);
        }
    }
}

/// Answers that do not count as catch-up pages: from another anchor, to a
/// fetch of part of a range, and failed answers to anything but the
/// catch-up fetches of `peer`.
#[cfg(test)]
fn answers_that_do_not_count(
    x: &mut Anchor,
    peer: Digest,
    other: Digest,
    [one, two]: [&RegistryRequest; 2],
    now: u64,
) {
    let page = |regs: &[Registration], more| RegistryResponse {
        regs: Some(regs.to_vec()),
        more: Some(more),
        ..ok()
    };
    // Only the signer asked counts: another anchor's empty pages end
    // nothing, so it keeps waiting for the signer.
    for q in [&one, &two] {
        assert!(x.answer(other, q, &page(&[], false), now).is_empty());
    }
    // Nor do the signer's answers to a fetch of part of a range, nor
    // failed answers to anything but its catch-up fetches.
    for q in [&one, &two] {
        let part = range(op::FETCH, q.epoch.unwrap(), [0; 32], 1);
        x.answer(peer, &part, &page(&[], false), now);
    }
    let busy = RegistryResponse {
        status: status::BUSY,
        ..ok()
    };
    x.answer(peer, &range(op::SUM, 1, [0; 32], 0), &busy, now);
    x.answer(other, one, &busy, now);
    x.answer(peer, &range(op::FETCH, 7, [0; 32], 0), &busy, now);
}

#[test]
fn a_cut_off_anchor_catches_up_to_the_final_roots() {
    // spec: LP-31-R37, LP-31-R29
    let (ids, mut anchors, regs, mut rng) = partitioned();
    let d = ids[3];
    let now = 2 * E + E / 2 + 1;
    // Votes reach it; on a network whose first epoch is 1, it fetches
    // epochs 1 and 2 from one anchor that signed the final root of epoch
    // 2, once at a time.
    bring_votes(&mut anchors, &ids[..3], d, now);
    let x = anchors.get_mut(&d).unwrap();
    let out = x.poll(now);
    let fetches: Vec<&Outgoing> = out.iter().filter(|(_, q)| q.op == op::FETCH).collect();
    assert_eq!(fetches.len(), 2);
    let peer = fetches[0].0;
    assert!(peer != d && fetches.iter().all(|(p, _)| *p == peer));
    assert_eq!(
        fetches.iter().map(|(_, q)| q.epoch).collect::<Vec<_>>(),
        vec![Some(1), Some(2)]
    );
    assert!(x.poll(now).iter().all(|(_, q)| q.op != op::FETCH));
    // A peer that withholds: the catch-up fails, and the next poll asks
    // again.
    let nothing = RegistryResponse {
        regs: Some(Vec::new()),
        more: Some(false),
        ..ok()
    };
    for (_, q) in &fetches {
        x.answer(peer, q, &nothing, now);
    }
    assert_eq!(x.registrations(1), None);
    let second: Vec<Digest> = x
        .poll(now)
        .into_iter()
        .filter(|(_, q)| q.op == op::FETCH)
        .map(|(p, _)| p)
        .collect();
    assert_eq!(second.len(), 2);
    // That fetch is lost; it waits, then asks again.
    let wait = carriage::CATCH_UP_WAIT;
    assert!(
        x.poll(now + wait - 1)
            .iter()
            .all(|(_, q)| q.op != op::FETCH)
    );
    let out = x.poll(now + wait);
    let fetches: Vec<Outgoing> = out.into_iter().filter(|(_, q)| q.op == op::FETCH).collect();
    assert_eq!(fetches.len(), 2);
    // Each attempt asks the next signer in turn.
    let third = fetches[0].0;
    assert!(peer != second[0] && second[0] != third && third != peer);
    // Epoch 1 comes in two pages; epoch 2 with a second registration of a
    // document within its cooldown, which the root does not need and which
    // is left out.
    let page = |regs: &[Registration], more| RegistryResponse {
        regs: Some(regs.to_vec()),
        more: Some(more),
        ..ok()
    };
    let mut ones: Vec<Registration> = regs.iter().filter(|r| r.epoch == 1).cloned().collect();
    let mut twos: Vec<Registration> = regs.iter().filter(|r| r.epoch == 2).cloned().collect();
    let mut again = reg(99, 2);
    again.n_doc = regs[0].n_doc;
    twos.push(again);
    ones.sort_by_key(registration_id);
    twos.sort_by_key(registration_id);
    let (one, two) = (fetches[0].1.clone(), fetches[1].1.clone());
    let peer = fetches[0].0;
    let other = ids[..3].iter().copied().find(|p| *p != peer).unwrap();
    answers_that_do_not_count(x, peer, other, [&one, &two], now + wait);
    // Nor does an answer to a fetch without `as-of` (LP-31-R41).
    let plain = RegistryRequest {
        as_of: None,
        ..one.clone()
    };
    x.answer(peer, &plain, &page(&ones, false), now + wait);
    assert_eq!(x.registrations(1), None);
    assert!(x.poll(now + wait).iter().all(|(_, q)| q.op != op::FETCH));
    let next = x.answer(peer, &one, &page(&ones[..1], true), now + wait);
    assert_eq!(next.len(), 1);
    x.answer(peer, &next[0].1, &page(&ones[1..], false), now + wait);
    assert_eq!(x.registrations(1), None);
    x.answer(peer, &two, &page(&twos, false), now + wait);
    for e in [1, 2] {
        let mut all = Registry::new(E).unwrap();
        for r in regs.iter().filter(|r| r.epoch <= e) {
            all.insert(entry_of(r)).unwrap();
        }
        assert_eq!(
            x.registry().tree(e).unwrap().root(),
            all.tree(e).unwrap().root()
        );
        assert_eq!(x.registrations(e).map(BTreeMap::len), Some(4));
    }
    let later = x.poll(now + wait + 1);
    assert!(
        later
            .iter()
            .all(|(_, q)| q.op != op::FETCH && q.op != op::ROOTS)
    );
    // And it serves proofs now.
    let prove = RegistryRequest {
        epoch: Some(2),
        key: Some(regs[1].n_doc),
        ..empty(op::PROVE)
    };
    assert_eq!(
        x.handle(&prove, now + wait + 1).0.map(|r| r.status),
        Some(status::OK)
    );
    let _ = &mut rng;
}

#[test]
fn an_anchor_that_lost_its_registry_has_no_one_to_catch_up_from() {
    // spec: LP-31-R37
    let (ids, set, mut anchors) = net(1);
    let a = anchors.get_mut(&ids[0]).unwrap();
    a.handle(&submit(&reg(1, 1)), 0);
    a.poll(E + E / 2);
    assert!(a.final_root(1).is_some());
    let roots = RegistryRequest {
        epoch: Some(1),
        ..empty(op::ROOTS)
    };
    let held = a.handle(&roots, E + E / 2).0.unwrap();
    let mut lost = anchor_with(ids[0], &ids, &set, a.signed().clone(), true);
    lost.answer(ids[0], &roots, &held, E + E / 2);
    assert!(lost.final_root(1).is_some());
    assert!(lost.poll(E + E / 2 + 1).is_empty());
}

#[test]
fn an_anchor_that_signed_nothing_still_catches_up() {
    // spec: LP-31-R37, LP-31-R36
    // Its signer fails through epochs 1 and 2, and it is cut off: it holds
    // no record and no vote of those epochs. Back, it asks for the roots of
    // the last epoch that ended and catches up to them.
    let (ids, set, mut anchors) = net(4);
    let d = ids[3];
    anchors.insert(d, anchor_with(d, &ids, &set, BTreeMap::new(), false));
    let regs: Vec<Registration> = (0..8).map(|n| reg(n, 1 + u64::from(n % 2))).collect();
    for r in &regs {
        let a = anchors.get_mut(&ids[0]).unwrap();
        a.handle(&submit(r), (r.epoch - 1) * E);
    }
    let mut rng = Rng(5);
    let cut = move |a: &Digest, b: &Digest| *a == d || *b == d;
    run(&mut anchors, 0..3 * E, &mut rng, &cut);
    assert!(anchors[&d].signed().is_empty());
    assert_eq!(anchors[&d].final_root(2), None);
    run(&mut anchors, 3 * E..3 * E + E / 4, &mut rng, &|_, _| false);
    let want = anchors[&ids[0]].registry().tree(2).unwrap().root();
    assert_eq!(anchors[&d].registry().tree(2).unwrap().root(), want);
    assert_eq!(anchors[&d].registrations(1).map(BTreeMap::len), Some(4));
}

#[test]
fn a_catch_up_fails_on_an_unsound_or_oversized_page() {
    // spec: LP-31-R37
    let (ids, mut anchors, regs, _) = partitioned();
    let d = ids[3];
    let now = 2 * E + E / 2 + 1;
    bring_votes(&mut anchors, &ids[..3], d, now);
    let x = anchors.get_mut(&d).unwrap();
    // The signer asked, and its fetch of epoch 1.
    let fetch_one = |x: &mut Anchor| {
        let out: Vec<Outgoing> = x
            .poll(now)
            .into_iter()
            .filter(|(_, q)| q.op == op::FETCH)
            .collect();
        assert_eq!(out.len(), 2);
        out.into_iter().find(|(_, q)| q.epoch == Some(1)).unwrap()
    };
    let page = |regs: &[Registration]| RegistryResponse {
        regs: Some(regs.to_vec()),
        more: Some(true),
        ..ok()
    };
    // Out of order, or the same one twice: the catch-up stops, and the
    // next poll starts again.
    let mut ones: Vec<Registration> = regs.iter().filter(|r| r.epoch == 1).cloned().collect();
    ones.sort_by_key(registration_id);
    let twice = [ones[0].clone(), ones[0].clone()];
    let mut forged = vec![ones[0].clone(), reg(900, 1)];
    forged[1].reg.sys = 1;
    forged.sort_by_key(registration_id);
    ones.reverse();
    // A registration that does not verify stops it at once too.
    for bad in [ones, twice.to_vec(), forged] {
        let (peer, one) = fetch_one(x);
        assert!(x.answer(peer, &one, &page(&bad), now).is_empty());
    }
    // A failed answer from the signer ends it too.
    let (peer, one) = fetch_one(x);
    let busy = RegistryResponse {
        status: status::BUSY,
        ..ok()
    };
    assert!(x.answer(peer, &one, &busy, now).is_empty());
    // Exactly as many as a catch-up can take go on to the next page; one
    // more stops it too.
    let (peer, one) = fetch_one(x);
    let mut many: Vec<Registration> = (0..=u32::try_from(MAX_CATCH_UP).unwrap())
        .map(|n| reg(1000 + n, 1))
        .collect();
    many.sort_by_key(registration_id);
    let next = x.answer(peer, &one, &page(&many[..MAX_CATCH_UP]), now);
    assert_eq!(next.len(), 1);
    assert!(
        x.answer(peer, &next[0].1, &page(&many[MAX_CATCH_UP..]), now)
            .is_empty()
    );
    fetch_one(x);
    assert_eq!(x.registrations(1), None);
}

#[test]
fn messages_are_held_to_their_size_caps() {
    // spec: LP-31-R31
    let (ids, _, mut anchors) = net(2);
    let peer = ids[1];
    let a = anchors.get_mut(&ids[0]).unwrap();
    // A submit of exactly the largest request is answered (refused, as its
    // registration is too large to hold); one byte more is reset.
    let over = submit(&reg(0, 1)).encode().len() - reg(0, 1).encode().len();
    let largest = submit(&sized(1, 1, MAX_REQUEST - over));
    assert_eq!(largest.encode().len(), MAX_REQUEST);
    let r = a.handle(&largest, 0).0.map(|r| r.status);
    assert_eq!(r, Some(status::REFUSED));
    let too_large = submit(&sized(1, 1, MAX_REQUEST - over + 1));
    assert_eq!(a.handle(&too_large, 0).0, None);
    // A fetch response of exactly the largest size is taken and leads to
    // the next page; one byte more is not.
    let whole = range(op::FETCH, 1, [0; 32], 0);
    let page = |regs: Vec<Registration>| RegistryResponse {
        regs: Some(regs),
        more: Some(true),
        ..ok()
    };
    let base = page(Vec::new()).encode().len();
    let fill = |last: usize| {
        let mut regs: Vec<Registration> = (0..4).map(|n| sized(10 + n, 1, 230_000)).collect();
        regs.push(sized(20, 1, last));
        regs.sort_by_key(registration_id);
        page(regs)
    };
    let exact = fill(MAX_RESPONSE - base - 920_000);
    assert_eq!(exact.encode().len(), MAX_RESPONSE);
    assert_eq!(a.answer(peer, &whole, &exact, 0).len(), 1);
    let (ids2, _, mut fresh) = net(2);
    let b = fresh.get_mut(&ids2[0]).unwrap();
    let larger = fill(MAX_RESPONSE - base - 920_000 + 1);
    assert!(b.answer(ids2[1], &whole, &larger, 0).is_empty());
    assert_eq!(b.registrations(1), None);
}

#[test]
fn votes_count_once_per_anchor_and_root() {
    // spec: LP-31-R36
    let (ids, _, mut anchors) = net(2);
    let a = anchors.get_mut(&ids[0]).unwrap();
    let root = |n: u8| Root {
        root: [n; 32],
        count: 1,
        trust: 3,
        base: None,
        state: [0; 32],
    };
    let vote = |n| RegistryRequest {
        vote: Some(Bytes(fake_record(&ids[1], 1, root(n)))),
        ..empty(op::VOTE)
    };
    let status = |a: &mut Anchor, n| a.handle(&vote(n), E).0.map(|r| r.status);
    assert_eq!(status(a, 1), Some(status::OK));
    assert_eq!(status(a, 1), Some(status::OK));
    // A second root makes its anchor an equivocator: neither counts, and a
    // third is not kept.
    assert_eq!(status(a, 2), Some(status::REFUSED));
    assert_eq!(status(a, 1), Some(status::REFUSED));
    assert_eq!(status(a, 3), Some(status::REFUSED));
}

#[test]
fn a_catch_up_fetches_at_most_its_epoch_limit() {
    // spec: LP-31-R37
    // A network long past its first epoch: a cut-off anchor that settled
    // nothing fetches only the latest CATCH_UP_EPOCHS epochs.
    let (ids, _, mut anchors) = net(4);
    let d = ids[3];
    let late = 100;
    let a = anchors.get_mut(&ids[0]).unwrap();
    a.handle(&submit(&reg(1, late)), (late - 1) * E);
    let mut rng = Rng(3);
    let cut = move |a: &Digest, b: &Digest| *a == d || *b == d;
    let now = late * E + E / 2 + 1;
    run(&mut anchors, (late - 1) * E..now, &mut rng, &cut);
    bring_votes_of(&mut anchors, &ids[..3], d, now, &[late]);
    let x = anchors.get_mut(&d).unwrap();
    let epochs: Vec<u64> = x
        .poll(now)
        .into_iter()
        .filter(|(_, q)| q.op == op::FETCH)
        .filter_map(|(_, q)| q.epoch)
        .collect();
    let limit = carriage::CATCH_UP_EPOCHS;
    assert_eq!(epochs, (late + 1 - limit..=late).collect::<Vec<_>>());
    // Votes of epochs that long past are refused.
    let root = Root {
        root: [1; 32],
        count: 1,
        trust: 3,
        base: None,
        state: [0; 32],
    };
    let old = |e| RegistryRequest {
        vote: Some(Bytes(fake_record(&ids[0], e, root))),
        ..empty(op::VOTE)
    };
    for (e, want) in [
        (late - limit - 1, status::REFUSED),
        (late - limit, status::OK),
    ] {
        assert_eq!(x.handle(&old(e), now).0.map(|r| r.status), Some(want));
    }
}

#[test]
fn final_epochs_take_no_fetched_entries() {
    // spec: LP-31-R29
    // Restarted with its signing record, an anchor holds those epochs open
    // until they are final: only finality seals.
    let (ids, set, mut anchors) = net(1);
    let a = anchors.get_mut(&ids[0]).unwrap();
    a.handle(&submit(&reg(1, 1)), 0);
    a.poll(E + E / 2);
    let back = anchor_with(ids[0], &ids, &set, a.signed().clone(), true);
    assert_eq!(back.registry().sealed(), None);
    // A signer that fails: an epoch final with its own root is sealed.
    let (ids, set, mut anchors) = net(4);
    let d = ids[3];
    anchors.insert(d, anchor_with(d, &ids, &set, BTreeMap::new(), false));
    for r in (0..4).map(|n| reg(n, 1)) {
        anchors.get_mut(&ids[0]).unwrap().handle(&submit(&r), 0);
    }
    run(&mut anchors, 0..2 * E + E / 4, &mut Rng(3), &|_, _| false);
    assert!(anchors[&d].signed().is_empty());
    assert_eq!(anchors[&d].registry().sealed(), Some(1));
    // Final with another root, before its catch-up starts, it takes no
    // page of that epoch outside the catch-up.
    let (ids, set, mut anchors) = net(4);
    anchors.insert(d, anchor_with(d, &ids, &set, BTreeMap::new(), false));
    let regs: Vec<Registration> = (0..4).map(|n| reg(n, 1)).collect();
    for r in &regs {
        anchors.get_mut(&ids[0]).unwrap().handle(&submit(r), 0);
    }
    let cut = move |a: &Digest, b: &Digest| *a == d || *b == d;
    run(&mut anchors, 0..2 * E, &mut Rng(3), &cut);
    let now = 2 * E;
    bring_votes_of(&mut anchors, &ids[..3], d, now, &[1]);
    let x = anchors.get_mut(&d).unwrap();
    assert!(x.final_root(1).is_some());
    let fetch = RegistryRequest {
        epoch: Some(1),
        ..empty(op::FETCH)
    };
    let mut page = regs.clone();
    page.sort_by_key(registration_id);
    // Not verified, a page leads to no next one, even with more to come.
    let resp = RegistryResponse {
        regs: Some(page),
        more: Some(true),
        ..ok()
    };
    assert!(x.answer(ids[0], &fetch, &resp, now).is_empty());
    assert_eq!(x.registrations(1), None);
}

#[test]
fn a_root_it_could_not_store_is_never_served() {
    // spec: LP-31-R35
    // Its signer fails, as one that could not keep the root on durable
    // storage must: no record leaves the anchor, as a vote or in roots.
    let (ids, set, _) = net(4);
    let mut a = anchor_with(ids[0], &ids, &set, BTreeMap::new(), false);
    a.handle(&submit(&reg(1, 1)), 0);
    let out = a.poll(E + E / 2);
    assert!(out.iter().all(|(_, q)| q.op != op::VOTE));
    assert!(a.signed().is_empty());
    let roots = RegistryRequest {
        epoch: Some(1),
        ..empty(op::ROOTS)
    };
    let r = a.handle(&roots, E + E / 2).0.unwrap();
    assert_eq!(r.votes, Some(Vec::new()));
}

#[test]
fn a_revoked_issuer_leaves_the_trees_of_its_epochs() {
    // spec: LP-31-R24
    let (ids, _, mut anchors) = net(1);
    let a = anchors.get_mut(&ids[0]).unwrap();
    let mut revoked = reg(1, 1);
    revoked.issuer = Some([9; 32]);
    let mut other = reg(2, 1);
    other.issuer = Some([8; 32]);
    for r in [&revoked, &other] {
        a.handle(&submit(r), 0);
    }
    assert_eq!(a.revoke([9; 32], 2), Ok(()));
    assert_eq!(a.revoke([9; 32], u64::MAX), Err(RegistryError::EpochRange));
    let leaves = |a: &Anchor, e| a.registry().tree(e).unwrap().len();
    assert_eq!((leaves(a, 1), leaves(a, 2)), (2, 1));
    // Late for an epoch it signed: the tree drops the entry, the signed
    // root stays, and it is not signed again.
    let (ids, _, mut anchors) = net(4);
    let a = anchors.get_mut(&ids[0]).unwrap();
    for r in [&revoked, &other] {
        a.handle(&submit(r), 0);
    }
    a.poll(E + E / 2);
    let signed = a.signed().get(&1).copied();
    assert_eq!(signed.map(|r| r.count), Some(2));
    assert_eq!(a.registry().sealed(), None);
    assert_eq!(a.revoke([9; 32], 1), Ok(()));
    assert_eq!(leaves(a, 1), 1);
    a.poll(E + E / 2 + 1);
    assert_eq!(a.signed().get(&1).copied(), signed);
}

#[test]
fn a_split_heals_in_the_next_epoch() {
    // spec: LP-31-R40, LP-31-R9, LP-31-R29, LP-31-R35
    // Two halves sign different roots of epoch 1: neither is final, so
    // epoch 1 is dropped. Its registrations carry into epoch 2, built on
    // the last final root, which is final with all of them; final epochs
    // have a gap at 1.
    let (ids, _, mut anchors) = net(4);
    let (left, right) = (reg(1, 1), reg(2, 1));
    anchors.get_mut(&ids[0]).unwrap().handle(&submit(&left), 0);
    anchors.get_mut(&ids[2]).unwrap().handle(&submit(&right), 0);
    let half = |d: &Digest| ids[..2].contains(d);
    let split = move |a: &Digest, b: &Digest| half(a) != half(b);
    let mut rng = Rng(7);
    run(&mut anchors, 0..E + E / 2 + 1, &mut rng, &split);
    let signed: std::collections::BTreeSet<Digest> =
        anchors.values().map(|a| a.signed()[&1].root).collect();
    assert_eq!(signed.len(), 2);
    run(
        &mut anchors,
        E + E / 2 + 1..2 * E + E / 2 + E / 4,
        &mut rng,
        &|_, _| false,
    );
    let mut want = Registry::new(E).unwrap();
    for r in [&left, &right] {
        want.insert(entry_of(r)).unwrap();
    }
    let root = want.tree(2).unwrap().root();
    for a in anchors.values() {
        assert_eq!(a.final_root(1), None);
        assert_eq!(a.final_root(2).map(|r| r.root), Some(root));
        assert_eq!(a.registry().tree(2).unwrap().root(), root);
        assert_eq!(a.registrations(1).map(BTreeMap::len), Some(2));
    }
}

#[test]
fn a_fetch_as_of_serves_what_was_held_at_signing() {
    // spec: LP-31-R41
    let (ids, _, mut anchors) = net(4);
    let a = anchors.get_mut(&ids[0]).unwrap();
    a.handle(&submit(&reg(1, 1)), 0);
    let as_of = |epoch, signed| RegistryRequest {
        as_of: Some(signed),
        ..range(op::FETCH, epoch, [0; 32], 0)
    };
    let held = |a: &mut Anchor, q: &RegistryRequest| {
        let r = a.handle(q, E + E / 2).0.unwrap();
        (r.status, r.regs.map_or(0, |v| v.len()))
    };
    // Not signed yet: refused.
    assert_eq!(held(a, &as_of(1, 1)), (status::REFUSED, 0));
    a.poll(E + E / 2);
    // Taken after signing: served without `as-of`, not with it.
    let late = RegistryResponse {
        regs: Some(vec![reg(2, 1)]),
        more: Some(false),
        ..ok()
    };
    a.answer(ids[1], &range(op::FETCH, 1, [0; 32], 0), &late, E + E / 2);
    assert_eq!(held(a, &range(op::FETCH, 1, [0; 32], 0)), (status::OK, 2));
    assert_eq!(held(a, &as_of(1, 1)), (status::OK, 1));
    assert_eq!(held(a, &as_of(1, 2)), (status::REFUSED, 0));
    // A registration of the same entry with a lower ID replaces it after
    // signing: a fetch as of the signing still gets the one held then.
    let first = reg(1, 1);
    let lower = |than: &Registration| {
        (1..1000)
            .map(|seq| {
                let mut t = than.clone();
                t.hdr.seq = seq;
                t
            })
            .find(|t| registration_id(t) < registration_id(than))
            .unwrap()
    };
    let twin = lower(&first);
    let page = RegistryResponse {
        regs: Some(vec![twin.clone()]),
        more: Some(false),
        ..ok()
    };
    a.answer(ids[1], &range(op::FETCH, 1, [0; 32], 0), &page, E + E / 2);
    assert!(
        a.registrations(1)
            .unwrap()
            .contains_key(&registration_id(&twin))
    );
    let r = a.handle(&as_of(1, 1), E + E / 2).0.unwrap().regs.unwrap();
    assert_eq!(r, vec![first.clone()]);
    // Replaced again and again after signing: only the one held when it
    // signed is kept.
    let mut lower_ones: Vec<Registration> = (1000..2000)
        .map(|seq| {
            let mut t = first.clone();
            t.hdr.seq = seq;
            t
        })
        .filter(|t| registration_id(t) < registration_id(&twin))
        .collect();
    lower_ones.sort_by_key(|t| core::cmp::Reverse(registration_id(t)));
    let mut last = twin.clone();
    for next in lower_ones.into_iter().take(5) {
        last = next;
        let page = RegistryResponse {
            regs: Some(vec![last.clone()]),
            more: Some(false),
            ..ok()
        };
        a.answer(ids[1], &range(op::FETCH, 1, [0; 32], 0), &page, E + E / 2);
    }
    assert_eq!(a.kept_dropped(), 1);
    let twin = last;
    // One stored and dropped after signing was never held then.
    let third = lower(&twin);
    let page = RegistryResponse {
        regs: Some(vec![third]),
        ..page
    };
    a.answer(ids[1], &range(op::FETCH, 1, [0; 32], 0), &page, E + E / 2);
    a.poll(E + E / 2 + 1);
    let r = a.handle(&as_of(1, 1), E + E / 2).0.unwrap().regs.unwrap();
    assert_eq!(r, vec![first]);
    // Once its signing record is past, what it dropped goes too.
    let late = (carriage::CATCH_UP_EPOCHS + 3) * E;
    a.poll(late);
    assert_eq!(held(a, &as_of(1, 1)), (status::REFUSED, 0));
    assert_eq!(a.kept_dropped(), 0);
    // A fetched registration of an epoch too far ahead is not taken.
    let ahead = RegistryResponse {
        regs: Some(vec![reg(3, 9)]),
        more: Some(false),
        ..ok()
    };
    a.answer(ids[1], &range(op::FETCH, 9, [0; 32], 0), &ahead, E + E / 2);
    assert_eq!(a.registrations(9), None);
}

#[test]
fn an_entry_taken_after_signing_is_dropped_when_the_signed_root_is_final() {
    // spec: LP-31-R37, LP-31-R29, LP-31-R9, LP-31-R40
    let (ids, _, mut anchors) = net(4);
    anchors
        .get_mut(&ids[0])
        .unwrap()
        .handle(&submit(&reg(1, 1)), 0);
    let mut rng = Rng(11);
    run(&mut anchors, 0..E + E / 2, &mut rng, &|_, _| false);
    // It signs; its vote is lost, so the root is not final yet.
    let a = anchors.get_mut(&ids[0]).unwrap();
    a.poll(E + E / 2);
    let signed = a.signed()[&1].root;
    // Taken after it signed: one of the signed epoch, one of the next.
    let mut twin = reg(1, 1);
    twin.hdr.seq = (1..1000)
        .find(|seq| {
            let mut t = reg(1, 1);
            t.hdr.seq = *seq;
            registration_id(&t) < registration_id(&reg(1, 1))
        })
        .unwrap();
    for (r, epoch) in [(reg(2, 1), 1), (reg(3, 2), 2), (twin, 1)] {
        let page = RegistryResponse {
            regs: Some(vec![r]),
            more: Some(false),
            ..ok()
        };
        a.answer(
            ids[1],
            &range(op::FETCH, epoch, [0; 32], 0),
            &page,
            E + E / 2 + 1,
        );
    }
    assert_ne!(a.registry().tree(1).unwrap().root(), signed);
    // Final with the root it signed: it takes back what it held then,
    // without asking anyone; the late one is dropped, not moved to the
    // next epoch, and its registrant submits again (LP-31-R40).
    let only = |a: &Anchor| a.registrations(1).map(BTreeMap::len);
    run(
        &mut anchors,
        E + E / 2 + 1..E + E / 2 + 3,
        &mut rng,
        &|_, _| false,
    );
    let a = &anchors[&ids[0]];
    assert_eq!(a.final_root(1).map(|r| r.root), Some(signed));
    assert_eq!(a.registry().tree(1).unwrap().root(), signed);
    assert_eq!(only(a), Some(1));
    let next = a.registrations(2).unwrap();
    assert_eq!(next.len(), 1);
    assert!(!next.contains_key(&registration_id(&reg(2, 1))));
    assert_eq!(a.registry().active(&reg(2, 1).n_doc, 2), None);
}

/// Splits four anchors in two halves for `long` epochs, each half taking
/// registrations of its own, then heals them for `after` epochs: no epoch
/// of the split is final, and the last one is, holding every registration.
#[cfg(test)]
fn split_heals(long: u64, after: u64, seed: u64) {
    let (ids, _, mut anchors) = net(4);
    let half = |d: &Digest| ids[..2].contains(d);
    let split = move |a: &Digest, b: &Digest| half(a) != half(b);
    let mut rng = Rng(seed);
    let mut regs = Vec::new();
    for k in 0..long {
        for (i, side) in [(0, ids[0]), (1, ids[2])] {
            let r = reg(u32::try_from(2 * k + i).unwrap(), k + 1);
            anchors.get_mut(&side).unwrap().handle(&submit(&r), k * E);
            regs.push(r);
        }
        run(&mut anchors, k * E..(k + 1) * E, &mut rng, &split);
    }
    let end = (long + after) * E;
    run(&mut anchors, long * E..end, &mut rng, &|_, _| false);
    let last = end / E - 1;
    let mut want = Registry::new(E).unwrap();
    for r in &regs {
        want.insert(entry_of(r)).unwrap();
    }
    let root = want.tree(last).unwrap().root();
    for a in anchors.values() {
        assert!((1..long).all(|k| a.final_root(k).is_none()));
        assert_eq!(a.final_root(last).map(|r| r.root), Some(root));
    }
}

#[test]
fn a_split_longer_than_the_open_window_heals() {
    // spec: LP-31-R34, LP-31-R40
    // Split for more epochs than OPEN_EPOCHS: every open epoch is
    // reconciled again in turn once it heals, and a root becomes final.
    split_heals(carriage::OPEN_EPOCHS as u64 + 3, 3, 13);
}

#[test]
fn a_split_longer_than_the_vote_window_heals() {
    // spec: LP-31-R34, LP-31-R40
    // Split for more epochs than CATCH_UP_EPOCHS, whose votes are long
    // forgotten: their registrations still count, so they are still
    // reconciled in turn, and a root becomes final once it heals.
    split_heals(carriage::CATCH_UP_EPOCHS + 3, 8, 59);
}

#[test]
fn what_a_catch_up_dropped_is_not_served_as_of_a_later_signing() {
    // spec: LP-31-R41
    // It signs an empty epoch 1, then takes a late registration of it;
    // the empty root becomes final, so restoring drops it, and the
    // registration was not held when it signs epoch 2.
    let (ids, _, mut anchors) = net(4);
    let mut rng = Rng(17);
    run(&mut anchors, 0..E + E / 2, &mut rng, &|_, _| false);
    let a = anchors.get_mut(&ids[0]).unwrap();
    a.poll(E + E / 2);
    let page = RegistryResponse {
        regs: Some(vec![reg(2, 1)]),
        more: Some(false),
        ..ok()
    };
    a.answer(ids[1], &range(op::FETCH, 1, [0; 32], 0), &page, E + E / 2);
    run(
        &mut anchors,
        E + E / 2..2 * E + E / 2 + 1,
        &mut rng,
        &|_, _| false,
    );
    let a = anchors.get_mut(&ids[0]).unwrap();
    assert!(a.final_root(1).is_some());
    assert!(a.registrations(1).is_none_or(BTreeMap::is_empty));
    let fetch = RegistryRequest {
        as_of: Some(2),
        ..range(op::FETCH, 1, [0; 32], 0)
    };
    let r = a.handle(&fetch, 2 * E + E / 2 + 1).0.unwrap();
    assert_eq!(r.regs.map(|v| v.len()), Some(0));
}

#[test]
fn a_restore_that_fails_fetches_from_another_signer() {
    // spec: LP-31-R37
    // Restarted with an entry in its registry but not its registration, it
    // signs a root that what it held cannot make: it fetches instead.
    let (ids, set, mut anchors) = net(4);
    let d = ids[0];
    let one = reg(1, 1);
    let mut registry = Registry::new(E).unwrap();
    registry.insert(entry_of(&one)).unwrap();
    let fresh = Anchor::new(
        d,
        ids.clone(),
        registry,
        Finality::with_check(set.clone(), NET, fake_check),
        BTreeMap::new(),
        1,
        (
            Box::new(|r: &Registration, _| (r.reg.sys == 0).then(|| entry_of(r))),
            Box::new(move |epoch, r| Some(fake_record(&d, epoch, r))),
            Box::new(|_| 3),
        ),
    );
    anchors.insert(d, fresh);
    anchors.get_mut(&ids[1]).unwrap().handle(&submit(&one), 0);
    let mut rng = Rng(19);
    let cut = move |x: &Digest, y: &Digest| *x == d || *y == d;
    run(&mut anchors, 0..E + E / 2 + 1, &mut rng, &cut);
    let a = anchors.get_mut(&d).unwrap();
    let page = RegistryResponse {
        regs: Some(vec![reg(2, 1)]),
        more: Some(false),
        ..ok()
    };
    a.answer(
        ids[1],
        &range(op::FETCH, 1, [0; 32], 0),
        &page,
        E + E / 2 + 1,
    );
    run(&mut anchors, E + E / 2 + 1..2 * E, &mut rng, &|_, _| false);
    let a = &anchors[&d];
    let root = a.final_root(1).map(|r| r.root);
    assert_eq!(root, Some(a.signed()[&1].root));
    assert_eq!(a.registry().tree(1).unwrap().root(), root.unwrap());
    assert_eq!(a.registrations(1).map(BTreeMap::len), Some(1));
}

#[test]
fn a_late_final_epoch_off_the_chain_is_superseded() {
    // spec: LP-31-R40
    // C and D withhold their votes for epoch 1, which A and B sign without
    // x; x comes in late, stays in epoch 1 and counts in epoch 2's tree,
    // which all four sign on
    // no final base. C's vote for epoch 1 then reaches B alone: epoch 1 is
    // final there, but the latest final root, epoch 2's, does not build on
    // it, so it is superseded and every anchor ends on epoch 2's root.
    let (ids, set, mut anchors) = net(4);
    let (slow, withheld, late_too) = (ids[1], ids[2], ids[3]);
    let late = |me: Digest| {
        Anchor::new(
            me,
            ids.clone(),
            Registry::new(E).unwrap(),
            Finality::with_check(set.clone(), NET, fake_check),
            BTreeMap::new(),
            1,
            (
                Box::new(|r: &Registration, _| (r.reg.sys == 0).then(|| entry_of(r))),
                Box::new(move |epoch, r| (epoch != 1).then(|| fake_record(&me, epoch, r))),
                Box::new(|_| 3),
            ),
        )
    };
    anchors.insert(withheld, late(withheld));
    anchors.insert(late_too, late(late_too));
    anchors
        .get_mut(&ids[0])
        .unwrap()
        .handle(&submit(&reg(1, 1)), 0);
    let mut rng = Rng(23);
    run(&mut anchors, 0..E + E / 2 + 1, &mut rng, &|_, _| false);
    let r1 = anchors[&ids[0]].signed()[&1];
    let x = reg(2, 1);
    let page = RegistryResponse {
        regs: Some(vec![x.clone()]),
        more: Some(false),
        ..ok()
    };
    let t = E + E / 2 + 1;
    anchors.get_mut(&late_too).unwrap().answer(
        withheld,
        &range(op::FETCH, 1, [0; 32], 0),
        &page,
        t,
    );
    run(&mut anchors, t..2 * E + E / 2, &mut rng, &|_, _| false);
    // C's withheld vote, released to B only.
    let vote = RegistryRequest {
        vote: Some(Bytes(fake_record(&withheld, 1, r1))),
        ..empty(op::VOTE)
    };
    let bb = anchors.get_mut(&slow).unwrap();
    bb.handle(&vote, 2 * E + E / 2);
    assert_eq!(bb.final_root(1), Some(r1));
    run(&mut anchors, 2 * E + E / 2..3 * E, &mut rng, &|_, _| false);
    let root = anchors[&ids[0]].final_root(2).unwrap();
    assert_eq!(root.base, None);
    for a in anchors.values() {
        assert_eq!(a.final_root(2), Some(root));
        assert_eq!(a.registry().tree(2).unwrap().root(), root.root);
        assert!(a.canonical(2));
        assert!(!a.canonical(1));
        assert!(!a.canonical(3));
        // Every anchor holds x in the epoch it names, none in another.
        assert!(a.registry().holds(&entry_of(&x)));
        assert!(!a.registry().holds(&Entry {
            epoch: 2,
            ..entry_of(&x)
        }));
    }
    // B, which saw the superseded epoch 1 become final, takes from others
    // only registrations of epochs after the head of the chain, epoch 2.
    let page = |r: Registration| RegistryResponse {
        regs: Some(vec![r]),
        more: Some(false),
        ..ok()
    };
    let bb = anchors.get_mut(&slow).unwrap();
    let _ = bb.answer(
        ids[0],
        &range(op::FETCH, 1, [0; 32], 0),
        &page(reg(7, 1)),
        3 * E,
    );
    assert!(!bb.registry().holds(&entry_of(&reg(7, 1))));
    let _ = bb.answer(
        ids[0],
        &range(op::FETCH, 3, [0; 32], 0),
        &page(reg(7, 3)),
        3 * E,
    );
    assert!(bb.registry().holds(&entry_of(&reg(7, 3))));
    // B serves no proof against the superseded epoch.
    let prove = RegistryRequest {
        epoch: Some(1),
        key: Some(x.n_doc),
        ..empty(op::PROVE)
    };
    let bb = anchors.get_mut(&slow).unwrap();
    assert_eq!(
        bb.handle(&prove, 3 * E).0.map(|r| r.status),
        Some(status::NOT_FINAL)
    );
}

#[test]
fn a_catch_up_starts_after_the_latest_settled_epoch_on_the_chain() {
    // spec: LP-31-R37, LP-31-R40
    // Settled at epoch 1, then cut off: it fetches from epoch 2 on.
    let (ids, _, mut anchors) = net(4);
    let d = ids[3];
    anchors
        .get_mut(&ids[0])
        .unwrap()
        .handle(&submit(&reg(1, 1)), 0);
    let mut rng = Rng(29);
    run(&mut anchors, 0..E + E / 2 + 3, &mut rng, &|_, _| false);
    assert!(anchors[&d].canonical(1));
    // A registration of epoch 2, which the others take from a page and
    // the catch-up fetches.
    let carried = RegistryResponse {
        regs: Some(vec![reg(2, 2)]),
        more: Some(false),
        ..ok()
    };
    for id in &ids[..3] {
        let a = anchors.get_mut(id).unwrap();
        a.answer(
            ids[3],
            &range(op::FETCH, 2, [0; 32], 0),
            &carried,
            E + E / 2 + 3,
        );
        assert_eq!(a.registrations(2).map(BTreeMap::len), Some(1));
    }
    let cut = move |a: &Digest, b: &Digest| *a == d || *b == d;
    run(&mut anchors, E + E / 2 + 3..3 * E, &mut rng, &cut);
    let now = 3 * E;
    bring_votes_of(&mut anchors, &ids[..3], d, now, &[2]);
    let x = anchors.get_mut(&d).unwrap();
    let fetched: Vec<Option<u64>> = x
        .poll(now)
        .into_iter()
        .filter(|(_, q)| q.op == op::FETCH)
        .map(|(_, q)| q.epoch)
        .collect();
    assert_eq!(fetched, vec![Some(2)]);
    let wait = carriage::CATCH_UP_WAIT;
    run(&mut anchors, now..now + wait + 2, &mut rng, &|_, _| false);
    let root = anchors[&ids[0]].final_root(2).unwrap();
    assert_eq!(root.base, Some(1));
    assert_eq!(anchors[&d].registry().tree(2).unwrap().root(), root.root);
}

#[test]
fn an_entry_without_its_registration_is_dropped_too() {
    // spec: LP-31-R40
    // Restarted with an entry in its registry that it holds no
    // registration of: the final root lacks it, and it is dropped.
    let (ids, set, mut anchors) = net(4);
    let d = ids[0];
    let stray = entry_of(&reg(9, 1));
    let mut registry = Registry::new(E).unwrap();
    registry.insert(stray).unwrap();
    let fresh = Anchor::new(
        d,
        ids.clone(),
        registry,
        Finality::with_check(set.clone(), NET, fake_check),
        BTreeMap::new(),
        1,
        (
            Box::new(|r: &Registration, _| (r.reg.sys == 0).then(|| entry_of(r))),
            Box::new(move |epoch, r| Some(fake_record(&d, epoch, r))),
            Box::new(|_| 3),
        ),
    );
    anchors.insert(d, fresh);
    let mut rng = Rng(31);
    run(&mut anchors, 0..E + E / 2 + 3, &mut rng, &|_, _| false);
    let a = &anchors[&d];
    assert!(a.final_root(1).is_some());
    assert_eq!(
        a.registry().tree(1).unwrap().root(),
        a.final_root(1).unwrap().root
    );
    assert!(!a.registry().holds(&stray));
    assert!(!a.registry().holds(&Entry { epoch: 2, ..stray }));
}

#[test]
fn a_fetch_as_of_an_earlier_signing_leaves_out_what_came_after() {
    // spec: LP-31-R41
    // x comes in for epoch 2 after it signed epoch 2, stays through its
    // signing of epoch 3, and is then replaced: as of epoch 3 it was held,
    // as of epoch 2 it was not.
    let (ids, _, mut anchors) = net(4);
    let a = anchors.get_mut(&ids[0]).unwrap();
    a.poll(2 * E + E / 2);
    let x = reg(2, 2);
    let page = |r: &Registration| RegistryResponse {
        regs: Some(vec![r.clone()]),
        more: Some(false),
        ..ok()
    };
    let t = 2 * E + E / 2 + 1;
    a.answer(ids[1], &range(op::FETCH, 2, [0; 32], 0), &page(&x), t);
    a.poll(3 * E + E / 2);
    let twin = (1..1000)
        .map(|seq| {
            let mut v = x.clone();
            v.hdr.seq = seq;
            v
        })
        .find(|v| registration_id(v) < registration_id(&x))
        .unwrap();
    let t = 3 * E + E / 2 + 1;
    a.answer(ids[1], &range(op::FETCH, 2, [0; 32], 0), &page(&twin), t);
    let as_of = |signed| RegistryRequest {
        as_of: Some(signed),
        ..range(op::FETCH, 2, [0; 32], 0)
    };
    let regs = |a: &mut Anchor, q| a.handle(&q, t).0.unwrap().regs.unwrap();
    assert_eq!(regs(a, as_of(3)), vec![x]);
    assert!(regs(a, as_of(2)).is_empty());
}

#[test]
fn a_signer_of_the_final_root_restores_it_without_fetching() {
    // spec: LP-31-R37
    // It signed the root that becomes final, then took a late
    // registration: what it held when it signed makes the root.
    let (ids, _, mut anchors) = net(4);
    let d = ids[0];
    anchors.get_mut(&d).unwrap().handle(&submit(&reg(1, 1)), 0);
    let mut rng = Rng(37);
    let cut = move |x: &Digest, y: &Digest| *x == d || *y == d;
    run(&mut anchors, 0..E + E / 2, &mut rng, &|_, _| false);
    let page = RegistryResponse {
        regs: Some(vec![reg(2, 1)]),
        more: Some(false),
        ..ok()
    };
    let t = E + E / 2;
    let a = anchors.get_mut(&d).unwrap();
    a.poll(t);
    a.answer(ids[1], &range(op::FETCH, 1, [0; 32], 0), &page, t);
    run(&mut anchors, t..t + 4, &mut rng, &cut);
    let now = t + 4;
    bring_votes_of(&mut anchors, &ids[1..], d, now, &[1]);
    let a = anchors.get_mut(&d).unwrap();
    let out = a.poll(now);
    assert!(out.iter().all(|(_, q)| q.op != op::FETCH));
    let root = a.final_root(1).unwrap().root;
    assert_eq!(a.signed()[&1].root, root);
    assert_eq!(a.registry().tree(1).unwrap().root(), root);
    // The late one is dropped, not moved on (LP-31-R40).
    assert_eq!(a.registrations(1).map(BTreeMap::len), Some(1));
    assert_eq!(a.registrations(2), None);
    // What it held then and takes back is not dropped and stored again:
    // no record of a drop is kept for it, and the late one, held at no
    // signing, needs none (LP-31-R41).
    assert_eq!(a.kept_dropped(), 0);
}

#[test]
fn a_fetched_page_takes_only_registrations_of_its_epoch_after_the_latest_final() {
    // spec: LP-31-R34, LP-31-R40
    // Epoch 1 final: an old registration replayed for it, or for a later
    // epoch, is not taken, so it cannot win against a newer commitment.
    let (ids, _, mut anchors) = net(4);
    anchors
        .get_mut(&ids[0])
        .unwrap()
        .handle(&submit(&reg(1, 1)), 0);
    let mut rng = Rng(41);
    run(&mut anchors, 0..E + E / 2 + 3, &mut rng, &|_, _| false);
    let a = anchors.get_mut(&ids[1]).unwrap();
    assert!(a.final_root(1).is_some());
    let t = E + E / 2 + 3;
    let page = |r: Registration| RegistryResponse {
        regs: Some(vec![r]),
        more: Some(true),
        ..ok()
    };
    // Naming epoch 1, fetched for epoch 2: refused, no next page.
    let next = a.answer(
        ids[0],
        &range(op::FETCH, 2, [0; 32], 0),
        &page(reg(5, 1)),
        t,
    );
    assert!(next.is_empty());
    assert_eq!(a.registrations(2), None);
    // Naming epoch 1, fetched for epoch 1, final: not taken.
    let next = a.answer(
        ids[0],
        &range(op::FETCH, 1, [0; 32], 0),
        &page(reg(5, 1)),
        t,
    );
    assert!(next.is_empty());
    assert_eq!(a.registrations(1).map(BTreeMap::len), Some(1));
    // Naming epoch 2, fetched for epoch 2: taken, and the next page asked.
    let next = a.answer(
        ids[0],
        &range(op::FETCH, 2, [0; 32], 0),
        &page(reg(5, 2)),
        t,
    );
    assert_eq!(next.len(), 1);
    assert_eq!(a.registrations(2).map(BTreeMap::len), Some(1));
}

#[test]
fn a_dropped_epoch_counts_in_the_next_final_root() {
    // spec: LP-31-R40
    // Two of four never sign epoch 1, which misses finality: its
    // registration stays in epoch 1 and is in epoch 2's final root, which
    // builds on no final epoch.
    let (ids, set, mut anchors) = net(4);
    for me in [ids[2], ids[3]] {
        let fresh = Anchor::new(
            me,
            ids.clone(),
            Registry::new(E).unwrap(),
            Finality::with_check(set.clone(), NET, fake_check),
            BTreeMap::new(),
            1,
            (
                Box::new(|r: &Registration, _| (r.reg.sys == 0).then(|| entry_of(r))),
                Box::new(move |epoch, r| (epoch != 1).then(|| fake_record(&me, epoch, r))),
                Box::new(|_| 3),
            ),
        );
        anchors.insert(me, fresh);
    }
    anchors
        .get_mut(&ids[0])
        .unwrap()
        .handle(&submit(&reg(1, 1)), 0);
    let mut rng = Rng(43);
    run(&mut anchors, 0..2 * E + E / 2 + 3, &mut rng, &|_, _| false);
    for a in anchors.values() {
        assert!(a.final_root(1).is_none());
        let root = a.final_root(2).unwrap();
        assert_eq!(root.base, None);
        assert_eq!(a.registry().tree(2).unwrap().root(), root.root);
        assert!(a.registry().holds(&entry_of(&reg(1, 1))));
        assert_eq!(a.registrations(1).map(BTreeMap::len), Some(1));
        assert!(a.canonical(2));
    }
}

#[test]
fn an_anchor_that_missed_a_dropped_epoch_gets_it_by_catching_up() {
    // spec: LP-31-R29, LP-31-R37, LP-31-R40
    // D is cut off through epochs 1 and 2. C never signs epoch 1, which
    // misses finality; epoch 2 is final on A, B and C. Reconciling epoch 1
    // is then refused, so D gets its registration from the catch-up to
    // epoch 2, in epoch 1.
    let (ids, set, mut anchors) = net(4);
    let (c, d) = (ids[2], ids[3]);
    let fresh = Anchor::new(
        c,
        ids.clone(),
        Registry::new(E).unwrap(),
        Finality::with_check(set.clone(), NET, fake_check),
        BTreeMap::new(),
        1,
        (
            Box::new(|r: &Registration, _| (r.reg.sys == 0).then(|| entry_of(r))),
            Box::new(move |epoch, r| (epoch != 1).then(|| fake_record(&c, epoch, r))),
            Box::new(|_| 3),
        ),
    );
    anchors.insert(c, fresh);
    anchors
        .get_mut(&ids[0])
        .unwrap()
        .handle(&submit(&reg(1, 1)), 0);
    let mut rng = Rng(47);
    let cut = move |x: &Digest, y: &Digest| *x == d || *y == d;
    let healed = 2 * E + E / 2 + 3;
    run(&mut anchors, 0..healed, &mut rng, &cut);
    assert!(anchors[&ids[0]].final_root(1).is_none());
    assert!(anchors[&ids[0]].final_root(2).is_some());
    assert!(!anchors[&d].registry().holds(&entry_of(&reg(1, 1))));
    // D learns first that epoch 2 is final: a plain reconcile page for
    // epoch 1 is then refused, and it fetches epoch 1 as of epoch 2.
    bring_votes_of(&mut anchors, &ids[..3], d, healed, &[2]);
    let x = anchors.get_mut(&d).unwrap();
    assert!(x.final_root(2).is_some());
    let page = RegistryResponse {
        regs: Some(vec![reg(1, 1)]),
        more: Some(true),
        ..ok()
    };
    let next = x.answer(ids[0], &range(op::FETCH, 1, [0; 32], 0), &page, healed);
    assert!(next.is_empty());
    assert!(!x.registry().holds(&entry_of(&reg(1, 1))));
    let fetches: Vec<(Option<u64>, Option<u64>)> = x
        .poll(healed)
        .into_iter()
        .filter(|(_, q)| q.op == op::FETCH)
        .map(|(_, q)| (q.epoch, q.as_of))
        .collect();
    assert_eq!(fetches, vec![(Some(1), Some(2)), (Some(2), Some(2))]);
    let wait = carriage::CATCH_UP_WAIT;
    run(
        &mut anchors,
        healed..healed + wait + 4,
        &mut rng,
        &|_, _| false,
    );
    let x = &anchors[&d];
    let root = x.final_root(2).unwrap();
    assert_eq!(root.base, None);
    assert_eq!(x.registry().tree(2).unwrap().root(), root.root);
    assert!(x.registry().holds(&entry_of(&reg(1, 1))));
    assert_eq!(x.registrations(1).map(BTreeMap::len), Some(1));
}

#[test]
fn a_same_commitment_of_an_open_epoch_is_caught_by_the_state() {
    // spec: LP-31-R42, LP-31-R28, LP-31-R29
    // Epoch 1 misses finality, so it stays open while epoch 2 is signed.
    // A alone takes a registration of epoch 1 with the same commitment as
    // one of epoch 2 that every anchor holds: its root is unchanged, but its
    // active entry, and so its cooldown, is not, and its vote differs in the
    // state. Epoch 2 is final without it, and its catch-up drops the
    // registration of epoch 1.
    let (ids, set, mut anchors) = net(4);
    let a = ids[0];
    for me in [ids[2], ids[3]] {
        let fresh = Anchor::new(
            me,
            ids.clone(),
            Registry::new(E).unwrap(),
            Finality::with_check(set.clone(), NET, fake_check),
            BTreeMap::new(),
            1,
            (
                Box::new(|r: &Registration, _| (r.reg.sys == 0).then(|| entry_of(r))),
                Box::new(move |epoch, r| (epoch != 1).then(|| fake_record(&me, epoch, r))),
                Box::new(|_| 3),
            ),
        );
        anchors.insert(me, fresh);
    }
    let mut rng = Rng(53);
    let t = E + E / 2 + 3;
    run(&mut anchors, 0..t, &mut rng, &|_, _| false);
    assert!(anchors[&ids[1]].final_root(1).is_none());
    for id in &ids {
        anchors.get_mut(id).unwrap().handle(&submit(&reg(5, 2)), t);
    }
    let page = RegistryResponse {
        regs: Some(vec![reg(5, 1)]),
        more: Some(false),
        ..ok()
    };
    let x = anchors.get_mut(&a).unwrap();
    let _ = x.answer(ids[1], &range(op::FETCH, 1, [0; 32], 0), &page, t);
    assert!(x.registry().holds(&entry_of(&reg(5, 1))));
    let cut = move |p: &Digest, q: &Digest| *p == a || *q == a;
    let signed = 2 * E + E / 2 + 3;
    run(&mut anchors, t..signed, &mut rng, &cut);
    let fin = anchors[&ids[1]].final_root(2).unwrap();
    let own = anchors[&a].signed()[&2];
    assert_eq!(own.root, fin.root);
    assert_ne!(own.state, fin.state);
    let wait = carriage::CATCH_UP_WAIT;
    run(
        &mut anchors,
        signed..signed + wait + 4,
        &mut rng,
        &|_, _| false,
    );
    let x = &anchors[&a];
    assert_eq!(x.final_root(2), Some(fin));
    assert_eq!(x.registry().state(2), Ok(fin.state));
    assert!(!x.registry().holds(&entry_of(&reg(5, 1))));
    assert_eq!(
        x.registry().active(&reg(5, 2).n_doc, 2),
        Some(entry_of(&reg(5, 2)))
    );
}

#[test]
fn a_registration_dropped_twice_is_told_as_of_each_signing() {
    // spec: LP-31-R41
    // B holds x when it signs epoch 1. Epoch 1 becomes final without x,
    // so its catch-up drops x. Epoch 2 then becomes final on no base with
    // x: B catches up again from epoch 1 and takes x back, after it signed
    // epoch 2 and before it signs epoch 3. Epoch 3 becomes final on no
    // base without x, and x is dropped again. A fetch as of each signing
    // tells what B held then.
    let (ids, _, mut anchors) = net(4);
    let b = anchors.get_mut(&ids[1]).unwrap();
    let x = reg(5, 1);
    b.handle(&submit(&x), 0);
    let roots = |with: bool, k: u64| {
        let mut r = Registry::new(E).unwrap();
        if with {
            r.insert(entry_of(&x)).unwrap();
        }
        let tree = r.tree(k).unwrap();
        Root {
            root: tree.root(),
            state: r.state(k).unwrap(),
            count: tree.len() as u64,
            trust: 3,
            base: None,
        }
    };
    // Makes `root` final for epoch `k`, then answers B's catch-up with the
    // registrations `held` of epoch 1 and none of the others.
    let settle = |b: &mut Anchor, k: u64, root: Root, held: Vec<Registration>, t| {
        for id in [ids[0], ids[2], ids[3]] {
            let vote = RegistryRequest {
                vote: Some(Bytes(fake_record(&id, k, root))),
                ..empty(op::VOTE)
            };
            b.handle(&vote, t);
        }
        assert_eq!(b.final_root(k), Some(root));
        let fetches: Vec<Outgoing> = b
            .poll(t)
            .into_iter()
            .filter(|(_, q)| q.op == op::FETCH)
            .collect();
        assert!(!fetches.is_empty());
        for (peer, q) in fetches {
            let regs = if q.epoch == Some(1) {
                held.clone()
            } else {
                Vec::new()
            };
            let page = RegistryResponse {
                regs: Some(regs),
                more: Some(false),
                ..ok()
            };
            let _ = b.answer(peer, &q, &page, t);
        }
        assert_eq!(b.registry().state(k), Ok(root.state));
    };
    b.poll(E + E / 2);
    assert_eq!(b.signed()[&1], roots(true, 1));
    settle(b, 1, roots(false, 1), Vec::new(), E + E / 2 + 1);
    assert!(!b.registry().holds(&entry_of(&x)));
    b.poll(2 * E + E / 2);
    settle(b, 2, roots(true, 2), vec![x.clone()], 2 * E + E / 2 + 1);
    assert!(b.registry().holds(&entry_of(&x)));
    b.poll(3 * E + E / 2);
    // Signed on base 2, holding x.
    assert_eq!(b.signed()[&3].state, roots(true, 3).state);
    settle(b, 3, roots(false, 3), Vec::new(), 3 * E + E / 2 + 1);
    assert!(!b.registry().holds(&entry_of(&x)));
    assert_eq!(b.kept_dropped(), 2);
    let as_of = |b: &mut Anchor, signed| {
        let q = RegistryRequest {
            as_of: Some(signed),
            ..range(op::FETCH, 1, [0; 32], 0)
        };
        b.handle(&q, 3 * E + E / 2 + 2).0.unwrap().regs.unwrap()
    };
    assert_eq!(as_of(b, 1), vec![x.clone()]);
    assert!(as_of(b, 2).is_empty());
    assert_eq!(as_of(b, 3), vec![x]);
}

#[test]
fn an_anchor_back_after_missing_two_final_epochs_learns_their_roots() {
    // spec: LP-31-R37, LP-31-R40
    // A is off while B, C and D make epochs 1 and 2 final; D fails as
    // epoch 3 is signed, so epoch 3 is not final. A comes back during
    // epoch 4, having signed nothing: it asks the roots of the open epochs,
    // learns those of epochs 1 and 2, catches up, and signs epoch 4 on base
    // 2 like B and C, so three of four make it final while D is down.
    let (ids, _, mut anchors) = net(4);
    let (a, d) = (ids[0], ids[3]);
    // A neither polls nor hears anything while away.
    let mut away = BTreeMap::new();
    away.insert(a, anchors.remove(&a).unwrap());
    anchors
        .get_mut(&ids[1])
        .unwrap()
        .handle(&submit(&reg(1, 1)), 0);
    let mut rng = Rng(61);
    let to_a = move |_: &Digest, y: &Digest| *y == a;
    run(&mut anchors, 0..3 * E, &mut rng, &to_a);
    assert!(anchors[&ids[1]].final_root(2).is_some());
    let down = move |x: &Digest, y: &Digest| *x == d || *y == d;
    let gone = move |x: &Digest, y: &Digest| down(x, y) || *y == a;
    run(&mut anchors, 3 * E..4 * E, &mut rng, &gone);
    assert!(anchors[&ids[1]].final_root(3).is_none());
    anchors.append(&mut away);
    let end = 5 * E;
    run(&mut anchors, 4 * E..end, &mut rng, &down);
    let x = &anchors[&a];
    assert!(x.final_root(1).is_some() && x.final_root(2).is_some());
    assert_eq!(x.signed()[&4].base, Some(2));
    let root = anchors[&ids[1]].final_root(4).unwrap();
    assert_eq!(root.base, Some(2));
    assert_eq!(x.final_root(4), Some(root));
}

#[test]
fn a_registration_revealed_just_before_signing_delays_one_epoch() {
    // spec: LP-31-R35, LP-31-R40
    // X holds a registration of epoch 2 back from everyone and reveals it
    // to Y alone just before they sign: X and Y sign one root, Z and W
    // another, so epoch 2 misses finality. The registration still counts
    // in the next final root, which every anchor reaches.
    let (ids, _, mut anchors) = net(4);
    let (x, y) = (ids[0], ids[1]);
    let mut rng = Rng(67);
    run(&mut anchors, 0..E, &mut rng, &|_, _| false);
    let r = reg(7, 2);
    anchors.get_mut(&x).unwrap().handle(&submit(&r), E);
    let held = move |a: &Digest, b: &Digest| *a == x || *b == x;
    run(&mut anchors, E..2 * E + E / 2 - 1, &mut rng, &held);
    let pair = move |d: &Digest| *d == x || *d == y;
    let apart = move |a: &Digest, b: &Digest| pair(a) != pair(b);
    run(
        &mut anchors,
        2 * E + E / 2 - 1..2 * E + E / 2,
        &mut rng,
        &apart,
    );
    run(&mut anchors, 2 * E + E / 2..5 * E, &mut rng, &|_, _| false);
    let signed: Vec<Digest> = anchors.values().map(|a| a.signed()[&2].root).collect();
    assert_eq!(signed[0], signed[1]);
    assert_eq!(signed[2], signed[3]);
    assert_ne!(signed[0], signed[2]);
    let mut want = Registry::new(E).unwrap();
    want.insert(entry_of(&r)).unwrap();
    let root = want.tree(3).unwrap().root();
    for a in anchors.values() {
        assert!(a.final_root(1).is_some() && a.final_root(2).is_none());
        assert_eq!(a.final_root(3).map(|f| f.root), Some(root));
    }
}

#[test]
fn a_catch_up_keeps_the_held_registration_with_the_lower_id() {
    // spec: LP-31-R32, LP-31-R37
    // B holds `low` when it signs epoch 1; the final root also has
    // `other`, which B lacks. The signer's catch-up page has `other` and
    // `high`, a registration of the same entry as `low` with a higher ID:
    // B keeps `low`, takes `other`, and drops neither.
    let (ids, _, mut anchors) = net(4);
    let b = anchors.get_mut(&ids[1]).unwrap();
    let low = reg(5, 1);
    let high = (1..1000)
        .map(|seq| {
            let mut t = low.clone();
            t.hdr.seq = seq;
            t
        })
        .find(|t| registration_id(t) > registration_id(&low))
        .unwrap();
    let other = reg(6, 1);
    b.handle(&submit(&low), 0);
    b.poll(E + E / 2);
    let mut r = Registry::new(E).unwrap();
    r.insert(entry_of(&low)).unwrap();
    r.insert(entry_of(&other)).unwrap();
    let tree = r.tree(1).unwrap();
    let root = Root {
        root: tree.root(),
        state: r.state(1).unwrap(),
        count: tree.len() as u64,
        trust: 3,
        base: None,
    };
    let t = E + E / 2 + 1;
    for id in [ids[0], ids[2], ids[3]] {
        let vote = RegistryRequest {
            vote: Some(Bytes(fake_record(&id, 1, root))),
            ..empty(op::VOTE)
        };
        b.handle(&vote, t);
    }
    let fetches: Vec<Outgoing> = b
        .poll(t)
        .into_iter()
        .filter(|(_, q)| q.op == op::FETCH)
        .collect();
    assert!(!fetches.is_empty());
    for (peer, q) in fetches {
        let mut regs = vec![high.clone(), other.clone()];
        regs.sort_by_key(registration_id);
        let page = RegistryResponse {
            regs: Some(regs),
            more: Some(false),
            ..ok()
        };
        let _ = b.answer(peer, &q, &page, t);
    }
    assert_eq!(b.registry().state(1), Ok(root.state));
    let held = b.registrations(1).unwrap();
    assert!(held.contains_key(&registration_id(&low)));
    assert!(held.contains_key(&registration_id(&other)));
    assert!(!held.contains_key(&registration_id(&high)));
    assert_eq!(b.kept_dropped(), 0);
}

#[test]
fn a_late_equivocation_does_not_split_anchors_on_the_base() {
    // spec: LP-31-R28, LP-31-R36, LP-31-R40
    // X is faulty. A and B sign root r of epoch 1; C, which holds a
    // registration X revealed to it alone, signs another. X sends its vote
    // for r to A only, so A has a quorum and seals epoch 1; it sends a vote
    // for a third root to B and C, then A passes X's vote for r on. B and C
    // see X sign two roots and form no quorum of their own, but take A's
    // certificate from a roots answer: every honest anchor ends on base 1,
    // and with X silent the three of them make later epochs final.
    let (ids, _, mut anchors) = net(4);
    let (ann, bob, cat, faulty) = (ids[0], ids[1], ids[2], ids[3]);
    let mut gone = anchors.remove(&faulty).unwrap();
    let held = reg(9, 1);
    gone.handle(&submit(&held), 0);
    anchors.get_mut(&cat).unwrap().handle(&submit(&held), 0);
    let at = E + E / 2;
    let mut votes = BTreeMap::new();
    for (id, anchor) in &mut anchors {
        let vote = anchor
            .poll(at)
            .into_iter()
            .find(|(_, q)| q.op == op::VOTE)
            .unwrap()
            .1;
        votes.insert(*id, vote);
    }
    let signed = anchors[&ann].signed()[&1];
    assert_eq!(anchors[&bob].signed()[&1], signed);
    assert_ne!(anchors[&cat].signed()[&1], signed);
    let forged = |root: Root| RegistryRequest {
        vote: Some(Bytes(fake_record(&faulty, 1, root))),
        ..empty(op::VOTE)
    };
    let (for_signed, for_other) = (forged(signed), forged(Root { count: 7, ..signed }));
    let deliver = |to: &mut Anchor, from: &[&RegistryRequest]| {
        for q in from {
            to.handle(q, at);
        }
    };
    deliver(
        anchors.get_mut(&ann).unwrap(),
        &[&votes[&bob], &votes[&cat], &for_signed],
    );
    assert_eq!(anchors[&ann].final_root(1), Some(signed));
    for id in [bob, cat] {
        let others: Vec<&RegistryRequest> = [ann, bob, cat]
            .iter()
            .filter(|o| **o != id)
            .map(|o| &votes[o])
            .collect();
        let to = anchors.get_mut(&id).unwrap();
        deliver(to, &others);
        deliver(to, &[&for_other, &for_signed]);
        assert_eq!(to.final_root(1), None);
    }
    // A sees the equivocation too: its certificate stands.
    deliver(anchors.get_mut(&ann).unwrap(), &[&for_other]);
    assert_eq!(anchors[&ann].final_root(1), Some(signed));
    // B and C ask A for the roots of epoch 1 and take its certificate.
    let roots = RegistryRequest {
        epoch: Some(1),
        ..empty(op::ROOTS)
    };
    let answer = anchors.get_mut(&ann).unwrap().handle(&roots, at).0.unwrap();
    for id in [bob, cat] {
        anchors
            .get_mut(&id)
            .unwrap()
            .answer(ann, &roots, &answer, at);
        assert_eq!(anchors[&id].final_root(1), Some(signed));
    }
    let mut rng = Rng(71);
    run(&mut anchors, at + 1..4 * E, &mut rng, &move |_, to| {
        *to == faulty
    });
    for anchor in anchors.values() {
        assert_eq!(anchor.registry().sealed(), Some(3));
        assert_eq!(anchor.final_root(2).map(|f| f.base), Some(Some(1)));
        assert!(!anchor.registry().holds(&entry_of(&held)));
    }
}

/// One holder submits `count` registrations of one document for epoch 1.
/// B is cut off until epoch `back`, while the others make every epoch
/// before it final; the signer it catches up from sends one registration
/// of that document, so B reaches the latest final root.
#[cfg(test)]
fn many_registrations_cost_one(count: u32, back: u64, seed: u64) {
    let (ids, _, mut anchors) = net(4);
    let away = ids[1];
    let first = reg(100, 1);
    let many: Vec<Registration> = (0..count)
        .map(|i| {
            let mut r = reg(100 + i, 1);
            r.n_doc = first.n_doc;
            r
        })
        .collect();
    for r in &many {
        anchors.get_mut(&ids[0]).unwrap().handle(&submit(r), 0);
    }
    let mut rng = Rng(seed);
    let cut = move |x: &Digest, y: &Digest| *x == away || *y == away;
    run(&mut anchors, 0..back * E, &mut rng, &cut);
    let last = back - 1;
    let root = anchors[&ids[0]].final_root(last).unwrap();
    assert_eq!(root.base, last.checked_sub(1).filter(|b| *b > 0));
    // Its signers hold them all, for proofs of every final epoch, but a
    // fetch as of the latest signing sends the active one alone.
    assert_eq!(
        anchors[&ids[0]].registrations(1).map(BTreeMap::len),
        Some(many.len())
    );
    assert_eq!(anchors[&away].final_root(1), None);
    let as_of = RegistryRequest {
        as_of: Some(last),
        ..range(op::FETCH, 1, [0; 32], 0)
    };
    let served = anchors.get_mut(&ids[0]).unwrap().handle(&as_of, back * E).0;
    assert_eq!(served.and_then(|r| r.regs).map(|r| r.len()), Some(1));
    run(&mut anchors, back * E..(back + 1) * E, &mut rng, &|_, _| {
        false
    });
    let caught = &anchors[&away];
    assert_eq!(caught.final_root(last), Some(root));
    assert_eq!(caught.registry().state(last), Ok(root.state));
    assert_eq!(caught.registrations(1).map(BTreeMap::len), Some(1));
}

#[test]
fn a_document_with_many_registrations_costs_a_catch_up_one() {
    // spec: LP-31-R37, LP-31-R41
    // More than a catch-up takes for one document, in an epoch after the
    // base of the root caught up to: served as active.
    many_registrations_cost_one(u32::try_from(MAX_CATCH_UP_PER_DOC).unwrap() + 1, 2, 73);
}

#[test]
fn a_document_with_more_registrations_than_a_catch_up_costs_one() {
    // spec: LP-31-R37, LP-31-R41
    // More than a whole catch-up takes, in an epoch up to the base of the
    // root caught up to: served as active in that base.
    many_registrations_cost_one(u32::try_from(MAX_CATCH_UP).unwrap() + 1, 3, 79);
}

#[test]
fn an_anchor_that_reached_a_final_root_before_signing_does_not_sign_it() {
    // spec: LP-31-R40, LP-31-R35
    // A's clock is behind: the others' votes make epoch 1 final, with A's
    // own root, before A's half-epoch mark. A seals it and, when its mark
    // comes, signs nothing for it, rather than a root based on itself.
    let (ids, _, mut anchors) = net(4);
    let ann = anchors.get_mut(&ids[0]).unwrap();
    let empty_root = {
        let r = Registry::new(E).unwrap();
        let tree = r.tree(1).unwrap();
        Root {
            root: tree.root(),
            state: r.state(1).unwrap(),
            count: 0,
            trust: 3,
            base: None,
        }
    };
    let early = E + 1;
    for id in &ids[1..] {
        let vote = RegistryRequest {
            vote: Some(Bytes(fake_record(id, 1, empty_root))),
            ..empty(op::VOTE)
        };
        ann.handle(&vote, early);
    }
    assert_eq!(ann.final_root(1), Some(empty_root));
    ann.poll(early);
    assert_eq!(ann.registry().sealed(), Some(1));
    let out = ann.poll(E + E / 2);
    assert!(out.iter().all(|(_, q)| q.op != op::VOTE));
    assert!(!ann.signed().contains_key(&1));
    // The next epoch it signs, on base 1.
    let out = ann.poll(2 * E + E / 2);
    assert!(out.iter().any(|(_, q)| q.op == op::VOTE));
    assert_eq!(ann.signed()[&2].base, Some(1));
}

#[test]
fn an_anchor_away_past_the_vote_window_catches_up_from_an_old_certificate() {
    // spec: LP-31-R28, LP-31-R37, LP-31-R41
    // B is cut off and holds a registration of epoch 1 the others never
    // see. A, C and D make epoch 1 final without it; then D fails and no
    // root is final for more than the vote window. When B comes back, the
    // votes of epoch 1 are long dropped, but A and C keep its certificate
    // and what they held when they signed it: B takes the certificate,
    // catches up from one of its signers, and A, B and C go on together.
    let (ids, _, mut anchors) = net(4);
    let (bob, dead) = (ids[1], ids[3]);
    anchors
        .get_mut(&bob)
        .unwrap()
        .handle(&submit(&reg(1, 1)), 0);
    let mut rng = Rng(83);
    let cut = move |x: &Digest, y: &Digest| *x == bob || *y == bob;
    run(&mut anchors, 0..2 * E, &mut rng, &cut);
    let first = anchors[&ids[0]].final_root(1).unwrap();
    assert_ne!(anchors[&bob].signed()[&1].state, first.state);
    let both = move |x: &Digest, y: &Digest| cut(x, y) || *x == dead || *y == dead;
    let back = carriage::CATCH_UP_EPOCHS + 4;
    run(&mut anchors, 2 * E..back * E, &mut rng, &both);
    assert!(anchors[&ids[0]].final_root(2).is_none());
    let down = move |x: &Digest, y: &Digest| *x == dead || *y == dead;
    run(&mut anchors, back * E..(back + 12) * E, &mut rng, &down);
    let caught = &anchors[&bob];
    assert_eq!(caught.final_root(1), Some(first));
    assert_eq!(caught.registry().state(1), Ok(first.state));
    let later = anchors[&ids[0]].final_root(back + 10).unwrap();
    assert!(later.base.is_some());
    for id in &ids[..3] {
        assert_eq!(anchors[id].final_root(back + 10), Some(later));
    }
}

#[test]
fn a_registration_is_verified_as_of_the_start_of_its_epoch() {
    // spec: LP-31-R16, LP-31-R9
    // The test verifier takes a registration only as of the start of the
    // epoch it names, as one whose document expires then would be. A holds
    // it from a submit; the others, cut off from A until after that start,
    // still take it from A before they sign, and it is in the final root.
    let (ids, _, mut anchors) = net(4);
    let ann = ids[0];
    let r = reg(3, 1);
    anchors.get_mut(&ann).unwrap().handle(&submit(&r), 0);
    assert!(anchors[&ann].registry().holds(&entry_of(&r)));
    let mut rng = Rng(89);
    let cut = move |x: &Digest, y: &Digest| *x == ann || *y == ann;
    run(&mut anchors, 0..E + 2, &mut rng, &cut);
    run(&mut anchors, E + 2..2 * E, &mut rng, &|_, _| false);
    let mut want = Registry::new(E).unwrap();
    want.insert(entry_of(&r)).unwrap();
    let root = want.tree(1).unwrap().root();
    for a in anchors.values() {
        assert_eq!(a.final_root(1).map(|f| f.root), Some(root));
    }
}

/// Makes `root` final for `epoch` at `ann` with forged votes of `others`.
#[cfg(test)]
fn finalize(ann: &mut Anchor, others: &[Digest], epoch: u64, root: Root, at: u64) {
    for id in others {
        let vote = RegistryRequest {
            vote: Some(Bytes(fake_record(id, epoch, root))),
            ..empty(op::VOTE)
        };
        ann.handle(&vote, at);
    }
    assert_eq!(ann.final_root(epoch), Some(root));
}

/// The root a registry holding `regs` gives for `epoch` on `base`.
#[cfg(test)]
fn root_of(regs: &[&Registration], epoch: u64, base: Option<u64>) -> Root {
    let mut r = Registry::new(E).unwrap();
    for reg in regs {
        r.insert(entry_of(reg)).unwrap();
    }
    let tree = r.tree(epoch).unwrap();
    Root {
        root: tree.root(),
        state: r.state(epoch).unwrap(),
        count: tree.len() as u64,
        trust: 3,
        base,
    }
}

#[test]
fn an_earlier_final_epoch_is_still_proved_after_a_replacement() {
    // spec: LP-31-R38, LP-31-R19
    // A document registers in epoch 1 and again a cooldown later, in
    // epoch k; both epochs become final and A seals k. A still proves the
    // first commitment against the root of epoch 1.
    let (ids, _, mut anchors) = net(4);
    let ann = anchors.get_mut(&ids[0]).unwrap();
    let old = reg(1, 1);
    let k = 1 + COOLDOWN.div_ceil(E);
    let mut new = reg(2, k);
    new.n_doc = old.n_doc;
    ann.handle(&submit(&old), 0);
    finalize(ann, &ids[1..], 1, root_of(&[&old], 1, None), E + 1);
    ann.poll(E + 1);
    assert_eq!(ann.registry().sealed(), Some(1));
    ann.handle(&submit(&new), (k - 1) * E);
    let later = root_of(&[&old, &new], k, Some(1));
    finalize(ann, &ids[1..], k, later, k * E + 1);
    ann.poll(k * E + 1);
    assert_eq!(ann.registry().sealed(), Some(k));
    for (epoch, c) in [(1, old.c), (k, new.c)] {
        let prove = RegistryRequest {
            epoch: Some(epoch),
            key: Some(old.n_doc),
            ..empty(op::PROVE)
        };
        let answer = ann.handle(&prove, k * E + 2).0.unwrap();
        assert_eq!(answer.status, status::OK);
        assert_eq!(answer.leaf_value, Some(c));
    }
}

#[test]
fn a_catch_up_whose_target_was_superseded_meanwhile_seals_nothing() {
    // spec: LP-31-R40, LP-31-R37
    // B holds x and starts catching up to the final root of epoch 1, which
    // lacks it. Before the signer answers, epoch 2 becomes final on no
    // base, superseding epoch 1: the answer seals nothing, and B catches up
    // to epoch 2 instead.
    let (ids, _, mut anchors) = net(4);
    let bob = anchors.get_mut(&ids[1]).unwrap();
    let x = reg(5, 1);
    bob.handle(&submit(&x), 0);
    bob.poll(E + E / 2);
    let others = [ids[0], ids[2], ids[3]];
    let at = E + E / 2 + 1;
    finalize(bob, &others, 1, root_of(&[], 1, None), at);
    let fetches: Vec<Outgoing> = bob
        .poll(at)
        .into_iter()
        .filter(|(_, q)| q.op == op::FETCH)
        .collect();
    assert_eq!(fetches.len(), 1);
    let later = 2 * E + 1;
    finalize(bob, &others, 2, root_of(&[], 2, None), later);
    let empty_page = RegistryResponse {
        regs: Some(Vec::new()),
        more: Some(false),
        ..ok()
    };
    for (peer, q) in &fetches {
        bob.answer(*peer, q, &empty_page, later);
    }
    assert_eq!(bob.registry().sealed(), None);
    assert!(!bob.canonical(1));
    let again: Vec<Outgoing> = bob
        .poll(later)
        .into_iter()
        .filter(|(_, q)| q.op == op::FETCH)
        .collect();
    assert_eq!(
        again.iter().map(|(_, q)| q.as_of).collect::<Vec<_>>(),
        vec![Some(2), Some(2)]
    );
}

#[test]
fn an_anchor_back_after_a_long_gap_proves_epochs_from_before_it() {
    // spec: LP-31-R38, LP-31-R36, LP-31-R40
    // B seals epoch 2, holding a registration of epoch 1, then is off for
    // many epochs, all final elsewhere, one with a registration it lacks.
    // Back, it catches up from the gap's start, settling epochs whose roots
    // it never learned; it still asks for the missing base, root by root,
    // so epoch 2 is on the chain again and B proves against it.
    let (ids, _, mut anchors) = net(4);
    let bob = ids[1];
    let r = reg(4, 1);
    anchors.get_mut(&ids[0]).unwrap().handle(&submit(&r), 0);
    let mut rng = Rng(97);
    run(&mut anchors, 0..3 * E, &mut rng, &|_, _| false);
    assert_eq!(anchors[&bob].registry().sealed(), Some(2));
    let gap = carriage::CATCH_UP_EPOCHS - 4;
    // B is off: it neither polls nor hears anything.
    let mut off = BTreeMap::new();
    off.insert(bob, anchors.remove(&bob).unwrap());
    let to_bob = move |_: &Digest, y: &Digest| *y == bob;
    run(&mut anchors, 3 * E..4 * E, &mut rng, &to_bob);
    let late = reg(5, 5);
    anchors
        .get_mut(&ids[0])
        .unwrap()
        .handle(&submit(&late), 4 * E);
    run(&mut anchors, 4 * E..gap * E, &mut rng, &to_bob);
    anchors.append(&mut off);
    run(&mut anchors, gap * E..(gap + 5) * E, &mut rng, &|_, _| {
        false
    });
    let b = anchors.get_mut(&bob).unwrap();
    assert!(b.registry().holds(&entry_of(&late)));
    assert!(b.registry().sealed() > Some(gap));
    assert!(b.canonical(2));
    let prove = RegistryRequest {
        epoch: Some(2),
        key: Some(r.n_doc),
        ..empty(op::PROVE)
    };
    let answer = b.handle(&prove, (gap + 5) * E).0.unwrap();
    assert_eq!(answer.status, status::OK);
    assert_eq!(answer.leaf_value, Some(r.c));
}
