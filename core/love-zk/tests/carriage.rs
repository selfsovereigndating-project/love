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
        self, Anchor, FETCH_WHOLE, ID_BITS, MAX_RESPONSE, Outgoing, halves, in_range, op,
        registration_id, status, sum, valid_request, valid_response,
    },
    epoch::{AnchorSet, EpochError, Finality, Root},
    registry::{Entry, NEVER, Registry},
    smt::{self, End},
};

const NET: NetworkId = [5; 32];
const E: u64 = 16;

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
    let rest = env.get(40..88).ok_or(EpochError::Malformed)?;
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
        issuer: None,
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
        (
            Box::new(|r: &Registration, _| (r.reg.sys == 0).then(|| entry_of(r))),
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
    while !out.is_empty() {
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
    let [lo, hi] = halves(&p, 3);
    assert_eq!((lo[0], hi[0]), (0b1010_0000, 0b1011_0000));
    let [_, last] = halves(&[0; 32], 255);
    assert_eq!(last[31], 1);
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
        vote: Some(Bytes(vec![1])),
        key: Some([0; 32]),
    };
    let good = [
        submit(&reg(1, 1)),
        range(op::SUM, 1, [0; 32], 0),
        range(op::FETCH, 1, [0; 32], 0),
        RegistryRequest {
            after: Some([9; 32]),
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
    assert_eq!(a.registrations(1).map(BTreeMap::len), Some(1));
    // The next one goes on to the next peers in turn; the largest allowed
    // registration is kept.
    let (resp, out) = a.handle(&submit(&sized(6, 1, carriage::MAX_REGISTRATION)), 4);
    assert_eq!(resp.map(|r| r.status), Some(status::OK));
    let next: Vec<Digest> = out.iter().map(|(p, _)| *p).collect();
    assert_eq!(next[1..], to[..2]);
    assert!(!to.contains(&next[0]));
    assert_eq!(a.registrations(1).map(BTreeMap::len), Some(2));
    let mut forged = reg(2, 1);
    forged.reg.sys = 1;
    let mut huge = reg(5, 1);
    huge.reg.pi = Bytes(vec![0; carriage::MAX_REGISTRATION]);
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
    // A fetch of the low half: only what verifies, names the epoch and
    // lies in the range is kept.
    let good = reg_with_bit(1, false, 0);
    let mut forged = reg_with_bit(1, false, 100);
    forged.reg.pi = Bytes(vec![1]);
    forged.reg.sys = 1;
    let other_epoch = reg_with_bit(2, false, 200);
    let outside = reg_with_bit(1, true, 300);
    let mut huge = reg_with_bit(1, false, 400);
    huge.reg.pi = Bytes(vec![0; carriage::MAX_REGISTRATION]);
    let low = range(op::FETCH, 1, [0; 32], 1);
    let forged_id = registration_id(&forged);
    let page = RegistryResponse {
        regs: Some(vec![good.clone(), forged, other_epoch, outside, huge]),
        more: Some(true),
        ..ok()
    };
    let out = a.answer(peer, &low, &page, 0);
    let next = RegistryRequest {
        after: Some(forged_id),
        ..low.clone()
    };
    assert_eq!(out, vec![(peer, next)]);
    let held = a.registrations(1).unwrap();
    assert_eq!(
        held.keys().copied().collect::<Vec<_>>(),
        vec![registration_id(&good)]
    );
    assert_eq!(a.registrations(2), None);
    let done = RegistryResponse {
        regs: Some(Vec::new()),
        more: Some(true),
        ..ok()
    };
    assert!(a.answer(peer, &low, &done, 0).is_empty());
}

#[test]
fn an_anchor_signs_once_half_an_epoch_in() {
    // spec: LP-31-R35
    let (ids, set, mut anchors) = net(4);
    let a = anchors.get_mut(&ids[0]).unwrap();
    let ops = |out: &[Outgoing]| out.iter().map(|(_, q)| q.op).collect::<Vec<_>>();
    assert_eq!(ops(&a.poll(E + E / 2 - 1)), vec![op::SUM, op::SUM]);
    assert!(a.signed().is_empty());
    let out = a.poll(E + E / 2);
    let votes: Vec<&Outgoing> = out.iter().filter(|(_, q)| q.op == op::VOTE).collect();
    assert_eq!(votes.len(), 3);
    assert!(votes.iter().all(|(p, _)| *p != ids[0]));
    assert_eq!(a.signed().keys().copied().collect::<Vec<_>>(), vec![1]);
    assert_eq!(a.registry().sealed(), Some(1));
    // Signed: no more sums or votes for epoch 1, but roots until final.
    let out = a.poll(E + E / 2 + 1);
    assert_eq!(ops(&out), vec![op::SUM, op::ROOTS]);
    assert_eq!(out[0].1.epoch, Some(2));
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

/// Brings `to` the votes the anchors `from` hold for epochs 1 and 2.
#[cfg(test)]
fn bring_votes(anchors: &mut BTreeMap<Digest, Anchor>, from: &[Digest], to: Digest, now: u64) {
    for id in from {
        let roots = |e| RegistryRequest {
            epoch: Some(e),
            ..empty(op::ROOTS)
        };
        for e in [1, 2] {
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

#[test]
fn a_cut_off_anchor_catches_up_to_the_final_roots() {
    // spec: LP-31-R37, LP-31-R29
    let (ids, mut anchors, regs, mut rng) = partitioned();
    let d = ids[3];
    let now = 2 * E + E / 2 + 1;
    // Votes reach it; it fetches epochs 1 and 2 from one anchor that
    // signed the final root of epoch 2, once at a time.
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
    let (one, two) = (fetches[0].1.clone(), fetches[1].1.clone());
    x.answer(peer, &one, &nothing, now);
    x.answer(peer, &two, &nothing, now);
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
    let ones: Vec<Registration> = regs.iter().filter(|r| r.epoch == 1).cloned().collect();
    let mut twos: Vec<Registration> = regs.iter().filter(|r| r.epoch == 2).cloned().collect();
    let mut again = reg(99, 2);
    again.n_doc = regs[0].n_doc;
    twos.push(again);
    let (one, two) = (fetches[0].1.clone(), fetches[1].1.clone());
    let peer = fetches[0].0;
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
