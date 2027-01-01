//! Signed epoch roots and finality at two thirds of the anchor set
//! (LP-31-R26 to R28).

use love_crypto::sig::{CompositeAlg, CompositeSigningKey, MlDsaSigningKey, SoftwareEcdsa};
use love_proto::{
    cose,
    dht::node_id,
    records::{CompositeKey, EpochRoot, Header},
    schema::Bytes,
};
use love_zk::epoch::{self, AnchorSet, EpochError, Finality, Root};

type Key = CompositeSigningKey<SoftwareEcdsa>;

const NET: [u8; 32] = [5; 32];

#[cfg(test)]
fn signer(alg: CompositeAlg, seed: u8) -> Key {
    let mut scalar = [seed; 48];
    scalar[0] = 1;
    CompositeSigningKey::new(
        alg,
        MlDsaSigningKey::from_seed(alg.level(), &[seed; 32]),
        SoftwareEcdsa::from_scalar(alg.curve(), &scalar).unwrap(),
    )
    .unwrap()
}

#[cfg(test)]
fn anchor(seed: u8) -> Key {
    signer(CompositeAlg::MlDsa65P384, seed)
}

#[cfg(test)]
fn key(k: &Key) -> CompositeKey {
    CompositeKey {
        alg: cose::sig_alg_id(k.alg()),
        pk: Bytes(k.public_key().as_bytes().to_vec()),
    }
}

#[cfg(test)]
fn set(anchors: &[Key]) -> AnchorSet {
    AnchorSet::new(&anchors.iter().map(key).collect::<Vec<_>>())
}

#[cfg(test)]
fn root(b: u8) -> Root {
    Root {
        root: [b; 32],
        count: u64::from(b),
        trust: 3,
        base: None,
        state: [0; 32],
    }
}

#[cfg(test)]
fn vote(k: &Key, epoch: u64, r: Root) -> Vec<u8> {
    epoch::sign(k, &NET, epoch, r).unwrap()
}

#[test]
fn an_anchor_signs_its_root_with_its_node_key() {
    // spec: LP-31-R26
    let a = anchor(1);
    let s = set(std::slice::from_ref(&a));
    let env = vote(&a, 7, root(1));
    assert_eq!(
        epoch::check(&s, &NET, &env),
        Ok((7, node_id(&key(&a)), root(1)))
    );
    let r: EpochRoot = cose::verify(&a.public_key(), &NET, &env).unwrap();
    assert_eq!((r.hdr.v, r.hdr.seq, r.hdr.exp), (epoch::VERSION, 0, None));
    assert_eq!(r.anchor, node_id(&key(&a)));
    // spec: LP-31-R40
    // A root building on an earlier final epoch checks; one naming its own
    // epoch or a later one as its base does not.
    let on = |base| Root {
        base: Some(base),
        state: [0; 32],
        ..root(1)
    };
    assert_eq!(
        epoch::check(&s, &NET, &vote(&a, 7, on(6))).map(|v| v.2),
        Ok(on(6))
    );
    for base in [7, 8] {
        assert_eq!(
            epoch::check(&s, &NET, &vote(&a, 7, on(base))),
            Err(EpochError::Malformed)
        );
    }
    // A key outside the node-key profile cannot sign.
    let wrong = signer(CompositeAlg::MlDsa87P384, 1);
    assert_eq!(epoch::sign(&wrong, &NET, 7, root(1)), Err(EpochError::Key));
}

/// A record signed by `k` with the fields `f` changes.
#[cfg(test)]
fn crafted(k: &Key, f: impl FnOnce(&mut EpochRoot)) -> Vec<u8> {
    let mut r = EpochRoot {
        hdr: Header {
            v: epoch::VERSION,
            net: NET,
            seq: 0,
            exp: None,
        },
        epoch: 7,
        root: [1; 32],
        count: 1,
        trust: 3,
        base: None,
        state: [0; 32],
        anchor: node_id(&key(k)),
    };
    f(&mut r);
    cose::sign(k, &NET, &r).unwrap()
}

#[test]
fn malformed_and_foreign_records_are_refused() {
    // spec: LP-31-R26, LP-31-R28
    let (a, b, c) = (anchor(1), anchor(2), anchor(3));
    let s = set(&[anchor(1), anchor(2)]);
    assert!(epoch::check(&s, &NET, &crafted(&a, |_| ())).is_ok());
    for (env, err) in [
        (vec![0xa0], EpochError::Malformed),
        (
            cose::sign(
                &a,
                &NET,
                &Header {
                    v: 1,
                    net: NET,
                    seq: 0,
                    exp: None,
                },
            )
            .unwrap(),
            EpochError::Malformed,
        ),
        (crafted(&a, |r| r.hdr.v = 2), EpochError::Header),
        (crafted(&a, |r| r.hdr.net = [6; 32]), EpochError::Header),
        (crafted(&a, |r| r.hdr.seq = 1), EpochError::Header),
        (crafted(&a, |r| r.hdr.exp = Some(1)), EpochError::Header),
        (crafted(&c, |_| ()), EpochError::Stranger),
        // Signed by a, naming b: the signature does not verify under b.
        (
            crafted(&a, |r| r.anchor = node_id(&key(&b))),
            EpochError::Signature,
        ),
        // Signed for another network, with this network in the header.
        (
            cose::sign(
                &a,
                &[6; 32],
                &EpochRoot {
                    hdr: Header {
                        v: epoch::VERSION,
                        net: NET,
                        seq: 0,
                        exp: None,
                    },
                    epoch: 7,
                    root: [1; 32],
                    count: 1,
                    trust: 3,
                    base: None,
                    state: [0; 32],
                    anchor: node_id(&key(&a)),
                },
            )
            .unwrap(),
            EpochError::Signature,
        ),
    ] {
        assert_eq!(epoch::check(&s, &NET, &env), Err(err));
    }
    for (e, code) in [
        (EpochError::Malformed, "malformed"),
        (EpochError::Header, "bad-header"),
        (EpochError::Stranger, "stranger"),
        (EpochError::Signature, "bad-signature"),
        (EpochError::Key, "bad-key"),
    ] {
        assert_eq!(e.to_string(), code);
    }
}

#[test]
fn quorum_is_more_than_two_thirds() {
    // spec: LP-31-R27, LP-31-R28
    let keys = (1..=6).map(anchor).collect::<Vec<_>>();
    for (n, q) in [(1, 1), (2, 2), (3, 3), (4, 3), (5, 4), (6, 5)] {
        let s = set(&keys[..n]);
        assert_eq!((s.len(), s.quorum()), (n, q));
        let mut f = Finality::new(s, NET);
        for (i, k) in keys[..q].iter().enumerate() {
            assert_eq!(f.final_root(9, 3), None, "n {n}, {i} votes");
            assert_eq!(f.add(&vote(k, 9, root(1)), u64::MAX), Ok(9));
        }
        assert_eq!(f.final_root(9, 3), Some(root(1)), "n {n}");
    }
    let empty = AnchorSet::new(&[]);
    assert!(empty.is_empty());
    assert_eq!(empty.quorum(), 1);
    // Keys outside the profile are left out of a set.
    let wrong = signer(CompositeAlg::MlDsa87P384, 1);
    assert_eq!(AnchorSet::new(&[key(&wrong), key(&keys[0])]).len(), 1);
    assert!(set(&keys[..1]).contains(&node_id(&key(&keys[0]))));
    assert!(!set(&keys[..1]).contains(&node_id(&key(&keys[1]))));
}

#[test]
fn votes_count_once_per_anchor_and_equivocators_not_at_all() {
    // spec: LP-31-R28
    let keys = (1..=4).map(anchor).collect::<Vec<_>>();
    let mut f = Finality::new(set(&keys), NET);
    assert_eq!(f.set().quorum(), 3);
    // One anchor sending its vote twice counts once.
    f.add(&vote(&keys[0], 9, root(1)), u64::MAX).unwrap();
    f.add(&vote(&keys[0], 9, root(1)), u64::MAX).unwrap();
    f.add(&vote(&keys[1], 9, root(1)), u64::MAX).unwrap();
    assert_eq!(f.final_root(9, 3), None);
    // An anchor that signs two roots counts for neither in a new quorum.
    f.add(&vote(&keys[2], 9, root(2)), u64::MAX).unwrap();
    f.add(&vote(&keys[2], 9, root(1)), u64::MAX).unwrap();
    assert_eq!(f.final_root(9, 3), None);
    f.add(&vote(&keys[3], 9, root(1)), u64::MAX).unwrap();
    assert_eq!(f.final_root(9, 3), Some(root(1)));
    // An anchor's further roots for an epoch are not kept: two rule it out.
    assert_eq!(f.held(), 5);
    f.add(&vote(&keys[2], 9, root(3)), u64::MAX).unwrap();
    assert_eq!(f.held(), 5);
    assert_eq!(f.final_root(9, 3), Some(root(1)));
    // The records that make it final, its signers, and every record held.
    let ids: Vec<_> = keys.iter().map(|k| node_id(&key(k))).collect();
    let (r, quorum) = f.quorum(9, 3).unwrap();
    assert_eq!((r, quorum.len()), (root(1), 3));
    let mut signers = f.signers(9, &root(1));
    signers.sort_unstable();
    let mut honest = vec![ids[0], ids[1], ids[3]];
    honest.sort_unstable();
    assert_eq!(signers, honest);
    // Signatures are randomized: the records held are the ones received.
    let records = f.records(9);
    assert_eq!(records.len(), 5);
    assert!(quorum.iter().all(|q| records.contains(q)));
    // A vote counts while its anchor signed one root; an equivocator's
    // do not, nor any of another epoch.
    assert!(quorum.iter().all(|q| f.counts(9, q)));
    assert_eq!(records.iter().filter(|r| f.counts(9, r)).count(), 3);
    assert!(!f.counts(8, &quorum[0]));
    assert!(!f.counts(9, b"not a record"));
    // A record signed again over the same root, other bytes, counts too.
    let again = vote(&keys[0], 9, root(1));
    assert!(!records.contains(&again));
    assert!(f.counts(9, &again));
    assert!(f.signers(8, &root(1)).is_empty() && f.records(8).is_empty());
    assert_eq!(f.quorum(8, 3), None);
    // Votes must agree on the count and the trust-list state too.
    let mut g = Finality::new(set(&keys), NET);
    g.add(&vote(&keys[0], 9, root(1)), u64::MAX).unwrap();
    g.add(
        &vote(
            &keys[1],
            9,
            Root {
                count: 9,
                ..root(1)
            },
        ),
        u64::MAX,
    )
    .unwrap();
    g.add(
        &vote(
            &keys[2],
            9,
            Root {
                trust: 4,
                ..root(1)
            },
        ),
        u64::MAX,
    )
    .unwrap();
    assert_eq!(g.final_root(9, 3), None);
    // A vote for an epoch that has not started is refused, so a faulty
    // anchor cannot fill memory with future epochs.
    assert_eq!(
        g.add(&vote(&keys[3], 10, root(1)), 9),
        Err(EpochError::Early)
    );
    assert_eq!(g.add(&vote(&keys[3], 9, root(1)), 9), Ok(9));
    assert_eq!(EpochError::Early.to_string(), "early-epoch");
    // A stranger's vote does not count.
    let stranger = anchor(9);
    assert_eq!(
        g.add(&vote(&stranger, 9, root(1)), u64::MAX),
        Err(EpochError::Stranger)
    );
    assert_eq!(g.final_root(9, 3), None);
    // A root naming another reference trust-list state is not final.
    assert_eq!(f.final_root(9, 4), None);
    // Epochs are separate.
    for k in &keys[..3] {
        f.add(&vote(k, 12, root(5)), u64::MAX).unwrap();
    }
    f.add(&vote(&keys[0], 15, root(6)), u64::MAX).unwrap();
    assert_eq!(f.final_root(10, 3), None);
    assert_eq!(f.final_root(12, 3), Some(root(5)));
    // Old epochs can be dropped once a later one is final.
    assert_eq!(f.held(), 9);
    f.forget_before(12);
    assert_eq!(f.held(), 4);
    // Forgotten epochs take no new votes, and the floor never goes back.
    assert_eq!(
        f.add(&vote(&keys[3], 11, root(5)), u64::MAX),
        Err(EpochError::Stale)
    );
    f.forget_before(3);
    assert_eq!(
        f.add(&vote(&keys[3], 11, root(5)), u64::MAX),
        Err(EpochError::Stale)
    );
    assert_eq!(f.add(&vote(&keys[3], 12, root(5)), u64::MAX), Ok(12));
    assert_eq!(f.held(), 5);
    assert_eq!(EpochError::Stale.to_string(), "stale-epoch");
    // The latest certificate before the floor is kept: it may be a base.
    assert_eq!(f.final_root(9, 3), Some(root(1)));
    assert_eq!(f.final_root(12, 3), Some(root(5)));
    assert_eq!(f.epochs(), vec![9, 12, 15]);
}

#[test]
fn a_certificate_stands_whatever_its_signers_sign_later() {
    // spec: LP-31-R28, LP-31-R36
    let keys = (1..=4).map(anchor).collect::<Vec<_>>();
    let mut f = Finality::new(set(&keys), NET);
    let records: Vec<Vec<u8>> = keys[..3].iter().map(|k| vote(k, 9, root(1))).collect();
    for r in &records {
        f.add(r, u64::MAX).unwrap();
    }
    assert_eq!(f.final_root(9, 3), Some(root(1)));
    // One of its signers equivocates afterwards: the root stays final, and
    // the certificate's records come first among those served.
    let other = vote(&keys[2], 9, root(2));
    f.add(&other, u64::MAX).unwrap();
    assert_eq!(f.final_root(9, 3), Some(root(1)));
    let sorted = |mut v: Vec<Vec<u8>>| {
        v.sort();
        v
    };
    assert_eq!(sorted(f.quorum(9, 3).unwrap().1), sorted(records.clone()));
    assert_eq!(sorted(f.records(9)[..3].to_vec()), sorted(records.clone()));
    assert_eq!(f.records(9).len(), 4);
    // Another anchor that saw the equivocation first forms no new quorum,
    // but takes the certificate when it is sent whole.
    let mut g = Finality::new(set(&keys), NET);
    for r in [&records[0], &records[1], &other, &records[2]] {
        g.add(r, u64::MAX).unwrap();
    }
    assert_eq!(g.final_root(9, 3), None);
    // Too few, of another epoch, of two roots, one anchor twice, or for an
    // epoch not started: no certificate.
    let twice = vote(&keys[0], 9, root(1));
    for (epoch, sent, started) in [
        (9, vec![records[0].clone(), records[1].clone()], 9),
        (8, records.clone(), 9),
        (
            9,
            vec![records[0].clone(), records[1].clone(), other.clone()],
            9,
        ),
        (9, vec![records[0].clone(), twice, records[1].clone()], 9),
        (9, records.clone(), 8),
        (9, vec![b"junk".to_vec(), records[0].clone()], 9),
    ] {
        assert!(!g.certify(epoch, &sent, started));
    }
    assert_eq!(g.final_root(9, 3), None);
    assert!(g.certify(9, &f.records(9), 9));
    assert_eq!(g.quorum(9, 3), f.quorum(9, 3));
    assert!(g.certify(9, &[], 9));
    // A certificate is taken for an epoch before the floor too, and the
    // latest of those is kept, the others dropped.
    let mut h = Finality::new(set(&keys), NET);
    h.forget_before(20);
    let old = |e| {
        keys[..3]
            .iter()
            .map(|k| vote(k, e, root(1)))
            .collect::<Vec<_>>()
    };
    assert_eq!(h.add(&old(5)[0], 30), Err(EpochError::Stale));
    assert!(h.certify(5, &old(5), 30));
    assert!(h.certify(7, &old(7), 30));
    let mut sealed_at_5 = h.clone();
    h.forget_before(20);
    assert_eq!(h.final_root(5, 3), None);
    assert_eq!(h.final_root(7, 3), Some(root(1)));
    assert_eq!(h.epochs(), vec![7]);
    // But the one of the sealed base is kept too, with its signers.
    sealed_at_5.keep(Some(5));
    sealed_at_5.forget_before(20);
    assert_eq!(sealed_at_5.final_root(5, 3), Some(root(1)));
    assert_eq!(sealed_at_5.epochs(), vec![5, 7]);
    let ids: Vec<_> = keys[..3].iter().map(|k| node_id(&key(k))).collect();
    let mut want = ids.clone();
    want.sort_unstable();
    assert_eq!(sealed_at_5.signers(5, &root(1)), want);
    assert!(sealed_at_5.signers(5, &root(2)).is_empty());
}

#[test]
fn the_genesis_keys_are_the_anchor_set() {
    // spec: LP-33-R26, LP-31-R27
    let g = love_zk::mainnet::genesis().unwrap();
    let set = AnchorSet::of(&g);
    assert_eq!(set.len(), g.anchors.keys.len());
    assert!(!set.is_empty());
}

static CHECKS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn counting(
    s: &AnchorSet,
    n: &love_proto::records::NetworkId,
    e: &[u8],
) -> Result<(u64, love_proto::records::Digest, Root), EpochError> {
    CHECKS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    epoch::check(s, n, e)
}

#[test]
fn a_record_held_is_not_checked_again() {
    // spec: LP-31-R36
    let keys: Vec<Key> = (1..=4).map(anchor).collect();
    let mut f = Finality::with_check(set(&keys), NET, counting);
    let v = vote(&keys[0], 2, root(1));
    assert_eq!(f.add(&v, 2), Ok(2));
    assert_eq!(f.add(&v, 2), Ok(2));
    assert_eq!(CHECKS.load(std::sync::atomic::Ordering::SeqCst), 1);
    // Another signature of the same vote is checked, but not kept.
    let w = vote(&keys[0], 2, root(1));
    assert_ne!(v, w);
    assert_eq!(f.add(&w, 2), Ok(2));
    assert_eq!(f.add(&w, 2), Ok(2));
    assert_eq!(CHECKS.load(std::sync::atomic::Ordering::SeqCst), 3);
    assert_eq!(f.held(), 1);
    // Once its epoch is forgotten, it is refused like any other.
    f.forget_before(3);
    assert_eq!(f.add(&v, 3), Err(EpochError::Stale));
    assert_eq!(CHECKS.load(std::sync::atomic::Ordering::SeqCst), 4);
}
