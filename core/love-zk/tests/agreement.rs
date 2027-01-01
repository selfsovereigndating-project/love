//! Agreement on each registry epoch (ADR-0012): header IDs, the history
//! range, proposers, votes, certificates and prove answers (LP-31-R26 to
//! R28, R38, R43, R45, R49, R53).

use love_crypto::{
    hash::blake3,
    sig::{CompositeAlg, CompositeSigningKey, MlDsaSigningKey, SoftwareEcdsa},
};
use love_proto::{
    Record, cose,
    dht::node_id,
    records::{
        CompositeKey, EpochHeader, EpochRoot, Header, RegistryPrecommit, RegistryPrevote,
        RegistryProposal,
    },
    schema::Bytes,
};
use love_zk::{
    agreement::{
        self, AgreementError, History, Inclusion, Kind, PeerCheck, Position, ProveAnswer, Resume,
        Step, Vote, certify, check_proposal, check_prove, check_vote, first_epoch, history_prove,
        history_root, history_verify, inclusion, peer_check, proposer, resume, sign_proposal,
        sign_vote, value_id,
    },
    epoch::AnchorSet,
    smt::{End, Proof, Tree},
};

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
fn node(k: &Key) -> [u8; 32] {
    node_id(&key(k))
}

#[cfg(test)]
fn set(anchors: &[Key]) -> AnchorSet {
    AnchorSet::new(&anchors.iter().map(key).collect::<Vec<_>>())
}

#[cfg(test)]
fn d(seed: u8) -> [u8; 32] {
    blake3(&[seed])
}

#[cfg(test)]
fn header(epoch: u64) -> EpochHeader {
    EpochHeader {
        epoch,
        prev: Some(d(1)),
        history: d(2),
        trust: 3,
        policy: 0,
        set: d(4),
        taken: 5,
        root: d(6),
        count: 7,
        state: d(8),
    }
}

#[cfg(test)]
fn precommit(k: &Key, epoch: u64, round: u64, value: Option<[u8; 32]>) -> Vec<u8> {
    sign_vote(k, &NET, Kind::Precommit, epoch, round, value, 0).unwrap()
}

#[test]
fn a_header_is_named_by_the_hash_of_its_encoding() {
    // spec: LP-31-R43
    let h = header(9);
    let mut bytes = b"love/v1/epoch-header".to_vec();
    bytes.extend_from_slice(&h.encode());
    assert_eq!(value_id(&h), blake3(&bytes));
    let first = EpochHeader {
        prev: None,
        ..h.clone()
    };
    assert_ne!(value_id(&first), value_id(&h));
    assert_ne!(value_id(&header(10)), value_id(&h));
}

#[test]
fn the_first_epoch_is_the_first_to_start_at_or_after_the_genesis() {
    // spec: LP-31-R53
    assert_eq!(first_epoch(0, 10), Some(0));
    assert_eq!(first_epoch(10, 10), Some(1));
    assert_eq!(first_epoch(11, 10), Some(2));
    assert_eq!(first_epoch(19, 10), Some(2));
    assert_eq!(first_epoch(20, 10), Some(2));
    assert_eq!(first_epoch(5, 0), None);
    assert_eq!(first_epoch(u64::MAX, 1), Some(u64::MAX));
    // spec: LP-31-R18
    // An epoch whose start does not fit in 64 bits does not exist.
    assert_eq!(first_epoch(u64::MAX, 2), None);
    assert_eq!(first_epoch(u64::MAX - 1, 2), Some(u64::MAX / 2));
}

/// The leaf and node hashes of LP-31-R49, written out again.
#[cfg(test)]
fn leaf(v: &[u8; 32]) -> [u8; 32] {
    blake3(&[b"love/v1/history-leaf".as_slice(), v].concat())
}

#[cfg(test)]
fn pair(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    blake3(&[b"love/v1/history-node".as_slice(), l, r].concat())
}

#[test]
fn the_history_root_covers_the_trees_of_the_binary_digits() {
    // spec: LP-31-R49
    let mut empty = b"love/v1/history-root".to_vec();
    empty.extend_from_slice(&[0; 8]);
    assert_eq!(History::new().root(), blake3(&empty));
    assert_eq!(history_root(0, &[]), blake3(&empty));
    assert!(History::new().is_empty());
    let ids: Vec<[u8; 32]> = (10..17).map(d).collect();
    let mut h = History::default();
    for id in &ids[..3] {
        h.push(id);
    }
    assert!(!h.is_empty());
    assert_eq!(h.len(), 3);
    // Three value IDs: a tree of two, then one of one.
    let peaks = vec![pair(&leaf(&ids[0]), &leaf(&ids[1])), leaf(&ids[2])];
    assert_eq!(h.peaks(), peaks);
    let mut bytes = b"love/v1/history-root".to_vec();
    bytes.extend_from_slice(&3_u64.to_be_bytes());
    bytes.extend_from_slice(&peaks[0]);
    bytes.extend_from_slice(&peaks[1]);
    assert_eq!(h.root(), blake3(&bytes));
    for id in &ids[3..] {
        h.push(id);
    }
    // Seven: trees of four, two and one.
    let four = pair(
        &pair(&leaf(&ids[0]), &leaf(&ids[1])),
        &pair(&leaf(&ids[2]), &leaf(&ids[3])),
    );
    let seven = vec![four, pair(&leaf(&ids[4]), &leaf(&ids[5])), leaf(&ids[6])];
    assert_eq!(h.peaks(), seven);
    assert_eq!(h.root(), history_root(7, &seven));
    // A state-synced anchor rebuilds the history from its peaks
    // (LP-31-R50), and goes on from there.
    let mut synced = History::from_peaks(7, &seven).unwrap();
    assert_eq!(synced, h);
    assert_eq!(History::from_peaks(7, &seven[..2]), None);
    assert_eq!(History::from_peaks(6, &seven), None);
    assert_eq!(History::from_peaks(0, &[]), Some(History::new()));
    synced.push(&d(17));
    h.push(&d(17));
    assert_eq!(synced, h);
    // Eight: one tree of eight.
    let upper = pair(
        &pair(&leaf(&ids[4]), &leaf(&ids[5])),
        &pair(&leaf(&ids[6]), &leaf(&d(17))),
    );
    assert_eq!(h.peaks(), vec![pair(&four, &upper)]);
}

#[test]
fn every_value_id_of_a_history_is_proved_against_its_root() {
    // spec: LP-31-R49
    for m in 1..=9_u64 {
        let ids: Vec<[u8; 32]> = (0..m).map(|i| d(100 + u8::try_from(i).unwrap())).collect();
        let mut h = History::new();
        for id in &ids {
            h.push(id);
        }
        let root = h.root();
        for j in 0..m {
            let proof = history_prove(&ids, j).unwrap();
            let id = &ids[usize::try_from(j).unwrap()];
            assert!(history_verify(id, j, m, &proof, &root), "m {m} j {j}");
            // Another value, position, count or root does not verify.
            assert!(!history_verify(&d(1), j, m, &proof, &root));
            if m > 1 {
                assert!(!history_verify(id, (j + 1) % m, m, &proof, &root));
            }
            assert!(!history_verify(id, j, m + 1, &proof, &root));
            assert!(!history_verify(id, j, m, &proof, &d(2)));
            // A proof one hash longer or shorter does not either.
            let mut longer = proof.clone();
            longer.push(d(3));
            assert!(!history_verify(id, j, m, &longer, &root));
            if let Some((_, shorter)) = proof.split_last() {
                assert!(!history_verify(id, j, m, shorter, &root));
            }
            // Nor does one with any hash changed.
            for i in 0..proof.len() {
                let mut bad = proof.clone();
                bad[i][0] ^= 1;
                assert!(!history_verify(id, j, m, &bad, &root));
            }
        }
        assert_eq!(history_prove(&ids, m), None);
        assert!(!history_verify(&ids[0], m, m, &[], &root));
    }
    assert_eq!(history_prove(&[], 0), None);
    assert!(!history_verify(&d(1), 0, 0, &[], &history_root(0, &[])));
    assert_eq!(history_prove(&[d(1)], u64::MAX), None);
    // One value ID: its proof is empty, and its root the root of one leaf.
    assert_eq!(history_prove(&[d(1)], 0), Some(vec![]));
    assert!(history_verify(
        &d(1),
        0,
        1,
        &[],
        &history_root(1, &[leaf(&d(1))])
    ));
}

/// The proposer index, computed from the two 128-bit halves of h.
#[cfg(test)]
fn expected_index(net: &[u8; 32], s: &AnchorSet, epoch: u64, round: u64) -> usize {
    let digest = agreement::set_digest(s);
    let h = blake3(
        &[
            b"love/v1/proposer".as_slice(),
            net,
            &digest,
            &epoch.to_be_bytes(),
        ]
        .concat(),
    );
    let n = s.len() as u128;
    let hi = u128::from_be_bytes(h[..16].try_into().unwrap());
    let lo = u128::from_be_bytes(h[16..].try_into().unwrap());
    let two128 = (u128::MAX % n + 1) % n;
    let h_mod = ((hi % n) * two128 % n + lo % n) % n;
    ((h_mod + u128::from(round) % n) % n) as usize
}

#[test]
fn the_proposer_rotates_from_a_pseudo_random_start() {
    // spec: LP-31-R45
    let anchors: Vec<Key> = (1..=4).map(anchor).collect();
    let s = set(&anchors);
    let nodes: Vec<[u8; 32]> = s.nodes().copied().collect();
    let mut sorted = nodes.clone();
    sorted.sort_unstable();
    assert_eq!(nodes, sorted);
    let mut bytes = b"love/v1/anchor-set".to_vec();
    for n in &nodes {
        bytes.extend_from_slice(n);
    }
    assert_eq!(agreement::set_digest(&s), blake3(&bytes));
    let mut firsts = std::collections::BTreeSet::new();
    for epoch in 0..24 {
        for round in [0, 1, 2, 3, 4, 7, u64::MAX] {
            assert_eq!(
                proposer(&s, &NET, epoch, round),
                Some(nodes[expected_index(&NET, &s, epoch, round)]),
                "epoch {epoch} round {round}"
            );
        }
        // Every anchor proposes once in any four consecutive rounds.
        let four: std::collections::BTreeSet<_> = (5..9)
            .map(|r| proposer(&s, &NET, epoch, r).unwrap())
            .collect();
        assert_eq!(four.len(), 4);
        firsts.insert(proposer(&s, &NET, epoch, 0).unwrap());
    }
    // The first proposer of an epoch varies from epoch to epoch.
    assert!(firsts.len() > 1);
    assert_ne!(
        (0..24)
            .map(|e| proposer(&s, &NET, e, 0))
            .collect::<Vec<_>>(),
        (0..24)
            .map(|e| proposer(&s, &[6; 32], e, 0))
            .collect::<Vec<_>>()
    );
    // Sets whose size does not divide 256, so that every byte of h counts.
    for n in [3, 5] {
        let some: Vec<Key> = (1..=n).map(anchor).collect();
        let s = set(&some);
        let nodes: Vec<[u8; 32]> = s.nodes().copied().collect();
        for epoch in 0..16 {
            assert_eq!(
                proposer(&s, &NET, epoch, 1),
                Some(nodes[expected_index(&NET, &s, epoch, 1)])
            );
        }
    }
    assert_eq!(proposer(&set(&[]), &NET, 1, 0), None);
    let one = set(&anchors[..1]);
    assert_eq!(proposer(&one, &NET, 3, 9), Some(node(&anchors[0])));
}

#[test]
fn an_anchor_signs_its_votes_and_proposals_with_its_node_key() {
    // spec: LP-31-R26
    let a = anchor(1);
    let one = set(std::slice::from_ref(&a));
    for kind in [Kind::Prevote, Kind::Precommit] {
        for value in [Some(d(1)), None] {
            let env = sign_vote(&a, &NET, kind, 7, 2, value, 0).unwrap();
            assert_eq!(
                check_vote(&one, 0, &NET, &env),
                Ok(Vote {
                    kind,
                    epoch: 7,
                    round: 2,
                    value,
                    policy: 0,
                    anchor: node(&a),
                })
            );
        }
    }
    // The record type says which vote it is.
    let pre = sign_vote(&a, &NET, Kind::Prevote, 7, 2, Some(d(1)), 0).unwrap();
    assert_eq!(cose::unverified_type(&pre).unwrap(), "registry-prevote");
    let rec: RegistryPrevote = cose::verify(&a.public_key(), &NET, &pre).unwrap();
    assert_eq!(
        (rec.hdr.v, rec.hdr.seq, rec.hdr.exp),
        (agreement::VERSION, 0, None)
    );
    let com = precommit(&a, 7, 2, Some(d(1)));
    let com_rec: RegistryPrecommit = cose::verify(&a.public_key(), &NET, &com).unwrap();
    assert_eq!(com_rec.anchor, node(&a));
    // A proposal.
    let prop = sign_proposal(&a, &NET, 7, 3, Some(1), header(7)).unwrap();
    let got = check_proposal(&one, &NET, &prop).unwrap();
    assert_eq!(
        (got.epoch, got.round, got.valid_round, got.value, got.anchor),
        (7, 3, Some(1), header(7), node(&a))
    );
    let fresh = check_proposal(
        &one,
        &NET,
        &sign_proposal(&a, &NET, 7, 0, None, header(7)).unwrap(),
    );
    assert_eq!(fresh.unwrap().valid_round, None);
    // A key outside the node-key profile cannot sign.
    let wrong = signer(CompositeAlg::MlDsa87P384, 1);
    assert_eq!(
        sign_vote(&wrong, &NET, Kind::Prevote, 7, 0, None, 0),
        Err(AgreementError::Key)
    );
    assert_eq!(
        sign_proposal(&wrong, &NET, 7, 0, None, header(7)),
        Err(AgreementError::Key)
    );
}

/// A prevote signed by `k` with the fields `f` changes.
#[cfg(test)]
fn prevote_with(k: &Key, net: &[u8; 32], f: impl FnOnce(&mut RegistryPrevote)) -> Vec<u8> {
    let mut r = RegistryPrevote {
        hdr: Header {
            v: agreement::VERSION,
            net: NET,
            seq: 0,
            exp: None,
        },
        epoch: 7,
        round: 0,
        value: None,
        policy: 0,
        anchor: node(k),
    };
    f(&mut r);
    cose::sign(k, net, &r).unwrap()
}

#[test]
fn votes_that_do_not_count_are_refused() {
    // spec: LP-31-R28
    let (a, b, c) = (anchor(1), anchor(2), anchor(3));
    let pair = AnchorSet::new(&[key(&a), key(&b)]);
    let check = |env: &[u8]| check_vote(&pair, 0, &NET, env);
    assert_eq!(
        check(&prevote_with(&a, &NET, |_| {})).map(|v| v.kind),
        Ok(Kind::Prevote)
    );
    let cases = [
        (
            prevote_with(&a, &NET, |r| r.hdr.v = 2),
            AgreementError::Header,
        ),
        (
            prevote_with(&a, &NET, |r| r.hdr.net = [6; 32]),
            AgreementError::Header,
        ),
        (
            prevote_with(&a, &NET, |r| r.hdr.seq = 1),
            AgreementError::Header,
        ),
        (
            prevote_with(&a, &NET, |r| r.hdr.exp = Some(1)),
            AgreementError::Header,
        ),
        (
            prevote_with(&a, &NET, |r| r.policy = 1),
            AgreementError::Policy,
        ),
        (prevote_with(&c, &NET, |_| {}), AgreementError::Stranger),
        // Signed by b in a'pair name.
        (
            prevote_with(&b, &NET, |r| r.anchor = node(&a)),
            AgreementError::Signature,
        ),
        // Signed for another network, naming this one inside.
        (
            prevote_with(&a, &[6; 32], |_| {}),
            AgreementError::Signature,
        ),
        (b"garbage".to_vec(), AgreementError::Malformed),
        // A vote type whose payload is not a byte string.
        (
            {
                let env = prevote_with(&a, &NET, |_| {});
                let love_proto::Value::Array(mut parts) = love_proto::decode(&env).unwrap() else {
                    panic!("not an array")
                };
                parts[2] = love_proto::Value::Uint(5);
                love_proto::encode(&love_proto::Value::Array(parts))
            },
            AgreementError::Malformed,
        ),
        // Another record type.
        (
            cose::sign(
                &a,
                &NET,
                &EpochRoot {
                    anchor: node(&a),
                    ..EpochRoot::sample()
                },
            )
            .unwrap(),
            AgreementError::Malformed,
        ),
        // A payload that is not the record its type names.
        (
            cose::sign_payload(&a, &NET, RegistryPrevote::NAME, b"\xa0").unwrap(),
            AgreementError::Malformed,
        ),
        (
            cose::sign_payload(&a, &NET, RegistryPrecommit::NAME, b"\xa0").unwrap(),
            AgreementError::Malformed,
        ),
    ];
    for (env, err) in cases {
        assert_eq!(check(&env), Err(err));
    }
    // Under the set of another policy, a policy-0 vote does not count.
    assert_eq!(
        check_vote(&pair, 1, &NET, &prevote_with(&a, &NET, |_| {})),
        Err(AgreementError::Policy)
    );
    // A prevote'pair bytes signed as a precommit are a precommit.
    let bytes = RegistryPrevote {
        hdr: Header {
            v: agreement::VERSION,
            net: NET,
            seq: 0,
            exp: None,
        },
        epoch: 7,
        round: 0,
        value: None,
        policy: 0,
        anchor: node(&a),
    }
    .encode();
    let as_precommit = cose::sign_payload(&a, &NET, RegistryPrecommit::NAME, &bytes).unwrap();
    assert_eq!(check(&as_precommit).map(|v| v.kind), Ok(Kind::Precommit));
}

#[test]
fn proposals_that_do_not_check_are_refused() {
    // spec: LP-31-R26
    let (a, b, c) = (anchor(1), anchor(2), anchor(3));
    let pair = AnchorSet::new(&[key(&a), key(&b)]);
    let proposal = |k: &Key, net: &[u8; 32], f: &dyn Fn(&mut RegistryProposal)| {
        let mut r = RegistryProposal {
            hdr: Header {
                v: agreement::VERSION,
                net: NET,
                seq: 0,
                exp: None,
            },
            epoch: 7,
            round: 0,
            valid_round: None,
            value: header(7),
            anchor: node(k),
        };
        f(&mut r);
        cose::sign(k, net, &r).unwrap()
    };
    let checked = |env: Vec<u8>| check_proposal(&pair, &NET, &env).map(|_| ());
    assert_eq!(checked(proposal(&a, &NET, &|_| {})), Ok(()));
    assert_eq!(
        checked(proposal(&a, &NET, &|r| r.hdr.seq = 1)),
        Err(AgreementError::Header)
    );
    assert_eq!(
        checked(proposal(&a, &NET, &|r| r.hdr.v = 0)),
        Err(AgreementError::Header)
    );
    assert_eq!(
        checked(proposal(&a, &NET, &|r| r.hdr.net = [6; 32])),
        Err(AgreementError::Header)
    );
    assert_eq!(
        checked(proposal(&a, &NET, &|r| r.hdr.exp = Some(9))),
        Err(AgreementError::Header)
    );
    assert_eq!(
        checked(proposal(&c, &NET, &|_| {})),
        Err(AgreementError::Stranger)
    );
    assert_eq!(
        checked(proposal(&b, &NET, &|r| r.anchor = node(&a))),
        Err(AgreementError::Signature)
    );
    assert_eq!(checked(b"garbage".to_vec()), Err(AgreementError::Malformed));
    assert_eq!(
        checked(cose::sign_payload(&a, &NET, RegistryProposal::NAME, b"\xa0").unwrap()),
        Err(AgreementError::Malformed)
    );
    // spec: LP-31-R26, LP-31-R44
    // The header names the proposal's epoch, and valid-round comes before
    // the round; the signature is not even checked otherwise.
    assert_eq!(
        checked(proposal(&a, &NET, &|r| r.value.epoch = 8)),
        Err(AgreementError::Epoch)
    );
    assert_eq!(
        checked(proposal(&c, &NET, &|r| r.value.epoch = 8)),
        Err(AgreementError::Epoch)
    );
    for (round, vr, ok) in [
        (1, 0, true),
        (2, 1, true),
        (1, 1, false),
        (1, 2, false),
        (0, 0, false),
    ] {
        let env = proposal(&a, &NET, &|r| {
            r.round = round;
            r.valid_round = Some(vr);
        });
        let expected = if ok {
            Ok(())
        } else {
            Err(AgreementError::Round)
        };
        assert_eq!(checked(env), expected, "round {round} vr {vr}");
    }
    assert_eq!(
        sign_proposal(&a, &NET, 7, 0, None, header(8)),
        Err(AgreementError::Epoch)
    );
    assert_eq!(
        sign_proposal(&a, &NET, 7, 1, Some(1), header(7)),
        Err(AgreementError::Round)
    );
}

#[test]
fn errors_have_codes() {
    let codes = [
        (AgreementError::Malformed, "malformed"),
        (AgreementError::Header, "bad-header"),
        (AgreementError::Stranger, "stranger"),
        (AgreementError::Signature, "bad-signature"),
        (AgreementError::Key, "bad-key"),
        (AgreementError::Policy, "other-policy"),
        (AgreementError::Epoch, "wrong-epoch"),
        (AgreementError::Round, "bad-valid-round"),
        (AgreementError::Override, "wrong-override"),
        (AgreementError::History, "bad-history"),
        (AgreementError::Proof, "invalid-proof"),
    ];
    for (e, code) in codes {
        assert_eq!(e.code(), code);
        assert_eq!(e.to_string(), code);
    }
}

#[test]
fn a_certificate_is_a_quorum_of_precommits_for_one_value_in_one_round() {
    // spec: LP-31-R28
    let anchors: Vec<Key> = (1..=5).map(anchor).collect();
    let (four, stranger) = (&anchors[..4], &anchors[4]);
    let s = set(four);
    assert_eq!(s.quorum(), 3);
    let h = header(7);
    let id = value_id(&h);
    let by = |i: usize, round| precommit(&four[i], 7, round, Some(id));
    let cert = |records: &[Vec<u8>]| certify(&s, 0, &NET, &h, records);
    // A quorum reached exactly.
    let got = cert(&[by(2, 0), by(0, 0), by(1, 0)]).unwrap();
    assert_eq!((got.header.clone(), got.round), (h.clone(), 0));
    let mut signers: Vec<[u8; 32]> = four[..3].iter().map(node).collect();
    signers.sort_unstable();
    assert_eq!(got.signers, signers);
    assert_eq!(got.records.len(), 3);
    for (record, signer) in got.records.iter().zip(&got.signers) {
        assert_eq!(check_vote(&s, 0, &NET, record).unwrap().anchor, *signer);
    }
    // All four: still q records.
    assert_eq!(
        cert(&[by(0, 0), by(1, 0), by(2, 0), by(3, 0)])
            .unwrap()
            .records
            .len(),
        3
    );
    // One short, and a key signing the same precommit twice.
    assert_eq!(cert(&[by(0, 0), by(1, 0)]), None);
    assert_eq!(cert(&[by(0, 0), by(1, 0), by(1, 0)]), None);
    // An equivocating key still counts for the value it named.
    let other = precommit(&four[2], 7, 0, Some(d(99)));
    assert!(cert(&[other.clone(), by(0, 0), by(1, 0), by(2, 0)]).is_some());
    assert_eq!(cert(&[other, by(0, 0), by(1, 0)]), None);
    // A key outside the set, another network, a nil precommit, a
    // prevote, another epoch and another policy do not count.
    assert_eq!(
        cert(&[by(0, 0), by(1, 0), precommit(stranger, 7, 0, Some(id))]),
        None
    );
    let elsewhere = sign_vote(&four[2], &[6; 32], Kind::Precommit, 7, 0, Some(id), 0).unwrap();
    assert_eq!(cert(&[by(0, 0), by(1, 0), elsewhere]), None);
    assert_eq!(
        cert(&[by(0, 0), by(1, 0), precommit(&four[2], 7, 0, None)]),
        None
    );
    let prevote = sign_vote(&four[2], &NET, Kind::Prevote, 7, 0, Some(id), 0).unwrap();
    assert_eq!(cert(&[by(0, 0), by(1, 0), prevote]), None);
    assert_eq!(
        cert(&[by(0, 0), by(1, 0), precommit(&four[2], 8, 0, Some(id))]),
        None
    );
    let policy = sign_vote(&four[2], &NET, Kind::Precommit, 7, 0, Some(id), 1).unwrap();
    assert_eq!(cert(&[by(0, 0), by(1, 0), policy]), None);
    assert_eq!(cert(&[b"garbage".to_vec(), by(0, 0), by(1, 0)]), None);
    // Precommits of one value in different rounds do not add up.
    assert_eq!(cert(&[by(0, 0), by(1, 0), by(2, 1)]), None);
    // The lowest round with a quorum is taken.
    let two = cert(&[by(0, 2), by(1, 2), by(2, 2), by(0, 1), by(1, 1), by(3, 1)]).unwrap();
    assert_eq!(two.round, 1);
    // A header with another value ID is not certified by these.
    assert_eq!(
        certify(&s, 0, &NET, &header(8), &[by(0, 0), by(1, 0), by(2, 0)]),
        None
    );
    // n of 1, 2 and 3: quorums of 1, 2 and 3.
    for n in 1..=3 {
        let small = set(&four[..n]);
        let records: Vec<Vec<u8>> = (0..n).map(|i| by(i, 0)).collect();
        assert!(certify(&small, 0, &NET, &h, &records).is_some());
        assert_eq!(certify(&small, 0, &NET, &h, &records[..n - 1]), None);
    }
    assert_eq!(certify(&set(&[]), 0, &NET, &h, &[by(0, 0)]), None);
}

#[test]
fn the_anchor_set_is_the_genesis_one_until_policies_exist() {
    // spec: LP-31-R27
    let anchors: Vec<Key> = (1..=4).map(anchor).collect();
    let keys: Vec<CompositeKey> = anchors.iter().map(key).collect();
    assert_eq!(agreement::anchor_set(&keys, 0), Ok(AnchorSet::new(&keys)));
    assert_eq!(agreement::anchor_set(&keys, 1), Err(AgreementError::Policy));
}

/// A chain of decided headers for epochs `first..first + n`, each naming
/// the last and the history before it, the one of `proved` holding `tree`.
#[cfg(test)]
fn chain(first: u64, n: u64, tree: &Tree, proved: u64) -> Vec<EpochHeader> {
    let mut out: Vec<EpochHeader> = Vec::new();
    let mut history = History::new();
    for epoch in first..first + n {
        let mut h = header(epoch);
        h.prev = out.last().map(value_id);
        h.history = history.root();
        h.root = if epoch == proved {
            tree.root()
        } else {
            d(u8::try_from(epoch).unwrap())
        };
        history.push(&value_id(&h));
        out.push(h);
    }
    out
}

#[test]
fn a_prove_answer_is_checked_against_the_certified_header() {
    // spec: LP-31-R38
    let first = 100;
    let mut tree = Tree::new();
    tree.insert(d(1), d(11));
    tree.insert(d(2), d(12));
    let headers = chain(first, 6, &tree, 102);
    let ids: Vec<[u8; 32]> = headers.iter().map(value_id).collect();
    let latest = headers[5].clone();
    let answer = |asked: usize| ProveAnswer {
        value: headers[asked].clone(),
        latest: latest.clone(),
        history: if asked == 5 {
            vec![]
        } else {
            history_prove(&ids[..5], asked as u64).unwrap()
        },
        proof: tree.prove(&d(1)),
    };
    let check = |asked: u64, a: &ProveAnswer| check_prove(first, asked, &d(1), &latest, a);
    assert_eq!(check(102, &answer(2)), Ok(Some(d(11))));
    let absent = ProveAnswer {
        proof: tree.prove(&d(3)),
        ..answer(2)
    };
    assert_eq!(check_prove(first, 102, &d(3), &latest, &absent), Ok(None));
    // The latest epoch itself: an empty history proof.
    let mut last = answer(5);
    last.proof = Proof {
        siblings: vec![],
        end: End::Empty,
    };
    let mut empty_latest = latest.clone();
    empty_latest.root = Tree::new().root();
    last.value = empty_latest.clone();
    last.latest = empty_latest.clone();
    assert_eq!(
        check_prove(first, 105, &d(1), &empty_latest, &last),
        Ok(None)
    );
    // A value naming another epoch than the one asked.
    assert_eq!(check(103, &answer(2)), Err(AgreementError::Epoch));
    // A latest header that is not the certified one.
    let mut forged = answer(2);
    forged.latest.trust += 1;
    assert_eq!(check(102, &forged), Err(AgreementError::Epoch));
    // An epoch before the first, or after the latest.
    let mut early = answer(2);
    early.value.epoch = 99;
    assert_eq!(check(99, &early), Err(AgreementError::Epoch));
    let mut late = answer(2);
    late.value.epoch = 106;
    assert_eq!(check(106, &late), Err(AgreementError::Epoch));
    // At the latest epoch, a value other than the latest, or a non-empty
    // history proof.
    let mut other = answer(5);
    other.value.state = d(77);
    assert_eq!(check(105, &other), Err(AgreementError::History));
    let mut padded = answer(5);
    padded.history = vec![d(1)];
    assert_eq!(check(105, &padded), Err(AgreementError::History));
    // Before it, an empty or wrong history proof, or a forged value.
    let mut empty = answer(2);
    empty.history = vec![];
    assert_eq!(check(102, &empty), Err(AgreementError::History));
    let mut wrong = answer(2);
    wrong.history[0][0] ^= 1;
    assert_eq!(check(102, &wrong), Err(AgreementError::History));
    let mut forged_value = answer(2);
    forged_value.value.root = d(50);
    assert_eq!(check(102, &forged_value), Err(AgreementError::History));
    // A tree proof that does not reach the value's root.
    let mut bad = answer(2);
    bad.proof = tree.prove(&d(1));
    bad.proof.siblings.push(d(9));
    assert_eq!(check(102, &bad), Err(AgreementError::Proof));
    // The first epoch itself is proved at position 0.
    let at_first = ProveAnswer {
        value: headers[0].clone(),
        latest: latest.clone(),
        history: history_prove(&ids[..5], 0).unwrap(),
        proof: Proof {
            siblings: vec![],
            end: End::Leaf {
                key: d(9),
                value: d(9),
            },
        },
    };
    assert_eq!(
        check_prove(first, 100, &d(1), &latest, &at_first),
        Err(AgreementError::Proof)
    );
    assert_eq!(
        AgreementError::from(love_zk::smt::ProofError::Invalid),
        AgreementError::Proof
    );
}

/// A vote of `k`'s in epoch 7.
#[cfg(test)]
fn vote(k: &Key, kind: Kind, round: u64, value: Option<[u8; 32]>) -> Vec<u8> {
    sign_vote(k, &NET, kind, 7, round, value, 0).unwrap()
}

#[cfg(test)]
const fn at(epoch: u64, round: u64, step: Step) -> Position {
    Position { epoch, round, step }
}

#[test]
fn records_are_ordered_by_epoch_then_round_then_step() {
    // spec: LP-31-R48
    assert!(Step::Proposal < Step::Prevote && Step::Prevote < Step::Precommit);
    assert!(at(7, 0, Step::Precommit) < at(7, 1, Step::Proposal));
    assert!(at(7, 9, Step::Precommit) < at(8, 0, Step::Proposal));
    let names = [Step::Proposal, Step::Prevote, Step::Precommit].map(Step::name);
    assert_eq!(names, ["proposal", "prevote", "precommit"]);
}

#[test]
fn the_peer_vote_check_fails_on_a_newer_or_conflicting_record_of_its_own_key() {
    // spec: LP-31-R48
    let (a, b) = (anchor(1), anchor(2));
    let own = set(std::slice::from_ref(&a));
    let check = |held: &[Vec<u8>], shown: &[Vec<u8>]| peer_check(&own, &NET, held, shown);
    let failing = |held: &[Vec<u8>], shown: &[Vec<u8>]| check(held, shown).failing;
    let pre0 = vote(&a, Kind::Prevote, 0, Some(d(1)));
    let com0 = vote(&a, Kind::Precommit, 0, Some(d(1)));
    let held = vec![pre0.clone(), com0.clone()];
    // Peers showing nothing, or what it holds: the check passes, with
    // nothing to store.
    assert_eq!(check(&held, &[]), PeerCheck::default());
    assert_eq!(
        check(&held, &[pre0.clone(), com0.clone()]),
        PeerCheck::default()
    );
    // A newer record of its own key fails it, a later round as a later step.
    let pre1 = vote(&a, Kind::Prevote, 1, None);
    assert_eq!(
        check(&held, std::slice::from_ref(&pre1)),
        PeerCheck {
            failing: vec![pre1.clone()],
            unheld: vec![pre1.clone()],
        }
    );
    assert_eq!(
        failing(std::slice::from_ref(&pre0), std::slice::from_ref(&com0)),
        vec![com0.clone()]
    );
    let proposal = sign_proposal(&a, &NET, 8, 0, None, header(8)).unwrap();
    assert_eq!(
        failing(&held, std::slice::from_ref(&proposal)),
        vec![proposal]
    );
    // A different record at the position of one it holds fails it: here the
    // same vote signed again, as a second instance would.
    let twin = vote(&a, Kind::Precommit, 0, Some(d(1)));
    assert_ne!(twin, com0);
    assert_eq!(
        failing(&held, std::slice::from_ref(&twin)),
        vec![twin.clone()]
    );
    let other = vote(&a, Kind::Prevote, 0, Some(d(2)));
    assert_eq!(failing(&held, std::slice::from_ref(&other)), vec![other]);
    // An older record it does not hold passes, as its durable state covers
    // a newer position, but is still to be stored: an unknown precommit
    // still binds it.
    let older = sign_vote(&a, &NET, Kind::Precommit, 6, 3, Some(d(3)), 0).unwrap();
    assert_eq!(
        check(&held, std::slice::from_ref(&older)),
        PeerCheck {
            failing: vec![],
            unheld: vec![older],
        }
    );
    // An older record it does not hold in the epoch of its newest fails:
    // durable storage holds every record of that height it signed.
    let com1 = vote(&a, Kind::Precommit, 1, Some(d(2)));
    let pre2 = vote(&a, Kind::Prevote, 2, None);
    let later = [held.clone(), vec![pre2]].concat();
    assert_eq!(failing(&later, std::slice::from_ref(&com1)), vec![com1]);
    // Once stored as not its own, a record shown again passes.
    let stored = [held.clone(), vec![twin.clone(), pre1.clone()]].concat();
    assert_eq!(check(&stored, &[twin, pre1.clone()]), PeerCheck::default());
    // With nothing held, any record of its key is newer.
    assert_eq!(failing(&[], std::slice::from_ref(&pre0)), vec![pre0]);
    // A record of its own key under another policy counts, in what it is
    // shown and in what it holds.
    let policy1 = sign_vote(&a, &NET, Kind::Prevote, 9, 0, None, 1).unwrap();
    assert_eq!(
        failing(&held, std::slice::from_ref(&policy1)),
        vec![policy1.clone()]
    );
    assert!(failing(std::slice::from_ref(&policy1), std::slice::from_ref(&com0)).is_empty());
    // Records of other keys or networks, or garbage, are ignored, in what
    // it holds and in what it is shown.
    let b_vote = vote(&b, Kind::Prevote, 5, None);
    let net6 = sign_vote(&a, &[6; 32], Kind::Prevote, 9, 0, None, 0).unwrap();
    let junk = vec![b_vote, net6, b"garbage".to_vec()];
    assert_eq!(check(&held, &junk), PeerCheck::default());
    assert_eq!(failing(&junk, std::slice::from_ref(&com0)), vec![com0]);
}

#[test]
fn an_override_resumes_after_every_record_shown_and_takes_their_lock() {
    // spec: LP-31-R48
    let a = anchor(1);
    let own = set(std::slice::from_ref(&a));
    let me = node(&a);
    let over = |signed: &[Vec<u8>], not_own: &[Vec<u8>], named| {
        resume(&own, &NET, signed, not_own, &me, named)
    };
    let signed = vec![
        vote(&a, Kind::Prevote, 0, Some(d(1))),
        vote(&a, Kind::Precommit, 0, Some(d(1))),
    ];
    // Shown: a precommit for another value in round 1, then a nil prevote
    // in round 2.
    let not_own = vec![
        vote(&a, Kind::Precommit, 1, Some(d(2))),
        vote(&a, Kind::Prevote, 2, None),
    ];
    assert_eq!(
        over(&signed, &not_own, at(7, 2, Step::Prevote)),
        Ok(Resume {
            after: at(7, 2, Step::Prevote),
            lock: Some((7, 1, d(2))),
        })
    );
    // Peers keep the newest record and the newest value precommit of a
    // key: the earlier precommit binds the anchor though a nil prevote
    // came after it. An override naming another node ID is refused.
    let b = node(&anchor(2));
    assert_eq!(
        resume(&own, &NET, &signed, &not_own, &b, at(7, 2, Step::Prevote)),
        Err(AgreementError::Override)
    );
    // An override naming another record, or with nothing marked as not its
    // own, is refused.
    for named in [
        at(7, 1, Step::Precommit),
        at(7, 2, Step::Precommit),
        at(8, 0, Step::Proposal),
    ] {
        assert_eq!(
            over(&signed, &not_own, named),
            Err(AgreementError::Override)
        );
    }
    assert_eq!(
        over(&signed, &[], at(7, 0, Step::Precommit)),
        Err(AgreementError::Override)
    );
    // Its own records newer than those shown still bound it, and its own
    // lock holds where it is newer.
    let newer = vec![
        vote(&a, Kind::Precommit, 3, Some(d(3))),
        vote(&a, Kind::Prevote, 4, None),
    ];
    assert_eq!(
        over(&newer, &not_own, at(7, 2, Step::Prevote)),
        Ok(Resume {
            after: at(7, 4, Step::Prevote),
            lock: Some((7, 3, d(3))),
        })
    );
    // A proposal shown names its value but implies no lock; nil precommits
    // imply none either.
    let proposal = sign_proposal(&a, &NET, 7, 5, None, header(7)).unwrap();
    let nil = vote(&a, Kind::Precommit, 4, None);
    assert_eq!(
        over(&[], &[nil, proposal], at(7, 5, Step::Proposal)),
        Ok(Resume {
            after: at(7, 5, Step::Proposal),
            lock: None,
        })
    );
    // The lock is that of the newest precommit, by epoch then round.
    let old = sign_vote(&a, &NET, Kind::Precommit, 6, 9, Some(d(9)), 0).unwrap();
    let new = sign_vote(&a, &NET, Kind::Precommit, 8, 0, Some(d(8)), 0).unwrap();
    let mid = vote(&a, Kind::Precommit, 5, Some(d(5)));
    assert_eq!(
        over(&[new, old], &[mid], at(7, 5, Step::Precommit)),
        Ok(Resume {
            after: at(8, 0, Step::Precommit),
            lock: Some((8, 0, d(8))),
        })
    );
}

#[test]
fn a_client_counts_its_registration_taken_only_by_its_own_c() {
    // spec: LP-31-R52
    let (c, earlier, stranger) = (d(1), [d(2), d(3)], d(4));
    assert_eq!(inclusion(&c, &earlier, Some(&c)), Inclusion::Taken);
    assert_eq!(inclusion(&c, &earlier, None), Inclusion::NotTaken);
    // A censored replacement: the earlier registration stays in the leaf.
    assert_eq!(inclusion(&c, &earlier, Some(&d(3))), Inclusion::NotTaken);
    assert_eq!(inclusion(&c, &earlier, Some(&stranger)), Inclusion::Other);
    assert_eq!(inclusion(&c, &[], Some(&d(2))), Inclusion::Other);
    let names = [Inclusion::Taken, Inclusion::NotTaken, Inclusion::Other].map(Inclusion::name);
    assert_eq!(names, ["taken", "not-taken", "other"]);
}
