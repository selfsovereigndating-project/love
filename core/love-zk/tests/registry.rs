//! The personhood registry (LP-31 §3): one active registration per
//! document, the 90-day cooldown, expiry, and the sparse Merkle tree with
//! its proofs. Roots do not depend on arrival order (P1.ZK.4).

use love_crypto::hash::blake3;
use love_zk::{
    registry::{
        COOLDOWN, Entry, MAX_CATCH_UP, MAX_CATCH_UP_PER_DOC, NEVER, Registry, RegistryError,
    },
    smt::{EMPTY, End, Proof, ProofError, Tree, leaf_hash, node_hash},
};
use proptest::prelude::*;

#[cfg(test)]
fn d(seed: u8) -> [u8; 32] {
    blake3(&[seed])
}

#[cfg(test)]
fn entry(n_doc: u8, c: u8, epoch: u64) -> Entry {
    Entry {
        n_doc: d(n_doc),
        c: d(c),
        epoch,
        exp: NEVER,
        issuer: None,
    }
}

#[cfg(test)]
fn registry(epoch_len: u64, entries: &[Entry]) -> Registry {
    let mut r = Registry::new(epoch_len).unwrap();
    for e in entries {
        r.insert(*e).unwrap();
    }
    r
}

#[cfg(test)]
fn leaves(r: &Registry, epoch: u64) -> Vec<([u8; 32], [u8; 32])> {
    r.tree(epoch)
        .unwrap()
        .iter()
        .map(|(k, v)| (*k, *v))
        .collect()
}

#[test]
fn epochs_start_at_multiples_of_their_length() {
    // spec: LP-31-R18
    assert_eq!(Registry::new(0), Err(RegistryError::EpochLength));
    let r = Registry::new(15).unwrap();
    assert_eq!(r.epoch_len(), 15);
    assert_eq!(r.start(0), Ok(0));
    assert_eq!(r.start(4), Ok(60));
    assert_eq!(r.start(u64::MAX / 15), Ok(u64::MAX / 15 * 15));
    assert_eq!(r.start(u64::MAX / 15 + 1), Err(RegistryError::EpochRange));
    let mut r = Registry::new(15).unwrap();
    assert_eq!(
        r.insert(entry(1, 1, u64::MAX / 15 + 1)),
        Err(RegistryError::EpochRange)
    );
    assert!(r.is_empty());
    assert_eq!(r.tree(u64::MAX).err(), Some(RegistryError::EpochRange));
    assert_eq!(RegistryError::EpochLength.to_string(), "epoch-length");
    assert_eq!(RegistryError::EpochRange.to_string(), "epoch-range");
}

#[test]
fn merging_is_a_set_union() {
    // spec: LP-31-R19
    let mut r = Registry::new(1).unwrap();
    assert!(r.insert(entry(1, 1, 0)).unwrap());
    assert!(!r.insert(entry(1, 1, 0)).unwrap());
    let other_exp = Entry {
        exp: 5,
        ..entry(1, 1, 0)
    };
    assert!(r.insert(other_exp).unwrap());
    assert!(r.insert(entry(2, 1, 0)).unwrap());
    assert_eq!(r.len(), 3);
    assert!(!r.is_empty());
}

#[test]
fn a_replacement_waits_ninety_days_whatever_the_epoch_length() {
    // spec: LP-31-R19
    for len in [1, 15, 3600] {
        let due = COOLDOWN / len;
        let first = entry(1, 1, 10);
        let early = entry(1, 2, 10 + due - 1);
        let due_entry = entry(1, 3, 10 + due);
        let r = registry(len, &[first, early, due_entry]);
        assert_eq!(r.active(&d(1), 9), None);
        assert_eq!(r.active(&d(1), 10), Some(first));
        assert_eq!(r.active(&d(1), 10 + due - 1), Some(first), "{len}");
        assert_eq!(r.active(&d(1), 10 + due), Some(due_entry), "{len}");
        assert_eq!(leaves(&r, 10 + due - 1), vec![(d(1), d(1))]);
        assert_eq!(leaves(&r, 10 + due), vec![(d(1), d(3))]);
    }
    assert_eq!(COOLDOWN, 7_776_000);
}

#[test]
fn an_ignored_registration_does_not_restart_the_cooldown() {
    // spec: LP-31-R19
    let len = 3600;
    let due = COOLDOWN / len;
    let first = entry(1, 1, 0);
    let ignored = entry(1, 2, 1);
    let next = entry(1, 3, due);
    let r = registry(len, &[first, ignored, next]);
    assert_eq!(r.active(&d(1), due), Some(next));
}

#[test]
fn one_epoch_keeps_the_smaller_commitment() {
    // spec: LP-31-R19
    let (a, b) = if d(1) < d(2) { (1, 2) } else { (2, 1) };
    let r = registry(15, &[entry(7, b, 3), entry(7, a, 3)]);
    assert_eq!(r.active(&d(7), 3), Some(entry(7, a, 3)));
    let small_exp = Entry {
        exp: 1000,
        ..entry(8, a, 3)
    };
    let r = registry(15, &[entry(8, a, 3), small_exp]);
    assert_eq!(r.active(&d(8), 3), Some(small_exp));
    // Then by issuer: none first, then keys in increasing order.
    let with = |i: u8| Entry {
        issuer: Some(d(i)),
        ..entry(9, a, 3)
    };
    let (lo_i, hi_i) = if d(10) < d(11) { (10, 11) } else { (11, 10) };
    let r = registry(15, &[with(hi_i), entry(9, a, 3), with(lo_i)]);
    assert_eq!(r.active(&d(9), 3), Some(entry(9, a, 3)));
    let r = registry(15, &[with(hi_i), with(lo_i)]);
    assert_eq!(r.active(&d(9), 3), Some(with(lo_i)));
}

#[test]
fn later_registrations_never_change_an_earlier_epoch() {
    // spec: LP-31-R19
    let before = registry(15, &[entry(1, 1, 0), entry(2, 2, 5)]);
    let mut after = before.clone();
    after.insert(entry(1, 9, COOLDOWN)).unwrap();
    after.insert(entry(3, 3, 6)).unwrap();
    for epoch in 0..=5 {
        assert_eq!(
            after.tree(epoch).unwrap().root(),
            before.tree(epoch).unwrap().root()
        );
    }
    assert_ne!(
        after.tree(6).unwrap().root(),
        before.tree(6).unwrap().root()
    );
}

#[test]
fn a_registration_changes_only_its_own_epoch_and_later() {
    // spec: LP-31-R19
    // A registration naming an epoch before the holder's displaces the
    // holder from its own epoch on, without waiting for the cooldown; only
    // epochs before it keep their trees. LP-31-R9 refuses such records at
    // ingest, and final roots settle each epoch (#387).
    let holder = entry(1, 1, 10);
    let before = registry(15, &[holder]);
    let mut after = before.clone();
    let backdated = entry(1, 2, 5);
    after.insert(backdated).unwrap();
    for epoch in 0..5 {
        assert_eq!(after.tree(epoch).unwrap(), before.tree(epoch).unwrap());
    }
    assert_eq!(after.active(&d(1), 5), Some(backdated));
    assert_eq!(after.active(&d(1), 10), Some(backdated));
    assert_eq!(before.active(&d(1), 10), Some(holder));
}

#[test]
fn expired_documents_leave_the_tree_but_hold_the_cooldown() {
    // spec: LP-31-R20
    let len = 15;
    let start = 4 * len;
    let at_start = Entry {
        exp: start,
        ..entry(1, 1, 0)
    };
    let a_second_later = Entry {
        exp: start + 1,
        ..entry(2, 2, 0)
    };
    let r = registry(len, &[at_start, a_second_later, entry(1, 3, 3)]);
    assert_eq!(leaves(&r, 3), vec![(d(1), d(1)), (d(2), d(2))]);
    assert_eq!(leaves(&r, 4), vec![(d(2), d(2))]);
    assert_eq!(r.active(&d(1), 4), Some(at_start));
}

#[test]
fn a_revoked_issuer_leaves_the_tree_from_its_epoch_on() {
    // spec: LP-31-R24
    let issuer = |e: Entry, i: u8| Entry {
        issuer: Some(d(i)),
        ..e
    };
    let a = issuer(entry(1, 1, 0), 50);
    let b = issuer(entry(2, 2, 0), 51);
    let other = entry(3, 3, 0);
    let mut r = registry(15, &[a, b, other]);
    r.revoke(d(50), 6).unwrap();
    // A later record of the same revocation keeps the earlier epoch; an
    // earlier one moves it forward.
    r.revoke(d(50), 9).unwrap();
    assert_eq!(leaves(&r, 5).len(), 3);
    assert_eq!(leaves(&r, 6), {
        let mut l = vec![(d(2), d(2)), (d(3), d(3))];
        l.sort_unstable();
        l
    });
    r.revoke(d(50), 4).unwrap();
    assert_eq!(leaves(&r, 4).len(), 2);
    assert_eq!(leaves(&r, 3).len(), 3);
    // A revoked registration stays active and still holds the cooldown.
    r.insert(issuer(entry(1, 4, 5), 52)).unwrap();
    assert_eq!(r.active(&d(1), 6), Some(a));
    assert_eq!(leaves(&r, 6).len(), 2);
    assert_eq!(
        r.revoke(d(50), u64::MAX / 15 + 1),
        Err(RegistryError::EpochRange)
    );
}

#[test]
fn a_state_binds_from_the_first_epoch_it_can_be_reference_for() {
    // spec: LP-31-R25
    let r = Registry::new(15).unwrap();
    // Logged and effective at 100: the epoch must start at 115 or later.
    assert_eq!(r.first_epoch(100, 100), Ok(8));
    assert_eq!(r.first_epoch(105, 90), Ok(7));
    assert_eq!(r.first_epoch(120, 90), Ok(8));
    assert_eq!(r.first_epoch(121, 90), Ok(9));
    assert_eq!(r.first_epoch(0, 0), Ok(1));
    assert_eq!(
        r.first_epoch(0, u64::MAX - 14),
        Err(RegistryError::EpochRange)
    );
    // 2^64 − 1 is a multiple of 15, but not of 16.
    assert_eq!(r.first_epoch(u64::MAX, 0), Ok(u64::MAX / 15));
    let r16 = Registry::new(16).unwrap();
    assert_eq!(r16.first_epoch(u64::MAX, 0), Err(RegistryError::EpochRange));
    let r = Registry::new(3600).unwrap();
    assert_eq!(r.first_epoch(7200, 3600), Ok(2));
    assert_eq!(r.first_epoch(7200, 3601), Ok(3));
}

#[test]
fn clients_register_only_for_the_next_epoch() {
    // spec: LP-31-R9
    let mut r = Registry::new(15).unwrap();
    // At 44 s epoch 2 has started; epoch 3 is next.
    assert_eq!(r.next_epoch(44), Ok(3));
    assert_eq!(r.next_epoch(45), Ok(4));
    assert_eq!(r.next_epoch(0), Ok(1));
    for epoch in [2, 4] {
        assert_eq!(
            r.admit(entry(1, 1, epoch), 44),
            Err(RegistryError::WrongEpoch)
        );
    }
    assert_eq!(r.admit(entry(1, 1, 3), 44), Ok(true));
    assert_eq!(r.admit(entry(1, 1, 3), 44), Ok(false));
    assert_eq!(r.next_epoch(u64::MAX), Err(RegistryError::EpochRange));
    assert_eq!(
        r.admit(entry(1, 1, 3), u64::MAX),
        Err(RegistryError::EpochRange)
    );
    let one = Registry::new(1).unwrap();
    assert_eq!(one.next_epoch(u64::MAX - 1), Ok(u64::MAX));
    assert_eq!(one.next_epoch(u64::MAX), Err(RegistryError::EpochRange));
    assert_eq!(RegistryError::WrongEpoch.to_string(), "wrong-epoch");
}

#[test]
fn sealed_epochs_take_entries_only_to_reach_a_final_root() {
    // spec: LP-31-R29
    let holder = entry(1, 1, 10);
    let mut r = registry(15, &[holder]);
    assert_eq!(r.sealed(), None);
    assert_eq!(r.merge(entry(2, 2, 10), 150), Ok(true));
    r.seal(10);
    r.seal(4);
    assert_eq!(r.sealed(), Some(10));
    // A backdated entry cannot displace the holder after the fact.
    for e in [entry(1, 9, 5), entry(3, 3, 10)] {
        assert_eq!(r.merge(e, 150), Err(RegistryError::Sealed));
    }
    // Peers may not send entries for epochs after the next to start.
    assert_eq!(
        r.merge(entry(3, 3, 12), 150),
        Err(RegistryError::WrongEpoch)
    );
    assert_eq!(
        r.merge(entry(3, 3, 12), u64::MAX),
        Err(RegistryError::EpochRange)
    );
    assert_eq!(r.merge(entry(3, 3, 11), 150), Ok(true));
    assert_eq!(r.active(&d(1), 10), Some(holder));
    assert_eq!(RegistryError::Sealed.to_string(), "sealed-epoch");
}

#[test]
fn catching_up_takes_only_what_the_final_root_needs() {
    // spec: LP-31-R29, LP-31-R37
    let holder = entry(1, 1, 10);
    // Signed here, not final: epoch 10 is still open, and an entry the
    // final root lacks (3 in epoch 10) is dropped.
    let mut r = registry(
        15,
        &[
            holder,
            entry(2, 2, 10),
            entry(3, 3, 10),
            entry(5, 5, 11),
            entry(7, 7, 8),
        ],
    );
    r.seal(8);
    let other = registry(
        15,
        &[holder, entry(2, 2, 10), entry(4, 4, 10), entry(7, 7, 8)],
    );
    let final_root = other.tree(10).unwrap().root();
    let final_state = other.state(10).unwrap();
    let before = r.clone();
    assert_eq!(
        r.catch_up(&[entry(6, 6, 10)], 9, 10, &final_root, &final_state),
        Err(RegistryError::RootMismatch)
    );
    assert_eq!(r, before);
    assert_eq!(
        r.catch_up(&[], 9, u64::MAX, &final_root, &final_state),
        Err(RegistryError::EpochRange)
    );
    // Entries outside the epochs caught up are refused: the root could
    // not cover a later one, and an earlier one is settled.
    assert_eq!(
        r.catch_up(&[entry(1, 9, 11)], 9, 10, &final_root, &final_state),
        Err(RegistryError::WrongEpoch)
    );
    assert_eq!(
        r.catch_up(&[entry(1, 9, 8)], 9, 10, &final_root, &final_state),
        Err(RegistryError::WrongEpoch)
    );
    // Nor can it catch up to an epoch before the latest one it sealed;
    // to a later final root it may start before it (LP-31-R40).
    assert_eq!(
        r.catch_up(&[], 7, 7, &final_root, &final_state),
        Err(RegistryError::Sealed)
    );
    assert_eq!(r, before);
    // An expired entry is no leaf, but it is active and the final state
    // does not hold it: the batch is refused (LP-31-R42).
    let expired = |n, c, epoch| Entry {
        exp: 1,
        ..entry(n, c, epoch)
    };
    let batch = [entry(4, 9, 10), entry(4, 4, 10), holder, entry(2, 2, 10)];
    let with_expired = [&batch[..], &[expired(6, 6, 9)]].concat();
    assert_eq!(
        r.catch_up(&with_expired, 9, 10, &final_root, &final_state),
        Err(RegistryError::RootMismatch)
    );
    assert_eq!(r, before);
    // Only the entries the root and state need are taken: not a losing
    // commitment of the same epoch; its own entry the root lacks is
    // dropped, never moved to a later epoch (LP-31-R40), and the later
    // epoch's kept.
    assert_eq!(r.catch_up(&batch, 9, 10, &final_root, &final_state), Ok(1));
    assert_eq!(r.tree(10).unwrap().root(), final_root);
    assert_eq!(r.active(&d(3), 10), None);
    assert_eq!(r.active(&d(3), 11), None);
    assert_eq!(r.active(&d(5), 11), Some(entry(5, 5, 11)));
    assert_eq!(r.len(), 5);
    assert_eq!(r.sealed(), Some(10));
    // An expired holder cannot be backdated by a root-neutral entry either,
    // which would move its cooldown.
    let held = expired(7, 7, 12);
    let mut q = registry(15, &[held]);
    let neutral = q.tree(10).unwrap().root();
    let neutral_state = q.state(10).unwrap();
    assert_eq!(
        q.catch_up(&[expired(7, 8, 1)], 1, 10, &neutral, &neutral_state),
        Err(RegistryError::RootMismatch)
    );
    assert_eq!(q.active(&d(7), 12), Some(held));
    assert_eq!(q.len(), 1);
    // Two entries that stand in for each other (the same commitment, so
    // the same leaf): only one is taken.
    let mut lone = registry(15, &[]);
    let twin = [
        entry(8, 8, 10),
        Entry {
            issuer: Some(d(1)),
            ..entry(8, 8, 10)
        },
    ];
    let twins = registry(15, &twin);
    let (twin_root, twin_state) = (twins.tree(10).unwrap().root(), twins.state(10).unwrap());
    assert_eq!(lone.catch_up(&twin, 10, 10, &twin_root, &twin_state), Ok(1));
    // The one taken is the active one, which the state names.
    assert_eq!(lone.active(&d(8), 10), Some(entry(8, 8, 10)));
    assert_eq!(lone.len(), 1);
    assert_eq!(lone.sealed(), Some(10));
}

#[test]
fn catch_up_batches_are_bounded() {
    // spec: LP-31-R29
    let one = registry(15, &[entry(8, 8, 10)]);
    let (twin_root, twin_state) = (one.tree(10).unwrap().root(), one.state(10).unwrap());
    let mut fresh = registry(15, &[]);
    let big = (0..=MAX_CATCH_UP)
        .map(|i| Entry {
            n_doc: blake3(&i.to_be_bytes()),
            ..entry(9, 9, 10)
        })
        .collect::<Vec<_>>();
    assert_eq!(
        fresh.catch_up(&big, 10, 10, &twin_root, &twin_state),
        Err(RegistryError::Batch)
    );
    assert_eq!(
        fresh
            .catch_up(&big[..MAX_CATCH_UP], 10, 10, &twin_root, &twin_state)
            .err(),
        Some(RegistryError::RootMismatch)
    );
    // Seventeen entries of one document in one epoch: only the first can
    // be active, so the limits do not count the others (LP-31-R37).
    let crowded = (0..=MAX_CATCH_UP_PER_DOC)
        .map(|i| entry(8, u8::try_from(i).unwrap(), 10))
        .collect::<Vec<_>>();
    let all = registry(15, &crowded);
    let (root, state) = (all.tree(10).unwrap().root(), all.state(10).unwrap());
    let mut copy = fresh.clone();
    assert_eq!(copy.catch_up(&crowded, 10, 10, &root, &state), Ok(1));
    assert_eq!(copy.active(&d(8), 10), all.active(&d(8), 10));
    assert_eq!(copy.len(), 1);
    // Sealed at 10, it may still catch up to the root of 10 itself, which
    // it already holds.
    assert_eq!(copy.catch_up(&crowded, 10, 10, &root, &state), Ok(0));
    assert_eq!(copy.sealed(), Some(10));
    let apart = COOLDOWN.div_ceil(15);
    // Seventeen in consecutive epochs, late in the network's life but
    // within one cooldown of the first: still only the first is active.
    let late = (0..=MAX_CATCH_UP_PER_DOC as u64)
        .map(|i| entry(10, u8::try_from(i).unwrap(), apart + i))
        .collect::<Vec<_>>();
    let last = apart + MAX_CATCH_UP_PER_DOC as u64;
    let held = registry(15, &late);
    let (late_root, late_state) = (held.tree(last).unwrap().root(), held.state(last).unwrap());
    let mut empty = registry(15, &[]);
    assert_eq!(
        empty.catch_up(&late, apart, last, &late_root, &late_state),
        Ok(1)
    );
    // Seventeen a cooldown apart are each active in turn: too many.
    let walk = (0..=MAX_CATCH_UP_PER_DOC as u64)
        .map(|i| entry(9, u8::try_from(i).unwrap(), 10 + i * apart))
        .collect::<Vec<_>>();
    let end = 10 + MAX_CATCH_UP_PER_DOC as u64 * apart;
    assert_eq!(
        fresh.catch_up(&walk, 10, end, &twin_root, &twin_state),
        Err(RegistryError::Batch)
    );
    assert_eq!(
        fresh
            .catch_up(&walk[1..], 10, end, &twin_root, &twin_state)
            .err(),
        Some(RegistryError::RootMismatch)
    );
    assert_eq!(RegistryError::Batch.to_string(), "batch-size");
    fresh.seal(3);
    assert_eq!(fresh.sealed(), Some(3));
    assert_eq!(RegistryError::RootMismatch.to_string(), "root-mismatch");
}

#[test]
fn a_final_epoch_drops_entries_that_can_never_become_active() {
    // spec: LP-31-R30
    let len = 3600;
    let due = COOLDOWN / len;
    let first = entry(1, 1, 0);
    let ignored = entry(1, 2, 1);
    let later = entry(1, 3, due);
    let expired = Entry {
        exp: 1,
        ..entry(2, 4, 0)
    };
    // Document 3 has two registrations in the final epoch itself; the
    // larger commitment loses (LP-31-R19) and goes.
    let edge = [entry(3, 6, 5), entry(3, 7, 5)];
    let mut r = registry(
        len,
        &[
            first,
            ignored,
            later,
            expired,
            entry(2, 5, 2),
            edge[0],
            edge[1],
        ],
    );
    let root = r.tree(5).unwrap().root();
    let state = r.state(5).unwrap();
    assert_eq!(
        r.prune(5, &[9; 32], &state),
        Err(RegistryError::RootMismatch)
    );
    // The root alone is not enough: the state must match too (LP-31-R42).
    assert_eq!(
        r.prune(5, &root, &[9; 32]),
        Err(RegistryError::RootMismatch)
    );
    assert_eq!(
        r.prune(u64::MAX, &root, &state),
        Err(RegistryError::EpochRange)
    );
    let trees = [5, due - 1, due, due + 1].map(|e| r.tree(e).unwrap());
    let states = [5, due - 1, due, due + 1].map(|e| r.state(e).unwrap());
    // The ignored entry of document 1 and the one blocked by the expired
    // entry of document 2 go, and so does the losing entry of document 3;
    // the expired active entry stays.
    assert_eq!(r.prune(5, &root, &state), Ok(3));
    assert_eq!(r.len(), 4);
    assert_eq!(r.active(&d(3), 5), Some(edge[0]));
    assert_eq!(r.active(&d(2), 5), Some(expired));
    assert_eq!(
        trees,
        [5, due - 1, due, due + 1].map(|e| r.tree(e).unwrap())
    );
    assert_eq!(
        states,
        [5, due - 1, due, due + 1].map(|e| r.state(e).unwrap())
    );
    assert_eq!(r.prune(5, &root, &state), Ok(0));
    // Pruning seals the epoch, so a dropped entry cannot come back.
    assert_eq!(r.sealed(), Some(5));
    assert_eq!(r.merge(ignored, u64::MAX - 1), Err(RegistryError::Sealed));
}

#[test]
fn small_trees_have_fixed_roots() {
    // spec: LP-31-R21
    let mut t = Tree::new();
    assert!(t.is_empty());
    assert_eq!(t.root(), EMPTY);
    assert_eq!(EMPTY, [0; 32]);
    t.insert(d(1), d(2));
    assert!(!t.is_empty());
    assert_eq!(t.root(), leaf_hash(&d(1), &d(2)));
    let mut tagged = b"love/v1/registry-leaf".to_vec();
    tagged.extend_from_slice(&d(1));
    tagged.extend_from_slice(&d(2));
    assert_eq!(leaf_hash(&d(1), &d(2)), blake3(&tagged));
    let mut tagged = b"love/v1/registry-node".to_vec();
    tagged.extend_from_slice(&d(1));
    tagged.extend_from_slice(&d(2));
    assert_eq!(node_hash(&d(1), &d(2)), blake3(&tagged));
    // 0x00…, 0x40… and 0x80…: the first two split at bit 1, under the
    // left child of the root.
    let (k0, k1, k2) = ([0u8; 32], key(0x40), key(0x80));
    let mut t = Tree::new();
    for k in [k2, k0, k1] {
        t.insert(k, d(9));
    }
    let left = node_hash(&leaf_hash(&k0, &d(9)), &leaf_hash(&k1, &d(9)));
    assert_eq!(t.root(), node_hash(&left, &leaf_hash(&k2, &d(9))));
    // Two keys under 0x40 and 0x60 both sit in the right half of the left
    // child: the node above them has an empty sibling.
    let mut t = Tree::new();
    t.insert(key(0x40), d(9));
    t.insert(key(0x60), d(9));
    let pair = node_hash(&leaf_hash(&key(0x40), &d(9)), &leaf_hash(&key(0x60), &d(9)));
    assert_eq!(t.root(), node_hash(&node_hash(&EMPTY, &pair), &EMPTY));
    assert_eq!(t.len(), 2);
    assert_eq!(t.get(&key(0x40)), Some(&d(9)));
    t.insert(key(0x40), d(8));
    assert_eq!(t.get(&key(0x40)), Some(&d(8)));
    assert_eq!(t.len(), 2);
}

#[cfg(test)]
fn key(first: u8) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[0] = first;
    k
}

#[test]
fn proofs_show_members_and_non_members() {
    // spec: LP-31-R22
    let mut t = Tree::new();
    let empty = t.prove(&d(1));
    assert_eq!(empty.end, End::Empty);
    assert_eq!(empty.verify(&EMPTY, &d(1)), Ok(None));
    for i in 0..20 {
        t.insert(d(i), d(100 + i));
    }
    let root = t.root();
    for i in 0..40 {
        let p = t.prove(&d(i));
        let want = (i < 20).then(|| d(100 + i));
        assert_eq!(p.verify(&root, &d(i)), Ok(want), "{i}");
    }
    // A non-member whose path ends in another leaf, and one that ends in an
    // empty subtree.
    let ends = (20..60).map(|i| t.prove(&d(i)).end).collect::<Vec<_>>();
    assert!(ends.iter().any(|e| matches!(e, End::Leaf { .. })));
    assert!(ends.contains(&End::Empty));
}

#[test]
fn keys_differing_in_the_last_bit_need_256_hashes() {
    // spec: LP-31-R22
    let a = [0u8; 32];
    let mut b = a;
    b[31] = 1;
    let mut t = Tree::new();
    t.insert(a, d(1));
    t.insert(b, d(2));
    let root = t.root();
    let p = t.prove(&b);
    assert_eq!(p.siblings.len(), 256);
    assert_eq!(p.verify(&root, &b), Ok(Some(d(2))));
    assert_eq!(t.prove(&a).verify(&root, &a), Ok(Some(d(1))));
    let mut long = p.clone();
    long.siblings.push(EMPTY);
    assert_eq!(long.verify(&root, &b), Err(ProofError::Invalid));
}

#[test]
fn forged_proofs_fail() {
    // spec: LP-31-R22
    let mut t = Tree::new();
    for i in 0..20 {
        t.insert(d(i), d(100 + i));
    }
    let root = t.root();
    let p = t.prove(&d(3));
    assert!(!p.siblings.is_empty());
    let mut changed = p.clone();
    changed.siblings[0][0] ^= 1;
    let mut short = p.clone();
    short.siblings.pop();
    let mut long = p.clone();
    long.siblings.push(EMPTY);
    let mut value = p.clone();
    value.end = End::Leaf {
        key: d(3),
        value: d(99),
    };
    // The leaf of another key, which is off the path of d(3).
    let off_path = Proof {
        siblings: p.siblings.clone(),
        end: t.prove(&d(4)).end,
    };
    let empty_end = Proof {
        siblings: p.siblings.clone(),
        end: End::Empty,
    };
    let too_many = Proof {
        siblings: vec![EMPTY; 257],
        end: End::Empty,
    };
    let too_many_leaf = Proof {
        siblings: vec![EMPTY; 300],
        end: End::Leaf {
            key: d(3),
            value: d(103),
        },
    };
    for bad in [
        changed,
        short,
        long,
        value,
        off_path,
        empty_end,
        too_many,
        too_many_leaf,
    ] {
        assert_eq!(bad.verify(&root, &d(3)), Err(ProofError::Invalid));
    }
    assert_eq!(p.verify(&root, &d(4)), Err(ProofError::Invalid));
    assert_eq!(p.verify(&EMPTY, &d(3)), Err(ProofError::Invalid));
    assert_eq!(ProofError::Invalid.to_string(), "invalid-proof");
}

#[test]
fn an_off_path_leaf_never_reaches_the_root() {
    // spec: LP-31-R22
    // A one-leaf tree: the root is the leaf's hash, so the hashes alone
    // would match for any key. The key check must refuse it.
    let mut t = Tree::new();
    t.insert(key(0x80), d(1));
    let p = t.prove(&key(0x80));
    assert!(p.siblings.is_empty());
    assert_eq!(p.verify(&t.root(), &key(0x00)), Ok(None));
    // With one level, a leaf whose first bit differs from the key's is off
    // the path even though the hashes would combine to the root.
    t.insert(key(0x00), d(2));
    let root = t.root();
    let left = t.prove(&key(0x00));
    let forged = Proof {
        siblings: left.siblings.clone(),
        end: End::Leaf {
            key: key(0x00),
            value: d(2),
        },
    };
    assert_eq!(forged.verify(&root, &key(0x00)), Ok(Some(d(2))));
    assert_eq!(forged.verify(&root, &key(0x80)), Err(ProofError::Invalid));
}

#[cfg(test)]
fn arb_entries() -> impl Strategy<Value = Vec<Entry>> {
    prop::collection::vec(
        (0u8..12, any::<u8>(), 0u64..8, prop::option::of(0u64..200)),
        0..40,
    )
    .prop_map(|v| {
        v.into_iter()
            .map(|(n, c, epoch, exp)| Entry {
                n_doc: d(n),
                c: d(c),
                epoch: epoch * (COOLDOWN / 30 / 2),
                exp: exp.map_or(NEVER, |e| e * 100_000),
                issuer: (n % 3 != 0).then(|| d(200 + n % 3)),
            })
            .collect()
    })
}

proptest! {
    #[test]
    fn arrival_order_does_not_change_any_root(
        entries in arb_entries(),
        seed in any::<u64>(),
        split in any::<usize>(),
    ) {
        // spec: LP-31-R19, LP-31-R21
        let mut shuffled = entries.clone();
        let mut x = seed | 1;
        for i in (1..shuffled.len()).rev() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let j = usize::try_from(x % (i as u64 + 1)).unwrap();
            shuffled.swap(i, j);
        }
        let a = registry(30, &entries);
        // Two anchors that each saw part of the set, then merged.
        let cut = if shuffled.is_empty() { 0 } else { split % shuffled.len() };
        let (one, two) = shuffled.split_at(cut);
        let mut b = registry(30, one);
        for e in two.iter().chain(one) {
            b.insert(*e).unwrap();
        }
        for epoch in [0, COOLDOWN / 30 / 2, COOLDOWN / 30, 4 * COOLDOWN / 30] {
            let (ta, tb) = (a.tree(epoch).unwrap(), b.tree(epoch).unwrap());
            prop_assert_eq!(ta.root(), tb.root());
            for (k, v) in ta.iter() {
                prop_assert_eq!(ta.prove(k).verify(&tb.root(), k), Ok(Some(*v)));
            }
        }
    }
}

#[test]
fn a_decoy_cannot_make_a_backdated_entry_look_needed() {
    // spec: LP-31-R29
    // The holder registered in epoch 10. A peer catching this anchor up to
    // epoch 5, where the document has no leaf, sends an expired backdated
    // entry and a decoy that the backdated entry shadows: neither changes
    // the leaf, but the backdated entry would be active, which the final
    // state rules out, so the batch is refused (LP-31-R42).
    let holder = entry(1, 1, 10);
    let mut r = registry(3600, &[holder]);
    let root = r.tree(5).unwrap().root();
    let state = r.state(5).unwrap();
    let before = r.clone();
    let backdated = Entry {
        exp: 1,
        ..entry(1, 2, 1)
    };
    let decoy = entry(1, 3, 4);
    assert_eq!(
        r.catch_up(&[backdated, decoy], 1, 5, &root, &state),
        Err(RegistryError::RootMismatch)
    );
    assert_eq!(r, before);
    // The decoy alone would be active too: refused as well; with neither,
    // it catches up.
    assert_eq!(
        r.catch_up(&[decoy], 1, 5, &root, &state),
        Err(RegistryError::RootMismatch)
    );
    assert_eq!(r.catch_up(&[], 1, 5, &root, &state), Ok(0));
    assert_eq!(r.len(), 1);
    assert_eq!(r.active(&d(1), 10), Some(holder));
    assert_eq!(r.sealed(), Some(5));
}

#[test]
fn restoring_own_entries_has_no_batch_limit() {
    // spec: LP-31-R37
    // More entries for one document than an untrusted batch may hold, and
    // more than a catch-up takes in all: what an anchor held itself when it
    // signed is restored whole.
    let mut many: Vec<Entry> = (0..=MAX_CATCH_UP_PER_DOC)
        .map(|i| entry(1, u8::try_from(i).unwrap(), 10))
        .collect();
    many.extend((0..=MAX_CATCH_UP).map(|i| Entry {
        n_doc: blake3(&i.to_be_bytes()),
        ..entry(2, 2, 10)
    }));
    let signer = registry(15, &many);
    let (root, state) = (signer.tree(10).unwrap().root(), signer.state(10).unwrap());
    let late = entry(3, 3, 10);
    let next = entry(4, 4, 11);
    let mut r = registry(15, &[late, next]);
    let before = r.clone();
    assert_eq!(
        r.restore(&many, 10, 10, &[0; 32], &state),
        Err(RegistryError::RootMismatch)
    );
    assert_eq!(
        r.restore(&many, 10, 10, &root, &[0; 32]),
        Err(RegistryError::RootMismatch)
    );
    assert_eq!(
        r.restore(&[next], 10, 10, &root, &state),
        Err(RegistryError::WrongEpoch)
    );
    assert_eq!(
        r.restore(&[entry(1, 1, 9)], 10, 10, &root, &state),
        Err(RegistryError::WrongEpoch)
    );
    assert_eq!(
        r.restore(&[], 10, u64::MAX, &root, &state),
        Err(RegistryError::EpochRange)
    );
    assert_eq!(r, before);
    assert_eq!(r.restore(&many, 10, 10, &root, &state), Ok(()));
    assert_eq!(r.tree(10).unwrap().root(), root);
    assert_eq!(r.active(&d(3), 10), None);
    assert_eq!(r.active(&d(3), 11), None);
    assert_eq!(r.active(&d(4), 11), Some(next));
    assert_eq!(r.sealed(), Some(10));
    assert_eq!(
        r.restore(&[], 9, 9, &root, &state),
        Err(RegistryError::Sealed)
    );
    // Restoring the sealed epoch itself again is allowed (LP-31-R40).
    let tree = r.tree(10).unwrap().root();
    let now = r.state(10).unwrap();
    assert_eq!(r.restore(&many, 10, 10, &tree, &now), Ok(()));
    assert_eq!(r.sealed(), Some(10));
}

#[test]
fn catching_up_keeps_the_earliest_entry_and_expired_active_ones() {
    // spec: LP-31-R29, LP-31-R42, LP-31-R19, LP-31-R20
    // The same commitment named in epochs 1 and 3, within the cooldown:
    // the one of epoch 1 is active, and the catch-up keeps it, not the
    // later one, so the cooldown still runs from epoch 1. An expired
    // active entry the signer held stays too: it holds the cooldown.
    let early = entry(9, 9, 1);
    let later = entry(9, 9, 3);
    let expired = Entry {
        exp: 1,
        ..entry(6, 6, 2)
    };
    let signer = registry(15, &[early, later, expired]);
    let (root, state) = (signer.tree(4).unwrap().root(), signer.state(4).unwrap());
    let mut r = registry(15, &[later, expired]);
    assert_ne!(r.state(4).unwrap(), state);
    assert_eq!(r.tree(4).unwrap().root(), root);
    assert_eq!(
        r.catch_up(&[early, later, expired], 1, 4, &root, &state),
        Ok(1)
    );
    assert_eq!(r.active(&d(9), 4), Some(early));
    assert!(!r.holds(&later));
    assert_eq!(r.active(&d(6), 4), Some(expired));
    assert_eq!(r.state(4).unwrap(), state);
}
