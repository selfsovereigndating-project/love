//! The registry state digest (LP-31-R42).

use love_proto::records::Digest;
use love_zk::{
    registry::{Entry, NEVER, Registry, RegistryError},
    state::{State, encode},
};

#[cfg(test)]
fn d(b: u8) -> Digest {
    [b; 32]
}

#[cfg(test)]
fn entry(n: u8, c: u8, epoch: u64) -> Entry {
    Entry {
        n_doc: d(n),
        c: d(c),
        epoch,
        exp: NEVER,
        issuer: None,
    }
}

#[test]
fn the_state_is_a_set_hash_updated_entry_by_entry() {
    // spec: LP-31-R42
    let (a, b, c) = (entry(1, 1, 3), entry(2, 2, 3), entry(3, 3, 4));
    let mut one = State::new();
    for e in [&a, &b, &c] {
        one.add(e);
    }
    let mut other = State::new();
    for e in [&c, &a, &b] {
        other.add(e);
    }
    // The order entries come in does not matter.
    assert_eq!(one.digest(), other.digest());
    // Removing an entry gives the state of the others.
    one.remove(&b);
    let mut two = State::new();
    two.add(&a);
    two.add(&c);
    assert_eq!(one, two);
    assert_eq!(one.digest(), two.digest());
    one.remove(&a);
    one.remove(&c);
    assert_eq!(one, State::new());
    assert_eq!(State::default(), State::new());
    // Every field counts: the epoch, from which the cooldown runs, the
    // expiry and the issuer.
    let digest = |e: &Entry| {
        let mut s = State::new();
        s.add(e);
        s.digest()
    };
    let base = digest(&a);
    for changed in [
        entry(1, 1, 2),
        entry(1, 2, 3),
        entry(4, 1, 3),
        Entry { exp: 1, ..a },
        Entry {
            issuer: Some(d(0)),
            ..a
        },
    ] {
        assert_ne!(digest(&changed), base);
    }
    assert_ne!(State::new().digest(), base);
}

#[test]
fn an_entry_is_encoded_field_by_field() {
    // spec: LP-31-R42
    let e = Entry {
        exp: 0x0102,
        ..entry(1, 2, 3)
    };
    let mut want = vec![1; 32];
    want.extend_from_slice(&3u64.to_be_bytes());
    want.extend_from_slice(&[2; 32]);
    want.extend_from_slice(&0x0102u64.to_be_bytes());
    want.push(0);
    assert_eq!(encode(&e), want);
    let with = Entry {
        issuer: Some(d(9)),
        ..e
    };
    want.pop();
    want.push(1);
    want.extend_from_slice(&[9; 32]);
    assert_eq!(encode(&with), want);
}

#[test]
fn the_registry_state_covers_active_entries_only() {
    // spec: LP-31-R42, LP-31-R19
    // A later entry within the cooldown is not active: the state is that of
    // the earlier one alone, expired or not.
    let early = Entry {
        exp: 1,
        ..entry(1, 1, 3)
    };
    let mut r = Registry::new(15).unwrap();
    r.insert(early).unwrap();
    r.insert(entry(1, 2, 4)).unwrap();
    let mut s = State::new();
    s.add(&early);
    assert_eq!(r.state(5), Ok(s.digest()));
    assert_eq!(r.state(2), Ok(State::new().digest()));
    assert_eq!(r.state(u64::MAX), Err(RegistryError::EpochRange));
}
