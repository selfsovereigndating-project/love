//! Record lifetime (LP-10 §5).

use love_proto::{
    Record,
    lifetime::{self, Expiry, LifetimeError, MAX_SKEW, Replace},
    records::{CardStub, EndpointRecord, RotationEvent, ShardProvider, Tombstone},
};

const NOW: u64 = 1_800_000_000;

#[test]
fn types_that_must_expire() {
    // spec: LP-10-R14
    assert_eq!(
        lifetime::expiry(CardStub::NAME),
        Expiry::Required(7 * 86_400)
    );
    assert_eq!(
        lifetime::expiry(EndpointRecord::NAME),
        Expiry::Required(3600)
    );
    assert_eq!(
        lifetime::expiry(ShardProvider::NAME),
        Expiry::Required(3600)
    );
    assert_eq!(
        lifetime::expiry(Tombstone::NAME),
        Expiry::Required(7 * 86_400 + 3600)
    );
    assert_eq!(lifetime::expiry(RotationEvent::NAME), Expiry::Optional);

    let mut stub = CardStub::sample();
    stub.hdr.exp = None;
    assert_eq!(
        lifetime::check_header(CardStub::NAME, &stub.hdr, NOW),
        Err(LifetimeError::MissingExpiry)
    );
    stub.hdr.exp = Some(NOW + 60);
    assert_eq!(
        lifetime::check_header(CardStub::NAME, &stub.hdr, NOW),
        Ok(())
    );
}

#[test]
fn expiry_window_edges() {
    // spec: LP-10-R15
    let e = |exp, now| lifetime::check_expiry(EndpointRecord::NAME, Some(exp), now);
    assert_eq!(e(NOW - MAX_SKEW, NOW), Err(LifetimeError::Expired));
    assert_eq!(e(NOW - MAX_SKEW + 1, NOW), Ok(()));
    assert_eq!(e(NOW + 3600 + MAX_SKEW, NOW), Ok(()));
    assert_eq!(
        e(NOW + 3600 + MAX_SKEW + 1, NOW),
        Err(LifetimeError::TooLong)
    );
    // No overflow at the ends of time.
    assert_eq!(e(u64::MAX, u64::MAX - MAX_SKEW), Ok(()));
    assert_eq!(e(u64::MAX - 1, u64::MAX), Err(LifetimeError::Expired));
    assert_eq!(e(0, 0), Ok(()));
    assert_eq!(
        lifetime::check_expiry(RotationEvent::NAME, Some(u64::MAX), NOW),
        Ok(())
    );
}

#[test]
fn tombstones() {
    // spec: LP-10-R17
    let mut t = Tombstone::sample();
    t.r#type = CardStub::NAME.to_owned();
    t.hdr.exp = Some(NOW + 7 * 86_400 + 3600 + MAX_SKEW);
    assert_eq!(lifetime::check_tombstone(&t, NOW), Ok(()));
    t.r#type = EndpointRecord::NAME.to_owned();
    assert_eq!(
        lifetime::check_tombstone(&t, NOW),
        Err(LifetimeError::TooLong)
    );
    t.hdr.exp = Some(NOW + 2 * 3600 + MAX_SKEW);
    assert_eq!(lifetime::check_tombstone(&t, NOW), Ok(()));
    t.hdr.exp = None;
    assert_eq!(
        lifetime::check_tombstone(&t, NOW),
        Err(LifetimeError::MissingExpiry)
    );
    for ty in [RotationEvent::NAME, Tombstone::NAME] {
        t.r#type = ty.to_owned();
        assert_eq!(
            lifetime::check_tombstone(&t, NOW),
            Err(LifetimeError::NotDeletable)
        );
    }
}

#[test]
fn replacement() {
    // spec: LP-10-R16, LP-10-R18
    let (a, b) = ([0xaa; 32], [0xbb; 32]);
    assert_eq!(lifetime::replace(None, (0, &a), None), Ok(Replace::Take));
    assert_eq!(
        lifetime::replace(Some((1, &a)), (2, &b), None),
        Ok(Replace::Take)
    );
    assert_eq!(
        lifetime::replace(Some((2, &a)), (1, &b), None),
        Ok(Replace::Keep)
    );
    assert_eq!(
        lifetime::replace(Some((2, &a)), (2, &a), None),
        Ok(Replace::Keep)
    );
    assert_eq!(
        lifetime::replace(Some((2, &a)), (2, &b), None),
        Err(LifetimeError::Conflict)
    );
    assert_eq!(lifetime::replace(None, (5, &a), Some(5)), Ok(Replace::Keep));
    assert_eq!(
        lifetime::replace(Some((3, &a)), (4, &b), Some(5)),
        Ok(Replace::Keep)
    );
    assert_eq!(lifetime::replace(None, (6, &a), Some(5)), Ok(Replace::Take));
}

#[test]
fn error_codes() {
    for (e, c) in [
        (LifetimeError::MissingExpiry, "missing-expiry"),
        (LifetimeError::Expired, "expired"),
        (LifetimeError::TooLong, "too-long"),
        (LifetimeError::NotDeletable, "not-deletable"),
        (LifetimeError::Conflict, "conflict"),
    ] {
        assert_eq!(e.to_string(), c);
    }
}
