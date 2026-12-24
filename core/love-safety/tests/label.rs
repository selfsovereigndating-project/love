//! LP-60 §3 and §4: signed labels, subscriptions, versions and hidden
//! cards.

use love_crypto::sig::{CompositeAlg, CompositeSigningKey, MlDsaSigningKey, SoftwareEcdsa};
use love_identity::{
    inception,
    kel::{Kel, next_header},
};
use love_proto::{
    Record, cose,
    records::{
        CardStub, CompositeKey, DelegationEvent, DeletionEvent, Header, InceptionEvent, Label,
        NextKeys, PersonhoodBinding, RotationEvent, WitnessSet,
    },
};
use love_safety::label::{
    APPEAL_MAX, Checked, LABEL_MAX, LabelError, Labels, Reason, Status, check,
};

type Signer = CompositeSigningKey<SoftwareEcdsa>;

const NET: [u8; 32] = [5; 32];
const OTHER: [u8; 32] = [6; 32];
const NOW: u64 = 1_800_000_000;
const DAY: u64 = 24 * 3600;
const CARD: [u8; 32] = [0xc0; 32];
const NBIND: [u8; 32] = [0xb1; 32];

#[cfg(test)]
fn signer(seed: u8) -> Signer {
    let alg = CompositeAlg::MlDsa65P384;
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
fn key(s: &Signer) -> CompositeKey {
    inception::composite_key(&s.public_key())
}

#[cfg(test)]
fn commit(s: &Signer) -> NextKeys {
    NextKeys {
        th: 1,
        keys: vec![inception::commit(&key(s), 1)],
    }
}

/// A labeler: its log, its current key and the key it pre-committed to.
struct Labeler {
    kel: Kel,
    key: Signer,
    next: Signer,
}

#[cfg(test)]
fn labeler_on(seed: u8, net: [u8; 32]) -> Labeler {
    let (current, successor) = (signer(seed), signer(seed + 1));
    let ev = InceptionEvent {
        hdr: Header {
            v: 1,
            net,
            seq: 0,
            exp: None,
        },
        keys: vec![key(&current)],
        th: 1,
        next: commit(&successor),
        wit: WitnessSet {
            th: 1,
            ws: vec![[1; 32]],
        },
        style: None,
    };
    let (env, _) = inception::incept(&current, &ev).unwrap();
    Labeler {
        kel: Kel::incept(&net, &env).unwrap(),
        key: current,
        next: successor,
    }
}

#[cfg(test)]
fn labeler(seed: u8) -> Labeler {
    labeler_on(seed, NET)
}

#[cfg(test)]
fn label(by: &Labeler, seq: u64, exp: u64) -> Label {
    Label {
        hdr: Header {
            v: 1,
            net: NET,
            seq,
            exp: Some(exp),
        },
        labeler: *by.kel.aid(),
        subject: CARD,
        reason: 3,
        appeal: "appeals@labeler.example".to_owned(),
        status: None,
    }
}

#[cfg(test)]
fn sign(key: &Signer, l: &Label) -> Vec<u8> {
    cose::sign(key, &l.hdr.net, l).unwrap()
}

#[cfg(test)]
fn subscribed(by: &Labeler) -> Labels {
    let mut labels = Labels::new(NET);
    labels.subscribe(by.kel.clone()).unwrap();
    labels
}

#[cfg(test)]
fn hidden(labels: &Labels, now: u64) -> bool {
    !labels.hiding(&CARD, &NBIND, now).is_empty()
}

#[test]
fn label_from_current_key_or_device_is_accepted() {
    // spec: LP-60-R1
    let mut a = labeler(10);
    let dev = signer(20);
    let ev = DelegationEvent {
        hdr: next_header(&a.kel),
        aid: *a.kel.aid(),
        prior: *a.kel.last(),
        device: key(&dev),
        hw: 0,
    };
    a.kel
        .apply(&cose::sign(&a.key, &NET, &ev).unwrap())
        .unwrap();
    let mut labels = subscribed(&a);
    labels
        .accept(&sign(&a.key, &label(&a, 1, NOW + DAY)), NOW)
        .unwrap();
    let mut l = label(&a, 2, NOW + DAY);
    l.subject = [9; 32];
    labels.accept(&sign(&dev, &l), NOW).unwrap();
    assert_eq!(labels.len(), 2);
    assert!(!labels.is_empty());
}

#[test]
fn label_signed_by_another_key_is_refused() {
    // spec: LP-60-R1
    let a = labeler(10);
    let mut labels = subscribed(&a);
    let l = label(&a, 1, NOW + DAY);
    let stranger = signer(30);
    assert_eq!(
        labels.accept(&sign(&stranger, &l), NOW),
        Err(LabelError::Signature)
    );
    // The right key, but signed as another record type.
    let other_type = cose::sign_payload(&a.key, &NET, "card-stub", &l.encode()).unwrap();
    assert_eq!(labels.accept(&other_type, NOW), Err(LabelError::Signature));
    // The right key, but the envelope is for another network.
    let other_net = cose::sign_payload(&a.key, &OTHER, "label", &l.encode()).unwrap();
    assert_eq!(labels.accept(&other_net, NOW), Err(LabelError::Signature));
    assert!(labels.is_empty());
}

#[test]
fn label_signed_by_a_rotated_out_key_is_refused() {
    // spec: LP-60-R1
    let mut a = labeler(10);
    let old = signer(10);
    let after = signer(12);
    let ev = RotationEvent {
        hdr: next_header(&a.kel),
        aid: *a.kel.aid(),
        prior: *a.kel.last(),
        keys: vec![key(&a.next)],
        th: 1,
        next: commit(&after),
        wit: None,
    };
    a.kel
        .apply(&cose::sign(&a.next, &NET, &ev).unwrap())
        .unwrap();
    let mut labels = subscribed(&a);
    let l = label(&a, 1, NOW + DAY);
    assert_eq!(
        labels.accept(&sign(&old, &l), NOW),
        Err(LabelError::Signature)
    );
    labels.accept(&sign(&a.next, &l), NOW).unwrap();
    assert_eq!(a.key.public_key(), old.public_key());
}

#[test]
fn label_for_another_network_is_refused() {
    // spec: LP-60-R1
    let a = labeler(10);
    let mut labels = subscribed(&a);
    let mut l = label(&a, 1, NOW + DAY);
    l.hdr.net = OTHER;
    assert_eq!(
        labels.accept(&sign(&a.key, &l), NOW),
        Err(LabelError::WrongNetwork)
    );
}

#[test]
fn malformed_envelopes_are_refused() {
    let a = labeler(10);
    let mut labels = subscribed(&a);
    assert_eq!(labels.accept(&[0x80], NOW), Err(LabelError::Encoding));
    let not_label = cose::sign_payload(&a.key, &NET, "label", &[0xa0]).unwrap();
    assert_eq!(labels.accept(&not_label, NOW), Err(LabelError::Encoding));
}

#[test]
fn label_needs_a_bounded_expiry() {
    // spec: LP-60-R2
    let a = labeler(10);
    let mut l = label(&a, 1, 0);
    l.hdr.exp = None;
    assert_eq!(check(&l, NOW), Err(LabelError::MissingExpiry));
    l.hdr.exp = Some(NOW - 300);
    assert_eq!(check(&l, NOW), Err(LabelError::Expired));
    l.hdr.exp = Some(NOW - 299);
    assert!(check(&l, NOW).is_ok());
    l.hdr.exp = Some(NOW + LABEL_MAX + 300);
    assert!(check(&l, NOW).is_ok());
    l.hdr.exp = Some(NOW + LABEL_MAX + 301);
    assert_eq!(check(&l, NOW), Err(LabelError::TooLong));
    assert_eq!(LABEL_MAX, 90 * DAY);
    // A signed label is checked the same way.
    let mut labels = subscribed(&a);
    assert_eq!(
        labels.accept(&sign(&a.key, &l), NOW),
        Err(LabelError::TooLong)
    );
}

#[test]
fn reason_codes() {
    // spec: LP-60-R3
    let a = labeler(10);
    let mut l = label(&a, 1, NOW + DAY);
    let all = [
        (1, Reason::Scam, "scam"),
        (2, Reason::Spam, "spam"),
        (3, Reason::Harassment, "harassment"),
        (4, Reason::Impersonation, "impersonation"),
        (5, Reason::SuspectedUnderage, "suspected-underage"),
        (6, Reason::ProfileNudity, "profile-nudity"),
    ];
    for (code, reason, name) in all {
        assert_eq!(Reason::from_code(code), Some(reason));
        assert_eq!(reason.code(), code);
        assert_eq!(reason.name(), name);
        l.reason = code;
        assert_eq!(check(&l, NOW).unwrap().reason, reason);
    }
    for bad in [0, 7, u64::MAX] {
        assert_eq!(Reason::from_code(bad), None);
        l.reason = bad;
        assert_eq!(check(&l, NOW), Err(LabelError::Reason));
    }
}

#[test]
fn appeal_text_is_required_and_short() {
    // spec: LP-60-R4
    let a = labeler(10);
    let mut l = label(&a, 1, NOW + DAY);
    l.appeal = String::new();
    assert_eq!(check(&l, NOW), Err(LabelError::Appeal));
    l.appeal = "x".repeat(APPEAL_MAX);
    assert!(check(&l, NOW).is_ok());
    l.appeal = "x".repeat(APPEAL_MAX + 1);
    assert_eq!(check(&l, NOW), Err(LabelError::Appeal));
    assert_eq!(APPEAL_MAX, 256);
    // An appeal field missing from the record does not decode.
    let mut labels = subscribed(&a);
    let mut map = love_proto::decode(&label(&a, 1, NOW + DAY).encode()).unwrap();
    if let love_proto::Value::Map(entries) = &mut map {
        entries.retain(|(k, _)| *k != love_proto::Value::Text("appeal".to_owned()));
    }
    let no_appeal = cose::sign_payload(&a.key, &NET, "label", &love_proto::encode(&map)).unwrap();
    assert_eq!(labels.accept(&no_appeal, NOW), Err(LabelError::Encoding));
}

#[test]
fn status_codes() {
    // spec: LP-60-R5
    let a = labeler(10);
    let mut l = label(&a, 1, NOW + DAY);
    assert_eq!(check(&l, NOW).unwrap().status, None);
    for (code, status, name) in [
        (1, Status::Received, "received"),
        (2, Status::Upheld, "upheld"),
        (3, Status::Reversed, "reversed"),
    ] {
        assert_eq!(Status::from_code(code), Some(status));
        assert_eq!(status.code(), code);
        assert_eq!(status.name(), name);
        l.status = Some(code);
        assert_eq!(check(&l, NOW).unwrap().status, Some(status));
    }
    for bad in [0, 4] {
        assert_eq!(Status::from_code(bad), None);
        l.status = Some(bad);
        assert_eq!(check(&l, NOW), Err(LabelError::Status));
    }
}

#[test]
fn checked_fields_come_from_the_label() {
    // spec: LP-60-R3, LP-60-R4, LP-60-R5
    let a = labeler(10);
    let mut l = label(&a, 7, NOW + DAY);
    l.status = Some(1);
    assert_eq!(
        check(&l, NOW).unwrap(),
        Checked {
            labeler: *a.kel.aid(),
            subject: CARD,
            seq: 7,
            exp: NOW + DAY,
            reason: Reason::Harassment,
            appeal: "appeals@labeler.example".to_owned(),
            status: Some(Status::Received),
        }
    );
}

#[test]
fn only_subscribed_labelers_count() {
    // spec: LP-60-R6
    let (a, b) = (labeler(10), labeler(40));
    let mut labels = subscribed(&a);
    let from_b = sign(&b.key, &label(&b, 1, NOW + DAY));
    assert_eq!(labels.accept(&from_b, NOW), Err(LabelError::NotSubscribed));
    labels.subscribe(b.kel.clone()).unwrap();
    labels.accept(&from_b, NOW).unwrap();
    labels
        .accept(&sign(&a.key, &label(&a, 1, NOW + DAY)), NOW)
        .unwrap();
    let mut aids: Vec<_> = labels.labelers().copied().collect();
    aids.sort_unstable();
    let mut want = vec![*a.kel.aid(), *b.kel.aid()];
    want.sort_unstable();
    assert_eq!(aids, want);
    assert_eq!(labels.len(), 2);
    // Unsubscribing drops that labeler's labels at once, and only those.
    assert!(labels.unsubscribe(b.kel.aid()));
    assert!(!labels.unsubscribe(b.kel.aid()));
    assert_eq!(labels.len(), 1);
    assert_eq!(labels.hiding(&CARD, &NBIND, NOW)[0].labeler, *a.kel.aid());
    assert_eq!(labels.accept(&from_b, NOW), Err(LabelError::NotSubscribed));
    assert!(labels.unsubscribe(a.kel.aid()));
    assert!(!hidden(&labels, NOW));
}

#[test]
fn labelers_must_be_on_the_network_and_alive() {
    // spec: LP-60-R6
    let mut labels = Labels::new(NET);
    let other = labeler_on(10, OTHER);
    assert_eq!(
        labels.subscribe(other.kel.clone()),
        Err(LabelError::WrongNetwork)
    );
    let mut gone = labeler(50);
    let ev = DeletionEvent {
        hdr: next_header(&gone.kel),
        aid: *gone.kel.aid(),
        prior: *gone.kel.last(),
    };
    gone.kel
        .apply(&cose::sign(&gone.key, &NET, &ev).unwrap())
        .unwrap();
    assert_eq!(labels.subscribe(gone.kel), Err(LabelError::Deleted));
    assert_eq!(labels.labelers().count(), 0);
}

#[test]
fn updating_a_labelers_log_keeps_its_labels() {
    // spec: LP-60-R6
    let mut a = labeler(10);
    let mut labels = subscribed(&a);
    labels
        .accept(&sign(&a.key, &label(&a, 1, NOW + DAY)), NOW)
        .unwrap();
    let ev = RotationEvent {
        hdr: next_header(&a.kel),
        aid: *a.kel.aid(),
        prior: *a.kel.last(),
        keys: vec![key(&a.next)],
        th: 1,
        next: commit(&signer(12)),
        wit: None,
    };
    a.kel
        .apply(&cose::sign(&a.next, &NET, &ev).unwrap())
        .unwrap();
    labels.subscribe(a.kel.clone()).unwrap();
    assert!(hidden(&labels, NOW));
    labels
        .accept(&sign(&a.next, &label(&a, 2, NOW + DAY)), NOW)
        .unwrap();
    assert_eq!(labels.len(), 1);
}

#[test]
fn newest_version_wins() {
    // spec: LP-60-R7
    let a = labeler(10);
    let mut labels = subscribed(&a);
    let v2 = sign(&a.key, &label(&a, 2, NOW + DAY));
    labels.accept(&v2, NOW).unwrap();
    // The same bytes again are fine.
    labels.accept(&v2, NOW).unwrap();
    assert_eq!(
        labels.accept(&sign(&a.key, &label(&a, 1, NOW + DAY)), NOW),
        Err(LabelError::Stale)
    );
    // Same seq, other bytes: a conflict; the kept one stays.
    let mut other = label(&a, 2, NOW + DAY);
    other.reason = 1;
    assert_eq!(
        labels.accept(&sign(&a.key, &other), NOW),
        Err(LabelError::Conflict)
    );
    assert_eq!(
        labels.hiding(&CARD, &NBIND, NOW)[0].reason,
        Reason::Harassment
    );
    // A newer version may keep the expiry, or extend it, never shorten it.
    assert_eq!(
        labels.accept(&sign(&a.key, &label(&a, 3, NOW + DAY - 1)), NOW),
        Err(LabelError::Shortened)
    );
    labels
        .accept(&sign(&a.key, &label(&a, 3, NOW + DAY)), NOW)
        .unwrap();
    let mut v4 = label(&a, 4, NOW + 2 * DAY);
    v4.status = Some(1);
    labels.accept(&sign(&a.key, &v4), NOW).unwrap();
    let kept = labels.hiding(&CARD, &NBIND, NOW);
    assert_eq!((kept.len(), kept[0].seq), (1, 4));
    assert_eq!(kept[0].status, Some(Status::Received));
}

#[test]
fn versions_are_kept_per_labeler_and_subject() {
    // spec: LP-60-R7
    let (a, b) = (labeler(10), labeler(40));
    let mut labels = subscribed(&a);
    labels.subscribe(b.kel.clone()).unwrap();
    labels
        .accept(&sign(&a.key, &label(&a, 5, NOW + DAY)), NOW)
        .unwrap();
    // A lower seq from another labeler, or about another subject, is not
    // stale.
    labels
        .accept(&sign(&b.key, &label(&b, 1, NOW + DAY)), NOW)
        .unwrap();
    let mut l = label(&a, 1, NOW + DAY);
    l.subject = NBIND;
    labels.accept(&sign(&a.key, &l), NOW).unwrap();
    assert_eq!(labels.len(), 3);
    assert_eq!(labels.hiding(&CARD, &NBIND, NOW).len(), 3);
}

#[test]
fn labels_hide_cards_by_aid_or_n_bind() {
    // spec: LP-60-R8
    let a = labeler(10);
    let mut labels = subscribed(&a);
    let mut l = label(&a, 1, NOW + DAY);
    l.subject = NBIND;
    l.reason = 5;
    labels.accept(&sign(&a.key, &l), NOW).unwrap();
    let mut stub = CardStub {
        aid: [0x11; 32],
        bind: PersonhoodBinding {
            n_bind: NBIND,
            ..PersonhoodBinding::default()
        },
        ..CardStub::default()
    };
    assert!(labels.hides(&stub, NOW));
    stub.bind.n_bind = [0x22; 32];
    assert!(!labels.hides(&stub, NOW));
    stub.aid = CARD;
    assert!(!labels.hides(&stub, NOW));
    labels
        .accept(&sign(&a.key, &label(&a, 1, NOW + DAY)), NOW)
        .unwrap();
    assert!(labels.hides(&stub, NOW));
    let shown = labels.hiding(&CARD, &[0x22; 32], NOW);
    assert_eq!(shown.len(), 1);
    assert_eq!(
        (shown[0].labeler, shown[0].reason, shown[0].appeal.as_str()),
        (*a.kel.aid(), Reason::Harassment, "appeals@labeler.example")
    );
}

#[test]
fn reversed_or_expired_labels_hide_nothing() {
    // spec: LP-60-R8
    let a = labeler(10);
    let mut labels = subscribed(&a);
    labels
        .accept(&sign(&a.key, &label(&a, 1, NOW + DAY)), NOW)
        .unwrap();
    assert!(hidden(&labels, NOW + DAY + 299));
    assert!(!hidden(&labels, NOW + DAY + 300));
    for (seq, status, hides) in [(2, 1, true), (3, 2, true), (4, 3, false)] {
        let mut l = label(&a, seq, NOW + DAY);
        l.status = Some(status);
        labels.accept(&sign(&a.key, &l), NOW).unwrap();
        assert_eq!(hidden(&labels, NOW), hides, "status {status}");
    }
    // A reversed label from one labeler does not lift another's.
    let b = labeler(40);
    labels.subscribe(b.kel.clone()).unwrap();
    labels
        .accept(&sign(&b.key, &label(&b, 1, NOW + DAY)), NOW)
        .unwrap();
    assert!(hidden(&labels, NOW));
}

#[test]
fn checked_hides_until_expiry_unless_reversed() {
    // spec: LP-60-R8
    let a = labeler(10);
    let mut c = check(&label(&a, 1, NOW + DAY), NOW).unwrap();
    assert!(c.hides(NOW + DAY + 299));
    assert!(!c.hides(NOW + DAY + 300));
    c.status = Some(Status::Upheld);
    assert!(c.hides(NOW));
    c.status = Some(Status::Reversed);
    assert!(!c.hides(NOW));
}

#[test]
fn expired_labels_are_dropped() {
    // spec: LP-60-R9
    let a = labeler(10);
    let mut labels = subscribed(&a);
    labels
        .accept(&sign(&a.key, &label(&a, 5, NOW + DAY)), NOW)
        .unwrap();
    let mut l = label(&a, 1, NOW + 3 * DAY);
    l.subject = NBIND;
    labels.accept(&sign(&a.key, &l), NOW).unwrap();
    labels.prune(NOW + DAY + 299);
    assert_eq!(labels.len(), 2);
    labels.prune(NOW + DAY + 300);
    assert_eq!(labels.len(), 1);
    // Accepting drops expired labels first, so an older version arriving
    // after the newer one expired is taken, not refused as stale.
    let later = NOW + 2 * DAY;
    let mut labels = subscribed(&a);
    labels
        .accept(&sign(&a.key, &label(&a, 5, NOW + DAY)), NOW)
        .unwrap();
    labels
        .accept(&sign(&a.key, &label(&a, 1, later + DAY)), later)
        .unwrap();
    assert_eq!(labels.hiding(&CARD, &NBIND, later)[0].seq, 1);
}

#[test]
fn error_codes() {
    for (e, code) in [
        (LabelError::Encoding, "bad-encoding"),
        (LabelError::NotSubscribed, "not-subscribed"),
        (LabelError::Signature, "bad-signature"),
        (LabelError::WrongNetwork, "wrong-network"),
        (LabelError::Deleted, "deleted"),
        (LabelError::MissingExpiry, "missing-expiry"),
        (LabelError::Expired, "expired"),
        (LabelError::TooLong, "too-long"),
        (LabelError::Reason, "bad-reason"),
        (LabelError::Appeal, "bad-appeal"),
        (LabelError::Status, "bad-status"),
        (LabelError::Stale, "stale"),
        (LabelError::Conflict, "conflict"),
        (LabelError::Shortened, "shortened"),
    ] {
        assert_eq!(e.code(), code);
        assert_eq!(e.to_string(), code);
    }
}
