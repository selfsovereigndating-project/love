use love_crypto::{
    hash::{blake3, blake3_derive_key},
    sig::CompositeAlg,
};
use love_proto::{
    Record, cose,
    records::{MailboxAuth, MailboxRequest, MailboxResponse},
    schema::Bytes,
};

use super::*;
use crate::testing::{NET, NOW, envelope, inbox, record_key, signing};

const ANCHOR: NodeId = [0xa1; 32];

fn digest(i: u16) -> EnvelopeId {
    let mut d = [0; 32];
    d[..2].copy_from_slice(&i.to_be_bytes());
    d
}

#[test]
fn address_is_the_derivation_of_net_and_key() {
    // spec: LP-51-R1
    let key = record_key(&signing(CompositeAlg::MlDsa65P384, 1));
    let expected = blake3_derive_key(
        "love 2026 mailbox address",
        &[&NET[..], &key.encode()].concat(),
    );
    assert_eq!(address(&NET, &key), Ok(expected));
    assert_ne!(address(&[1; 32], &key), Ok(expected));
    assert_eq!(inbox(1).address(), expected);
}

#[test]
fn inbox_keys_are_ml_dsa_65_with_p_384() {
    // spec: LP-51-R1
    let other = signing(CompositeAlg::MlDsa87P384, 1);
    assert_eq!(address(&NET, &record_key(&other)), Err(MailboxError::Key));
    assert!(matches!(InboxKey::new(NET, other), Err(MailboxError::Key)));
    let mut key = record_key(&signing(CompositeAlg::MlDsa65P384, 1));
    key.pk.0.truncate(10);
    assert_eq!(address(&NET, &key), Err(MailboxError::Key));
    key.alg = 7;
    assert_eq!(address(&NET, &key), Err(MailboxError::Key));
}

#[test]
fn envelopes_fill_a_bucket_and_expire_within_30_days() {
    // spec: LP-51-R5
    let to = [3; 32];
    for len in crate::BUCKETS {
        let e = envelope(to, NOW + 1, len, 0);
        assert_eq!(check_envelope(&e, NOW), Ok(blake3(&e.encode())));
        assert_eq!(id(&e), blake3(&e.encode()));
    }
    for len in [0, 1, 2047, 2049, 131_073] {
        assert_eq!(
            check_envelope(&envelope(to, NOW + 1, len, 0), NOW),
            Err(MailboxError::Size)
        );
    }
    let at = |exp| check_envelope(&envelope(to, exp, 2048, 0), NOW);
    assert_eq!(at(NOW), Err(MailboxError::Expired));
    assert_eq!(at(NOW - 1), Err(MailboxError::Expired));
    assert!(at(NOW + 2_592_300).is_ok());
    assert_eq!(at(NOW + 2_592_301), Err(MailboxError::TooLong));
}

#[test]
fn auth_is_checked() {
    // spec: LP-51-R10
    let key = inbox(2);
    let auth = key.auth(&ANCHOR, NOW).unwrap();
    assert_eq!(check_auth(&auth, &NET, &ANCHOR, NOW), Ok(key.address()));
    assert_eq!(
        check_auth(&auth, &NET, &ANCHOR, NOW + 300),
        Ok(key.address())
    );
    assert_eq!(
        check_auth(&auth, &NET, &ANCHOR, NOW - 300),
        Ok(key.address())
    );
    assert_eq!(
        check_auth(&auth, &NET, &ANCHOR, NOW + 301),
        Err(MailboxError::Stale)
    );
    assert_eq!(
        check_auth(&auth, &NET, &ANCHOR, NOW - 301),
        Err(MailboxError::Stale)
    );
    assert_eq!(
        check_auth(&auth, &NET, &[0xa2; 32], NOW),
        Err(MailboxError::WrongAnchor)
    );
    assert_eq!(
        check_auth(&auth, &[1; 32], &ANCHOR, NOW),
        Err(MailboxError::Signature)
    );
    assert_eq!(
        check_auth(b"junk", &NET, &ANCHOR, NOW),
        Err(MailboxError::Malformed)
    );
}

#[test]
fn auth_must_be_a_signed_mailbox_auth() {
    // spec: LP-51-R10
    let signer = signing(CompositeAlg::MlDsa65P384, 2);
    let record = MailboxAuth {
        anchor: ANCHOR,
        time: NOW,
        key: record_key(&signer),
    };
    // Another record type with the same payload.
    let other = cose::sign_payload(&signer, &NET, "shard-provider", &record.encode()).unwrap();
    assert_eq!(
        check_auth(&other, &NET, &ANCHOR, NOW),
        Err(MailboxError::Signature)
    );
    // A payload that is not a mailbox-auth.
    let junk = cose::sign_payload(&signer, &NET, "mailbox-auth", b"junk").unwrap();
    assert_eq!(
        check_auth(&junk, &NET, &ANCHOR, NOW),
        Err(MailboxError::Malformed)
    );
    // A key that did not sign it.
    let forged = MailboxAuth {
        key: record_key(&signing(CompositeAlg::MlDsa65P384, 3)),
        ..record.clone()
    };
    let forged = cose::sign(&signer, &NET, &forged).unwrap();
    assert_eq!(
        check_auth(&forged, &NET, &ANCHOR, NOW),
        Err(MailboxError::Signature)
    );
    // A key of another algorithm, signed by itself.
    let big = signing(CompositeAlg::MlDsa87P384, 2);
    let wrong = MailboxAuth {
        key: record_key(&big),
        ..record
    };
    let wrong = cose::sign(&big, &NET, &wrong).unwrap();
    assert_eq!(
        check_auth(&wrong, &NET, &ANCHOR, NOW),
        Err(MailboxError::Key)
    );
}

#[test]
fn requests_round_trip() {
    // spec: LP-51-R9
    let e = envelope([3; 32], NOW + 10, 2048, 1);
    let ids: Vec<EnvelopeId> = (0..256).map(digest).collect();
    for (request, op) in [
        (Request::Store(e), Op::Store),
        (Request::Fetch(vec![1, 2]), Op::Fetch),
        (Request::Ack(vec![3], vec![[1; 32]]), Op::Ack),
        (Request::Ack(vec![3], ids), Op::Ack),
    ] {
        assert_eq!(request.op(), op);
        assert_eq!(Request::decode(&request.encode()), Ok(request));
    }
}

#[test]
fn requests_carry_exactly_their_fields() {
    // spec: LP-51-R9
    let e = Some(envelope([3; 32], NOW + 10, 2048, 1));
    let auth = Some(Bytes(vec![1]));
    let ids = Some(vec![[1; 32]]);
    let req = |op, envelope: &Option<_>, auth: &Option<_>, ids: &Option<_>| {
        MailboxRequest {
            op,
            envelope: envelope.clone(),
            auth: auth.clone(),
            ids: ids.clone(),
        }
        .encode()
    };
    for bytes in [
        req(0, &None, &None, &None),
        req(0, &e, &auth, &None),
        req(0, &e, &None, &ids),
        req(1, &None, &None, &None),
        req(1, &e, &auth, &None),
        req(1, &None, &auth, &ids),
        req(2, &None, &auth, &None),
        req(2, &None, &None, &ids),
        req(2, &e, &auth, &ids),
        req(2, &None, &auth, &Some(Vec::new())),
        req(2, &None, &auth, &Some(vec![[1; 32], [1; 32]])),
        req(2, &None, &auth, &Some((0..=256_u16).map(digest).collect())),
    ] {
        assert_eq!(Request::decode(&bytes), Err(MailboxError::Invalid));
    }
    assert_eq!(Request::decode(b"junk"), Err(MailboxError::Malformed));
    assert_eq!(
        Request::decode(&req(3, &None, &None, &None)),
        Err(MailboxError::Malformed)
    );
}

#[test]
fn responses_round_trip() {
    // spec: LP-51-R11
    let e = envelope([3; 32], NOW + 10, 2048, 1);
    for (response, ops) in [
        (Response::Stored([5; 32]), &[Op::Store][..]),
        (Response::Envelopes(vec![e], true), &[Op::Fetch]),
        (Response::Envelopes(Vec::new(), false), &[Op::Fetch]),
        (Response::Deleted(4), &[Op::Ack]),
        (Response::Refused, &[Op::Store, Op::Fetch, Op::Ack]),
        (Response::Full, &[Op::Store, Op::Fetch, Op::Ack]),
        (Response::Unauthorized, &[Op::Store, Op::Fetch, Op::Ack]),
    ] {
        for op in [Op::Store, Op::Fetch, Op::Ack] {
            let decoded = Response::decode(op, &response.encode());
            if ops.contains(&op) {
                assert_eq!(decoded, Ok(response.clone()));
            } else {
                assert_eq!(decoded, Err(MailboxError::Invalid));
            }
        }
    }
}

#[test]
fn responses_carry_exactly_their_fields() {
    // spec: LP-51-R11
    let full = MailboxResponse {
        status: 0,
        id: Some([1; 32]),
        envelopes: Some(Vec::new()),
        more: Some(false),
        deleted: Some(1),
    };
    let only = |status, keep: &str| {
        let mut r = MailboxResponse {
            status,
            ..MailboxResponse::default()
        };
        match keep {
            "id" => r.id = full.id,
            "envelopes" => r.envelopes.clone_from(&full.envelopes),
            "more" => r.more = full.more,
            "deleted" => r.deleted = full.deleted,
            _ => {}
        }
        r.encode()
    };
    for op in [Op::Store, Op::Fetch, Op::Ack] {
        assert_eq!(
            Response::decode(op, &full.encode()),
            Err(MailboxError::Invalid)
        );
        for status in [1, 2, 3] {
            for field in ["id", "envelopes", "more", "deleted"] {
                assert_eq!(
                    Response::decode(op, &only(status, field)),
                    Err(MailboxError::Invalid)
                );
            }
        }
    }
    assert_eq!(
        Response::decode(Op::Fetch, &only(0, "envelopes")),
        Err(MailboxError::Invalid)
    );
    assert_eq!(
        Response::decode(Op::Fetch, &only(0, "more")),
        Err(MailboxError::Invalid)
    );
    assert_eq!(
        Response::decode(Op::Store, b"junk"),
        Err(MailboxError::Malformed)
    );
    assert_eq!(
        Response::decode(Op::Store, &only(4, "")),
        Err(MailboxError::Malformed)
    );
}
