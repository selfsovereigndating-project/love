use std::net::SocketAddr;

use love_crypto::ed25519::SigningKey;

use super::*;
use crate::lifetime::LifetimeError;

const NET: NetworkId = [42; 32];
const NOW: u64 = 1_800_000_000;

fn key() -> SigningKey {
    SigningKey::from_seed(&[7; 32])
}

fn v4(a: [u8; 4], port: u16) -> SocketAddr {
    SocketAddr::from((a, port))
}

fn reach() -> Reach {
    Reach {
        ep: [9; 32],
        relays: vec!["https://relay.example.org/".to_owned()],
        quic: vec![v4([203, 0, 113, 1], 4433)],
        wt: vec![v4([203, 0, 113, 1], 4434)],
    }
}

fn h<const N: usize>(s: &str) -> [u8; N] {
    let bytes: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}

/// An item over any value, signed as BEP 44 says.
fn raw(key: &SigningKey, seq: u64, v: Vec<u8>) -> Item {
    let sig = key.sign(&signable(&salt(&NET), seq, &bencode(&v)));
    Item {
        k: key.public_key(),
        seq,
        v,
        sig,
    }
}

fn value(v: u64, exp: u64, relays: &[&str], quic: &[SocketAddr]) -> Vec<u8> {
    MainlineEndpoint {
        v,
        exp,
        relays: relays.iter().map(|r| (*r).to_owned()).collect(),
        quic: quic.iter().map(|a| Bytes(dht::sock_addr(*a))).collect(),
    }
    .encode()
}

// spec: LP-21-R40
#[test]
fn salt_target_and_buffer_follow_bep44() {
    let salt = salt(&NET);
    assert_eq!(&salt[..7], b"love/ep");
    assert_eq!(&salt[7..], &NET);
    let ep = [5; 32];
    let mut data = ep.to_vec();
    data.extend_from_slice(&salt);
    assert_eq!(target(&ep, &NET), hash::sha1(&data));
    assert_ne!(target(&ep, &NET), target(&ep, &[43; 32]));
    assert_eq!(bencode(b"spam"), b"4:spam");
    assert_eq!(bencode(b""), b"0:");
    assert_eq!(
        signable(b"foobar", 1, b"12:Hello World!"),
        b"4:salt6:foobar3:seqi1e1:v12:Hello World!"
    );
    assert_eq!(
        signable(&[], 1, b"12:Hello World!"),
        b"4:salt0:3:seqi1e1:v12:Hello World!"
    );
}

// spec: LP-21-R40
#[test]
fn bep44_test_vector_with_salt_verifies() {
    // BEP 44, "test vectors", mutable item with salt.
    let k: [u8; 32] = h("77ff84905a91936367c01360803104f92432fcd904a43511876df5cdf3e7e548");
    let sig: [u8; 64] = h(
        "6834284b6b24c3204eb2fea824d82f88883a3d95e8b4a21b8c0ded553d17d17ddf9a8a7104b1258f30bed3787e6cb896fca78c58f8e03b5f18f14951a87d9a08",
    );
    let buffer = signable(b"foobar", 1, &bencode(b"Hello World!"));
    assert_eq!(ed25519::verify(&k, &buffer, &sig), Ok(()));
    let mut data = k.to_vec();
    data.extend_from_slice(b"foobar");
    assert_eq!(
        hash::sha1(&data),
        h::<20>("411eba73b6f087ca51a3795d9c8c938d365e32c1")
    );
}

// spec: LP-21-R40
// spec: LP-21-R41
// spec: LP-21-R42
#[test]
fn a_signed_copy_checks() {
    let key = key();
    let item = sign(&key, &NET, false, &reach(), 5, NOW + 3600).unwrap();
    assert_eq!(item.k, key.public_key());
    assert_eq!(item.seq, 5);
    let copy = check(&item, &key.public_key(), &NET, false, NOW).unwrap();
    assert_eq!(copy.seq, 5);
    assert_eq!(copy.exp, NOW + 3600);
    // The endpoint key is the item's, and WebTransport is left out.
    assert_eq!(
        copy.reach,
        Reach {
            ep: key.public_key(),
            wt: Vec::new(),
            ..reach()
        }
    );
    assert_eq!(
        item.v,
        value(
            1,
            NOW + 3600,
            &["https://relay.example.org/"],
            &[v4([203, 0, 113, 1], 4433)]
        )
    );
    // The signature covers the network through the salt.
    assert_eq!(
        check(&item, &key.public_key(), &[43; 32], false, NOW),
        Err(EndpointError::Signature)
    );
    // A copy of only WebTransport addresses lists nothing.
    let wt_only = Reach {
        relays: Vec::new(),
        quic: Vec::new(),
        ..reach()
    };
    assert_eq!(
        sign(&key, &NET, false, &wt_only, 5, NOW).unwrap_err(),
        EndpointError::Invalid
    );
}

// spec: LP-21-R41
#[test]
fn a_copy_follows_the_list_rules() {
    let key = key();
    let lan = Reach {
        quic: vec![v4([192, 168, 1, 2], 4433)],
        ..reach()
    };
    assert_eq!(
        sign(&key, &NET, false, &lan, 1, NOW).unwrap_err(),
        EndpointError::NonGlobal
    );
    let item = sign(&key, &NET, true, &lan, 1, NOW).unwrap();
    assert!(check(&item, &key.public_key(), &NET, true, NOW).is_ok());
    assert_eq!(
        check(&item, &key.public_key(), &NET, false, NOW),
        Err(EndpointError::NonGlobal)
    );
    let twice = value(
        1,
        NOW,
        &["https://relay.example.org/", "https://relay.example.org/"],
        &[],
    );
    assert_eq!(
        check(&raw(&key, 1, twice), &key.public_key(), &NET, false, NOW),
        Err(EndpointError::Invalid)
    );
    let bad_addr = MainlineEndpoint {
        v: 1,
        exp: NOW,
        relays: Vec::new(),
        quic: vec![Bytes(vec![1, 2, 3])],
    }
    .encode();
    assert_eq!(
        check(&raw(&key, 1, bad_addr), &key.public_key(), &NET, false, NOW),
        Err(EndpointError::Invalid)
    );
}

// spec: LP-21-R40
#[test]
fn size_and_seq_are_bounded() {
    assert_eq!(fits(MAX_SEQ, &[0; 996]), Ok(()));
    assert_eq!(fits(MAX_SEQ + 1, &[0; 1]), Err(EndpointError::Invalid));
    assert_eq!(fits(0, &[0; 997]), Err(EndpointError::Invalid));
    assert_eq!(MAX_SEQ, i64::MAX.unsigned_abs());
    let key = key();
    assert_eq!(
        sign(&key, &NET, false, &reach(), MAX_SEQ + 1, NOW).unwrap_err(),
        EndpointError::Invalid
    );
    let long = |c: char| format!("https://{}.example/", c.to_string().repeat(63));
    let big = Reach {
        relays: vec![long('a'), long('b'), long('c'), long('d')],
        quic: (1..=8).map(|p| v4([203, 0, 113, 1], p)).collect(),
        ..reach()
    };
    // Four relays of 83 bytes and eight addresses fit; longer ones may not.
    assert!(sign(&key, &NET, false, &big, 1, NOW).is_ok());
    let longest = |c: char| {
        let label = c.to_string().repeat(63);
        format!("https://{label}.{label}.{label}.{}.example/", &label[..46])
    };
    let too_big = Reach {
        relays: vec![longest('a'), longest('b'), longest('c'), longest('d')],
        ..big
    };
    // Each relay is 255 bytes, so only the size refuses them.
    assert!(too_big.relays.iter().all(|r| r.len() == 255));
    assert_eq!(check_reach(&too_big, false), Ok(()));
    assert_eq!(
        sign(&key, &NET, false, &too_big, 1, NOW).unwrap_err(),
        EndpointError::Invalid
    );
    let mut item = sign(&key, &NET, false, &reach(), 1, NOW).unwrap();
    item.seq = MAX_SEQ + 1;
    assert_eq!(
        check(&item, &key.public_key(), &NET, false, NOW),
        Err(EndpointError::Invalid)
    );
}

// spec: LP-21-R42
#[test]
fn checks_refuse_what_is_not_a_valid_copy() {
    let key = key();
    let ep = key.public_key();
    let good = sign(&key, &NET, false, &reach(), 3, NOW + 60).unwrap();
    assert_eq!(
        check(&good, &[1; 32], &NET, false, NOW),
        Err(EndpointError::WrongNode)
    );
    let mut flipped = good.clone();
    flipped.sig[0] ^= 1;
    assert_eq!(
        check(&flipped, &ep, &NET, false, NOW),
        Err(EndpointError::Signature)
    );
    let mut seq = good.clone();
    seq.seq = 4;
    assert_eq!(
        check(&seq, &ep, &NET, false, NOW),
        Err(EndpointError::Signature)
    );
    let not_cbor = raw(&key, 1, b"Hello World!".to_vec());
    assert_eq!(
        check(&not_cbor, &ep, &NET, false, NOW),
        Err(EndpointError::Malformed)
    );
    let v2 = raw(&key, 1, value(2, NOW, &["https://relay.example.org/"], &[]));
    assert_eq!(
        check(&v2, &ep, &NET, false, NOW),
        Err(EndpointError::Invalid)
    );
    let empty = raw(&key, 1, value(1, NOW, &[], &[]));
    assert_eq!(
        check(&empty, &ep, &NET, false, NOW),
        Err(EndpointError::Invalid)
    );
    // LP-21-R34: exp plus 300 after now, and at most 3900 ahead.
    assert!(check(&good, &ep, &NET, false, NOW + 60 + 299).is_ok());
    assert_eq!(
        check(&good, &ep, &NET, false, NOW + 60 + 300),
        Err(EndpointError::Lifetime(LifetimeError::Expired))
    );
    let far = sign(&key, &NET, false, &reach(), 3, NOW + 3900).unwrap();
    assert!(check(&far, &ep, &NET, false, NOW).is_ok());
    assert_eq!(
        check(&far, &ep, &NET, false, NOW - 1),
        Err(EndpointError::Lifetime(LifetimeError::TooLong))
    );
}

// spec: LP-21-R44
#[test]
fn the_best_copy_is_the_valid_one_with_the_highest_seq() {
    let key = key();
    let ep = key.public_key();
    let old = sign(&key, &NET, false, &reach(), 1, NOW).unwrap();
    let new = sign(&key, &NET, false, &reach(), 2, NOW).unwrap();
    let mut forged = sign(&key, &NET, false, &reach(), 9, NOW).unwrap();
    forged.sig[1] ^= 1;
    let other = sign(
        &SigningKey::from_seed(&[8; 32]),
        &NET,
        false,
        &reach(),
        10,
        NOW,
    )
    .unwrap();
    let items = [old.clone(), new, forged, other];
    assert_eq!(best(&items, &ep, &NET, false, NOW).unwrap().seq, 2);
    assert_eq!(best(&[old], &ep, &NET, false, NOW).unwrap().seq, 1);
    assert_eq!(best(&[], &ep, &NET, false, NOW), None);
}
