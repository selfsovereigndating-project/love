//! SHA-384, HMAC and HKDF against published vectors.

use love_crypto::{Error, kdf, random};

#[test]
fn sha384_matches_fips_180() {
    assert_eq!(
        hex::encode(kdf::sha384(b"abc")),
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
         8086072ba1e7cc2358baeca134c825a7"
    );
}

/// RFC 4231 test case 2.
#[test]
fn hmac_matches_rfc_4231() {
    let mac = kdf::hmac_sha384(b"Jefe", b"what do ya want for nothing?");
    assert_eq!(
        hex::encode(&*mac),
        "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e\
         8e2240ca5e69e2c78b3239ecfab21649"
    );
}

/// RFC 5869 §2.3 written out: T(1) = HMAC(prk, info ‖ 1), T(2) = HMAC(prk, T(1) ‖ info ‖ 2).
#[test]
fn hkdf_expand_is_the_hmac_chain() {
    let prk = [7; kdf::SHA384_LEN];
    let mut expected = kdf::hmac_sha384(&prk, b"info\x01").to_vec();
    let mut second = expected.clone();
    second.extend_from_slice(b"info\x02");
    expected.extend_from_slice(&kdf::hmac_sha384(&prk, &second));
    expected.truncate(60);
    assert_eq!(
        *kdf::hkdf_sha384_expand(&prk, b"info", 60).unwrap(),
        expected
    );
}

#[test]
fn hkdf_expand_refuses_bad_lengths() {
    let prk = [7; kdf::SHA384_LEN];
    let max = 255 * kdf::SHA384_LEN;
    assert_eq!(kdf::hkdf_sha384_expand(&prk, b"", max).unwrap().len(), max);
    assert_eq!(
        kdf::hkdf_sha384_expand(&prk, b"", max + 1),
        Err(Error::Operation)
    );
    assert_eq!(
        kdf::hkdf_sha384_expand(&prk[1..], b"", 1),
        Err(Error::Operation)
    );
}

#[test]
fn random_fills_the_buffer() {
    let (mut a, mut b) = ([0; 32], [0; 32]);
    random::fill(&mut a).unwrap();
    random::fill(&mut b).unwrap();
    assert_ne!(a, [0; 32]);
    assert_ne!(a, b);
}
