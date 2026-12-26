//! Ed25519 and SHA-1, the outside formats of the Mainline copy of an
//! endpoint record (LP-21 §5.4): known answers from RFC 8032 §7.1 and FIPS
//! 180-4, and the strict verification rules.

use love_crypto::{
    Error,
    ed25519::{self, SigningKey},
    hash,
};

#[cfg(test)]
fn h<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s).unwrap().try_into().unwrap()
}

/// RFC 8032 §7.1, tests 1 and 2: seed, public key, message, signature.
const RFC8032: [(&str, &str, &str, &str); 2] = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
];

#[test]
fn rfc8032_known_answers() {
    for (seed, public, msg, sig) in RFC8032 {
        let key = SigningKey::from_seed(&h(seed));
        let msg = hex::decode(msg).unwrap();
        assert_eq!(key.public_key(), h::<32>(public));
        assert_eq!(key.sign(&msg), h::<64>(sig));
        assert_eq!(ed25519::verify(&h(public), &msg, &h(sig)), Ok(()));
    }
    assert_eq!(
        format!("{:?}", SigningKey::from_seed(&[1; 32])),
        "SigningKey(..)"
    );
}

#[test]
fn verification_is_strict() {
    let (_, public, _, sig) = RFC8032[1];
    let public: [u8; 32] = h(public);
    let sig: [u8; 64] = h(sig);
    // Another message, or a flipped bit in the signature, fails.
    assert_eq!(
        ed25519::verify(&public, b"s", &sig),
        Err(Error::BadSignature)
    );
    let mut flipped = sig;
    flipped[0] ^= 1;
    assert_eq!(
        ed25519::verify(&public, &[0x72], &flipped),
        Err(Error::BadSignature)
    );
    // A scalar plus the group order L verifies under the loose rule of
    // RFC 8032 implementations that skip the range check; here it fails.
    let l: [u8; 32] = h("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    let mut high = sig;
    let mut carry = 0u16;
    for (s, l) in high[32..].iter_mut().zip(l) {
        let sum = u16::from(*s) + u16::from(l) + carry;
        *s = sum.to_le_bytes()[0];
        carry = sum >> 8;
    }
    assert_eq!(
        ed25519::verify(&public, &[0x72], &high),
        Err(Error::BadSignature)
    );
    // The identity point has small order: refused whatever the signature.
    let mut identity = [0; 32];
    identity[0] = 1;
    assert_eq!(
        ed25519::verify(&identity, &[0x72], &sig),
        Err(Error::BadSignature)
    );
    // A y coordinate with no point on the curve is not a public key.
    let mut off_curve = [0; 32];
    off_curve[0] = 2;
    assert_eq!(
        ed25519::verify(&off_curve, &[0x72], &sig),
        Err(Error::Encoding)
    );
}

#[test]
fn keys_at_or_above_the_prime_are_refused() {
    // y >= p = 2^255 - 19 is not a canonical encoding (RFC 8032 §5.1.3),
    // with or without the sign bit. Just below p, y = p - 1 is the point
    // (0, -1): a valid encoding, refused for its small order instead.
    let mut p = [0xff; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    let sig = [0; 64];
    let mut sign = p;
    sign[31] = 0xff;
    for key in [p, sign] {
        assert_eq!(ed25519::verify(&key, b"", &sig), Err(Error::Encoding));
    }
    let mut below = p;
    below[0] = 0xec;
    assert_eq!(ed25519::verify(&below, b"", &sig), Err(Error::BadSignature));
    let mut middle = p;
    middle[15] = 0xfe;
    let mut top = p;
    top[31] = 0x7e;
    for key in [middle, top] {
        assert!(ed25519::verify(&key, b"", &sig).is_err());
    }
}

#[test]
fn sha1_known_answers() {
    assert_eq!(
        hash::sha1(b"abc"),
        h::<20>("a9993e364706816aba3e25717850c26c9cd0d89d")
    );
    assert_eq!(
        hash::sha1(b""),
        h::<20>("da39a3ee5e6b4b0d3255bfef95601890afd80709")
    );
}
