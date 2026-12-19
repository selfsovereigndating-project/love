//! Accessors, identifiers and redaction: secret types never print key bytes.

use love_crypto::{
    Error,
    aead::{Cipher, Key},
    hpke,
    sig::{
        ClassicalSigner, CompositeAlg, CompositePublicKey, CompositeSigningKey, Curve, MlDsaLevel,
        MlDsaSigningKey, SoftwareEcdsa,
    },
};

#[test]
fn secrets_are_redacted_in_debug() {
    let key = Key::from_bytes([0xab; 32]);
    assert_eq!(format!("{key:?}"), "Key(..)");

    let (sk, _) = hpke::derive(&[7u8; 32]);
    assert_eq!(format!("{sk:?}"), "PrivateKey(..)");

    let mldsa = MlDsaSigningKey::from_seed(MlDsaLevel::MlDsa65, &[0xab; 32]);
    let shown = format!("{mldsa:?}");
    assert!(shown.starts_with("MlDsaSigningKey") && shown.contains("MlDsa65"));
    assert!(!shown.contains("171"), "{shown}");

    let ec = SoftwareEcdsa::generate(Curve::P384).unwrap();
    assert_eq!(format!("{ec:?}"), "SoftwareEcdsa(P384)");
}

#[test]
fn errors_display() {
    assert_eq!(Error::Encoding.to_string(), "malformed input");
    assert_eq!(Error::BadSignature.to_string(), "signature did not verify");
    assert_eq!(Error::Decrypt.to_string(), "decryption failed");
    assert_eq!(
        Error::Operation.to_string(),
        "cryptographic operation failed"
    );
}

#[test]
fn hpke_aead_ids_match_rfc9180() {
    assert_eq!(hpke::aead_id(Cipher::Aes256Gcm), 0x0002);
    assert_eq!(hpke::aead_id(Cipher::ChaCha20Poly1305), 0x0003);
}

#[test]
fn seed_and_public_key_bytes_round_trip() {
    let seed = [0x5a; 32];
    let mldsa = MlDsaSigningKey::from_seed(MlDsaLevel::MlDsa65, &seed);
    assert_eq!(mldsa.seed(), &seed);

    let ec = SoftwareEcdsa::generate(Curve::P384).unwrap();
    let ec_pk = ec.public_key();
    let key = CompositeSigningKey::new(CompositeAlg::MlDsa65P384, mldsa, ec).unwrap();
    let pk = key.public_key();
    assert_eq!(pk.alg(), CompositeAlg::MlDsa65P384);
    assert_eq!(key.alg(), CompositeAlg::MlDsa65P384);
    assert!(pk.as_bytes().ends_with(&ec_pk));
    assert_eq!(
        CompositePublicKey::from_bytes(pk.alg(), pk.as_bytes()).unwrap(),
        pk
    );
}
