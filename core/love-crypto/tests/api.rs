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

    let (sk, _) = hpke::derive(&[7u8; 32]).unwrap();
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

/// Flips an ECDSA DER signature to its high-S twin `(r, n - s)`.
#[cfg(test)]
fn high_s(curve: Curve, der: &[u8]) -> Vec<u8> {
    match curve {
        Curve::P384 => {
            let sig = p384::ecdsa::Signature::from_der(der).unwrap();
            let (r, s) = sig.split_scalars();
            p384::ecdsa::Signature::from_scalars(r, -*s)
                .unwrap()
                .to_der()
                .as_bytes()
                .to_vec()
        }
        Curve::P256 => {
            let sig = p256::ecdsa::Signature::from_der(der).unwrap();
            let (r, s) = sig.split_scalars();
            p256::ecdsa::Signature::from_scalars(r, -*s)
                .unwrap()
                .to_der()
                .as_bytes()
                .to_vec()
        }
    }
}

#[test]
fn composite_signatures_are_not_malleable() {
    for alg in [
        CompositeAlg::MlDsa65P384,
        CompositeAlg::MlDsa87P384,
        CompositeAlg::MlDsa65P256,
    ] {
        let key = CompositeSigningKey::new(
            alg,
            MlDsaSigningKey::generate(alg.level()).unwrap(),
            SoftwareEcdsa::generate(alg.curve()).unwrap(),
        )
        .unwrap();
        let pk = key.public_key();
        let sig = key.sign(b"m", b"").unwrap();
        pk.verify(b"m", b"", &sig).unwrap();
        let (pq, ec) = sig.split_at(alg.level().signature_len());
        let mut twin = pq.to_vec();
        twin.extend_from_slice(&high_s(alg.curve(), ec));
        assert_ne!(twin, sig);
        assert_eq!(pk.verify(b"m", b"", &twin), Err(Error::Encoding));
        // A high-S signature from the signer (as hardware may return) is
        // canonicalized, so it verifies.
        assert_eq!(
            love_crypto::sig::ecdsa_canonicalize(alg.curve(), &high_s(alg.curve(), ec)).unwrap(),
            ec
        );
    }
}

#[test]
fn hpke_derive_rejects_short_ikm() {
    assert_eq!(hpke::derive(&[]).err(), Some(Error::Encoding));
    assert_eq!(hpke::derive(&[1u8; 31]).err(), Some(Error::Encoding));
    assert!(hpke::derive(&[1u8; 32]).is_ok());
}

/// A classical signer that always fails, as a locked hardware key would.
#[cfg(test)]
struct Refusing(Curve, Vec<u8>);

#[cfg(test)]
impl ClassicalSigner for Refusing {
    fn curve(&self) -> Curve {
        self.0
    }
    fn public_key(&self) -> Vec<u8> {
        self.1.clone()
    }
    fn sign(&self, _msg: &[u8]) -> Result<Vec<u8>, Error> {
        Err(Error::Operation)
    }
}

/// A classical signer that returns bytes that are not DER.
#[cfg(test)]
struct Garbage(Curve, Vec<u8>);

#[cfg(test)]
impl ClassicalSigner for Garbage {
    fn curve(&self) -> Curve {
        self.0
    }
    fn public_key(&self) -> Vec<u8> {
        self.1.clone()
    }
    fn sign(&self, _msg: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(vec![0x30, 0x00])
    }
}

#[test]
fn classical_signer_failures_propagate() {
    for curve in [Curve::P384, Curve::P256] {
        let alg = if curve == Curve::P384 {
            CompositeAlg::MlDsa65P384
        } else {
            CompositeAlg::MlDsa65P256
        };
        let ec_pk = SoftwareEcdsa::generate(curve).unwrap().public_key();
        let mldsa = || MlDsaSigningKey::from_seed(MlDsaLevel::MlDsa65, &[1; 32]);
        let refusing =
            CompositeSigningKey::new(alg, mldsa(), Refusing(curve, ec_pk.clone())).unwrap();
        assert_eq!(refusing.sign(b"m", b""), Err(Error::Operation));
        let garbage = CompositeSigningKey::new(alg, mldsa(), Garbage(curve, ec_pk)).unwrap();
        assert_eq!(garbage.sign(b"m", b""), Err(Error::Operation));
        assert_eq!(
            love_crypto::sig::ecdsa_canonicalize(curve, b"not der"),
            Err(Error::Operation)
        );
    }
}

#[test]
fn untrusted_ecdsa_inputs_are_rejected() {
    for curve in [Curve::P384, Curve::P256] {
        let key = SoftwareEcdsa::generate(curve).unwrap();
        let pk = key.public_key();
        let sig = key.sign(b"m").unwrap();
        love_crypto::sig::ecdsa_verify(curve, &pk, b"m", &sig).unwrap();

        // Wrong length, point off the curve.
        assert_eq!(
            love_crypto::sig::ecdsa_verify(curve, &pk[1..], b"m", &sig),
            Err(Error::Encoding)
        );
        let mut off_curve = pk.clone();
        let last = off_curve.len() - 1;
        off_curve[last] ^= 1;
        assert_eq!(
            love_crypto::sig::ecdsa_verify(curve, &off_curve, b"m", &sig),
            Err(Error::Encoding)
        );

        // Non-canonical DER of a low-S signature: trailing byte, and a
        // non-minimal (long-form) outer length.
        let mut trailing = sig.clone();
        trailing.push(0);
        assert_eq!(
            love_crypto::sig::ecdsa_verify(curve, &pk, b"m", &trailing),
            Err(Error::Encoding)
        );
        let mut long_len = vec![0x30, 0x81, sig[1]];
        long_len.extend_from_slice(&sig[2..]);
        assert_eq!(
            love_crypto::sig::ecdsa_verify(curve, &pk, b"m", &long_len),
            Err(Error::Encoding)
        );
        // Garbage that is not DER at all.
        assert_eq!(
            love_crypto::sig::ecdsa_verify(curve, &pk, b"m", b"xx"),
            Err(Error::Encoding)
        );
    }
}

#[test]
fn composite_public_key_length_is_checked() {
    for alg in [
        CompositeAlg::MlDsa65P384,
        CompositeAlg::MlDsa87P384,
        CompositeAlg::MlDsa65P256,
    ] {
        let n = alg.level().public_key_len() + alg.curve().point_len();
        assert!(CompositePublicKey::from_bytes(alg, &vec![4; n]).is_ok());
        assert_eq!(
            CompositePublicKey::from_bytes(alg, &vec![4; n - 1]).err(),
            Some(Error::Encoding)
        );
    }
}

#[test]
fn untrusted_hpke_inputs_are_rejected() {
    let (sk, pk) = hpke::generate();
    let pk_bytes = pk.to_bytes();

    // ML-KEM-1024 encapsulation key with a coefficient >= q (FIPS 203 §7.2).
    let mut bad_mlkem = pk_bytes.clone();
    bad_mlkem[0] = 0xff;
    bad_mlkem[1] = 0x0f;
    assert_eq!(
        hpke::PublicKey::from_bytes(&bad_mlkem).err(),
        Some(Error::Encoding)
    );

    // P-384 share off the curve.
    let mut bad_point = pk_bytes.clone();
    let last = bad_point.len() - 1;
    bad_point[last] ^= 1;
    assert_eq!(
        hpke::PublicKey::from_bytes(&bad_point).err(),
        Some(Error::Encoding)
    );

    // Wrong length.
    assert_eq!(
        hpke::PublicKey::from_bytes(&pk_bytes[1..]).err(),
        Some(Error::Encoding)
    );

    // An enc of the right length whose P-384 share is off the curve.
    let (enc, ct) = hpke::seal(Cipher::ChaCha20Poly1305, &pk, b"", b"", b"x").unwrap();
    let mut bad_enc = enc.clone();
    let last = bad_enc.len() - 1;
    bad_enc[last] ^= 1;
    assert!(hpke::open(Cipher::ChaCha20Poly1305, &sk, &bad_enc, b"", b"", &ct).is_err());

    // An enc whose ML-KEM ciphertext is altered: implicit rejection.
    let mut bad_ct = enc;
    bad_ct[0] ^= 1;
    assert_eq!(
        hpke::open(Cipher::ChaCha20Poly1305, &sk, &bad_ct, b"", b"", &ct),
        Err(Error::Decrypt)
    );
}

#[test]
fn hpke_private_key_round_trips_and_checks_length() {
    let (sk, pk) = hpke::generate();
    let back = hpke::PrivateKey::from_bytes(&sk.to_bytes()).unwrap();
    assert_eq!(back.public_key(), pk);
    assert_eq!(
        hpke::PrivateKey::from_bytes(&[0; 31]).err(),
        Some(Error::Encoding)
    );
}

#[test]
fn mldsa_rejects_malformed_keys_and_signatures() {
    for level in [MlDsaLevel::MlDsa65, MlDsaLevel::MlDsa87] {
        let key = MlDsaSigningKey::generate(level).unwrap();
        let pk = key.public_key();
        let sig = key.sign(b"m", b"").unwrap();
        love_crypto::sig::mldsa_verify(level, &pk, b"m", b"", &sig).unwrap();
        assert_eq!(
            love_crypto::sig::mldsa_verify(level, &pk[1..], b"m", b"", &sig),
            Err(Error::Encoding)
        );
        assert_eq!(
            love_crypto::sig::mldsa_verify(level, &pk, b"m", b"", &sig[1..]),
            Err(Error::Encoding)
        );
    }
}

#[test]
fn composite_rules_on_context_and_halves() {
    let key = CompositeSigningKey::new(
        CompositeAlg::MlDsa87P384,
        MlDsaSigningKey::generate(MlDsaLevel::MlDsa87).unwrap(),
        SoftwareEcdsa::generate(Curve::P384).unwrap(),
    )
    .unwrap();
    let sig = key.sign(b"m", b"").unwrap();
    assert_eq!(
        key.public_key().verify(b"m", &[0; 256], &sig),
        Err(Error::Operation)
    );
    // ML-DSA level that does not match the algorithm.
    assert_eq!(
        CompositeSigningKey::new(
            CompositeAlg::MlDsa87P384,
            MlDsaSigningKey::generate(MlDsaLevel::MlDsa65).unwrap(),
            SoftwareEcdsa::generate(Curve::P384).unwrap(),
        )
        .err()
        .map(|_| ()),
        Some(())
    );
}
