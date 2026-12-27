//! The suite, its announcement in genesis, and what the provider refuses.

use love_chat::{
    provider::{Crypto, MlsSigner, Provider},
    suite::{ALG_ID, CODE_POINT, SUITE, SuiteError, check_announced},
};
use love_crypto::{Error, hpke, kdf};
use love_proto::records::AlgPolicy;

const NET: [u8; 32] = [5; 32];
use openmls_traits::{
    crypto::OpenMlsCrypto as _,
    random::OpenMlsRand as _,
    signatures::Signer as _,
    types::{
        AeadType, Ciphersuite, CryptoError, HashType, HpkeAeadType, HpkeCiphertext, HpkeConfig,
        HpkeKdfType, HpkeKemType, SignatureScheme,
    },
};

// spec: LP-52-R1
#[test]
fn the_suite_is_the_one_in_lp_52() {
    assert_eq!(u16::from(SUITE), CODE_POINT);
    assert_eq!(Ciphersuite::try_from(CODE_POINT).unwrap(), SUITE);
    const { assert!(CODE_POINT >= 0xF000, "private-use range") };
    let HpkeConfig(kem, kdf_type, aead) = SUITE.hpke_config();
    assert_eq!(kem as u16, hpke::KEM_ID);
    assert_eq!(kdf_type as u16, hpke::KDF_ID);
    assert_eq!(aead, HpkeAeadType::AesGcm256);
    assert_eq!(SUITE.aead_algorithm(), AeadType::Aes256Gcm);
    assert_eq!(SUITE.hash_algorithm(), HashType::Sha2_384);
    assert_eq!(SUITE.signature_algorithm(), SignatureScheme::MLDSA65);
}

// spec: LP-52-R3
#[test]
fn genesis_must_announce_the_suite() {
    let policy = |alg, sunset| AlgPolicy { alg, sunset };
    let other = policy(-65537, None);
    assert_eq!(check_announced(&NET, &[], 0), Err(SuiteError::NotAnnounced));
    assert_eq!(
        check_announced(&NET, core::slice::from_ref(&other), 0),
        Err(SuiteError::NotAnnounced)
    );
    assert_eq!(
        check_announced(&NET, &[other, policy(ALG_ID, None)], u64::MAX).err(),
        None
    );
    assert_eq!(ALG_ID, -65801, "LP-10 §6");
    let ending = [policy(ALG_ID, Some(100))];
    let announced = check_announced(&NET, &ending, 99).unwrap();
    assert_eq!(announced.net(), &NET, "bound to its network");
    assert_eq!(check_announced(&NET, &ending, 100), Err(SuiteError::Sunset));
    // With two entries for the suite, the stricter one counts.
    let twice = [policy(ALG_ID, None), policy(ALG_ID, Some(100))];
    assert_eq!(check_announced(&NET, &twice, 100), Err(SuiteError::Sunset));
    assert_ne!(
        SuiteError::NotAnnounced.to_string(),
        SuiteError::Sunset.to_string()
    );
}

// spec: LP-52-R2
#[test]
fn no_other_suite_is_supported() {
    assert_eq!(Crypto.supported_ciphersuites(), [SUITE]);
    assert_eq!(Crypto.supports(SUITE), Ok(()));
    let mut refused = 0;
    for other in (0..=u16::MAX).filter_map(|v| Ciphersuite::try_from(v).ok()) {
        if other != SUITE {
            refused += 1;
            assert_eq!(
                Crypto.supports(other),
                Err(CryptoError::UnsupportedCiphersuite)
            );
        }
    }
    assert!(refused >= 7);
}

// spec: LP-52-R2
#[test]
fn other_algorithms_are_refused() {
    let hash = Err(CryptoError::UnsupportedHashAlgorithm);
    assert_eq!(Crypto.hash(HashType::Sha2_256, b""), hash);
    let hash = CryptoError::UnsupportedHashAlgorithm;
    assert_eq!(Crypto.hmac(HashType::Sha2_512, b"", b"").err(), Some(hash));
    assert_eq!(
        Crypto.hkdf_extract(HashType::Sha2_256, b"", b"").err(),
        Some(hash)
    );
    assert_eq!(
        Crypto
            .hkdf_expand(HashType::Sha2_256, &[0; 48], b"", 1)
            .err(),
        Some(hash)
    );

    let aead = Err(CryptoError::UnsupportedAeadAlgorithm);
    let chacha = AeadType::ChaCha20Poly1305;
    assert_eq!(
        Crypto.aead_encrypt(chacha, &[0; 32], b"", &[0; 12], b""),
        aead
    );
    assert_eq!(
        Crypto.aead_decrypt(chacha, &[0; 32], b"", &[0; 12], b""),
        aead
    );

    let sig = CryptoError::UnsupportedSignatureScheme;
    let p384 = SignatureScheme::ECDSA_SECP384R1_SHA384;
    assert_eq!(Crypto.signature_key_gen(p384).err(), Some(sig));
    assert_eq!(Crypto.sign(p384, b"", &[0; 32]), Err(sig));
    assert_eq!(Crypto.verify_signature(p384, b"", b"", b""), Err(sig));

    // Each part of the HPKE configuration counts.
    let (kem, kdf_type, aead) = (
        HpkeKemType::MlKem1024P384,
        HpkeKdfType::HkdfSha384,
        HpkeAeadType::AesGcm256,
    );
    for config in [
        || {
            HpkeConfig(
                HpkeKemType::DhKemP384,
                HpkeKdfType::HkdfSha384,
                HpkeAeadType::AesGcm256,
            )
        },
        || {
            HpkeConfig(
                HpkeKemType::MlKem1024P384,
                HpkeKdfType::HkdfSha512,
                HpkeAeadType::AesGcm256,
            )
        },
        || {
            HpkeConfig(
                HpkeKemType::MlKem1024P384,
                HpkeKdfType::HkdfSha384,
                HpkeAeadType::ChaCha20Poly1305,
            )
        },
    ] {
        let refused = CryptoError::UnsupportedCiphersuite;
        let sealed = seal_to(
            &Crypto
                .derive_hpke_keypair(HpkeConfig(kem, kdf_type, aead), &[1; 48])
                .unwrap()
                .public,
        )
        .unwrap();
        assert_eq!(
            Crypto.derive_hpke_keypair(config(), &[1; 48]).err(),
            Some(refused)
        );
        assert_eq!(Crypto.hpke_seal(config(), b"", b"", b"", b""), Err(refused));
        assert_eq!(
            Crypto.hpke_open(config(), &sealed, b"", b"", b""),
            Err(refused)
        );
    }
}

fn seal_to(public: &[u8]) -> Result<HpkeCiphertext, CryptoError> {
    Crypto.hpke_seal(SUITE.hpke_config(), public, b"info", b"aad", b"secret")
}

#[test]
fn hpke_round_trips_and_authenticates() {
    let pair = Crypto
        .derive_hpke_keypair(SUITE.hpke_config(), &[1; 48])
        .unwrap();
    let sealed = seal_to(&pair.public).unwrap();
    let open = |sk: &[u8], info: &[u8], aad: &[u8]| {
        Crypto.hpke_open(SUITE.hpke_config(), &sealed, sk, info, aad)
    };
    assert_eq!(open(&pair.private, b"info", b"aad").unwrap(), b"secret");
    let failed = Err(CryptoError::HpkeDecryptionError);
    assert_eq!(open(&pair.private, b"other", b"aad"), failed);
    assert_eq!(open(&pair.private, b"info", b"other"), failed);
    assert_eq!(open(b"short", b"info", b"aad"), failed);
    assert_eq!(
        Crypto.hpke_seal(SUITE.hpke_config(), b"short", b"", b"", b""),
        Err(CryptoError::InvalidPublicKey)
    );
    assert_eq!(
        Crypto
            .derive_hpke_keypair(SUITE.hpke_config(), &[1; 31])
            .err(),
        Some(CryptoError::InvalidLength)
    );
}

#[test]
fn hashes_and_aead_match_love_crypto() {
    let sha = HashType::Sha2_384;
    assert_eq!(Crypto.hash(sha, b"abc").unwrap(), kdf::sha384(b"abc"));
    let prk = Crypto.hkdf_extract(sha, b"salt", b"ikm").unwrap();
    assert_eq!(prk.as_slice(), kdf::hmac_sha384(b"salt", b"ikm").as_slice());
    assert_eq!(
        Crypto.hmac(sha, b"salt", b"ikm").unwrap().as_slice(),
        prk.as_slice()
    );
    assert_eq!(
        Crypto
            .hkdf_expand(sha, prk.as_slice(), b"info", 20)
            .unwrap()
            .as_slice(),
        kdf::hkdf_sha384_expand(prk.as_slice(), b"info", 20)
            .unwrap()
            .as_slice()
    );
    assert_eq!(
        Crypto.hkdf_expand(sha, b"short", b"", 20).err(),
        Some(CryptoError::HkdfOutputLengthInvalid)
    );

    let gcm = AeadType::Aes256Gcm;
    let ct = Crypto
        .aead_encrypt(gcm, &[1; 32], b"text", &[2; 12], b"aad")
        .unwrap();
    let open =
        |key: &[u8], nonce: &[u8], aad: &[u8]| Crypto.aead_decrypt(gcm, key, &ct, nonce, aad);
    assert_eq!(open(&[1; 32], &[2; 12], b"aad").unwrap(), b"text");
    assert_eq!(
        open(&[1; 32], &[2; 12], b"no"),
        Err(CryptoError::AeadDecryptionError)
    );
    assert_eq!(
        open(&[1; 16], &[2; 12], b"aad"),
        Err(CryptoError::InvalidLength)
    );
    assert_eq!(
        open(&[1; 32], &[2; 8], b"aad"),
        Err(CryptoError::InvalidLength)
    );
}

#[test]
fn signatures_verify_and_keys_are_stored_as_seeds() {
    let alg = SignatureScheme::MLDSA65;
    let (sk, pk) = Crypto.signature_key_gen(alg).unwrap();
    assert_ne!(MlsSigner::generate().unwrap().public_key(), pk);
    let sig = Crypto.sign(alg, b"message", &sk).unwrap();
    assert_eq!(Crypto.verify_signature(alg, b"message", &pk, &sig), Ok(()));
    let invalid = Err(CryptoError::InvalidSignature);
    assert_eq!(Crypto.verify_signature(alg, b"other", &pk, &sig), invalid);
    assert_eq!(
        Crypto.sign(alg, b"", &sk[1..]),
        Err(CryptoError::InvalidLength)
    );

    let signer = MlsSigner::from_seed(sk.as_slice().try_into().unwrap());
    assert_eq!(signer.seed().as_slice(), sk);
    assert_eq!(signer.public_key(), pk);
    assert_eq!(signer.signature_scheme(), alg);
    let sig = signer.sign(b"message").unwrap();
    assert_eq!(Crypto.verify_signature(alg, b"message", &pk, &sig), Ok(()));
}

#[test]
fn random_values_differ() {
    let a: [u8; 32] = Crypto.random_array().unwrap();
    let b = Crypto.random_vec(32).unwrap();
    assert_eq!(b.len(), 32);
    assert_ne!(a, [0; 32]);
    assert_ne!(a, Crypto.random_array().unwrap());
    assert_ne!(b, [0; 32]);
    assert_ne!(a.as_slice(), b);
    let _: Result<Vec<u8>, Error> = Crypto.random_vec(0);
}

// spec: LP-52-R5
#[test]
fn external_commits_have_no_key_exchange() {
    let config = || SUITE.hpke_config();
    assert_eq!(
        Crypto
            .hpke_setup_sender_and_export(config(), b"", b"", b"", 48)
            .err(),
        Some(CryptoError::SenderSetupError)
    );
    assert_eq!(
        Crypto
            .hpke_setup_receiver_and_export(config(), b"", b"", b"", b"", 48)
            .err(),
        Some(CryptoError::ReceiverSetupError)
    );
}

#[test]
fn debug_output_hides_storage() {
    let provider = Provider::new("epoch secret");
    assert_eq!(format!("{provider:?}"), "Provider(..)");
}
