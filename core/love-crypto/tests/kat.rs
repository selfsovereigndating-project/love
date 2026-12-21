//! Known-answer tests from upstream vectors (P1.DATA.2 done criterion), plus
//! the composite rejection rule: a composite with either half invalid fails.
//!
//! Sources, trimmed to the algorithms Love uses (`tests/vectors/`):
//! - `composite-sigs.json`: lamps-wg/draft-composite-sigs `src/testvectors.json`
//! - `hpke-pq-mlkem1024p384.json`: rozbb/rust-hpke `test-vectors/pq-6433c8f.json`
//!   (draft-ietf-hpke-pq), KEM `0x0051` only
//! - `blake3.json`: BLAKE3-team/BLAKE3 `test_vectors/test_vectors.json`
//! - ChaCha20-Poly1305: RFC 8439 §2.8.2; AES-256-GCM: McGrew–Viega test case 16

use base64::Engine as _;
use love_crypto::{
    Error,
    aead::{self, Cipher, Key},
    hash, hpke,
    sig::{
        ClassicalSigner, CompositeAlg, CompositePublicKey, CompositeSigningKey, Curve, MlDsaLevel,
        MlDsaSigningKey, SoftwareEcdsa, ecdsa_canonicalize, mldsa_verify,
    },
};
use serde_json::Value;

#[cfg(test)]
fn b64(v: &Value) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(v.as_str().unwrap())
        .unwrap()
}

#[cfg(test)]
fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

#[cfg(test)]
fn load(name: &str) -> Value {
    let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// Extracts the private scalar from an RFC 5915 `ECPrivateKey` without the
/// optional public key: `30 len 02 01 01 04 n <scalar> ...`.
#[cfg(test)]
fn ec_private_scalar(der: &[u8]) -> &[u8] {
    assert_eq!(&der[2..5], &[0x02, 0x01, 0x01]);
    assert_eq!(der[5], 0x04);
    let n = usize::from(der[6]);
    &der[7..7 + n]
}

#[cfg(test)]
fn composite_alg(tc_id: &str) -> Option<CompositeAlg> {
    match tc_id {
        "id-MLDSA65-ECDSA-P384-SHA512" => Some(CompositeAlg::MlDsa65P384),
        "id-MLDSA87-ECDSA-P384-SHA512" => Some(CompositeAlg::MlDsa87P384),
        "id-MLDSA65-ECDSA-P256-SHA512" => Some(CompositeAlg::MlDsa65P256),
        _ => None,
    }
}

#[test]
fn mldsa_upstream_vectors_verify_and_keys_match() {
    let v = load("composite-sigs.json");
    let m = b64(&v["m"]);
    let ctx = b64(&v["ctx"]);
    for (id, level) in [
        ("id-ML-DSA-65", MlDsaLevel::MlDsa65),
        ("id-ML-DSA-87", MlDsaLevel::MlDsa87),
    ] {
        let t = v["tests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["tcId"] == id)
            .unwrap();
        let pk = b64(&t["pk"]);
        let seed: [u8; 32] = b64(&t["sk"]).try_into().unwrap();
        assert_eq!(
            MlDsaSigningKey::from_seed(level, &seed).public_key(),
            pk,
            "{id} keygen"
        );
        mldsa_verify(level, &pk, &m, &[], &b64(&t["s"])).unwrap();
        mldsa_verify(level, &pk, &m, &ctx, &b64(&t["sWithContext"])).unwrap();
        assert_eq!(
            mldsa_verify(level, &pk, &m, &[], &b64(&t["sWithContext"])),
            Err(Error::BadSignature)
        );
    }
}

#[test]
fn composite_upstream_vectors_verify_and_keys_match() {
    let v = load("composite-sigs.json");
    let m = b64(&v["m"]);
    let ctx = b64(&v["ctx"]);
    let mut seen = 0;
    for t in v["tests"].as_array().unwrap() {
        let Some(alg) = composite_alg(t["tcId"].as_str().unwrap()) else {
            continue;
        };
        seen += 1;
        let pk = CompositePublicKey::from_bytes(alg, &b64(&t["pk"])).unwrap();
        // Love accepts only low-S ECDSA; other signers may emit high-S, so
        // the upstream ECDSA half is canonicalized first. Its high-S form,
        // if any, must be refused as non-canonical, never as a bad signature.
        for (c, s) in [(&[][..], b64(&t["s"])), (&ctx[..], b64(&t["sWithContext"]))] {
            let split = alg.level().signature_len();
            let mut canonical = s[..split].to_vec();
            canonical.extend_from_slice(&ecdsa_canonicalize(alg.curve(), &s[split..]).unwrap());
            pk.verify(&m, c, &canonical).unwrap();
            if canonical != s {
                assert_eq!(pk.verify(&m, c, &s), Err(Error::Encoding));
            }
        }

        // The upstream private key reproduces the upstream public key, and a
        // fresh signature from it verifies.
        let sk = b64(&t["sk"]);
        let (mldsa_seed, ec_key) = sk.split_at(32);
        let key = CompositeSigningKey::new(
            alg,
            MlDsaSigningKey::from_seed(alg.level(), &mldsa_seed.try_into().unwrap()),
            SoftwareEcdsa::from_scalar(alg.curve(), ec_private_scalar(ec_key)).unwrap(),
        )
        .unwrap();
        assert_eq!(key.public_key(), pk);
        pk.verify(&m, &ctx, &key.sign(&m, &ctx).unwrap()).unwrap();
    }
    assert_eq!(seen, 3);
}

#[cfg(test)]
fn fresh(alg: CompositeAlg) -> CompositeSigningKey<SoftwareEcdsa> {
    CompositeSigningKey::new(
        alg,
        MlDsaSigningKey::generate(alg.level()).unwrap(),
        SoftwareEcdsa::generate(alg.curve()).unwrap(),
    )
    .unwrap()
}

#[test]
fn composite_with_either_half_invalid_is_rejected() {
    for alg in [
        CompositeAlg::MlDsa65P384,
        CompositeAlg::MlDsa87P384,
        CompositeAlg::MlDsa65P256,
    ] {
        let key = fresh(alg);
        let pk = key.public_key();
        let msg = b"love";
        let sig = key.sign(msg, b"ctx").unwrap();
        pk.verify(msg, b"ctx", &sig).unwrap();
        let split = alg.level().signature_len();

        // ML-DSA half corrupted.
        let mut bad = sig.clone();
        bad[10] ^= 1;
        assert_eq!(pk.verify(msg, b"ctx", &bad), Err(Error::BadSignature));

        // ECDSA half replaced by a valid ECDSA signature over another message.
        let other = SoftwareEcdsa::generate(alg.curve()).unwrap();
        let mut bad = sig[..split].to_vec();
        bad.extend_from_slice(&other.sign(b"x").unwrap());
        assert!(pk.verify(msg, b"ctx", &bad).is_err());

        // ECDSA half from the right key but over the wrong M'.
        let sig_other = key.sign(b"other", b"ctx").unwrap();
        let mut mixed = sig[..split].to_vec();
        mixed.extend_from_slice(&sig_other[split..]);
        assert_eq!(pk.verify(msg, b"ctx", &mixed), Err(Error::BadSignature));
        let mut mixed = sig_other[..split].to_vec();
        mixed.extend_from_slice(&sig[split..]);
        assert_eq!(pk.verify(msg, b"ctx", &mixed), Err(Error::BadSignature));

        // ML-DSA half alone, or a different context, or a truncated signature.
        assert_eq!(pk.verify(msg, b"ctx", &sig[..split]), Err(Error::Encoding));
        assert_eq!(pk.verify(msg, b"other", &sig), Err(Error::BadSignature));
        assert!(pk.verify(msg, b"ctx", &sig[..sig.len() - 1]).is_err());
    }
}

#[test]
fn composite_halves_must_match_algorithm() {
    let mldsa = MlDsaSigningKey::generate(MlDsaLevel::MlDsa65).unwrap();
    let p256 = SoftwareEcdsa::generate(Curve::P256).unwrap();
    assert_eq!(
        CompositeSigningKey::new(CompositeAlg::MlDsa65P384, mldsa, p256)
            .err()
            .map(|_| ()),
        Some(())
    );
    let long_ctx = [0u8; 256];
    assert_eq!(
        fresh(CompositeAlg::MlDsa65P384).sign(b"m", &long_ctx),
        Err(Error::Operation)
    );
}

#[test]
fn hpke_mlkem1024_p384_upstream_vectors() {
    let v = load("hpke-pq-mlkem1024p384.json");
    let cases = v.as_array().unwrap();
    assert!(!cases.is_empty());
    for t in cases {
        assert_eq!(t["kem_id"], u64::from(hpke::KEM_ID));
        assert_eq!(t["kdf_id"], u64::from(hpke::KDF_ID));
        assert_eq!(t["mode"], 0);
        let cipher = match t["aead_id"].as_u64().unwrap() {
            2 => Cipher::Aes256Gcm,
            3 => Cipher::ChaCha20Poly1305,
            other => panic!("aead {other}"),
        };
        let (sk, pk) = hpke::derive(&hx(&t["ikmR"])).unwrap();
        assert_eq!(pk.to_bytes(), hx(&t["pkRm"]));
        assert_eq!(*sk.to_bytes(), hx(&t["skRm"]));
        // Single-shot open uses sequence number 0: the first encryption.
        let e = &t["encryptions"][0];
        let pt = hpke::open(
            cipher,
            &sk,
            &hx(&t["enc"]),
            &hx(&t["info"]),
            &hx(&e["aad"]),
            &hx(&e["ct"]),
        )
        .unwrap();
        assert_eq!(pt, hx(&e["pt"]));
    }
}

#[test]
fn hpke_round_trip_and_tamper() {
    for cipher in [Cipher::ChaCha20Poly1305, Cipher::Aes256Gcm] {
        let (sk, pk) = hpke::generate();
        let pk = hpke::PublicKey::from_bytes(&pk.to_bytes()).unwrap();
        let (enc, ct) = hpke::seal(cipher, &pk, b"info", b"aad", b"hello").unwrap();
        assert_eq!(
            hpke::open(cipher, &sk, &enc, b"info", b"aad", &ct).unwrap(),
            b"hello"
        );
        assert_eq!(
            hpke::open(cipher, &sk, &enc, b"info", b"AAD", &ct),
            Err(Error::Decrypt)
        );
        assert_eq!(
            hpke::open(cipher, &sk, &enc, b"other", b"aad", &ct),
            Err(Error::Decrypt)
        );
        let (other, _) = hpke::generate();
        assert_eq!(
            hpke::open(cipher, &other, &enc, b"info", b"aad", &ct),
            Err(Error::Decrypt)
        );
        assert_eq!(
            hpke::open(cipher, &sk, &enc[1..], b"info", b"aad", &ct),
            Err(Error::Encoding)
        );
        assert_eq!(sk.public_key(), pk);
    }
}

#[test]
fn chacha20poly1305_rfc8439() {
    let key = Key::from_bytes(
        hex::decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let nonce: [u8; 12] = hex::decode("070000004041424344454647")
        .unwrap()
        .try_into()
        .unwrap();
    let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected = hex::decode(concat!(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6",
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36",
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc",
        "3ff4def08e4b7a9de576d26586cec64b6116",
        "1ae10b594f09e26a7e902ecbd0600691"
    ))
    .unwrap();
    let ct = aead::seal(Cipher::ChaCha20Poly1305, &key, &nonce, &aad, pt).unwrap();
    assert_eq!(ct, expected);
    assert_eq!(
        aead::open(Cipher::ChaCha20Poly1305, &key, &nonce, &aad, &ct).unwrap(),
        pt
    );
    let mut bad = ct;
    bad[0] ^= 1;
    assert_eq!(
        aead::open(Cipher::ChaCha20Poly1305, &key, &nonce, &aad, &bad),
        Err(Error::Decrypt)
    );
}

#[test]
fn aes256gcm_mcgrew_viega_test_case_16() {
    let key = Key::from_bytes(
        hex::decode("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let nonce: [u8; 12] = hex::decode("cafebabefacedbaddecaf888")
        .unwrap()
        .try_into()
        .unwrap();
    let aad = hex::decode("feedfacedeadbeeffeedfacedeadbeefabaddad2").unwrap();
    let pt = hex::decode(concat!(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72",
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
    ))
    .unwrap();
    let expected = hex::decode(concat!(
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa",
        "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
        "76fc6ece0f4e1768cddf8853bb2d551b"
    ))
    .unwrap();
    let ct = aead::seal(Cipher::Aes256Gcm, &key, &nonce, &aad, &pt).unwrap();
    assert_eq!(ct, expected);
    assert_eq!(
        aead::open(Cipher::Aes256Gcm, &key, &nonce, &aad, &ct).unwrap(),
        pt
    );
    assert_eq!(
        aead::open(Cipher::Aes256Gcm, &key, &nonce, b"", &ct),
        Err(Error::Decrypt)
    );
}

#[test]
fn blake3_upstream_vectors() {
    let v = load("blake3.json");
    let key: [u8; 32] = v["key"].as_str().unwrap().as_bytes().try_into().unwrap();
    let context = v["context_string"].as_str().unwrap();
    for c in v["cases"].as_array().unwrap() {
        let len = usize::try_from(c["input_len"].as_u64().unwrap()).unwrap();
        let input: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
        let full = hx(&c["hash"]);
        assert_eq!(hash::blake3(&input).as_slice(), &full[..32]);
        let mut xof = vec![0u8; full.len()];
        hash::blake3_xof(&input, &mut xof);
        assert_eq!(xof, full);
        assert_eq!(
            hash::blake3_keyed(&key, &input).as_slice(),
            &hx(&c["keyed_hash"])[..32]
        );
        assert_eq!(
            hash::blake3_derive_key(context, &input).as_slice(),
            &hx(&c["derive_key"])[..32]
        );
    }
}

#[test]
fn sha256_matches_fips_180_4() {
    // FIPS 180-4 examples: "abc" and the empty string.
    let hex = |d: [u8; 32]| {
        d.iter().fold(String::new(), |mut h, b| {
            use std::fmt::Write as _;
            let _ = write!(h, "{b:02x}");
            h
        })
    };
    assert_eq!(
        hex(hash::sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex(hash::sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}
