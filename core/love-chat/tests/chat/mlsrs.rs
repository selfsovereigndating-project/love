//! A second MLS implementation for the interoperability test (#420): mls-rs,
//! with Love's suite over `love-crypto`.
//!
//! Both implementations share `love-crypto`, so the test checks the MLS
//! logic (key schedule, ratchet tree, framing, Welcome) and Love's rules on
//! top, not the primitives, which have their own vectors.

use love_chat::suite::CODE_POINT;
use love_crypto::{
    aead::{self, Cipher, KEY_LEN, Key, NONCE_LEN},
    hpke, kdf, random,
    sig::{MlDsaLevel, MlDsaSigningKey, SEED_LEN, mldsa_verify},
};
use mls_rs::{
    CipherSuite, CipherSuiteProvider, CryptoProvider,
    crypto::{
        HpkeCiphertext, HpkeContextR, HpkeContextS, HpkePsk, HpkePublicKey, HpkeSecretKey,
        SignaturePublicKey, SignatureSecretKey,
    },
    error::IntoAnyError,
};
use zeroize::Zeroizing;

/// Love's suite, as mls-rs names it.
pub const SUITE: CipherSuite = CipherSuite::new(CODE_POINT);

/// Why an operation failed.
#[derive(Debug)]
pub struct Failed;

impl core::fmt::Display for Failed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("love-crypto refused")
    }
}

impl std::error::Error for Failed {}

impl IntoAnyError for Failed {
    fn into_dyn_error(self) -> Result<Box<dyn std::error::Error + Send + Sync>, Self> {
        Ok(Box::new(self))
    }
}

fn fail<T, E>(_: E) -> Result<T, Failed> {
    Err(Failed)
}

/// Every suite mls-rs may ask for; only Love's is there.
#[derive(Debug, Clone, Copy, Default)]
pub struct LoveCrypto;

impl CryptoProvider for LoveCrypto {
    type CipherSuiteProvider = LoveSuite;

    fn supported_cipher_suites(&self) -> Vec<CipherSuite> {
        vec![SUITE]
    }

    fn cipher_suite_provider(&self, suite: CipherSuite) -> Option<LoveSuite> {
        (suite == SUITE).then_some(LoveSuite)
    }
}

/// `MLKEM1024-P384`, HKDF-SHA384, AES-256-GCM, SHA-384 and ML-DSA-65.
#[derive(Debug, Clone, Copy)]
pub struct LoveSuite;

/// HPKE contexts serve only external commits, which Love forbids
/// (LP-52-R5).
pub struct NoContext;

impl HpkeContextS for NoContext {
    type Error = Failed;

    fn seal(&mut self, _: Option<&[u8]>, _: &[u8]) -> Result<Vec<u8>, Failed> {
        Err(Failed)
    }

    fn export(&self, _: &[u8], _: usize) -> Result<Zeroizing<Vec<u8>>, Failed> {
        Err(Failed)
    }
}

impl HpkeContextR for NoContext {
    type Error = Failed;

    fn open(&mut self, _: Option<&[u8]>, _: &[u8]) -> Result<Zeroizing<Vec<u8>>, Failed> {
        Err(Failed)
    }

    fn export(&self, _: &[u8], _: usize) -> Result<Zeroizing<Vec<u8>>, Failed> {
        Err(Failed)
    }
}

fn aead_params(key: &[u8], nonce: &[u8]) -> Result<(Key, [u8; NONCE_LEN]), Failed> {
    let key: [u8; KEY_LEN] = key.try_into().or_else(fail)?;
    Ok((Key::from_bytes(key), nonce.try_into().or_else(fail)?))
}

fn signer(secret: &SignatureSecretKey) -> Result<MlDsaSigningKey, Failed> {
    let seed: &[u8; SEED_LEN] = secret.as_ref().try_into().or_else(fail)?;
    Ok(MlDsaSigningKey::from_seed(MlDsaLevel::MlDsa65, seed))
}

impl CipherSuiteProvider for LoveSuite {
    type Error = Failed;
    type HpkeContextS = NoContext;
    type HpkeContextR = NoContext;

    fn cipher_suite(&self) -> CipherSuite {
        SUITE
    }

    fn hash(&self, data: &[u8]) -> Result<Vec<u8>, Failed> {
        Ok(kdf::sha384(data).to_vec())
    }

    fn mac(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>, Failed> {
        Ok(kdf::hmac_sha384(key, data).to_vec())
    }

    fn aead_seal(
        &self,
        key: &[u8],
        data: &[u8],
        aad: Option<&[u8]>,
        nonce: &[u8],
    ) -> Result<Vec<u8>, Failed> {
        let (key, nonce) = aead_params(key, nonce)?;
        aead::seal(
            Cipher::Aes256Gcm,
            &key,
            &nonce,
            aad.unwrap_or_default(),
            data,
        )
        .or_else(fail)
    }

    fn aead_open(
        &self,
        key: &[u8],
        ciphertext: &[u8],
        aad: Option<&[u8]>,
        nonce: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Failed> {
        let (key, nonce) = aead_params(key, nonce)?;
        aead::open(
            Cipher::Aes256Gcm,
            &key,
            &nonce,
            aad.unwrap_or_default(),
            ciphertext,
        )
        .map(Zeroizing::new)
        .or_else(fail)
    }

    fn aead_key_size(&self) -> usize {
        KEY_LEN
    }

    fn aead_nonce_size(&self) -> usize {
        NONCE_LEN
    }

    fn kdf_extract(&self, salt: &[u8], ikm: &[u8]) -> Result<Zeroizing<Vec<u8>>, Failed> {
        Ok(kdf::hmac_sha384(salt, ikm))
    }

    fn kdf_expand(
        &self,
        prk: &[u8],
        info: &[u8],
        len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, Failed> {
        kdf::hkdf_sha384_expand(prk, info, len).or_else(fail)
    }

    fn kdf_extract_size(&self) -> usize {
        kdf::SHA384_LEN
    }

    fn hpke_seal(
        &self,
        remote_key: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
        pt: &[u8],
    ) -> Result<HpkeCiphertext, Failed> {
        let pk = hpke::PublicKey::from_bytes(remote_key.as_ref()).or_else(fail)?;
        let (kem_output, ciphertext) =
            hpke::seal(Cipher::Aes256Gcm, &pk, info, aad.unwrap_or_default(), pt).or_else(fail)?;
        Ok(HpkeCiphertext {
            kem_output,
            ciphertext,
        })
    }

    fn hpke_seal_psk(
        &self,
        _: &HpkePublicKey,
        _: &[u8],
        _: Option<&[u8]>,
        _: &[u8],
        _: HpkePsk<'_>,
    ) -> Result<HpkeCiphertext, Failed> {
        Err(Failed)
    }

    fn hpke_open(
        &self,
        ciphertext: &HpkeCiphertext,
        local_secret: &HpkeSecretKey,
        _: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
    ) -> Result<Zeroizing<Vec<u8>>, Failed> {
        let sk = hpke::PrivateKey::from_bytes(local_secret.as_ref()).or_else(fail)?;
        hpke::open(
            Cipher::Aes256Gcm,
            &sk,
            &ciphertext.kem_output,
            info,
            aad.unwrap_or_default(),
            &ciphertext.ciphertext,
        )
        .map(Zeroizing::new)
        .or_else(fail)
    }

    fn hpke_open_psk(
        &self,
        _: &HpkeCiphertext,
        _: &HpkeSecretKey,
        _: &HpkePublicKey,
        _: &[u8],
        _: Option<&[u8]>,
        _: HpkePsk<'_>,
    ) -> Result<Zeroizing<Vec<u8>>, Failed> {
        Err(Failed)
    }

    fn hpke_setup_s(&self, _: &HpkePublicKey, _: &[u8]) -> Result<(Vec<u8>, NoContext), Failed> {
        Err(Failed)
    }

    fn hpke_setup_r(
        &self,
        _: &[u8],
        _: &HpkeSecretKey,
        _: &HpkePublicKey,
        _: &[u8],
    ) -> Result<NoContext, Failed> {
        Err(Failed)
    }

    fn kem_derive(&self, ikm: &[u8]) -> Result<(HpkeSecretKey, HpkePublicKey), Failed> {
        let (sk, pk) = hpke::derive(ikm).or_else(fail)?;
        Ok((sk.to_bytes().to_vec().into(), pk.to_bytes().into()))
    }

    fn kem_generate(&self) -> Result<(HpkeSecretKey, HpkePublicKey), Failed> {
        let (sk, pk) = hpke::generate();
        Ok((sk.to_bytes().to_vec().into(), pk.to_bytes().into()))
    }

    fn kem_public_key_validate(&self, key: &HpkePublicKey) -> Result<(), Failed> {
        hpke::PublicKey::from_bytes(key.as_ref())
            .map(|_| ())
            .or_else(fail)
    }

    fn random_bytes(&self, out: &mut [u8]) -> Result<(), Failed> {
        random::fill(out).or_else(fail)
    }

    fn signature_key_generate(&self) -> Result<(SignatureSecretKey, SignaturePublicKey), Failed> {
        let key = MlDsaSigningKey::generate(MlDsaLevel::MlDsa65).or_else(fail)?;
        Ok((key.seed().to_vec().into(), key.public_key().into()))
    }

    fn signature_key_derive_public(
        &self,
        secret_key: &SignatureSecretKey,
    ) -> Result<SignaturePublicKey, Failed> {
        Ok(signer(secret_key)?.public_key().into())
    }

    fn sign(&self, secret_key: &SignatureSecretKey, data: &[u8]) -> Result<Vec<u8>, Failed> {
        signer(secret_key)?.sign(data, b"").or_else(fail)
    }

    fn verify(
        &self,
        public_key: &SignaturePublicKey,
        signature: &[u8],
        data: &[u8],
    ) -> Result<(), Failed> {
        mldsa_verify(
            MlDsaLevel::MlDsa65,
            public_key.as_ref(),
            data,
            b"",
            signature,
        )
        .or_else(fail)
    }
}
