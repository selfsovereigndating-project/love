//! `OpenMLS` cryptography for [`SUITE`], over `love-crypto`. Every function
//! refuses the algorithms of any other suite, so no message can make a client
//! fall back to one (LP-52-R2).

use love_crypto::{
    Error,
    aead::{self, Cipher, KEY_LEN, Key, NONCE_LEN},
    hpke, kdf, random,
    sig::{MlDsaLevel, MlDsaSigningKey, SEED_LEN, mldsa_verify},
};
use openmls_traits::{
    OpenMlsProvider,
    crypto::OpenMlsCrypto,
    random::OpenMlsRand,
    signatures::{Signer, SignerError},
    storage::{CURRENT_VERSION, StorageProvider},
    types::{
        AeadType, Ciphersuite, CryptoError, ExporterSecret, HashType, HpkeAeadType, HpkeCiphertext,
        HpkeConfig, HpkeKdfType, HpkeKemType, HpkeKeyPair, KemOutput, SignatureScheme,
    },
};

use crate::suite::SUITE;

/// The type `OpenMLS` returns secrets in; zeroized on drop.
type Secret = openmls::prelude::tls_codec::SecretVLBytes;

/// Cryptography and randomness for [`SUITE`].
#[derive(Debug, Clone, Copy)]
pub struct Crypto;

/// What `OpenMLS` needs to run: [`Crypto`], and the caller's storage for group
/// state.
#[derive(Default)]
pub struct Provider<S> {
    storage: S,
}

/// Shows nothing of the storage, which holds the groups' secrets.
impl<S> core::fmt::Debug for Provider<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Provider(..)")
    }
}

impl<S> Provider<S> {
    /// A provider that keeps group state in `storage`.
    pub fn new(storage: S) -> Self {
        Self { storage }
    }
}

impl<S: StorageProvider<CURRENT_VERSION>> OpenMlsProvider for Provider<S> {
    type CryptoProvider = Crypto;
    type RandProvider = Crypto;
    type StorageProvider = S;

    fn storage(&self) -> &S {
        &self.storage
    }

    fn crypto(&self) -> &Crypto {
        &Crypto
    }

    fn rand(&self) -> &Crypto {
        &Crypto
    }
}

/// Signs MLS messages with a device's MLS key, an ML-DSA-65 key made for MLS
/// alone (LP-52-R4).
#[derive(Debug)]
pub struct MlsSigner(MlDsaSigningKey);

impl MlsSigner {
    /// A fresh key from the system RNG.
    ///
    /// # Errors
    /// [`Error::Operation`] if the system RNG fails.
    pub fn generate() -> Result<Self, Error> {
        MlDsaSigningKey::generate(MlDsaLevel::MlDsa65).map(Self)
    }

    /// The key with this seed, as stored by the device. The seed must come from
    /// [`MlsSigner::generate`], never from the device's composite key (LP-52-R4).
    #[must_use]
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        Self(MlDsaSigningKey::from_seed(MlDsaLevel::MlDsa65, seed))
    }

    /// The seed (secret), for the device to store.
    #[must_use]
    pub fn seed(&self) -> &[u8; SEED_LEN] {
        self.0.seed()
    }

    /// The encoded public key, as an MLS leaf node carries it.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.0.public_key()
    }
}

impl Signer for MlsSigner {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.0.sign(payload, b"").or(Err(SignerError::SigningError))
    }

    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::MLDSA65
    }
}

impl OpenMlsRand for Crypto {
    type Error = Error;

    fn random_array<const N: usize>(&self) -> Result<[u8; N], Error> {
        let mut out = [0; N];
        random::fill(&mut out).map(|()| out)
    }

    fn random_vec(&self, len: usize) -> Result<Vec<u8>, Error> {
        let mut out = vec![0; len];
        random::fill(&mut out).map(|()| out)
    }
}

fn sha384_only(hash: HashType) -> Result<(), CryptoError> {
    match hash {
        HashType::Sha2_384 => Ok(()),
        _ => Err(CryptoError::UnsupportedHashAlgorithm),
    }
}

fn mldsa65_only(alg: SignatureScheme) -> Result<(), CryptoError> {
    match alg {
        SignatureScheme::MLDSA65 => Ok(()),
        _ => Err(CryptoError::UnsupportedSignatureScheme),
    }
}

fn suite_hpke_only(config: &HpkeConfig) -> Result<(), CryptoError> {
    match config {
        HpkeConfig(
            HpkeKemType::MlKem1024P384,
            HpkeKdfType::HkdfSha384,
            HpkeAeadType::AesGcm256,
        ) => Ok(()),
        _ => Err(CryptoError::UnsupportedCiphersuite),
    }
}

/// The key and nonce for AES-256-GCM, the suite's AEAD.
fn aead_params(
    alg: AeadType,
    key: &[u8],
    nonce: &[u8],
) -> Result<(Key, [u8; NONCE_LEN]), CryptoError> {
    if alg != AeadType::Aes256Gcm {
        return Err(CryptoError::UnsupportedAeadAlgorithm);
    }
    let key: &[u8; KEY_LEN] = key.try_into().map_err(|_| CryptoError::InvalidLength)?;
    let nonce = nonce.try_into().map_err(|_| CryptoError::InvalidLength)?;
    Ok((Key::from_bytes(*key), nonce))
}

/// Moves a zeroizing buffer into the type `OpenMLS` expects, without a copy.
fn secret(mut bytes: impl core::ops::DerefMut<Target = Vec<u8>>) -> Secret {
    core::mem::take(&mut *bytes).into()
}

impl OpenMlsCrypto for Crypto {
    fn supports(&self, ciphersuite: Ciphersuite) -> Result<(), CryptoError> {
        if ciphersuite == SUITE {
            Ok(())
        } else {
            Err(CryptoError::UnsupportedCiphersuite)
        }
    }

    fn supported_ciphersuites(&self) -> Vec<Ciphersuite> {
        vec![SUITE]
    }

    fn hkdf_extract(&self, hash: HashType, salt: &[u8], ikm: &[u8]) -> Result<Secret, CryptoError> {
        self.hmac(hash, salt, ikm)
    }

    fn hmac(&self, hash: HashType, key: &[u8], message: &[u8]) -> Result<Secret, CryptoError> {
        sha384_only(hash)?;
        Ok(secret(kdf::hmac_sha384(key, message)))
    }

    fn hkdf_expand(
        &self,
        hash: HashType,
        prk: &[u8],
        info: &[u8],
        okm_len: usize,
    ) -> Result<Secret, CryptoError> {
        sha384_only(hash)?;
        kdf::hkdf_sha384_expand(prk, info, okm_len)
            .map(secret)
            .map_err(|_| CryptoError::HkdfOutputLengthInvalid)
    }

    fn hash(&self, hash: HashType, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        sha384_only(hash)?;
        Ok(kdf::sha384(data).to_vec())
    }

    fn aead_encrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        data: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let (key, nonce) = aead_params(alg, key, nonce)?;
        // Fails only on inputs too long to hold in memory.
        aead::seal(Cipher::Aes256Gcm, &key, &nonce, aad, data)
            .or(Err(CryptoError::CryptoLibraryError))
    }

    fn aead_decrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        ct_tag: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let (key, nonce) = aead_params(alg, key, nonce)?;
        aead::open(Cipher::Aes256Gcm, &key, &nonce, aad, ct_tag)
            .map_err(|_| CryptoError::AeadDecryptionError)
    }

    fn signature_key_gen(&self, alg: SignatureScheme) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        mldsa65_only(alg)?;
        MlsSigner::generate()
            .map(|key| (key.seed().to_vec(), key.public_key()))
            .or(Err(CryptoError::InsufficientRandomness))
    }

    fn verify_signature(
        &self,
        alg: SignatureScheme,
        data: &[u8],
        pk: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        mldsa65_only(alg)?;
        mldsa_verify(MlDsaLevel::MlDsa65, pk, data, b"", signature)
            .map_err(|_| CryptoError::InvalidSignature)
    }

    fn sign(&self, alg: SignatureScheme, data: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        mldsa65_only(alg)?;
        let seed = key.try_into().map_err(|_| CryptoError::InvalidLength)?;
        MlsSigner::from_seed(seed)
            .sign(data)
            .or(Err(CryptoError::SigningError))
    }

    fn hpke_seal(
        &self,
        config: HpkeConfig,
        pk_r: &[u8],
        info: &[u8],
        aad: &[u8],
        ptxt: &[u8],
    ) -> Result<HpkeCiphertext, CryptoError> {
        suite_hpke_only(&config)?;
        let pk = hpke::PublicKey::from_bytes(pk_r).map_err(|_| CryptoError::InvalidPublicKey)?;
        hpke::seal(Cipher::Aes256Gcm, &pk, info, aad, ptxt)
            .map(|(kem_output, ciphertext)| HpkeCiphertext {
                kem_output: kem_output.into(),
                ciphertext: ciphertext.into(),
            })
            .or(Err(CryptoError::HpkeEncryptionError))
    }

    fn hpke_open(
        &self,
        config: HpkeConfig,
        input: &HpkeCiphertext,
        sk_r: &[u8],
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        suite_hpke_only(&config)?;
        hpke::PrivateKey::from_bytes(sk_r)
            .and_then(|sk| {
                let (enc, ct) = (input.kem_output.as_slice(), input.ciphertext.as_slice());
                hpke::open(Cipher::Aes256Gcm, &sk, enc, info, aad, ct)
            })
            .map_err(|_| CryptoError::HpkeDecryptionError)
    }

    /// Only external commits use this, and LP-52-R5 forbids them.
    fn hpke_setup_sender_and_export(
        &self,
        _config: HpkeConfig,
        _pk_r: &[u8],
        _info: &[u8],
        _exporter_context: &[u8],
        _exporter_length: usize,
    ) -> Result<(KemOutput, ExporterSecret), CryptoError> {
        Err(CryptoError::SenderSetupError)
    }

    /// Only external commits use this, and LP-52-R5 forbids them.
    fn hpke_setup_receiver_and_export(
        &self,
        _config: HpkeConfig,
        _enc: &[u8],
        _sk_r: &[u8],
        _info: &[u8],
        _exporter_context: &[u8],
        _exporter_length: usize,
    ) -> Result<ExporterSecret, CryptoError> {
        Err(CryptoError::ReceiverSetupError)
    }

    fn derive_hpke_keypair(
        &self,
        config: HpkeConfig,
        ikm: &[u8],
    ) -> Result<HpkeKeyPair, CryptoError> {
        suite_hpke_only(&config)?;
        let (sk, pk) = hpke::derive(ikm).map_err(|_| CryptoError::InvalidLength)?;
        Ok(HpkeKeyPair {
            private: core::mem::take(&mut *sk.to_bytes()).into(),
            public: pk.to_bytes(),
        })
    }
}
