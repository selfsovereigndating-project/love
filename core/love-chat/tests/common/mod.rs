//! Devices for the group tests, and an attacker's provider.
#![cfg(test)]

use hpke::{
    Deserializable as _, OpModeR, OpModeS, Serializable as _, aead::AesGcm256, kdf::HkdfSha384,
    kem::MlKem1024P384 as Kem,
};
use love_chat::{
    group,
    provider::{Crypto, MlsSigner, Provider},
    suite::{ALG_ID, Announced, check_announced},
};
use love_proto::records::AlgPolicy;
use openmls::prelude::{
    tls_codec::{Deserialize as _, SecretVLBytes},
    *,
};
use openmls_memory_storage::MemoryStorage;
use openmls_traits::{
    crypto::OpenMlsCrypto,
    types::{
        AeadType, CryptoError, ExporterSecret, HashType, HpkeCiphertext, HpkeConfig, HpkeKemType,
        HpkeKeyPair, KemOutput, SignatureScheme,
    },
};

pub fn announced() -> Announced {
    let suite = AlgPolicy {
        alg: ALG_ID,
        sunset: None,
    };
    check_announced(&[suite], 0).unwrap()
}

pub struct Device {
    pub provider: Provider<MemoryStorage>,
    pub signer: MlsSigner,
    pub credential: CredentialWithKey,
}

impl Device {
    pub fn new(name: &str) -> Self {
        let signer = MlsSigner::generate().unwrap();
        let credential = CredentialWithKey {
            credential: BasicCredential::new(name.into()).into(),
            signature_key: signer.public_key().into(),
        };
        Self {
            provider: Provider::new(MemoryStorage::default()),
            signer,
            credential,
        }
    }

    pub fn key_package(&self) -> KeyPackage {
        group::key_package(
            &self.provider,
            &self.signer,
            self.credential.clone(),
            announced(),
        )
        .unwrap()
    }

    pub fn create(&self) -> MlsGroup {
        group::create(
            &self.provider,
            &self.signer,
            self.credential.clone(),
            announced(),
        )
        .unwrap()
    }

    pub fn add(&self, group: &mut MlsGroup, other: &Device) -> MlsMessageOut {
        let (_, welcome, _) = group
            .add_members(&self.provider, &self.signer, &[other.key_package()])
            .unwrap();
        group.merge_pending_commit(&self.provider).unwrap();
        welcome
    }

    pub fn join(&self, welcome: &MlsMessageOut) -> MlsGroup {
        let MlsMessageBodyIn::Welcome(welcome) = over_the_wire(welcome).extract() else {
            panic!("not a welcome")
        };
        group::join(&self.provider, welcome, announced()).unwrap()
    }

    pub fn read(&self, group: &mut MlsGroup, message: &MlsMessageOut) -> Vec<u8> {
        let message = over_the_wire(message).try_into_protocol_message().unwrap();
        let processed = group.process_message(&self.provider, message).unwrap();
        let ProcessedMessageContent::ApplicationMessage(m) = processed.into_content() else {
            panic!("not an application message")
        };
        m.into_bytes()
    }
}

pub fn over_the_wire(message: &MlsMessageOut) -> MlsMessageIn {
    MlsMessageIn::tls_deserialize_exact(message.to_bytes().unwrap()).unwrap()
}

/// A provider like Love's, except that external commits work.
pub struct OpenProvider<'a> {
    storage: &'a MemoryStorage,
}

impl<'a> OpenProvider<'a> {
    pub fn new(storage: &'a MemoryStorage) -> Self {
        Self { storage }
    }
}

impl OpenMlsProvider for OpenProvider<'_> {
    type CryptoProvider = OpenCrypto;
    type RandProvider = Crypto;
    type StorageProvider = MemoryStorage;

    fn storage(&self) -> &MemoryStorage {
        self.storage
    }

    fn crypto(&self) -> &OpenCrypto {
        &OpenCrypto
    }

    fn rand(&self) -> &Crypto {
        &Crypto
    }
}

pub struct OpenCrypto;

impl OpenMlsCrypto for OpenCrypto {
    fn supports(&self, ciphersuite: Ciphersuite) -> Result<(), CryptoError> {
        Crypto.supports(ciphersuite)
    }

    fn supported_ciphersuites(&self) -> Vec<Ciphersuite> {
        Crypto.supported_ciphersuites()
    }

    fn hkdf_extract(
        &self,
        hash: HashType,
        salt: &[u8],
        ikm: &[u8],
    ) -> Result<SecretVLBytes, CryptoError> {
        Crypto.hkdf_extract(hash, salt, ikm)
    }

    fn hmac(
        &self,
        hash: HashType,
        key: &[u8],
        message: &[u8],
    ) -> Result<SecretVLBytes, CryptoError> {
        Crypto.hmac(hash, key, message)
    }

    fn hkdf_expand(
        &self,
        hash: HashType,
        prk: &[u8],
        info: &[u8],
        okm_len: usize,
    ) -> Result<SecretVLBytes, CryptoError> {
        Crypto.hkdf_expand(hash, prk, info, okm_len)
    }

    fn hash(&self, hash: HashType, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        Crypto.hash(hash, data)
    }

    fn aead_encrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        data: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        Crypto.aead_encrypt(alg, key, data, nonce, aad)
    }

    fn aead_decrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        ct_tag: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        Crypto.aead_decrypt(alg, key, ct_tag, nonce, aad)
    }

    fn signature_key_gen(&self, alg: SignatureScheme) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        Crypto.signature_key_gen(alg)
    }

    fn verify_signature(
        &self,
        alg: SignatureScheme,
        data: &[u8],
        pk: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        Crypto.verify_signature(alg, data, pk, signature)
    }

    fn sign(&self, alg: SignatureScheme, data: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        Crypto.sign(alg, data, key)
    }

    fn hpke_seal(
        &self,
        config: HpkeConfig,
        pk_r: &[u8],
        info: &[u8],
        aad: &[u8],
        ptxt: &[u8],
    ) -> Result<HpkeCiphertext, CryptoError> {
        Crypto.hpke_seal(config, pk_r, info, aad, ptxt)
    }

    fn hpke_open(
        &self,
        config: HpkeConfig,
        input: &HpkeCiphertext,
        sk_r: &[u8],
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        Crypto.hpke_open(config, input, sk_r, info, aad)
    }

    fn hpke_setup_sender_and_export(
        &self,
        config: HpkeConfig,
        pk_r: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<(KemOutput, ExporterSecret), CryptoError> {
        let pk = <Kem as hpke::Kem>::PublicKey::from_bytes(pk_r).unwrap();
        let (enc, ctx) =
            hpke::setup_sender::<AesGcm256, HkdfSha384, Kem>(&OpModeS::Base, &pk, info).unwrap();
        let mut out = vec![0; exporter_length];
        ctx.export(exporter_context, &mut out).unwrap();
        assert_eq!(config.0, HpkeKemType::MlKem1024P384);
        Ok((enc.to_bytes().to_vec(), out.into()))
    }

    fn hpke_setup_receiver_and_export(
        &self,
        config: HpkeConfig,
        enc: &[u8],
        sk_r: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<ExporterSecret, CryptoError> {
        let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(sk_r).unwrap();
        let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(enc).unwrap();
        let ctx =
            hpke::setup_receiver::<AesGcm256, HkdfSha384, Kem>(&OpModeR::Base, &sk, &enc, info)
                .unwrap();
        let mut out = vec![0; exporter_length];
        ctx.export(exporter_context, &mut out).unwrap();
        assert_eq!(config.0, HpkeKemType::MlKem1024P384);
        Ok(out.into())
    }

    fn derive_hpke_keypair(
        &self,
        config: HpkeConfig,
        ikm: &[u8],
    ) -> Result<HpkeKeyPair, CryptoError> {
        Crypto.derive_hpke_keypair(config, ikm)
    }
}
