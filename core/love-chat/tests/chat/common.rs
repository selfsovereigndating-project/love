//! People with key event logs, their devices, and an attacker's provider.

use openmls::prelude::CredentialType;
use std::collections::BTreeMap;

use hpke::{
    Deserializable as _, OpModeR, OpModeS, Serializable as _, aead::AesGcm256, kdf::HkdfSha384,
    kem::MlKem1024P384 as Kem,
};
use love_chat::{
    device,
    group::{self, Received},
    provider::{Crypto, MlsSigner, Provider},
    suite::{ALG_ID, Announced, SUITE, check_announced},
};
use love_crypto::sig::{CompositeAlg, CompositeSigningKey, MlDsaSigningKey, SoftwareEcdsa};
use love_identity::{
    inception,
    kel::{Kel, next_header},
};
use love_proto::{
    cose,
    records::{
        Aid, AlgPolicy, CompositeKey, DelegationEvent, DeletionEvent, Header, InceptionEvent,
        MlsDevice, NetworkId, NextKeys, RevocationEvent, WitnessSet,
    },
    schema::Bytes,
};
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
pub const NET: NetworkId = [5; 32];

pub fn announced() -> Announced {
    announced_on(&NET)
}

pub fn announced_on(net: &NetworkId) -> Announced {
    let suite = AlgPolicy {
        alg: ALG_ID,
        sunset: None,
    };
    check_announced(net, &[suite], 0).unwrap()
}

pub type Signer = CompositeSigningKey<SoftwareEcdsa>;

/// A composite key made from `seed`.
pub fn signer(seed: u8) -> Signer {
    let alg = CompositeAlg::MlDsa65P384;
    let mut scalar = [seed; 48];
    scalar[0] = 1;
    CompositeSigningKey::new(
        alg,
        MlDsaSigningKey::from_seed(alg.level(), &[seed; 32]),
        SoftwareEcdsa::from_scalar(alg.curve(), &scalar).unwrap(),
    )
    .unwrap()
}

pub fn key(s: &Signer) -> CompositeKey {
    inception::composite_key(&s.public_key())
}

/// A person: an identity with its key event log on [`NET`].
pub struct Person {
    pub key: Signer,
    pub aid: Aid,
    pub kel: Kel,
    pub events: Vec<Vec<u8>>,
}

impl Person {
    pub fn new(seed: u8) -> Self {
        let key0 = signer(seed);
        let event = InceptionEvent {
            hdr: Header {
                v: 1,
                net: NET,
                seq: 0,
                exp: None,
            },
            keys: vec![key(&key0)],
            th: 1,
            next: NextKeys {
                th: 1,
                keys: vec![inception::commit(&key(&signer(seed ^ 0x80)), 1)],
            },
            wit: WitnessSet {
                th: 1,
                ws: vec![[1; 32]],
            },
            style: None,
        };
        let (envelope, aid) = inception::incept(&key0, &event).unwrap();
        let kel = Kel::incept(&NET, &envelope).unwrap();
        Self {
            key: key0,
            aid,
            kel,
            events: vec![envelope],
        }
    }

    fn push(&mut self, envelope: Vec<u8>) {
        self.kel.apply(&envelope).unwrap();
        self.events.push(envelope);
    }

    /// Delegates a new device, made from `seed`, and returns its key.
    pub fn delegate(&mut self, seed: u8) -> Signer {
        let device = signer(seed);
        let event = DelegationEvent {
            hdr: next_header(&self.kel),
            aid: self.aid,
            prior: *self.kel.last(),
            device: key(&device),
            hw: 0,
        };
        self.push(cose::sign(&self.key, &NET, &event).unwrap());
        device
    }

    pub fn revoke(&mut self, device: &Signer) {
        let event = RevocationEvent {
            hdr: next_header(&self.kel),
            aid: self.aid,
            prior: *self.kel.last(),
            device: inception::key_digest(&key(device)),
        };
        self.push(cose::sign(&self.key, &NET, &event).unwrap());
    }

    pub fn delete(&mut self) {
        let event = DeletionEvent {
            hdr: next_header(&self.kel),
            aid: self.aid,
            prior: *self.kel.last(),
        };
        self.push(cose::sign(&self.key, &NET, &event).unwrap());
    }

    /// The device that holds the identity's signing key.
    pub fn primary(&self) -> Device {
        Device::new(self, &self.key)
    }
}

/// The KELs of `people`, as a client knows them.
pub fn kels(people: &[&Person]) -> BTreeMap<Aid, Kel> {
    people.iter().map(|p| (p.aid, p.kel.clone())).collect()
}

/// A device of a person, with its own MLS key.
pub struct Device {
    pub provider: Provider<MemoryStorage>,
    pub signer: MlsSigner,
    pub credential: CredentialWithKey,
}

impl Device {
    pub fn new(person: &Person, device: &Signer) -> Self {
        let signer = MlsSigner::generate().unwrap();
        let credential = device::credential(device, &person.aid, &NET, &signer).unwrap();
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
            &announced(),
        )
        .unwrap()
    }

    pub fn create(&self, kels: &BTreeMap<Aid, Kel>) -> MlsGroup {
        group::create(
            &self.provider,
            &self.signer,
            self.credential.clone(),
            announced(),
            kels,
        )
        .unwrap()
    }

    /// Adds `others` to `group`; returns the commit and the Welcome.
    pub fn add(
        &self,
        group: &mut MlsGroup,
        others: &[&Device],
        kels: &BTreeMap<Aid, Kel>,
    ) -> (MlsMessageOut, MlsMessageOut) {
        let packages: Vec<_> = others.iter().map(|d| d.key_package()).collect();
        group::add(group, &self.provider, &self.signer, &packages, kels).unwrap()
    }

    pub fn join(&self, welcome: &MlsMessageOut, kels: &BTreeMap<Aid, Kel>) -> MlsGroup {
        group::join(&self.provider, welcome_of(welcome), announced(), kels).unwrap()
    }

    pub fn send(
        &self,
        group: &mut MlsGroup,
        kels: &BTreeMap<Aid, Kel>,
        text: &[u8],
    ) -> MlsMessageOut {
        group::send(group, &self.provider, &self.signer, kels, text).unwrap()
    }

    pub fn receive(
        &self,
        group: &mut MlsGroup,
        message: &MlsMessageOut,
        kels: &BTreeMap<Aid, Kel>,
    ) -> Result<Received, group::GroupError> {
        group::receive(group, &self.provider, protocol(message), kels)
    }

    pub fn read(
        &self,
        group: &mut MlsGroup,
        message: &MlsMessageOut,
        kels: &BTreeMap<Aid, Kel>,
    ) -> Vec<u8> {
        match self.receive(group, message, kels).unwrap() {
            Received::Application(text) => text,
            Received::Commit => panic!("not an application message"),
        }
    }
}

/// A credential made by hand: `record`, signed by `by`.
pub fn signed(record: &MlsDevice, by: &Signer) -> Credential {
    BasicCredential::new(cose::sign(by, &NET, record).unwrap()).into()
}

pub fn record(person: &Person, device: &Signer, mls: &[u8]) -> MlsDevice {
    MlsDevice {
        hdr: Header {
            v: 1,
            net: NET,
            seq: 0,
            exp: None,
        },
        aid: person.aid,
        device: inception::key_digest(&key(device)),
        mls: Bytes(mls.to_vec()),
    }
}

/// Groups made outside this crate, with a credential that is not Love's.
pub fn foreign_group() -> (Device, MlsGroup) {
    let device = Person::new(1).primary();
    let credential = CredentialWithKey {
        credential: BasicCredential::new(b"someone".to_vec()).into(),
        signature_key: device.signer.public_key().into(),
    };
    let group = MlsGroup::builder()
        .ciphersuite(SUITE)
        .with_capabilities(Capabilities::new(
            None,
            Some(&device.provider.crypto().supported_ciphersuites()),
            None,
            None,
            Some(&[CredentialType::Basic]),
        ))
        .build(&device.provider, &device.signer, credential)
        .unwrap();
    (device, group)
}

pub fn over_the_wire(message: &MlsMessageOut) -> MlsMessageIn {
    MlsMessageIn::tls_deserialize_exact(message.to_bytes().unwrap()).unwrap()
}

pub fn protocol(message: &MlsMessageOut) -> ProtocolMessage {
    over_the_wire(message).try_into_protocol_message().unwrap()
}

pub fn welcome_of(message: &MlsMessageOut) -> Welcome {
    let MlsMessageBodyIn::Welcome(welcome) = over_the_wire(message).extract() else {
        panic!("not a welcome")
    };
    welcome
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
