//! Two devices run an MLS group on Love's suite through `OpenMLS`.

use love_chat::{
    provider::{Crypto, MlsSigner, Provider},
    suite::{CODE_POINT, SUITE},
};
use openmls::prelude::{tls_codec::Deserialize as _, *};
use openmls_memory_storage::MemoryStorage;

#[cfg(test)]
mod device {
    use super::*;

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
            KeyPackage::builder()
                .leaf_node_capabilities(Capabilities::for_provider(&Crypto))
                .build(SUITE, &self.provider, &self.signer, self.credential.clone())
                .unwrap()
                .key_package()
                .clone()
        }

        pub fn create(&self) -> MlsGroup {
            MlsGroup::builder()
                .ciphersuite(SUITE)
                .with_capabilities(Capabilities::for_provider(&Crypto))
                .use_ratchet_tree_extension(true)
                .build(&self.provider, &self.signer, self.credential.clone())
                .unwrap()
        }

        pub fn join(&self, welcome: &MlsMessageOut) -> MlsGroup {
            let MlsMessageBodyIn::Welcome(welcome) = over_the_wire(welcome).extract() else {
                panic!("not a welcome")
            };
            StagedWelcome::new_from_welcome(
                &self.provider,
                &MlsGroupJoinConfig::default(),
                welcome,
                None,
            )
            .unwrap()
            .into_group(&self.provider)
            .unwrap()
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
}
use device::{Device, over_the_wire};

#[test]
fn two_devices_exchange_messages() {
    let (alice, bob) = (Device::new("alice"), Device::new("bob"));
    let mut a = alice.create();
    let (_, welcome, _) = a
        .add_members(&alice.provider, &alice.signer, &[bob.key_package()])
        .unwrap();
    a.merge_pending_commit(&alice.provider).unwrap();
    let mut b = bob.join(&welcome);

    // spec: LP-52-R1
    assert_eq!(b.ciphersuite(), SUITE);
    assert_eq!(u16::from(b.ciphersuite()), CODE_POINT);
    assert_eq!(b.members().count(), 2);

    let hi = a
        .create_message(&alice.provider, &alice.signer, b"hi")
        .unwrap();
    assert_eq!(bob.read(&mut b, &hi), b"hi");
    let hello = b
        .create_message(&bob.provider, &bob.signer, b"hello")
        .unwrap();
    assert_eq!(alice.read(&mut a, &hello), b"hello");
}

// spec: LP-52-R2
#[test]
fn key_packages_offer_only_the_suite() {
    let package = Device::new("alice").key_package();
    assert_eq!(package.ciphersuite(), SUITE);
    let offered = package.leaf_node().capabilities().ciphersuites();
    assert_eq!(offered, [SUITE.into()]);
}

// spec: LP-52-R2
#[test]
fn a_group_with_another_suite_cannot_be_created() {
    let alice = Device::new("alice");
    let other = Ciphersuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65;
    let group = MlsGroup::builder().ciphersuite(other).build(
        &alice.provider,
        &alice.signer,
        alice.credential.clone(),
    );
    assert!(group.is_err());
}

// spec: LP-52-R5
#[test]
fn a_device_cannot_join_by_external_commit() {
    let (alice, eve) = (Device::new("alice"), Device::new("eve"));
    let a = alice.create();
    let info = a
        .export_group_info(alice.provider.crypto(), &alice.signer, true)
        .unwrap();
    let MlsMessageBodyIn::GroupInfo(info) = over_the_wire(&info).extract() else {
        panic!("not a group info")
    };
    let join = MlsGroup::external_commit_builder().build_group(
        &eve.provider,
        info,
        eve.credential.clone(),
    );
    assert!(join.is_err());
}
