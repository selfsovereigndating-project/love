//! `OpenMLS` and mls-rs run the same conversations on Love's suite (#420).

use love_chat::{
    device,
    group::{self, MOVED, Received},
    provider::MlsSigner,
};
use love_identity::kel::Kel;
use love_proto::records::Aid;
use mls_rs::{
    Client, ExtensionList, MlsMessage,
    client_builder::{MlsConfig, PaddingMode},
    extension::{ExtensionType, MlsExtension as _, built_in::RequiredCapabilitiesExt},
    group::ReceivedMessage,
    identity::{
        SigningIdentity,
        basic::{BasicCredential, BasicIdentityProvider},
    },
    mls_rules::{DefaultMlsRules, EncryptionOptions},
};
use openmls::prelude::{
    KeyPackageIn, MlsMessageBodyIn, MlsMessageIn, MlsMessageOut, ProtocolVersion, Welcome,
    tls_codec::Deserialize as _,
};

type Kels = std::collections::BTreeMap<Aid, Kel>;

use crate::{
    common::{Device, NET, Person, Signer, announced, kels},
    mlsrs::{LoveCrypto, SUITE},
};

/// A device of `person` running mls-rs, with a credential like Love's
/// clients make (LP-52-R6). With `encrypt`, it sends commits as
/// `PrivateMessages`, as LP-52-R15 asks; mls-rs does not by default.
pub fn mlsrs_device(
    person: &Person,
    device_key: &Signer,
    encrypt: bool,
) -> Client<impl MlsConfig + use<>> {
    mlsrs_device_with(person, device_key, encrypt, &MlsSigner::generate().unwrap())
}

/// As [`mlsrs_device`], with the MLS key `mls`.
pub fn mlsrs_device_with(
    person: &Person,
    device_key: &Signer,
    encrypt: bool,
    mls: &MlsSigner,
) -> Client<impl MlsConfig + use<>> {
    let credential = device::credential(device_key, &person.aid, &NET, mls).unwrap();
    let identity = credential.credential.serialized_content().to_vec();
    let signing = SigningIdentity::new(
        BasicCredential::new(identity).into_credential(),
        mls.public_key().into(),
    );
    Client::builder()
        .identity_provider(BasicIdentityProvider)
        .crypto_provider(LoveCrypto)
        .extension_type(ExtensionType::new(MOVED))
        .mls_rules(
            DefaultMlsRules::new()
                .with_encryption_options(EncryptionOptions::new(encrypt, PaddingMode::None)),
        )
        .signing_identity(signing, mls.seed().to_vec().into(), SUITE)
        .build()
}

/// The group context Love's clients require (LP-52-R11).
pub fn love_context() -> ExtensionList {
    let required = RequiredCapabilitiesExt::new(vec![ExtensionType::new(MOVED)], vec![], vec![]);
    let mut list = ExtensionList::new();
    list.set(required.into_extension().unwrap());
    list
}

pub fn to_mlsrs(message: &MlsMessageOut) -> MlsMessage {
    MlsMessage::from_bytes(&message.to_bytes().unwrap()).unwrap()
}

pub fn to_openmls_package(message: &MlsMessage) -> openmls::prelude::KeyPackage {
    let bytes = message.to_bytes().unwrap();
    let message = openmls::prelude::MlsMessageIn::tls_deserialize_exact(bytes).unwrap();
    let openmls::prelude::MlsMessageBodyIn::KeyPackage(package) = message.extract() else {
        panic!("not a key package")
    };
    let package: KeyPackageIn = package;
    package
        .validate(&love_chat::provider::Crypto, ProtocolVersion::Mls10)
        .unwrap()
}

pub fn to_openmls(message: &MlsMessage) -> MlsMessageIn {
    MlsMessageIn::tls_deserialize_exact(message.to_bytes().unwrap()).unwrap()
}

/// What an `OpenMLS` device makes of a message from mls-rs.
pub fn take(
    device: &Device,
    group: &mut openmls::prelude::MlsGroup,
    message: &MlsMessage,
    known: &Kels,
) -> Result<Received, group::GroupError> {
    let message = to_openmls(message).try_into_protocol_message().unwrap();
    group::receive(group, &device.provider, message, known)
}

pub fn welcome_in(message: &MlsMessage) -> Welcome {
    let MlsMessageBodyIn::Welcome(welcome) = to_openmls(message).extract() else {
        panic!("not a welcome")
    };
    welcome
}

fn text(received: Result<Received, group::GroupError>) -> Vec<u8> {
    let Ok(Received::Application(text)) = received else {
        panic!("not an application message")
    };
    text
}

fn package_of(device: &Device) -> MlsMessage {
    MlsMessage::from_bytes(
        &MlsMessageOut::from(device.key_package())
            .to_bytes()
            .unwrap(),
    )
    .unwrap()
}

fn read(received: ReceivedMessage) -> Vec<u8> {
    let ReceivedMessage::ApplicationMessage(m) = received else {
        panic!("not an application message")
    };
    m.data().to_vec()
}

/// Alice's computer runs `OpenMLS`, Bob's phone mls-rs. They chat, Bob adds
/// Alice's phone (`OpenMLS`) and all three export the same secret.
// spec: LP-52-R1
// spec: LP-52-R10
#[test]
fn openmls_creates_and_mlsrs_joins() {
    let (mut alice, bob) = (Person::new(1), Person::new(2));
    let phone_key = alice.delegate(11);
    let known = kels(&[&alice, &bob]);
    let a_dev = alice.primary();
    let phone = Device::new(&alice, &phone_key);
    let bob_client = mlsrs_device(&bob, &bob.key, true);

    let mut a = a_dev.create(&known);
    let package = bob_client
        .generate_key_package_message(ExtensionList::new(), ExtensionList::new(), None)
        .unwrap();
    let (_, welcome) = group::add(
        &mut a,
        &a_dev.provider,
        &a_dev.signer,
        &[to_openmls_package(&package)],
        &known,
    )
    .unwrap();
    let (mut b, _) = bob_client
        .join_group(None, &to_mlsrs(&welcome), None)
        .unwrap();
    assert_eq!(b.cipher_suite(), SUITE);

    let hi = a_dev.send(&mut a, &known, b"hi from openmls");
    let got = b.process_incoming_message(to_mlsrs(&hi)).unwrap();
    assert_eq!(read(got), b"hi from openmls");
    let hello = b
        .encrypt_application_message(b"hello from mls-rs", vec![])
        .unwrap();
    assert_eq!(
        text(take(&a_dev, &mut a, &hello, &known)),
        b"hello from mls-rs"
    );

    // Bob's mls-rs client adds Alice's phone; OpenMLS checks the commit.
    let output = b
        .commit_builder()
        .add_member(package_of(&phone))
        .unwrap()
        .build()
        .unwrap();
    b.apply_pending_commit().unwrap();
    let got = take(&a_dev, &mut a, &output.commit_message, &known);
    assert_eq!(got, Ok(Received::Commit));
    let joined = group::join(
        &phone.provider,
        welcome_in(&output.welcome_messages[0]),
        announced(),
        &known,
    );
    let mut p = joined.unwrap();
    let from_phone = phone.send(&mut p, &known, b"from the phone");
    assert_eq!(
        read(b.process_incoming_message(to_mlsrs(&from_phone)).unwrap()),
        b"from the phone"
    );
    assert_eq!(a_dev.read(&mut a, &from_phone, &known), b"from the phone");

    let secret = group::export(&a, &a_dev.provider, "interop", b"ctx", 32).unwrap();
    let theirs = b.export_secret(b"love 2026 interop", b"ctx", 32).unwrap();
    assert_eq!(theirs.as_bytes(), secret.as_slice());
    let phones = group::export(&p, &phone.provider, "interop", b"ctx", 32).unwrap();
    assert_eq!(phones, secret);
}

/// Bob's mls-rs client creates the group with Love's group context and adds
/// Alice's `OpenMLS` device, which checks every member before it joins.
// spec: LP-52-R1
// spec: LP-52-R8
#[test]
fn mlsrs_creates_and_openmls_joins() {
    let (alice, bob) = (Person::new(1), Person::new(2));
    let known = kels(&[&alice, &bob]);
    let a_dev = alice.primary();
    let bob_client = mlsrs_device(&bob, &bob.key, true);

    let mut b = bob_client
        .group_builder()
        .unwrap()
        .with_group_context_extensions(love_context())
        .build()
        .unwrap();
    let output = b
        .commit_builder()
        .add_member(package_of(&a_dev))
        .unwrap()
        .build()
        .unwrap();
    b.apply_pending_commit().unwrap();
    let joined = group::join(
        &a_dev.provider,
        welcome_in(&output.welcome_messages[0]),
        announced(),
        &known,
    );
    let mut a = joined.unwrap();

    let hi = b
        .encrypt_application_message(b"hi from mls-rs", vec![])
        .unwrap();
    assert_eq!(text(take(&a_dev, &mut a, &hi, &known)), b"hi from mls-rs");
    let hello = a_dev.send(&mut a, &known, b"hello from openmls");
    assert_eq!(
        read(b.process_incoming_message(to_mlsrs(&hello)).unwrap()),
        b"hello from openmls"
    );

    // Alice renews her leaf in a commit; mls-rs follows.
    let bundle = a
        .self_update(
            &a_dev.provider,
            &a_dev.signer,
            openmls::prelude::LeafNodeParameters::default(),
        )
        .unwrap();
    a.merge_pending_commit(&a_dev.provider).unwrap();
    b.process_incoming_message(to_mlsrs(bundle.commit()))
        .unwrap();
    assert_eq!(b.current_epoch(), a.epoch().as_u64());
    let after = a_dev.send(&mut a, &known, b"next epoch");
    assert_eq!(
        read(b.process_incoming_message(to_mlsrs(&after)).unwrap()),
        b"next epoch"
    );

    // Without Love's KEL for Bob, Alice's client would not have joined.
    let mut b2 = bob_client
        .group_builder()
        .unwrap()
        .with_group_context_extensions(love_context())
        .build()
        .unwrap();
    let output = b2
        .commit_builder()
        .add_member(package_of(&a_dev))
        .unwrap()
        .build()
        .unwrap();
    let joined = group::join(
        &a_dev.provider,
        welcome_in(&output.welcome_messages[0]),
        announced(),
        &kels(&[&alice]),
    );
    assert!(joined.is_err());
}

/// mls-rs sends commits in the clear unless told otherwise; Love's clients
/// refuse them.
// spec: LP-52-R15
#[test]
fn a_public_commit_is_refused() {
    let (alice, bob) = (Person::new(1), Person::new(2));
    let known = kels(&[&alice, &bob]);
    let a_dev = alice.primary();
    let bob_client = mlsrs_device(&bob, &bob.key, false);
    let mut a = a_dev.create(&known);
    let package = bob_client
        .generate_key_package_message(ExtensionList::new(), ExtensionList::new(), None)
        .unwrap();
    let (_, welcome) = group::add(
        &mut a,
        &a_dev.provider,
        &a_dev.signer,
        &[to_openmls_package(&package)],
        &known,
    )
    .unwrap();
    let (mut b, _) = bob_client
        .join_group(None, &to_mlsrs(&welcome), None)
        .unwrap();
    let output = b.commit_builder().build().unwrap();
    let message = to_openmls(&output.commit_message);
    assert_eq!(
        message.wire_format(),
        openmls::prelude::WireFormat::PublicMessage
    );
    let epoch = a.epoch();
    assert_eq!(
        take(&a_dev, &mut a, &output.commit_message, &known),
        Err(group::GroupError::Public)
    );
    assert_eq!(a.epoch(), epoch);
}

/// As above, to a device that joined by a Welcome from mls-rs.
// spec: LP-52-R15
#[test]
fn a_public_commit_to_a_joined_device_is_refused() {
    let (alice, bob) = (Person::new(1), Person::new(2));
    let known = kels(&[&alice, &bob]);
    let a_dev = alice.primary();
    let bob_client = mlsrs_device(&bob, &bob.key, false);
    let mut b = bob_client
        .group_builder()
        .unwrap()
        .with_group_context_extensions(love_context())
        .build()
        .unwrap();
    let output = b
        .commit_builder()
        .add_member(package_of(&a_dev))
        .unwrap()
        .build()
        .unwrap();
    b.apply_pending_commit().unwrap();
    let mut a = group::join(
        &a_dev.provider,
        welcome_in(&output.welcome_messages[0]),
        announced(),
        &known,
    )
    .unwrap();
    let output = b.commit_builder().build().unwrap();
    let epoch = a.epoch();
    assert_eq!(
        take(&a_dev, &mut a, &output.commit_message, &known),
        Err(group::GroupError::Public)
    );
    assert_eq!(a.epoch(), epoch);
}
