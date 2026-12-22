//! Devices run MLS groups on Love's suite through `OpenMLS`.

mod common;

use common::{Device, OpenProvider, announced, over_the_wire};
use love_chat::{
    group::{self, GroupError},
    suite::{CODE_POINT, SUITE},
};
use openmls::prelude::{tls_codec::Deserialize as _, *};

// spec: LP-52-R1
#[test]
fn two_devices_exchange_messages() {
    let (alice, bob) = (Device::new("alice"), Device::new("bob"));
    let mut a = alice.create();
    let welcome = alice.add(&mut a, &bob);
    let mut b = bob.join(&welcome);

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
    // The new member can hand the tree on, so it can add devices itself.
    let carol = Device::new("carol");
    let welcome = bob.add(&mut b, &carol);
    assert_eq!(carol.join(&welcome).members().count(), 3);
}

// spec: LP-52-R2
#[test]
fn leaves_offer_only_the_suite() {
    let alice = Device::new("alice");
    let package = alice.key_package();
    assert_eq!(package.ciphersuite(), SUITE);
    let only = [SUITE.into()];
    assert_eq!(package.leaf_node().capabilities().ciphersuites(), only);
    let group = alice.create();
    let own = group.own_leaf_node().unwrap();
    assert_eq!(own.capabilities().ciphersuites(), only);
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

#[test]
fn a_welcome_for_someone_else_is_refused() {
    let (alice, bob, eve) = (Device::new("alice"), Device::new("bob"), Device::new("eve"));
    let mut a = alice.create();
    let welcome = alice.add(&mut a, &bob);
    let MlsMessageBodyIn::Welcome(welcome) = over_the_wire(&welcome).extract() else {
        panic!("not a welcome")
    };
    let joined = group::join(&eve.provider, welcome, announced());
    assert_eq!(joined.err(), Some(GroupError::Join));
}

/// A Welcome that is valid but for its suite, which someone changed on the way.
// spec: LP-52-R2
#[test]
fn a_welcome_naming_another_suite_is_refused() {
    let (alice, bob) = (Device::new("alice"), Device::new("bob"));
    let mut a = alice.create();
    let welcome = alice.add(&mut a, &bob).to_bytes().unwrap();
    // MLSMessage: version (2 bytes), wire format (2), then the Welcome's suite.
    assert_eq!(welcome[4..6], CODE_POINT.to_be_bytes());
    let join = |suite: u16| {
        let mut bytes = welcome.clone();
        bytes[4..6].copy_from_slice(&suite.to_be_bytes());
        let message = MlsMessageIn::tls_deserialize_exact(bytes).unwrap();
        let MlsMessageBodyIn::Welcome(welcome) = message.extract() else {
            panic!("not a welcome")
        };
        group::join(&bob.provider, welcome, announced()).map(|g| g.ciphersuite())
    };
    let others = [
        Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        Ciphersuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65,
    ];
    for other in others {
        assert_eq!(join(other.into()), Err(GroupError::Join));
    }
    assert_eq!(join(CODE_POINT), Ok(SUITE));
}

#[test]
fn errors_display() {
    let mut texts: Vec<_> = [GroupError::KeyPackage, GroupError::Create, GroupError::Join]
        .iter()
        .map(ToString::to_string)
        .collect();
    texts.dedup();
    assert_eq!(texts.len(), 3);
    assert!(texts.iter().all(|t| t.starts_with("could not")));
}

/// Eve runs a client that can make external commits, and holds a group info
/// that leaked. The same commit is accepted by a member who also allows them,
/// so what stops Eve is Love's provider and not a damaged message.
// spec: LP-52-R5
#[test]
fn a_member_refuses_an_external_commit() {
    let (alice, eve) = (Device::new("alice"), Device::new("eve"));
    let mut a = alice.create();
    let info = a
        .export_group_info(alice.provider.crypto(), &alice.signer, true)
        .unwrap();
    let info = || {
        let MlsMessageBodyIn::GroupInfo(info) = over_the_wire(&info).extract() else {
            panic!("not a group info")
        };
        info
    };
    let own = MlsGroup::external_commit_builder().build_group(
        &eve.provider,
        info(),
        eve.credential.clone(),
    );
    assert!(own.is_err(), "Love's own client cannot make one");

    let open = OpenProvider::new(eve.provider.storage());
    let (_, commit) = MlsGroup::external_commit_builder()
        .build_group(&open, info(), eve.credential.clone())
        .unwrap()
        .leaf_node_parameters(
            LeafNodeParameters::builder()
                .with_capabilities(Capabilities::for_provider(open.crypto()))
                .build(),
        )
        .load_psks(open.storage())
        .unwrap()
        .build(open.rand(), open.crypto(), &eve.signer, |_| true)
        .unwrap()
        .finalize(&open)
        .unwrap();
    let commit = || {
        over_the_wire(commit.commit())
            .try_into_protocol_message()
            .unwrap()
    };

    let epoch = a.epoch();
    assert!(a.process_message(&alice.provider, commit()).is_err());
    assert_eq!(a.epoch(), epoch);
    assert_eq!(a.members().count(), 1);

    let open = OpenProvider::new(alice.provider.storage());
    let accepted = a.process_message(&open, commit()).unwrap();
    assert!(matches!(
        accepted.into_content(),
        ProcessedMessageContent::StagedCommitMessage(_)
    ));
}
