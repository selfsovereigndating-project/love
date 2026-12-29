//! Groups of two people's devices on Love's suite.

use crate::common::{
    Device, NET, OpenProvider, Person, announced, announced_on, kels, over_the_wire, protocol,
    welcome_of,
};
use love_chat::{
    device::CredentialError,
    group::{self, EXPORT_PREFIX, GroupError, Received},
    suite::{CODE_POINT, SUITE},
};
use openmls::prelude::CredentialType;
use openmls::prelude::{tls_codec::Deserialize as _, *};

// spec: LP-52-R1
#[test]
fn two_devices_exchange_messages() {
    let (alice, bob) = (Person::new(1), Person::new(2));
    let known = kels(&[&alice, &bob]);
    let (a_dev, b_dev) = (alice.primary(), bob.primary());
    let mut a = a_dev.create(&known);
    let (_, welcome) = a_dev.add(&mut a, &[&b_dev], &known);
    let mut b = b_dev.join(&welcome, &known);

    assert_eq!(b.ciphersuite(), SUITE);
    assert_eq!(u16::from(b.ciphersuite()), CODE_POINT);
    assert_eq!(b.members().count(), 2);
    assert_eq!(group::network(&b), Ok(NET));

    let hi = a_dev.send(&mut a, &known, b"hi");
    assert_eq!(b_dev.read(&mut b, &hi, &known), b"hi");
    let hello = b_dev.send(&mut b, &known, b"hello");
    assert_eq!(a_dev.read(&mut a, &hello, &known), b"hello");
}

// spec: LP-52-R2
#[test]
fn leaves_offer_only_the_suite() {
    let alice = Person::new(1);
    let device = alice.primary();
    let package = device.key_package();
    assert_eq!(package.ciphersuite(), SUITE);
    let only = [SUITE.into()];
    assert_eq!(package.leaf_node().capabilities().ciphersuites(), only);
    let group = device.create(&kels(&[&alice]));
    let own = group.own_leaf_node().unwrap();
    assert_eq!(own.capabilities().ciphersuites(), only);
}

// spec: LP-52-R2
#[test]
fn a_group_with_another_suite_cannot_be_created() {
    let device = Person::new(1).primary();
    let other = Ciphersuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65;
    let group = MlsGroup::builder().ciphersuite(other).build(
        &device.provider,
        &device.signer,
        device.credential.clone(),
    );
    assert!(group.is_err());
}

#[test]
fn a_welcome_for_someone_else_is_refused() {
    let (alice, bob, eve) = (Person::new(1), Person::new(2), Person::new(3));
    let known = kels(&[&alice, &bob, &eve]);
    let (a_dev, b_dev, e_dev) = (alice.primary(), bob.primary(), eve.primary());
    let mut a = a_dev.create(&known);
    let (_, welcome) = a_dev.add(&mut a, &[&b_dev], &known);
    let joined = group::join(&e_dev.provider, welcome_of(&welcome), announced(), &known);
    assert_eq!(joined.err(), Some(GroupError::Join));
}

/// A Welcome that is valid but for its suite, which someone changed on the way.
// spec: LP-52-R2
#[test]
fn a_welcome_naming_another_suite_is_refused() {
    let (alice, bob) = (Person::new(1), Person::new(2));
    let known = kels(&[&alice, &bob]);
    let (a_dev, b_dev) = (alice.primary(), bob.primary());
    let mut a = a_dev.create(&known);
    let welcome = a_dev.add(&mut a, &[&b_dev], &known).1.to_bytes().unwrap();
    // MLSMessage: version (2 bytes), wire format (2), then the Welcome's suite.
    assert_eq!(welcome[4..6], CODE_POINT.to_be_bytes());
    let join = |suite: u16| {
        let mut bytes = welcome.clone();
        bytes[4..6].copy_from_slice(&suite.to_be_bytes());
        let message = MlsMessageIn::tls_deserialize_exact(bytes).unwrap();
        let MlsMessageBodyIn::Welcome(welcome) = message.extract() else {
            panic!("not a welcome")
        };
        group::join(&b_dev.provider, welcome, announced(), &known).map(|g| g.ciphersuite())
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

/// Bob's client does not know Alice's KEL, so it cannot tell whose device
/// added it, and keeps nothing.
// spec: LP-52-R8
#[test]
fn a_welcome_with_an_unknown_member_is_not_kept() {
    let (alice, bob) = (Person::new(1), Person::new(2));
    let known = kels(&[&alice, &bob]);
    let (a_dev, b_dev) = (alice.primary(), bob.primary());
    let mut a = a_dev.create(&known);
    let (_, welcome) = a_dev.add(&mut a, &[&b_dev], &known);
    let joined = group::join(
        &b_dev.provider,
        welcome_of(&welcome),
        announced(),
        &kels(&[&bob]),
    );
    assert_eq!(
        joined.err(),
        Some(GroupError::Credential(CredentialError::UnknownMember))
    );
    let kept = MlsGroup::load(b_dev.provider.storage(), a.group_id()).unwrap();
    assert!(kept.is_none());
}

/// A check of another network's genesis does not let a device join a group
/// on this one.
// spec: LP-52-R3
// spec: LP-52-R8
#[test]
fn a_welcome_on_another_network_is_refused() {
    let (alice, bob) = (Person::new(1), Person::new(2));
    let known = kels(&[&alice, &bob]);
    let (a_dev, b_dev) = (alice.primary(), bob.primary());
    let mut a = a_dev.create(&known);
    let (_, welcome) = a_dev.add(&mut a, &[&b_dev], &known);
    let joined = group::join(
        &b_dev.provider,
        welcome_of(&welcome),
        announced_on(&[6; 32]),
        &known,
    );
    assert_eq!(
        joined.err(),
        Some(GroupError::Credential(CredentialError::WrongNetwork))
    );
}

// spec: LP-52-R3
// spec: LP-52-R8
#[test]
fn a_group_needs_a_credential_for_its_network() {
    let alice = Person::new(1);
    let device = alice.primary();
    let create = |announced, known| {
        group::create(
            &device.provider,
            &device.signer,
            device.credential.clone(),
            announced,
            &known,
        )
        .err()
    };
    let credential = |e| Some(GroupError::Credential(e));
    assert_eq!(
        create(announced_on(&[6; 32]), kels(&[&alice])),
        credential(CredentialError::WrongNetwork)
    );
    assert_eq!(
        create(announced(), kels(&[])),
        credential(CredentialError::UnknownMember)
    );
    assert_eq!(create(announced(), kels(&[&alice])), None);
}

#[test]
fn a_group_without_love_credentials_is_refused() {
    let (device, mut foreign) = crate::common::foreign_group();
    let malformed = GroupError::Credential(CredentialError::Malformed);
    assert_eq!(group::network(&foreign), Err(malformed));
    assert_eq!(group::stale(&foreign, &kels(&[])), [LeafNodeIndex::new(0)]);
    let added = group::add(
        &mut foreign,
        &device.provider,
        &device.signer,
        &[],
        &kels(&[]),
    );
    assert_eq!(added.err(), Some(malformed));
    let message = foreign
        .create_message(&device.provider, &device.signer, b"hi")
        .unwrap();
    let received = group::receive(
        &mut foreign,
        &device.provider,
        protocol(&message),
        &kels(&[]),
    );
    assert_eq!(received.err(), Some(malformed));
}

/// A match is two people: a third one's device is refused, whoever adds it.
// spec: LP-52-R8
#[test]
fn a_third_person_is_refused() {
    let (alice, bob, carol) = (Person::new(1), Person::new(2), Person::new(3));
    let known = kels(&[&alice, &bob, &carol]);
    let (a_dev, b_dev, c_dev) = (alice.primary(), bob.primary(), carol.primary());
    let mut a = a_dev.create(&known);
    let (_, welcome) = a_dev.add(&mut a, &[&b_dev], &known);
    let mut b = b_dev.join(&welcome, &known);

    let package = c_dev.key_package();
    let added = group::add(&mut a, &a_dev.provider, &a_dev.signer, &[package], &known);
    assert_eq!(added.err(), Some(GroupError::Members));
    assert_eq!(a.members().count(), 2);

    // Alice's client is not Love's, and adds Carol anyway.
    let (commit, welcome, _) = a
        .add_members(&a_dev.provider, &a_dev.signer, &[c_dev.key_package()])
        .unwrap();
    a.merge_pending_commit(&a_dev.provider).unwrap();
    let epoch = b.epoch();
    assert_eq!(
        b_dev.receive(&mut b, &commit, &known),
        Err(GroupError::Members)
    );
    assert_eq!(b.epoch(), epoch);
    let joined = group::join(&c_dev.provider, welcome_of(&welcome), announced(), &known);
    assert_eq!(joined.err(), Some(GroupError::Members));
}

/// Alice links a phone, chats from it, then loses it. The group, its epochs
/// and its history go on for the devices that stay.
// spec: LP-52-R9
#[test]
fn devices_come_and_go_and_the_conversation_goes_on() {
    let (mut alice, bob) = (Person::new(1), Person::new(2));
    let phone_key = alice.delegate(11);
    let known = kels(&[&alice, &bob]);
    let (a_dev, b_dev) = (alice.primary(), bob.primary());
    let phone = Device::new(&alice, &phone_key);

    let mut a = a_dev.create(&known);
    let (_, welcome) = a_dev.add(&mut a, &[&b_dev], &known);
    let mut b = b_dev.join(&welcome, &known);
    let id = a.group_id().clone();
    let before = b_dev.send(&mut b, &known, b"before the phone");
    assert_eq!(a_dev.read(&mut a, &before, &known), b"before the phone");

    // Adding the phone is a commit in the same group.
    let (commit, welcome) = a_dev.add(&mut a, &[&phone], &known);
    assert_eq!(b_dev.receive(&mut b, &commit, &known), Ok(Received::Commit));
    let mut p = phone.join(&welcome, &known);
    assert_eq!((b.group_id(), p.group_id()), (&id, &id));
    assert_eq!((b.epoch(), p.epoch()), (a.epoch(), a.epoch()));
    assert_eq!(b.members().count(), 3);
    let from_phone = phone.send(&mut p, &known, b"from the phone");
    assert_eq!(b_dev.read(&mut b, &from_phone, &known), b"from the phone");
    assert_eq!(a_dev.read(&mut a, &from_phone, &known), b"from the phone");

    // Alice revokes the phone. Bob must remove it before he writes again,
    // and hears nothing from it meanwhile: its client, which did not learn
    // of the revocation, still sends.
    let before = known;
    alice.revoke(&phone_key);
    let known = kels(&[&alice, &bob]);
    let lost = p.own_leaf_index();
    let thief = phone.send(&mut p, &before, b"from the thief");
    assert_eq!(
        b_dev.receive(&mut b, &thief, &known),
        Err(GroupError::Stale)
    );
    assert_eq!(group::stale(&b, &known), [lost]);
    let sent = group::send(&mut b, &b_dev.provider, &b_dev.signer, &known, b"x");
    assert_eq!(sent.err(), Some(GroupError::Stale));
    let commit = group::remove(&mut b, &b_dev.provider, &b_dev.signer, &[lost]).unwrap();
    assert_eq!(a_dev.receive(&mut a, &commit, &known), Ok(Received::Commit));
    assert!(phone.receive(&mut p, &commit, &known).is_ok());
    assert!(!p.is_active(), "the phone knows it was removed");
    assert_eq!(b.group_id(), &id);
    assert!(group::stale(&b, &known).is_empty());

    let after = b_dev.send(&mut b, &known, b"after the phone");
    assert_eq!(a_dev.read(&mut a, &after, &known), b"after the phone");
    assert!(phone.receive(&mut p, &after, &known).is_err());
}

#[test]
fn a_deleted_identity_goes_stale() {
    let (mut alice, bob) = (Person::new(1), Person::new(2));
    let known = kels(&[&alice, &bob]);
    let (a_dev, b_dev) = (alice.primary(), bob.primary());
    let mut a = a_dev.create(&known);
    let (_, welcome) = a_dev.add(&mut a, &[&b_dev], &known);
    let b = b_dev.join(&welcome, &known);
    alice.delete();
    assert_eq!(
        group::stale(&b, &kels(&[&alice, &bob])),
        [LeafNodeIndex::new(0)]
    );
}

#[test]
fn removing_an_empty_leaf_fails() {
    let alice = Person::new(1);
    let device = alice.primary();
    let mut a = device.create(&kels(&[&alice]));
    let removed = group::remove(
        &mut a,
        &device.provider,
        &device.signer,
        &[LeafNodeIndex::new(9)],
    );
    assert_eq!(removed.err(), Some(GroupError::Commit));
}

/// Alice's client is not Love's, and adds a device that is not in her KEL.
// spec: LP-52-R8
#[test]
fn a_commit_adding_an_unknown_device_is_dropped() {
    let (alice, bob) = (Person::new(1), Person::new(2));
    let known = kels(&[&alice, &bob]);
    let (a_dev, b_dev) = (alice.primary(), bob.primary());
    let mut a = a_dev.create(&known);
    let (_, welcome) = a_dev.add(&mut a, &[&b_dev], &known);
    let mut b = b_dev.join(&welcome, &known);

    let rogue = Device::new(&alice, &crate::common::signer(12));
    let added = group::add(
        &mut a,
        &a_dev.provider,
        &a_dev.signer,
        &[rogue.key_package()],
        &known,
    );
    assert_eq!(
        added.err(),
        Some(GroupError::Credential(CredentialError::UnknownDevice))
    );
    let (commit, _, _) = a
        .add_members(&a_dev.provider, &a_dev.signer, &[rogue.key_package()])
        .unwrap();
    let epoch = b.epoch();
    assert_eq!(
        b_dev.receive(&mut b, &commit, &known),
        Err(GroupError::Credential(CredentialError::UnknownDevice))
    );
    assert_eq!(b.epoch(), epoch);
}

/// Love sends proposals only inside commits; a device with a proposal
/// pending cannot send either.
#[test]
fn proposals_on_their_own_are_refused() {
    let (alice, bob) = (Person::new(1), Person::new(2));
    let known = kels(&[&alice, &bob]);
    let (a_dev, b_dev) = (alice.primary(), bob.primary());
    let mut a = a_dev.create(&known);
    let (_, welcome) = a_dev.add(&mut a, &[&b_dev], &known);
    let mut b = b_dev.join(&welcome, &known);

    let (proposal, _) = a
        .propose_self_update(
            &a_dev.provider,
            &a_dev.signer,
            LeafNodeParameters::default(),
        )
        .unwrap();
    assert_eq!(
        b_dev.receive(&mut b, &proposal, &known),
        Err(GroupError::Commit)
    );
    let sent = group::send(&mut a, &a_dev.provider, &a_dev.signer, &known, b"x");
    assert_eq!(sent.err(), Some(GroupError::Message));
    let added = group::add(&mut a, &a_dev.provider, &a_dev.signer, &[], &known);
    assert_eq!(added.err(), Some(GroupError::Commit));
}

/// A commit whose path renews the committer's leaf is checked like an add.
// spec: LP-52-R8
#[test]
fn a_self_update_is_checked() {
    let (alice, bob) = (Person::new(1), Person::new(2));
    let known = kels(&[&alice, &bob]);
    let (a_dev, b_dev) = (alice.primary(), bob.primary());
    let mut a = a_dev.create(&known);
    let (_, welcome) = a_dev.add(&mut a, &[&b_dev], &known);
    let mut b = b_dev.join(&welcome, &known);

    let update = |group: &mut MlsGroup| {
        let bundle = group
            .self_update(
                &a_dev.provider,
                &a_dev.signer,
                LeafNodeParameters::default(),
            )
            .unwrap();
        group.merge_pending_commit(&a_dev.provider).unwrap();
        bundle.into_commit()
    };
    let commit = update(&mut a);
    assert_eq!(b_dev.receive(&mut b, &commit, &known), Ok(Received::Commit));

    // Alice's leaf turns into a device of Eve, whom Bob does not know.
    let eve = Person::new(3).primary();
    let bundle = a
        .self_update_with_new_signer(
            &a_dev.provider,
            &a_dev.signer,
            NewSignerBundle {
                signer: &eve.signer,
                credential_with_key: eve.credential.clone(),
            },
            LeafNodeParameters::default(),
        )
        .unwrap();
    assert_eq!(
        b_dev.receive(&mut b, bundle.commit(), &known),
        Err(GroupError::Credential(CredentialError::UnknownMember))
    );

    // Bob's client has lost Alice's KEL since: it refuses her outright.
    a.clear_pending_commit(a_dev.provider.storage()).unwrap();
    let commit = update(&mut a);
    assert_eq!(
        b_dev.receive(&mut b, &commit, &kels(&[&bob])),
        Err(GroupError::Stale)
    );
}

// spec: LP-52-R10
#[test]
fn members_export_the_same_secret_per_use() {
    let (alice, bob) = (Person::new(1), Person::new(2));
    let known = kels(&[&alice, &bob]);
    let (a_dev, b_dev) = (alice.primary(), bob.primary());
    let mut a = a_dev.create(&known);
    let (_, welcome) = a_dev.add(&mut a, &[&b_dev], &known);
    let b = b_dev.join(&welcome, &known);

    let inbox = group::export(&a, &a_dev.provider, "inbox", b"ctx", 32).unwrap();
    assert_eq!(inbox.len(), 32);
    assert_eq!(
        group::export(&b, &b_dev.provider, "inbox", b"ctx", 32),
        Ok(inbox.clone())
    );
    assert_eq!(EXPORT_PREFIX, "love 2026 ");
    let raw = a
        .export_secret(a_dev.provider.crypto(), "love 2026 inbox", b"ctx", 32)
        .unwrap();
    assert_eq!(raw.as_slice(), inbox.as_slice());
    let typing = group::export(&a, &a_dev.provider, "typing", b"ctx", 32).unwrap();
    assert_ne!(typing, inbox);
    let too_long = group::export(&a, &a_dev.provider, "inbox", b"", 1 << 16);
    assert_eq!(too_long, Err(GroupError::Message));
}

#[test]
fn errors_display() {
    let mut texts: Vec<_> = [
        GroupError::KeyPackage,
        GroupError::Create,
        GroupError::Join,
        GroupError::Credential(CredentialError::Malformed),
        GroupError::Members,
        GroupError::Commit,
        GroupError::Stale,
        GroupError::Message,
        GroupError::Moved,
        GroupError::Public,
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    assert!(texts[3].ends_with("malformed"));
    let codes: std::collections::BTreeSet<_> = [
        GroupError::KeyPackage,
        GroupError::Create,
        GroupError::Join,
        GroupError::Credential(CredentialError::Malformed),
        GroupError::Members,
        GroupError::Commit,
        GroupError::Stale,
        GroupError::Message,
        GroupError::Moved,
        GroupError::Public,
    ]
    .iter()
    .map(GroupError::code)
    .collect();
    assert_eq!(codes.len(), 10);
    assert!(codes.contains("malformed"));
    texts.sort();
    texts.dedup();
    assert_eq!(texts.len(), 10);
    assert!(texts.iter().all(|t| t.starts_with("could not")));
}

/// Eve runs a client that can make external commits, and holds a group info
/// that leaked. The same commit is accepted by a member who also allows them,
/// so what stops Eve is Love's client, which refuses it in the clear, and
/// not a damaged message.
// spec: LP-52-R5
// spec: LP-52-R15
#[test]
fn a_member_refuses_an_external_commit() {
    let (alice, eve) = (Person::new(1), Person::new(3));
    let known = kels(&[&alice, &eve]);
    let (a_dev, e_dev) = (alice.primary(), eve.primary());
    let mut a = a_dev.create(&known);
    let info = a
        .export_group_info(a_dev.provider.crypto(), &a_dev.signer, true)
        .unwrap();
    let info = || {
        let MlsMessageBodyIn::GroupInfo(info) = over_the_wire(&info).extract() else {
            panic!("not a group info")
        };
        info
    };
    let own = MlsGroup::external_commit_builder().build_group(
        &e_dev.provider,
        info(),
        e_dev.credential.clone(),
    );
    assert!(own.is_err(), "Love's own client cannot make one");

    let open = OpenProvider::new(e_dev.provider.storage());
    let (_, commit) = MlsGroup::external_commit_builder()
        .build_group(&open, info(), e_dev.credential.clone())
        .unwrap()
        .leaf_node_parameters(
            LeafNodeParameters::builder()
                .with_capabilities(Capabilities::new(
                    None,
                    Some(&[SUITE]),
                    Some(&[ExtensionType::Unknown(group::MOVED)]),
                    None,
                    Some(&[CredentialType::Basic]),
                ))
                .build(),
        )
        .load_psks(open.storage())
        .unwrap()
        .build(open.rand(), open.crypto(), &e_dev.signer, |_| true)
        .unwrap()
        .finalize(&open)
        .unwrap();

    let epoch = a.epoch();
    assert_eq!(
        a_dev.receive(&mut a, commit.commit(), &known),
        Err(GroupError::Public)
    );
    assert_eq!(a.epoch(), epoch);
    assert_eq!(a.members().count(), 1);

    let open = OpenProvider::new(a_dev.provider.storage());
    let accepted = a.process_message(&open, protocol(commit.commit())).unwrap();
    assert!(matches!(
        accepted.into_content(),
        ProcessedMessageContent::StagedCommitMessage(_)
    ));
}

/// Eve, who is no member, asks to join by a proposal of her own, which
/// only travels in the clear.
// spec: LP-52-R9
#[test]
fn a_join_proposal_is_refused() {
    let (alice, eve) = (Person::new(1), Person::new(3));
    let known = kels(&[&alice, &eve]);
    let (a_dev, e_dev) = (alice.primary(), eve.primary());
    let mut a = a_dev.create(&known);
    let proposal = JoinProposal::new::<openmls_memory_storage::MemoryStorage>(
        e_dev.key_package(),
        a.group_id().clone(),
        a.epoch(),
        &e_dev.signer,
    )
    .unwrap();
    assert_eq!(
        a_dev.receive(&mut a, &proposal, &known),
        Err(GroupError::Public)
    );
}

/// Alice's client has not learnt that her phone was revoked; Bob's has, and
/// refuses the phone's leaf in her Welcome and in her commit.
// spec: LP-52-R7
// spec: LP-52-R8
#[test]
fn a_revoked_device_is_refused_in_a_welcome_and_a_commit() {
    let (mut alice, bob) = (Person::new(1), Person::new(2));
    let phone_key = alice.delegate(11);
    let before = kels(&[&alice, &bob]);
    let (a_dev, b_dev) = (alice.primary(), bob.primary());
    let phone = Device::new(&alice, &phone_key);
    alice.revoke(&phone_key);
    let after = kels(&[&alice, &bob]);
    let refused = Err(GroupError::Credential(CredentialError::UnknownDevice));

    let mut a = a_dev.create(&before);
    let (_, welcome) = a_dev.add(&mut a, &[&b_dev, &phone], &before);
    let joined = group::join(&b_dev.provider, welcome_of(&welcome), announced(), &after);
    assert_eq!(joined.err(), refused.clone().err());

    let mut a = a_dev.create(&before);
    let (_, welcome) = a_dev.add(&mut a, &[&b_dev], &before);
    let mut b = b_dev.join(&welcome, &after);
    let (commit, _) = a_dev.add(&mut a, &[&phone], &before);
    assert_eq!(b_dev.receive(&mut b, &commit, &after), refused);
}

/// Bob, who joined by a Welcome, adds a device of his own: his Welcome
/// carries the tree, and messages stay private (`PrivateMessage`).
// spec: LP-52-R9
// spec: LP-52-R15
#[test]
fn a_joined_device_adds_another() {
    let (alice, mut bob) = (Person::new(1), Person::new(2));
    let tablet_key = bob.delegate(21);
    let known = kels(&[&alice, &bob]);
    let (a_dev, b_dev) = (alice.primary(), bob.primary());
    let tablet = Device::new(&bob, &tablet_key);
    let mut a = a_dev.create(&known);
    let (_, welcome) = a_dev.add(&mut a, &[&b_dev], &known);
    let mut b = b_dev.join(&welcome, &known);
    let (commit, welcome) = b_dev.add(&mut b, &[&tablet], &known);
    assert_eq!(a_dev.receive(&mut a, &commit, &known), Ok(Received::Commit));
    let mut t = tablet.join(&welcome, &known);
    let hello = tablet.send(&mut t, &known, b"from the tablet");
    for sent in [&commit, &hello] {
        assert_eq!(
            over_the_wire(sent).wire_format(),
            WireFormat::PrivateMessage
        );
    }
    assert_eq!(a_dev.read(&mut a, &hello, &known), b"from the tablet");
    assert_eq!(b_dev.read(&mut b, &hello, &known), b"from the tablet");
}

/// A message replayed after it was read cannot be opened again.
// spec: LP-52-R1
#[test]
fn a_replayed_message_is_refused() {
    let (alice, bob) = (Person::new(1), Person::new(2));
    let known = kels(&[&alice, &bob]);
    let (a_dev, b_dev) = (alice.primary(), bob.primary());
    let mut a = a_dev.create(&known);
    let (_, welcome) = a_dev.add(&mut a, &[&b_dev], &known);
    let mut b = b_dev.join(&welcome, &known);
    let hi = a_dev.send(&mut a, &known, b"once");
    assert_eq!(b_dev.read(&mut b, &hi, &known), b"once");
    assert_eq!(b_dev.receive(&mut b, &hi, &known), Err(GroupError::Commit));
}
