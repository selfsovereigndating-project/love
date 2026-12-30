//! Moving a conversation to a new group (LP-52 §3).

use openmls::prelude::CredentialType;
use std::collections::BTreeMap;

use love_chat::group::{self, GroupError, MOVED, Received};
use love_identity::kel::Kel;
use love_proto::{
    Record as _,
    records::{Aid, GroupMove},
    schema::Bytes,
};
use openmls::prelude::*;

use love_chat::device::CredentialError;

use crate::common::{Device, Person, announced, announced_on, foreign_group, kels, welcome_of};

type Kels = BTreeMap<Aid, Kel>;

/// A device and the messages it has read or sent, in order.
struct Chat<'a> {
    device: &'a Device,
    group: MlsGroup,
    history: Vec<Vec<u8>>,
}

impl<'a> Chat<'a> {
    fn new(device: &'a Device, group: MlsGroup) -> Self {
        Self {
            device,
            group,
            history: vec![],
        }
    }

    fn say(&mut self, text: &[u8], others: &mut [&mut Chat<'_>], known: &Kels) {
        let message = self.device.send(&mut self.group, known, text);
        self.history.push(text.to_vec());
        for other in others {
            let read = other.device.read(&mut other.group, &message, known);
            other.history.push(read);
        }
    }
}

/// A raw commit that sets the group context extensions to `extension`, as
/// a client that is not Love's could make.
fn set_extension(device: &Device, group: &mut MlsGroup, extension: Extension) -> MlsMessageOut {
    let required = Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
        &[ExtensionType::Unknown(MOVED)],
        &[],
        &[],
    ));
    let extensions = if matches!(extension, Extension::RequiredCapabilities(_)) {
        Extensions::single(extension)
    } else {
        Extensions::from_vec(vec![required, extension])
    }
    .unwrap();
    let (commit, _, _) = group
        .update_group_context_extensions(&device.provider, extensions, &device.signer)
        .unwrap();
    group.merge_pending_commit(&device.provider).unwrap();
    commit
}

fn love_moved(data: Vec<u8>) -> Extension {
    Extension::Unknown(MOVED, UnknownExtension(data))
}

fn other_extension() -> Extension {
    Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(&[], &[], &[]))
}

/// After the move, a client that is not Love's keeps writing, and adding,
/// in the old group: the reader's client takes none of it (LP-52-R13).
fn the_old_group_is_closed(writer: &mut Chat<'_>, reader: &mut Chat<'_>, known: &Kels) {
    let late = writer
        .group
        .create_message(
            &writer.device.provider,
            &writer.device.signer,
            b"still here",
        )
        .unwrap();
    assert_eq!(
        reader.device.receive(&mut reader.group, &late, known),
        Err(GroupError::Moved)
    );
    let newcomer = Person::new(5).primary();
    let (added, _, _) = writer
        .group
        .add_members(
            &writer.device.provider,
            &writer.device.signer,
            &[newcomer.key_package()],
        )
        .unwrap();
    assert_eq!(
        reader.device.receive(&mut reader.group, &added, known),
        Err(GroupError::Moved)
    );
}

/// Alice (computer and phone) and Bob chat, then Alice's computer moves the
/// conversation. Everyone follows; the old group stops, the history stays.
// spec: LP-52-R11
// spec: LP-52-R12
// spec: LP-52-R13
// spec: LP-52-R14
#[test]
fn a_conversation_moves_and_keeps_its_history() {
    let (mut alice, bob) = (Person::new(1), Person::new(2));
    let phone_key = alice.delegate(11);
    let known = kels(&[&alice, &bob]);
    let (a_dev, b_dev) = (alice.primary(), bob.primary());
    let p_dev = Device::new(&alice, &phone_key);

    let mut a_group = a_dev.create(&known);
    assert_eq!(
        a_group.extensions().iter().count(),
        1,
        "required capabilities"
    );
    assert_eq!(group::moved(&a_group), None);
    let (_, welcome) = a_dev.add(&mut a_group, &[&b_dev, &p_dev], &known);
    let joined = |d: &Device| d.join(&welcome, &known);
    let (mut a, mut b, mut p) = (
        Chat::new(&a_dev, a_group),
        Chat::new(&b_dev, joined(&b_dev)),
        Chat::new(&p_dev, joined(&p_dev)),
    );
    a.say(b"hi", &mut [&mut b, &mut p], &known);
    b.say(b"hello", &mut [&mut a, &mut p], &known);
    let old_id = a.group.group_id().clone();

    let packages = [b_dev.key_package(), p_dev.key_package()];
    let moved = group::relocate(
        &mut a.group,
        &a_dev.provider,
        &a_dev.signer,
        a_dev.credential.clone(),
        announced(),
        &packages,
        &known,
    )
    .unwrap();
    let target = GroupMove {
        group: Bytes(moved.group.group_id().as_slice().to_vec()),
        suite: u64::from(u16::from(moved.group.ciphersuite())),
    };
    assert_eq!(group::moved(&a.group), None, "not before it is accepted");
    group::confirm(&mut a.group, &a_dev.provider).unwrap();
    assert_eq!(group::moved(&a.group), Some(target.clone()));
    for chat in [&mut b, &mut p] {
        let got = chat.device.receive(&mut chat.group, &moved.commit, &known);
        assert_eq!(got, Ok(Received::Commit));
        assert_eq!(group::moved(&chat.group), Some(target.clone()));
    }

    // The old group stops taking messages and devices.
    for chat in [&mut a, &mut b] {
        let sent = group::send(
            &mut chat.group,
            &chat.device.provider,
            &chat.device.signer,
            &known,
            b"x",
        );
        assert_eq!(sent.err(), Some(GroupError::Moved));
    }
    let more = group::add(&mut b.group, &b_dev.provider, &b_dev.signer, &[], &known);
    assert_eq!(more.err(), Some(GroupError::Moved));
    let again = group::relocate(
        &mut b.group,
        &b_dev.provider,
        &b_dev.signer,
        b_dev.credential.clone(),
        announced(),
        &[],
        &known,
    );
    assert_eq!(again.err(), Some(GroupError::Moved));
    the_old_group_is_closed(&mut a, &mut b, &known);

    // Everyone follows, and the conversation goes on in the new group.
    let follow = |chat: &Chat<'_>| {
        group::follow(
            &chat.group,
            &chat.device.provider,
            welcome_of(&moved.welcome),
            announced(),
            &known,
        )
        .unwrap()
    };
    let (b_new, p_new) = (follow(&b), follow(&p));
    let old = |chat: &Chat<'_>| MlsGroup::load(chat.device.provider.storage(), &old_id);
    assert!(old(&b).unwrap().is_some(), "the old group's state stays");
    a.group = moved.group;
    b.group = b_new;
    p.group = p_new;
    assert_ne!(a.group.group_id(), &old_id);
    assert_eq!(b.group.members().count(), 3);
    p.say(b"from the new group", &mut [&mut a, &mut b], &known);

    let history: [&[u8]; 3] = [b"hi", b"hello", b"from the new group"];
    for chat in [&a, &b, &p] {
        assert_eq!(chat.history, history);
    }
}

// spec: LP-52-R12
#[test]
fn only_the_old_groups_people_come_along() {
    let (alice, bob, carol) = (Person::new(1), Person::new(2), Person::new(3));
    let known = kels(&[&alice, &bob, &carol]);
    let (a_dev, b_dev, c_dev) = (alice.primary(), bob.primary(), carol.primary());
    let mut a = a_dev.create(&known);
    a_dev.add(&mut a, &[&b_dev], &known);
    let moved = group::relocate(
        &mut a,
        &a_dev.provider,
        &a_dev.signer,
        a_dev.credential.clone(),
        announced(),
        &[c_dev.key_package()],
        &known,
    );
    assert_eq!(moved.err(), Some(GroupError::Members));
    assert_eq!(group::moved(&a), None);

    let relocate = |old: &mut MlsGroup, device: &Device, packages: &[KeyPackage], known: &Kels| {
        group::relocate(
            old,
            &a_dev.provider,
            &a_dev.signer,
            device.credential.clone(),
            announced(),
            packages,
            known,
        )
        .err()
    };
    // A package of someone Alice's client does not know.
    let alone = kels(&[&alice]);
    let bobs = [b_dev.key_package()];
    assert_eq!(
        relocate(&mut a, &a_dev, &bobs, &alone),
        Some(GroupError::Credential(CredentialError::UnknownMember))
    );
    // A new group made by Carol's device, who was never in the old one.
    assert_eq!(
        relocate(&mut a, &c_dev, &bobs, &known),
        Some(GroupError::Members)
    );
    // A credential for the new group of a device nobody knows.
    let stranger = Person::new(4).primary();
    assert_eq!(
        relocate(&mut a, &stranger, &bobs, &known),
        Some(GroupError::Credential(CredentialError::UnknownMember))
    );
    // No packages: the new group cannot be filled, and is dropped.
    let stored = || a_dev.provider.storage().values.read().unwrap().len();
    let before = stored();
    assert_eq!(
        relocate(&mut a, &a_dev, &[], &known),
        Some(GroupError::Commit)
    );
    assert_eq!(stored(), before);
    // A group whose own leaf is no Love device.
    let (_, mut foreign) = foreign_group();
    assert_eq!(
        relocate(&mut foreign, &a_dev, &bobs, &known),
        Some(GroupError::Credential(CredentialError::Malformed))
    );
    assert_eq!(group::moved(&a), None);
}

/// Alice's client is not Love's. Its moves are checked by Bob's client.
// spec: LP-52-R11
// spec: LP-52-R12
// spec: LP-52-R14
#[test]
fn bad_moves_are_refused() {
    let (alice, bob, carol) = (Person::new(1), Person::new(2), Person::new(3));
    let known = kels(&[&alice, &bob, &carol]);
    let (a_dev, b_dev, c_dev) = (alice.primary(), bob.primary(), carol.primary());
    let mut a = a_dev.create(&known);
    let (_, welcome) = a_dev.add(&mut a, &[&b_dev], &known);
    let mut b = b_dev.join(&welcome, &known);
    let refused = |b: &mut MlsGroup, commit: &MlsMessageOut| {
        let epoch = b.epoch();
        let got = b_dev.receive(b, commit, &known);
        assert_eq!(b.epoch(), epoch);
        got
    };

    // Another extension, or a move that names nothing.
    let commit = set_extension(&a_dev, &mut a, other_extension());
    assert_eq!(refused(&mut b, &commit), Err(GroupError::Moved));
    let mut a = a_dev.create(&known);
    let (_, welcome) = a_dev.add(&mut a, &[&b_dev], &known);
    let mut b = b_dev.join(&welcome, &known);
    let commit = set_extension(&a_dev, &mut a, love_moved(vec![0xff]));
    assert_eq!(refused(&mut b, &commit), Err(GroupError::Moved));

    // A new group that takes Carol along, which Love's client would not make.
    let mut a = a_dev.create(&known);
    let (_, welcome) = a_dev.add(&mut a, &[&b_dev], &known);
    let mut b = b_dev.join(&welcome, &known);
    let mut new = a_dev.create(&known);
    let (_, with_carol, _) = new
        .add_members(
            &a_dev.provider,
            &a_dev.signer,
            &[b_dev.key_package(), c_dev.key_package()],
        )
        .unwrap();
    let target = GroupMove {
        group: Bytes(new.group_id().as_slice().to_vec()),
        suite: u64::from(u16::from(new.ciphersuite())),
    };
    let follow = |old: &MlsGroup, device: &Device, welcome: &MlsMessageOut| {
        group::follow(
            old,
            &device.provider,
            welcome_of(welcome),
            announced(),
            &known,
        )
        .err()
    };
    assert_eq!(
        follow(&b, &b_dev, &with_carol),
        Some(GroupError::Moved),
        "not moved yet"
    );
    let commit = set_extension(&a_dev, &mut a, love_moved(target.encode()));
    assert_eq!(b_dev.receive(&mut b, &commit, &known), Ok(Received::Commit));
    assert_eq!(follow(&b, &b_dev, &with_carol), Some(GroupError::Members));
    let elsewhere = group::follow(
        &b,
        &b_dev.provider,
        welcome_of(&with_carol),
        announced_on(&[6; 32]),
        &known,
    );
    assert_eq!(elsewhere.err(), Some(GroupError::Moved), "another network");
    let stranger = Person::new(4).primary();
    assert_eq!(follow(&b, &stranger, &with_carol), Some(GroupError::Join));
    // A Welcome to some other group.
    let other = a_dev.create(&known);
    let mut other = other;
    let (_, elsewhere) = a_dev.add(&mut other, &[&b_dev], &known);
    assert_eq!(follow(&b, &b_dev, &elsewhere), Some(GroupError::Moved));
    // A second move.
    let commit = set_extension(&a_dev, &mut a, love_moved(target.encode()));
    assert_eq!(refused(&mut b, &commit), Err(GroupError::Moved));

    // A move to a group of Bob and Carol only: two people, but Carol was
    // never in the old group.
    let mut a = a_dev.create(&known);
    let (_, welcome) = a_dev.add(&mut a, &[&b_dev], &known);
    let mut b = b_dev.join(&welcome, &known);
    let mut swap = c_dev.create(&known);
    let (_, bob_and_carol) = c_dev.add(&mut swap, &[&b_dev], &known);
    let target = GroupMove {
        group: Bytes(swap.group_id().as_slice().to_vec()),
        suite: u64::from(u16::from(swap.ciphersuite())),
    };
    let commit = set_extension(&a_dev, &mut a, love_moved(target.encode()));
    assert_eq!(b_dev.receive(&mut b, &commit, &known), Ok(Received::Commit));
    assert_eq!(
        follow(&b, &b_dev, &bob_and_carol),
        Some(GroupError::Members)
    );

    // A move that names the right group with another suite.
    let mut a = a_dev.create(&known);
    let (_, welcome) = a_dev.add(&mut a, &[&b_dev], &known);
    let mut b = b_dev.join(&welcome, &known);
    let mut new = a_dev.create(&known);
    let (_, to_new) = a_dev.add(&mut new, &[&b_dev], &known);
    let target = GroupMove {
        group: Bytes(new.group_id().as_slice().to_vec()),
        suite: 1,
    };
    let commit = set_extension(&a_dev, &mut a, love_moved(target.encode()));
    assert_eq!(b_dev.receive(&mut b, &commit, &known), Ok(Received::Commit));
    assert_eq!(follow(&b, &b_dev, &to_new), Some(GroupError::Moved));
}

/// A group whose context holds another extension cannot be joined.
// spec: LP-52-R11
#[test]
fn a_welcome_with_another_extension_is_refused() {
    let (alice, bob) = (Person::new(1), Person::new(2));
    let known = kels(&[&alice, &bob]);
    let (a_dev, b_dev) = (alice.primary(), bob.primary());
    let mut a = a_dev.create(&known);
    set_extension(&a_dev, &mut a, other_extension());
    let (_, welcome, _) = a
        .add_members(&a_dev.provider, &a_dev.signer, &[b_dev.key_package()])
        .unwrap();
    let joined = group::join(&b_dev.provider, welcome_of(&welcome), announced(), &known);
    assert_eq!(joined.err(), Some(GroupError::Moved));

    // No extension at all: the group does not require `love-moved`.
    let mut a = a_dev.create(&known);
    a.update_group_context_extensions(&a_dev.provider, Extensions::empty(), &a_dev.signer)
        .unwrap();
    a.merge_pending_commit(&a_dev.provider).unwrap();
    let (_, welcome, _) = a
        .add_members(&a_dev.provider, &a_dev.signer, &[b_dev.key_package()])
        .unwrap();
    let joined = group::join(&b_dev.provider, welcome_of(&welcome), announced(), &known);
    assert_eq!(joined.err(), Some(GroupError::Moved));
}

/// A group whose leaves do not list `love-moved`, as one made before
/// LP-52-R11 would be, cannot take the move commit. The new group made for
/// it is dropped again.
// spec: LP-52-R12
#[test]
fn a_failed_move_leaves_no_group_behind() {
    let (alice, bob) = (Person::new(1), Person::new(2));
    let known = kels(&[&alice, &bob]);
    let (a_dev, b_dev) = (alice.primary(), bob.primary());
    let mut a = MlsGroup::builder()
        .ciphersuite(love_chat::suite::SUITE)
        .with_capabilities(Capabilities::new(
            None,
            Some(&[love_chat::suite::SUITE]),
            None,
            None,
            Some(&[CredentialType::Basic]),
        ))
        .build(&a_dev.provider, &a_dev.signer, a_dev.credential.clone())
        .unwrap();
    a.add_members(&a_dev.provider, &a_dev.signer, &[b_dev.key_package()])
        .unwrap();
    a.merge_pending_commit(&a_dev.provider).unwrap();
    let stored = || a_dev.provider.storage().values.read().unwrap().len();
    let before = stored();
    let moved = group::relocate(
        &mut a,
        &a_dev.provider,
        &a_dev.signer,
        a_dev.credential.clone(),
        announced(),
        &[b_dev.key_package()],
        &known,
    );
    assert_eq!(moved.err(), Some(GroupError::Commit));
    assert_eq!(stored(), before);
    assert_eq!(group::moved(&a), None);
}

/// Alice and Bob move the conversation at the same time. The delivery
/// service takes Alice's commit first: Bob's client processes it, drops its
/// own move and follows Alice's, so the conversation stays whole.
// spec: LP-52-R12
// spec: LP-52-R14
#[test]
fn two_moves_at_once_do_not_split_the_conversation() {
    let (alice, bob) = (Person::new(1), Person::new(2));
    let known = kels(&[&alice, &bob]);
    let (a_dev, b_dev) = (alice.primary(), bob.primary());
    let mut a = a_dev.create(&known);
    let (_, welcome) = a_dev.add(&mut a, &[&b_dev], &known);
    let mut b = b_dev.join(&welcome, &known);
    let relocate = |old: &mut MlsGroup, device: &Device, other: &Device| {
        group::relocate(
            old,
            &device.provider,
            &device.signer,
            device.credential.clone(),
            announced(),
            &[other.key_package()],
            &known,
        )
        .unwrap()
    };
    let from_alice = relocate(&mut a, &a_dev, &b_dev);
    let mut from_bob = relocate(&mut b, &b_dev, &a_dev);

    group::confirm(&mut a, &a_dev.provider).unwrap();
    assert_eq!(
        b_dev.receive(&mut b, &from_alice.commit, &known),
        Ok(Received::Commit)
    );
    assert_eq!(group::moved(&a), group::moved(&b));
    assert!(a_dev.receive(&mut a, &from_bob.commit, &known).is_err());
    from_bob.group.delete(b_dev.provider.storage()).unwrap();

    let mut b_new = group::follow(
        &b,
        &b_dev.provider,
        welcome_of(&from_alice.welcome),
        announced(),
        &known,
    )
    .unwrap();
    let mut a_new = from_alice.group;
    let hi = b_dev.send(&mut b_new, &known, b"one conversation");
    assert_eq!(a_dev.read(&mut a_new, &hi, &known), b"one conversation");
}

/// A Welcome to a group that has moved, or whose `love-moved` does not
/// decode, is refused (LP-52-R11).
// spec: LP-52-R11
#[test]
fn a_welcome_to_a_moved_group_is_refused() {
    let (alice, bob) = (Person::new(1), Person::new(2));
    let known = kels(&[&alice, &bob]);
    let (a_dev, b_dev) = (alice.primary(), bob.primary());
    let target = GroupMove {
        group: Bytes(vec![7; 16]),
        suite: u64::from(u16::from(love_chat::suite::SUITE)),
    };
    for data in [target.encode(), vec![0xff]] {
        let mut a = a_dev.create(&known);
        set_extension(&a_dev, &mut a, love_moved(data));
        let (_, welcome, _) = a
            .add_members(&a_dev.provider, &a_dev.signer, &[b_dev.key_package()])
            .unwrap();
        let joined = group::join(&b_dev.provider, welcome_of(&welcome), announced(), &known);
        assert_eq!(joined.err(), Some(GroupError::Moved));
    }
}
