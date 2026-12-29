//! Conversations: MLS groups with [`SUITE`] and no other (LP-52-R2), only on
//! networks that announce it (LP-52-R3), whose leaves are devices of at most
//! two people's KELs (LP-52 §2).

use std::collections::BTreeSet;

use love_proto::{
    Record as _, cose,
    records::{Aid, GroupMove, MlsDevice, NetworkId},
};
use openmls::prelude::{
    BasicCredential, Capabilities, Credential, CredentialWithKey, Extension, ExtensionType,
    Extensions, GroupContext, KeyPackage, LeafNode, LeafNodeIndex, Member as Leaf, MlsGroup,
    MlsGroupJoinConfig, MlsMessageOut, PURE_CIPHERTEXT_WIRE_FORMAT_POLICY, ProcessedMessageContent,
    Proposal, ProtocolMessage, RequiredCapabilitiesExtension, Sender, StagedCommit, StagedWelcome,
    UnknownExtension, Welcome,
};
use openmls_traits::storage::{CURRENT_VERSION, StorageProvider};

use crate::{
    device::{self, CredentialError, Kels},
    provider::{MlsSigner, Provider},
    suite::{Announced, SUITE},
};

/// Why a group operation failed. Coarse on purpose, like `love_crypto::Error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupError {
    /// The key package could not be made or stored.
    KeyPackage,
    /// The group could not be made or stored.
    Create,
    /// The Welcome is not for this device, is damaged, or names another suite.
    Join,
    /// A leaf's credential does not name a device of a known KEL.
    Credential(CredentialError),
    /// The group's leaves would name more than two people.
    Members,
    /// A commit could not be made, or a message could not be processed.
    Commit,
    /// The group holds a leaf of a revoked device or a deleted KEL, or a
    /// message came from one.
    Stale,
    /// A message could not be sent, or a secret exported.
    Message,
    /// The group has moved, or a move or its Welcome breaks LP-52 §3.
    Moved,
    /// A message came as a `PublicMessage`, in the clear (LP-52-R15).
    Public,
}

impl GroupError {
    /// The error code used in test vectors (LP-2-R5).
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::KeyPackage => "key-package",
            Self::Create => "create",
            Self::Join => "join",
            Self::Credential(e) => e.code(),
            Self::Members => "members",
            Self::Commit => "commit",
            Self::Stale => "stale",
            Self::Message => "message",
            Self::Moved => "moved",
            Self::Public => "public-message",
        }
    }
}

impl core::fmt::Display for GroupError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::KeyPackage => f.write_str("could not create a key package"),
            Self::Create => f.write_str("could not create the group"),
            Self::Join => f.write_str("could not join the group"),
            Self::Credential(e) => write!(f, "could not accept a credential: {e}"),
            Self::Members => f.write_str("could not have more than two people in the group"),
            Self::Commit => f.write_str("could not make or process the commit"),
            Self::Stale => f.write_str("could not send to or accept from a revoked device"),
            Self::Message => f.write_str("could not send the message or export the secret"),
            Self::Moved => f.write_str("could not act on a moved group or accept the move"),
            Self::Public => f.write_str("could not accept a message sent in the clear"),
        }
    }
}

impl std::error::Error for GroupError {}

impl From<CredentialError> for GroupError {
    fn from(e: CredentialError) -> Self {
        Self::Credential(e)
    }
}

/// The group context extension that marks a group as moved (LP-52-R11).
pub const MOVED: u16 = 0xF052;

/// What every Love leaf supports: [`SUITE`] alone, and [`MOVED`]
/// (LP-52-R2, R11).
// spec: LP-52-R11
fn capabilities() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[SUITE]),
        Some(&[ExtensionType::Unknown(MOVED)]),
        None,
        // OpenMLS 0.10 no longer fills in Basic when this is None.
        Some(&[openmls::prelude::CredentialType::Basic]),
    )
}

/// The group a moved group moved to, if it did (LP-52 §3).
#[must_use]
pub fn moved(group: &MlsGroup) -> Option<GroupMove> {
    move_of(group.extensions())
}

/// The extension every Love group context starts with: every leaf must
/// support [`MOVED`] (LP-52-R11).
fn required() -> Extension {
    let moved = [ExtensionType::Unknown(MOVED)];
    Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(&moved, &[], &[]))
}

/// Whether `extensions` is what Love allows in a group context:
/// [`required`], and after a move `love-moved` (LP-52-R11).
// spec: LP-52-R11
fn allowed(extensions: &Extensions<GroupContext>) -> bool {
    let has_required = extensions.iter().any(|e| *e == required());
    has_required
        && extensions
            .iter()
            .all(|e| *e == required() || e.extension_type() == ExtensionType::Unknown(MOVED))
}

fn move_of(extensions: &Extensions<GroupContext>) -> Option<GroupMove> {
    extensions
        .unknown(MOVED)
        .and_then(|data| GroupMove::decode(&data.0).ok())
}

/// How a device joins: with the ratchet tree in the Welcome, and every
/// message encrypted (LP-52-R15).
fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .build()
}

/// A key package that lets others add this device to a group. It lists
/// [`SUITE`] and no other. Its private keys stay in the provider's storage.
///
/// # Errors
/// [`GroupError::KeyPackage`] if `credential` does not hold `signer`'s key, or
/// storage fails.
pub fn key_package<S: StorageProvider<CURRENT_VERSION>>(
    provider: &Provider<S>,
    signer: &MlsSigner,
    credential: CredentialWithKey,
    _: &Announced,
) -> Result<KeyPackage, GroupError> {
    KeyPackage::builder()
        .leaf_node_capabilities(capabilities())
        .build(SUITE, provider, signer, credential)
        .map(|bundle| bundle.key_package().clone())
        .or(Err(GroupError::KeyPackage))
}

/// Checks the leaves `leaves` on the network `net` (LP-52-R6, R7) and
/// returns the people they name, at most two (LP-52-R8).
fn people<'a>(
    leaves: impl IntoIterator<Item = (&'a Credential, &'a [u8])>,
    net: &NetworkId,
    kels: &impl Kels,
) -> Result<BTreeSet<Aid>, GroupError> {
    let mut aids = BTreeSet::new();
    for (credential, key) in leaves {
        aids.insert(device::verify(credential, key, net, kels)?.aid);
    }
    if aids.len() > 2 {
        return Err(GroupError::Members);
    }
    Ok(aids)
}

fn leaf(member: &Leaf) -> (&Credential, &[u8]) {
    (&member.credential, &member.signature_key)
}

fn node_of(credential: &CredentialWithKey) -> (&Credential, &[u8]) {
    (&credential.credential, credential.signature_key.as_slice())
}

fn node(node: &LeafNode) -> (&Credential, &[u8]) {
    (node.credential(), node.signature_key().as_slice())
}

/// The `mls-device` record of a credential, without checking it.
fn record(credential: &Credential) -> Option<MlsDevice> {
    BasicCredential::try_from(credential.clone())
        .ok()
        .and_then(|c| cose::unverified_payload(c.identity()).ok())
        .and_then(|payload| MlsDevice::decode(&payload).ok())
}

/// The network of `group`: the one its own credential names.
///
/// # Errors
/// [`GroupError::Credential`] if the group's own leaf has no Love credential.
pub fn network(group: &MlsGroup) -> Result<NetworkId, GroupError> {
    group
        .own_leaf_node()
        .and_then(|own| record(own.credential()))
        .map(|record| record.hdr.net)
        .ok_or(GroupError::Credential(CredentialError::Malformed))
}

/// A new group with this device as its only member, on the network
/// `announced` was checked for.
///
/// # Errors
/// [`GroupError::Credential`] if `credential` does not name a device of a
/// known KEL on that network (LP-52-R8), [`GroupError::Create`] if storage
/// fails.
// spec: LP-52-R3
// spec: LP-52-R8
// spec: LP-52-R15
pub fn create<S: StorageProvider<CURRENT_VERSION>>(
    provider: &Provider<S>,
    signer: &MlsSigner,
    credential: CredentialWithKey,
    announced: Announced,
    kels: &impl Kels,
) -> Result<MlsGroup, GroupError> {
    device::verify(
        &credential.credential,
        credential.signature_key.as_slice(),
        &announced.into_net(),
        kels,
    )?;
    MlsGroup::builder()
        .ciphersuite(SUITE)
        .with_capabilities(capabilities())
        .with_group_context_extensions(Extensions::single(required()).unwrap_or_default())
        .with_wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .build(provider, signer, credential)
        .or(Err(GroupError::Create))
}

/// Joins the group a member added this device to, on the network
/// `announced` was checked for, once every member's credential checks out.
///
/// # Errors
/// [`GroupError::Join`] if the Welcome is not for this device, is damaged, or
/// names another suite; [`GroupError::Credential`] or
/// [`GroupError::Members`] if its members break LP-52-R6 to R8. The group is
/// not kept then.
// spec: LP-52-R3
// spec: LP-52-R8
// spec: LP-52-R11
pub fn join<S: StorageProvider<CURRENT_VERSION>>(
    provider: &Provider<S>,
    welcome: Welcome,
    announced: Announced,
    kels: &impl Kels,
) -> Result<MlsGroup, GroupError> {
    let (staged, _) = stage(provider, welcome, announced, kels)?;
    staged.into_group(provider).or(Err(GroupError::Join))
}

/// Opens `welcome` and checks its extensions and members, before anything
/// is kept (LP-52-R8, R11); returns it with the members' people.
fn stage<S: StorageProvider<CURRENT_VERSION>>(
    provider: &Provider<S>,
    welcome: Welcome,
    announced: Announced,
    kels: &impl Kels,
) -> Result<(StagedWelcome, BTreeSet<Aid>), GroupError> {
    let config = join_config();
    let staged = StagedWelcome::new_from_welcome(provider, &config, welcome, None)
        .map_err(|_| GroupError::Join)?;
    // A group that has already moved, or holds a `love-moved` that does
    // not decode, is no group to join (LP-52-R11).
    let extensions = staged.group_context().extensions();
    if !allowed(extensions) || extensions.unknown(MOVED).is_some() {
        return Err(GroupError::Moved);
    }
    let members: Vec<Leaf> = staged.members().collect();
    let them = people(members.iter().map(leaf), &announced.into_net(), kels)?;
    Ok((staged, them))
}

/// Adds the devices of `packages` to `group` in one commit, once their
/// credentials check out, and merges it. Returns the commit for the other
/// members and the Welcome for the new devices.
///
/// # Errors
/// [`GroupError::Credential`] or [`GroupError::Members`] if a package breaks
/// LP-52-R6 to R8, [`GroupError::Commit`] if the commit cannot be made.
// spec: LP-52-R8
// spec: LP-52-R9
// spec: LP-52-R13
pub fn add<S: StorageProvider<CURRENT_VERSION>>(
    group: &mut MlsGroup,
    provider: &Provider<S>,
    signer: &MlsSigner,
    packages: &[KeyPackage],
    kels: &impl Kels,
) -> Result<(MlsMessageOut, MlsMessageOut), GroupError> {
    if moved(group).is_some() {
        return Err(GroupError::Moved);
    }
    let net = network(group)?;
    let members: Vec<Leaf> = group.members().collect();
    let new = packages.iter().map(|p| node(p.leaf_node()));
    people(members.iter().map(leaf).chain(new), &net, kels)?;
    let (commit, welcome, _) = group
        .add_members(provider, signer, packages)
        .map_err(|_| GroupError::Commit)?;
    group
        .merge_pending_commit(provider)
        .map(|()| (commit, welcome))
        .or(Err(GroupError::Commit))
}

/// Removes the leaves `leaves` from `group` in one commit and merges it.
///
/// # Errors
/// [`GroupError::Commit`] if the commit cannot be made, for instance because
/// a leaf is empty.
// spec: LP-52-R9
pub fn remove<S: StorageProvider<CURRENT_VERSION>>(
    group: &mut MlsGroup,
    provider: &Provider<S>,
    signer: &MlsSigner,
    leaves: &[LeafNodeIndex],
) -> Result<MlsMessageOut, GroupError> {
    let (commit, _, _) = group
        .remove_members(provider, signer, leaves)
        .map_err(|_| GroupError::Commit)?;
    group
        .merge_pending_commit(provider)
        .map(|()| commit)
        .or(Err(GroupError::Commit))
}

/// The leaves of `group` whose credential no longer checks out against
/// `kels`: a revoked device, a deleted KEL, or one the client lost.
#[must_use]
pub fn stale(group: &MlsGroup, kels: &impl Kels) -> Vec<LeafNodeIndex> {
    let Ok(net) = network(group) else {
        return group.members().map(|m| m.index).collect();
    };
    group
        .members()
        .filter(|m| device::verify(&m.credential, &m.signature_key, &net, kels).is_err())
        .map(|m| m.index)
        .collect()
}

/// Encrypts `message` to `group`, unless it holds a stale leaf.
///
/// # Errors
/// [`GroupError::Moved`] if the group has moved (LP-52-R13),
/// [`GroupError::Stale`] if [`stale`] finds a leaf (LP-52-R9),
/// [`GroupError::Message`] if the message cannot be made.
// spec: LP-52-R9
// spec: LP-52-R13
pub fn send<S: StorageProvider<CURRENT_VERSION>>(
    group: &mut MlsGroup,
    provider: &Provider<S>,
    signer: &MlsSigner,
    kels: &impl Kels,
    message: &[u8],
) -> Result<MlsMessageOut, GroupError> {
    if moved(group).is_some() {
        return Err(GroupError::Moved);
    }
    if !stale(group, kels).is_empty() {
        return Err(GroupError::Stale);
    }
    group
        .create_message(provider, signer, message)
        .map_err(|_| GroupError::Message)
}

/// What a received message was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received {
    /// An application message, decrypted.
    Application(Vec<u8>),
    /// A commit, checked and merged.
    Commit,
}

/// Checks the leaves a commit adds or updates (LP-52-R8).
fn check_commit(
    group: &MlsGroup,
    commit: &StagedCommit,
    net: &NetworkId,
    kels: &impl Kels,
) -> Result<(), GroupError> {
    let removed: BTreeSet<LeafNodeIndex> = commit
        .remove_proposals()
        .map(|p| p.remove_proposal().removed())
        .collect();
    // Members who stay were checked when they came in, and a device revoked
    // since must not block the commit that removes it: count their people.
    // A member whose credential does not parse, which no checked path lets
    // in, counts as one more person.
    let kept: BTreeSet<Option<Aid>> = group
        .members()
        .filter(|m| !removed.contains(&m.index))
        .map(|m| record(&m.credential).map(|r| r.aid))
        .collect();
    // Update proposals travel only by reference (RFC 9420 §12.4), and
    // `receive` keeps no proposal, so a commit renews leaves only through
    // its path.
    let mut nodes: Vec<LeafNode> = commit
        .add_proposals()
        .map(|p| p.add_proposal().key_package().leaf_node().clone())
        .collect();
    nodes.extend(commit.update_path_leaf_node().cloned());
    let new: BTreeSet<Option<Aid>> = people(nodes.iter().map(node), net, kels)?
        .into_iter()
        .map(Some)
        .collect();
    for proposal in commit.queued_proposals() {
        if let Proposal::GroupContextExtensions(p) = proposal.proposal() {
            check_move(p.extensions())?;
        }
    }
    if kept.union(&new).count() > 2 {
        return Err(GroupError::Members);
    }
    Ok(())
}

/// Checks the extensions a commit sets: only `love-moved`, in a group that
/// has not moved (LP-52-R11, R12).
// spec: LP-52-R12
fn check_move(extensions: &Extensions<GroupContext>) -> Result<(), GroupError> {
    // A moved group processes nothing more (`receive`), so a second move
    // never gets here.
    if !allowed(extensions) || move_of(extensions).is_none() {
        return Err(GroupError::Moved);
    }
    Ok(())
}

/// The people the leaves of `group` name, from their credentials as they
/// were checked when they came in.
fn people_of(members: impl Iterator<Item = Leaf>) -> BTreeSet<Aid> {
    members
        .filter_map(|m| record(&m.credential).map(|r| r.aid))
        .collect()
}

/// A conversation's new group, from [`relocate`].
#[derive(Debug)]
pub struct Moved {
    /// The new group, with this device and the devices of the packages.
    pub group: MlsGroup,
    /// The Welcome to the new group, for those devices.
    pub welcome: MlsMessageOut,
    /// The commit that marks the old group as moved, for its members, and
    /// staged in it until [`confirm`].
    pub commit: MlsMessageOut,
}

/// Moves the conversation of `old` to a new group (LP-52-R12): creates it
/// with `credential`, adds the devices of `packages`, which must be of the
/// old group's people, and stages a commit of `love-moved` in `old`. Send
/// the commit, and [`confirm`] it once the delivery service has accepted
/// it; until then `old` has not moved, so two moves at once cannot split
/// the conversation.
///
/// # Errors
/// [`GroupError::Moved`] if `old` has moved already; [`GroupError::Members`]
/// if a package names someone else; as [`create`] and [`add`]; or
/// [`GroupError::Commit`] if the move cannot be committed.
// spec: LP-52-R12
pub fn relocate<S: StorageProvider<CURRENT_VERSION>>(
    old: &mut MlsGroup,
    provider: &Provider<S>,
    signer: &MlsSigner,
    credential: CredentialWithKey,
    announced: Announced,
    packages: &[KeyPackage],
    kels: &impl Kels,
) -> Result<Moved, GroupError> {
    if moved(old).is_some() {
        return Err(GroupError::Moved);
    }
    let net = network(old)?;
    let them = people(packages.iter().map(|p| node(p.leaf_node())), &net, kels)?;
    let creator = people([node_of(&credential)], &net, kels)?;
    let before = people_of(old.members());
    if !them.is_subset(&before) || !creator.is_subset(&before) {
        return Err(GroupError::Members);
    }
    // `create` checks the credential again, which `people` has just done.
    create(provider, signer, credential, announced, kels).and_then(|mut group| {
        let made = add(&mut group, provider, signer, packages, kels).and_then(|(_, welcome)| {
            propose_move(old, provider, signer, &group).map(|c| (welcome, c))
        });
        match made {
            Ok((welcome, commit)) => Ok(Moved {
                group,
                welcome,
                commit,
            }),
            // The old group will not move: drop the new one, which nobody
            // can join, and say so if that fails too.
            Err(e) => group
                .delete(openmls_traits::OpenMlsProvider::storage(provider))
                .map_or(Err(GroupError::Commit), |()| Err(e)),
        }
    })
}

/// Stages, in `old`, the commit that points it at `new`, unmerged until
/// [`confirm`].
fn propose_move<S: StorageProvider<CURRENT_VERSION>>(
    old: &mut MlsGroup,
    provider: &Provider<S>,
    signer: &MlsSigner,
    new: &MlsGroup,
) -> Result<MlsMessageOut, GroupError> {
    let record = GroupMove {
        group: love_proto::schema::Bytes(new.group_id().as_slice().to_vec()),
        suite: u64::from(u16::from(new.ciphersuite())),
    };
    let extension = Extension::Unknown(MOVED, UnknownExtension(record.encode()));
    Extensions::from_vec(vec![required(), extension])
        .ok()
        .and_then(|e| {
            old.update_group_context_extensions(provider, e, signer)
                .ok()
        })
        .map(|(commit, _, _)| commit)
        .ok_or(GroupError::Commit)
}

/// Merges the move [`relocate`] staged in `old`, once the delivery service
/// has accepted its commit (LP-52-R12). If another member's commit came
/// first, [`receive`] it instead, which drops this move, and [`follow`]
/// that member's move if it is one; then delete [`Moved::group`].
///
/// # Errors
/// [`GroupError::Commit`] if the commit cannot be merged.
// spec: LP-52-R12
pub fn confirm<S: StorageProvider<CURRENT_VERSION>>(
    old: &mut MlsGroup,
    provider: &Provider<S>,
) -> Result<(), GroupError> {
    old.merge_pending_commit(provider)
        .or(Err(GroupError::Commit))
}

/// Joins the new group of the moved conversation `old`, once the Welcome
/// is the one its `love-moved` names and its members are of the old
/// group's people (LP-52-R14).
///
/// # Errors
/// [`GroupError::Moved`] if `old` has not moved or the Welcome is for
/// another group or suite; [`GroupError::Members`] if it names someone
/// else; otherwise as [`join`].
// spec: LP-52-R14
pub fn follow<S: StorageProvider<CURRENT_VERSION>>(
    old: &MlsGroup,
    provider: &Provider<S>,
    welcome: Welcome,
    announced: Announced,
    kels: &impl Kels,
) -> Result<MlsGroup, GroupError> {
    let target = moved(old).ok_or(GroupError::Moved)?;
    // The conversation stays on its network.
    if network(old).ok().as_ref() != Some(announced.net()) {
        return Err(GroupError::Moved);
    }
    let (staged, them) = stage(provider, welcome, announced, kels)?;
    let context = staged.group_context();
    let suite = u64::from(u16::from(context.ciphersuite()));
    if context.group_id().as_slice() != target.group.0 || suite != target.suite {
        return Err(GroupError::Moved);
    }
    if !them.is_subset(&people_of(old.members())) {
        return Err(GroupError::Members);
    }
    staged.into_group(provider).or(Err(GroupError::Join))
}

/// Processes a message received for `group`: decrypts an application
/// message, or checks and merges a commit. Love sends proposals only inside
/// commits, so a proposal on its own is refused.
///
/// # Errors
/// [`GroupError::Commit`] if the message cannot be processed, is a
/// proposal, or is a commit that breaks LP-52-R8, which is then dropped;
/// [`GroupError::Stale`] if it comes from a leaf whose device was revoked
/// or whose KEL was deleted (LP-52-R9).
// spec: LP-52-R8
// spec: LP-52-R9
pub fn receive<S: StorageProvider<CURRENT_VERSION>>(
    group: &mut MlsGroup,
    provider: &Provider<S>,
    message: ProtocolMessage,
    kels: &impl Kels,
) -> Result<Received, GroupError> {
    let net = network(group)?;
    // Whatever policy a stored group carries, nothing is taken in the clear.
    if let ProtocolMessage::PublicMessage(_) = &message {
        return Err(GroupError::Public);
    }
    // The conversation has moved on: the old group takes no more messages
    // or commits (LP-52-R13).
    if moved(group).is_some() {
        return Err(GroupError::Moved);
    }
    let processed = group
        .process_message(provider, message)
        .map_err(|_| GroupError::Commit)?;
    // Only members may speak in a Love group, and only from leaves whose
    // devices still stand.
    // Non-members send only PublicMessages, refused above; the sender is
    // the member at the leaf the message authenticates.
    let fresh = group
        .members()
        .find(|m| *processed.sender() == Sender::Member(m.index))
        .is_some_and(|m| device::verify(&m.credential, &m.signature_key, &net, kels).is_ok());
    if !fresh {
        return Err(GroupError::Stale);
    }
    match processed.into_content() {
        ProcessedMessageContent::ApplicationMessage(m) => Ok(Received::Application(m.into_bytes())),
        ProcessedMessageContent::StagedCommitMessage(commit) => {
            check_commit(group, &commit, &net, kels)?;
            group
                .merge_staged_commit(provider, *commit)
                .map(|()| Received::Commit)
                .or(Err(GroupError::Commit))
        }
        _ => Err(GroupError::Commit),
    }
}

/// The label prefix of every secret Love exports (LP-52-R10).
pub const EXPORT_PREFIX: &str = "love 2026 ";

/// A secret of `len` bytes exported from the current epoch of `group` for
/// the use `name` (RFC 9420 §8.5, LP-52-R10), bound to `context`.
///
/// # Errors
/// [`GroupError::Message`] if `len` is too long or this device has left the
/// group.
// spec: LP-52-R10
pub fn export<S: StorageProvider<CURRENT_VERSION>>(
    group: &MlsGroup,
    provider: &Provider<S>,
    name: &str,
    context: &[u8],
    len: usize,
) -> Result<zeroize::Zeroizing<Vec<u8>>, GroupError> {
    use openmls_traits::OpenMlsProvider as _;
    group
        .export_secret(
            provider.crypto(),
            &format!("{EXPORT_PREFIX}{name}"),
            context,
            len,
        )
        .map(|secret| zeroize::Zeroizing::new(secret.as_slice().to_vec()))
        .map_err(|_| GroupError::Message)
}
