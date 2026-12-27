//! Conversations: MLS groups with [`SUITE`] and no other (LP-52-R2), only on
//! networks that announce it (LP-52-R3), whose leaves are devices of at most
//! two people's KELs (LP-52 §2).

use std::collections::BTreeSet;

use love_proto::{
    Record as _, cose,
    records::{Aid, MlsDevice, NetworkId},
};
use openmls::prelude::{
    BasicCredential, Capabilities, Credential, CredentialWithKey, KeyPackage, LeafNode,
    LeafNodeIndex, Member as Leaf, MlsGroup, MlsGroupJoinConfig, MlsMessageOut,
    ProcessedMessageContent, ProtocolMessage, Sender, StagedCommit, StagedWelcome, Welcome,
};
use openmls_traits::storage::{CURRENT_VERSION, StorageProvider};

use crate::{
    device::{self, CredentialError, Kels},
    provider::{Crypto, MlsSigner, Provider},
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
        }
    }
}

impl std::error::Error for GroupError {}

impl From<CredentialError> for GroupError {
    fn from(e: CredentialError) -> Self {
        Self::Credential(e)
    }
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
        .leaf_node_capabilities(Capabilities::for_provider(&Crypto))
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
        .with_capabilities(Capabilities::for_provider(&Crypto))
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
pub fn join<S: StorageProvider<CURRENT_VERSION>>(
    provider: &Provider<S>,
    welcome: Welcome,
    announced: Announced,
    kels: &impl Kels,
) -> Result<MlsGroup, GroupError> {
    let config = MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .build();
    let staged = StagedWelcome::new_from_welcome(provider, &config, welcome, None)
        .map_err(|_| GroupError::Join)?;
    let members: Vec<Leaf> = staged.members().collect();
    people(members.iter().map(leaf), &announced.into_net(), kels)?;
    staged.into_group(provider).or(Err(GroupError::Join))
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
pub fn add<S: StorageProvider<CURRENT_VERSION>>(
    group: &mut MlsGroup,
    provider: &Provider<S>,
    signer: &MlsSigner,
    packages: &[KeyPackage],
    kels: &impl Kels,
) -> Result<(MlsMessageOut, MlsMessageOut), GroupError> {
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
/// [`GroupError::Stale`] if [`stale`] finds a leaf (LP-52-R9),
/// [`GroupError::Message`] if the message cannot be made.
// spec: LP-52-R9
pub fn send<S: StorageProvider<CURRENT_VERSION>>(
    group: &mut MlsGroup,
    provider: &Provider<S>,
    signer: &MlsSigner,
    kels: &impl Kels,
    message: &[u8],
) -> Result<MlsMessageOut, GroupError> {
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
    if kept.union(&new).count() > 2 {
        return Err(GroupError::Members);
    }
    Ok(())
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
    let processed = group
        .process_message(provider, message)
        .map_err(|_| GroupError::Commit)?;
    // Only members may speak in a Love group, and only from leaves whose
    // devices still stand.
    let fresh = match processed.sender() {
        Sender::Member(leaf) => group
            .member_at(*leaf)
            .is_some_and(|m| device::verify(&m.credential, &m.signature_key, &net, kels).is_ok()),
        _ => false,
    };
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
) -> Result<Vec<u8>, GroupError> {
    use openmls_traits::OpenMlsProvider as _;
    group
        .export_secret(
            provider.crypto(),
            &format!("{EXPORT_PREFIX}{name}"),
            context,
            len,
        )
        .map_err(|_| GroupError::Message)
}
