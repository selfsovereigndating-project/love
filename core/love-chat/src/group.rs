//! Creating and joining conversations with [`SUITE`] and no other (LP-52-R2),
//! only on networks that announce it (LP-52-R3).

use openmls::prelude::{
    Capabilities, CredentialWithKey, KeyPackage, MlsGroup, MlsGroupJoinConfig, StagedWelcome,
    Welcome,
};
use openmls_traits::storage::{CURRENT_VERSION, StorageProvider};

use crate::{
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
}

impl core::fmt::Display for GroupError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::KeyPackage => "could not create a key package",
            Self::Create => "could not create the group",
            Self::Join => "could not join the group",
        })
    }
}

impl std::error::Error for GroupError {}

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
    _: Announced,
) -> Result<KeyPackage, GroupError> {
    KeyPackage::builder()
        .leaf_node_capabilities(Capabilities::for_provider(&Crypto))
        .build(SUITE, provider, signer, credential)
        .map(|bundle| bundle.key_package().clone())
        .or(Err(GroupError::KeyPackage))
}

/// A new group with this device as its only member.
///
/// # Errors
/// [`GroupError::Create`] if storage fails.
pub fn create<S: StorageProvider<CURRENT_VERSION>>(
    provider: &Provider<S>,
    signer: &MlsSigner,
    credential: CredentialWithKey,
    _: Announced,
) -> Result<MlsGroup, GroupError> {
    MlsGroup::builder()
        .ciphersuite(SUITE)
        .with_capabilities(Capabilities::for_provider(&Crypto))
        .use_ratchet_tree_extension(true)
        .build(provider, signer, credential)
        .or(Err(GroupError::Create))
}

/// Joins the group a member added this device to.
///
/// # Errors
/// [`GroupError::Join`] if the Welcome is not for this device, is damaged, or
/// names another suite.
pub fn join<S: StorageProvider<CURRENT_VERSION>>(
    provider: &Provider<S>,
    welcome: Welcome,
    _: Announced,
) -> Result<MlsGroup, GroupError> {
    let config = MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .build();
    StagedWelcome::new_from_welcome(provider, &config, welcome, None)
        .and_then(|staged| staged.into_group(provider))
        .map_err(|_| GroupError::Join)
}
