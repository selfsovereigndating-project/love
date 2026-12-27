//! Networks: the signed genesis record, the network ID and the policy every
//! genesis must meet (LP-33 §1, §5, §6).
//!
//! A network starts from a [`GenesisBundle`]: an encoded `genesis` and
//! approvals, each a `COSE_Sign1` of the same bytes by one of the signers the
//! genesis names. The network ID is BLAKE3 of the encoded genesis, and every
//! approval is signed for that network ID, so an approval of one genesis can
//! never count for another.
//!
//! [`open`] accepts a bundle only if enough distinct signers approved it and
//! the genesis meets the policy of its kind ([`check_policy`]): mainnet
//! refuses test trust anchors, development proving keys, mock registration,
//! registry epochs shorter than an hour, a reset date and devnet anchor
//! rules; test networks refuse real trust anchors. Every genesis lists its
//! initial anchor set, the node keys that sign registry roots. A mainnet genesis other
//! than the one compiled into the release is refused outright.

use std::collections::BTreeSet;

use love_crypto::{
    hash::blake3,
    sig::{ClassicalSigner, CompositeAlg, CompositePublicKey, CompositeSigningKey},
};
use love_proto::{
    Record, cose,
    records::{CompositeKey, Genesis, GenesisBundle, NetworkId},
    schema::Bytes,
};

use crate::trust::{check_signers, public_key};

/// The most signer keys a genesis may name (LP-33-R18), which bounds the
/// signatures [`open`] verifies.
pub const MAX_SIGNERS: usize = 16;

/// The most anchor keys a genesis may list (LP-33-R26).
pub const MAX_ANCHORS: usize = 128;

/// The public key of an anchor, if `k` is in the node-key profile
/// (ML-DSA-65 + P-384, LP-21-R30).
#[must_use]
pub fn anchor_key(k: &CompositeKey) -> Option<CompositePublicKey> {
    cose::sig_alg_from_id(k.alg)
        .filter(|alg| *alg == CompositeAlg::MlDsa65P384)
        .and_then(|alg| CompositePublicKey::from_bytes(alg, &k.pk.0).ok())
}

/// The shortest registry epoch mainnet accepts, in seconds (LP-33-R20).
pub const MIN_MAINNET_EPOCH: u64 = 3600;

/// The kind of network a genesis starts (`kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The one production network.
    Mainnet,
    /// The public testnet: synthetic people, real infrastructure.
    Testnet,
    /// A private development network.
    Devnet,
}

impl Kind {
    /// The kind a genesis declares.
    #[must_use]
    pub const fn of(g: &Genesis) -> Option<Self> {
        match g.kind {
            0 => Some(Self::Mainnet),
            1 => Some(Self::Testnet),
            2 => Some(Self::Devnet),
            _ => None,
        }
    }

    /// Whether this is a test network (testnet or devnet).
    #[must_use]
    pub const fn is_test(self) -> bool {
        !matches!(self, Self::Mainnet)
    }
}

/// Why a genesis breaks the policy of its kind (LP-33-R19 to R21).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    /// The registry epoch length is zero.
    ZeroEpoch,
    /// Mainnet: a registry epoch shorter than [`MIN_MAINNET_EPOCH`].
    FastEpochs,
    /// Mainnet: mock registration.
    MockRegistration,
    /// Mainnet: a test CSCA in the trust list.
    TestTrustAnchor,
    /// Mainnet: a development proving key.
    DevProvingKey,
    /// Mainnet: a reset date.
    Reset,
    /// Mainnet or testnet: devnet anchor rules (`any`).
    AnyAnchors,
    /// Testnet: no reset date.
    NoReset,
    /// Test network: a real (non-test) CSCA in the trust list.
    RealTrustAnchor,
    /// Mainnet: browser sign-up (LP-33-R20).
    BrowserSignup,
    /// Test network: browser sign-up without mock registration (LP-33-R24).
    SignupWithoutMock,
    /// The anchor set is empty, longer than [`MAX_ANCHORS`], repeats a key
    /// or holds a key outside the node-key profile (LP-33-R26).
    Anchors,
}

impl PolicyError {
    /// The error code the LP-33 vectors use.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::ZeroEpoch => "zero-epoch",
            Self::FastEpochs => "fast-epochs",
            Self::MockRegistration => "mock-registration",
            Self::TestTrustAnchor => "test-trust-anchor",
            Self::DevProvingKey => "dev-proving-key",
            Self::Reset => "reset",
            Self::AnyAnchors => "any-anchors",
            Self::NoReset => "no-reset",
            Self::RealTrustAnchor => "real-trust-anchor",
            Self::BrowserSignup => "browser-signup",
            Self::SignupWithoutMock => "signup-without-mock",
            Self::Anchors => "bad-anchors",
        }
    }
}

/// Why a genesis bundle was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkError {
    /// The bundle, the genesis or an approval is not well formed.
    Encoding,
    /// The signer set is malformed: a bad key, a duplicate, or a threshold
    /// out of range.
    Signers,
    /// Fewer distinct signers than the threshold approved this genesis.
    Threshold,
    /// More approvals than signer keys.
    TooManyApprovals,
    /// The genesis breaks the policy of its kind.
    Policy(PolicyError),
    /// A mainnet genesis that is not the one compiled into this release.
    ForeignMainnet,
    /// The compiled mainnet genesis is still the placeholder (LP-33-R22).
    Placeholder,
}

impl core::fmt::Display for NetworkError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for NetworkError {}

/// A network whose genesis was approved and meets its policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    /// BLAKE3 of the encoded genesis.
    pub id: NetworkId,
    /// The genesis.
    pub genesis: Genesis,
    /// Its kind.
    pub kind: Kind,
}

impl Network {
    /// Whether a browser may create an identity itself, with a synthetic
    /// document, instead of joining as a device linked from a phone
    /// (LP-33-R25). The policy check keeps this false on mainnet and true
    /// only with mock registration.
    #[must_use]
    pub const fn browser_signup(&self) -> bool {
        self.genesis.browser_signup
    }
}

/// The network ID of an encoded genesis (LP-33-R17).
#[must_use]
pub fn network_id(genesis: &[u8]) -> NetworkId {
    blake3(genesis)
}

/// One signer's approval of an encoded genesis: a `COSE_Sign1` of the same
/// bytes, of type `genesis`, for the network ID they define.
///
/// # Errors
/// [`NetworkError::Encoding`] if `genesis` does not decode, or signing fails.
pub fn approve<C: ClassicalSigner>(
    signer: &CompositeSigningKey<C>,
    genesis: &[u8],
) -> Result<Vec<u8>, NetworkError> {
    Genesis::decode(genesis).map_err(|_| NetworkError::Encoding)?;
    cose::sign_payload(signer, &network_id(genesis), Genesis::NAME, genesis)
        .map_err(|_| NetworkError::Encoding)
}

/// A bundle of an encoded genesis and its approvals.
#[must_use]
pub fn bundle(genesis: &[u8], approvals: Vec<Vec<u8>>) -> Vec<u8> {
    GenesisBundle {
        genesis: Bytes(genesis.to_vec()),
        approvals: approvals.into_iter().map(Bytes).collect(),
    }
    .encode()
}

/// Checks a genesis against the policy of its kind (LP-33-R19 to R21).
///
/// # Errors
/// The first [`PolicyError`] it finds.
pub fn check_policy(g: &Genesis, kind: Kind) -> Result<(), PolicyError> {
    if g.epoch == 0 {
        return Err(PolicyError::ZeroEpoch);
    }
    let keys = &g.anchors.keys;
    let distinct = keys.iter().map(|k| &k.pk.0).collect::<BTreeSet<_>>().len();
    if keys.is_empty()
        || keys.len() > MAX_ANCHORS
        || distinct != keys.len()
        || !keys.iter().all(|k| anchor_key(k).is_some())
    {
        return Err(PolicyError::Anchors);
    }
    match kind {
        Kind::Mainnet => {
            if g.epoch < MIN_MAINNET_EPOCH {
                Err(PolicyError::FastEpochs)
            } else if g.registration != 0 {
                Err(PolicyError::MockRegistration)
            } else if g.trust_list.iter().any(|a| a.test) {
                Err(PolicyError::TestTrustAnchor)
            } else if g.proving_keys.iter().any(|k| k.dev) {
                Err(PolicyError::DevProvingKey)
            } else if g.reset.is_some() {
                Err(PolicyError::Reset)
            } else if g.anchors.any {
                Err(PolicyError::AnyAnchors)
            } else if g.browser_signup {
                Err(PolicyError::BrowserSignup)
            } else {
                Ok(())
            }
        }
        Kind::Testnet | Kind::Devnet => {
            if g.trust_list.iter().any(|a| !a.test) {
                Err(PolicyError::RealTrustAnchor)
            } else if g.browser_signup && g.registration != 1 {
                Err(PolicyError::SignupWithoutMock)
            } else if kind == Kind::Testnet && g.reset.is_none() {
                Err(PolicyError::NoReset)
            } else if kind == Kind::Testnet && g.anchors.any {
                Err(PolicyError::AnyAnchors)
            } else {
                Ok(())
            }
        }
    }
}

/// Opens a genesis bundle (LP-33-R18 to R22). Cheap checks come first: the
/// encoding, the signer set (at most [`MAX_SIGNERS`] keys), the number of
/// approvals, the policy of the genesis's kind and, for a mainnet genesis,
/// that it is the compiled one; only then are signatures verified, stopping
/// once the threshold of distinct signers is reached.
///
/// The compiled mainnet genesis is refused while it is the placeholder
/// (LP-33-R22).
///
/// # Errors
/// As [`NetworkError`].
pub fn open(bundle: &[u8]) -> Result<Network, NetworkError> {
    open_with(bundle, false)
}

/// As [`open`], accepting the placeholder mainnet genesis if
/// `allow_placeholder`.
pub(crate) fn open_with(bundle: &[u8], allow_placeholder: bool) -> Result<Network, NetworkError> {
    let b = GenesisBundle::decode(bundle).map_err(|_| NetworkError::Encoding)?;
    let bytes = &b.genesis.0;
    let (genesis, kind) = Genesis::decode(bytes)
        .ok()
        .and_then(|g| Kind::of(&g).map(|k| (g, k)))
        .ok_or(NetworkError::Encoding)?;
    if genesis.signers.keys.len() > MAX_SIGNERS {
        return Err(NetworkError::Signers);
    }
    // `check_signers` refuses only with `TrustError::Signers`.
    check_signers(&genesis.signers).map_err(|_| NetworkError::Signers)?;
    if b.approvals.len() > genesis.signers.keys.len() {
        return Err(NetworkError::TooManyApprovals);
    }
    check_policy(&genesis, kind).map_err(NetworkError::Policy)?;
    let id = network_id(bytes);
    if kind == Kind::Mainnet && crate::mainnet::id().ok() != Some(id) {
        return Err(NetworkError::ForeignMainnet);
    }
    // `IS_PLACEHOLDER` is a constant, so a `&&` on it has a side that never
    // runs, and branch coverage counted it only in some builds (#311). The
    // non-short-circuit `&` makes it one condition: refused while a
    // placeholder is built in and not allowed.
    if kind == Kind::Mainnet && (!allow_placeholder & crate::mainnet::IS_PLACEHOLDER) {
        return Err(NetworkError::Placeholder);
    }
    let by = |k: &&love_proto::records::CompositeKey| {
        public_key(k).is_some_and(|pk| {
            b.approvals.iter().any(|env| {
                cose::verify_payload(&pk, &id, Genesis::NAME, &env.0).is_ok_and(|p| p == *bytes)
            })
        })
    };
    let th = usize::try_from(genesis.signers.th).unwrap_or(usize::MAX);
    if genesis.signers.keys.iter().filter(by).take(th).count() < th {
        return Err(NetworkError::Threshold);
    }
    Ok(Network { id, genesis, kind })
}
