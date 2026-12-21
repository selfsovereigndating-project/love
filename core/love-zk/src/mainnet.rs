//! The mainnet genesis compiled into every release (LP-33-R22).
//!
//! **Placeholder.** No mainnet signers exist yet, so this genesis was signed
//! by a throwaway key whose private half was discarded: nobody can approve a
//! trust-list update for it, and it names no real CSCA. It exists so the
//! mechanism, the policy checks and the refusal of any other mainnet genesis
//! are built and tested now. [`IS_PLACEHOLDER`] stays `true` until the real
//! genesis replaces it, and clients MUST NOT join mainnet while it is.
//! Regenerate with
//! `LOVE_WRITE_MAINNET=1 cargo test -p love-zk --test network write_mainnet_placeholder`,
//! then update [`ID_HEX`]: a test fails while the two disagree, so the
//! compiled genesis cannot change unnoticed.

use crate::network::{self, Network, NetworkError};
use love_proto::records::NetworkId;

/// The encoded mainnet genesis bundle.
pub const BUNDLE: &[u8] = include_bytes!("mainnet-genesis.cbor");

/// Whether [`BUNDLE`] is the placeholder rather than the real mainnet genesis.
pub const IS_PLACEHOLDER: bool = true;

/// The pinned mainnet network ID, in lowercase hex.
pub const ID_HEX: &str = "d3b1f4faecbfe7b190a189a89044ce89ec5b87b3a3643387a058a202ceaab3a5";

/// The mainnet network ID: BLAKE3 of the genesis inside [`BUNDLE`].
///
/// # Errors
/// [`NetworkError::Encoding`] if the compiled bundle does not decode.
pub fn id() -> Result<NetworkId, NetworkError> {
    love_proto::records::GenesisBundle::decode(BUNDLE)
        .map(|b| network::network_id(&b.genesis.0))
        .map_err(|_| NetworkError::Encoding)
}

/// The compiled mainnet genesis, for joining mainnet: refused while it is
/// the placeholder (LP-33-R22).
///
/// # Errors
/// [`NetworkError::Placeholder`], or as [`network::open`].
pub fn network() -> Result<Network, NetworkError> {
    compiled(false)
}

/// The compiled mainnet genesis, checked as any other bundle; the
/// placeholder only if `allow_placeholder`, for tests and tooling.
///
/// # Errors
/// [`NetworkError::Placeholder`], or as [`network::open`].
pub fn compiled(allow_placeholder: bool) -> Result<Network, NetworkError> {
    if IS_PLACEHOLDER && !allow_placeholder {
        return Err(NetworkError::Placeholder);
    }
    id().and_then(|id| network::open(BUNDLE, &id))
}

use love_proto::Record as _;
