//! The mainnet genesis compiled into every release (LP-33-R22).
//!
//! **Placeholder.** No mainnet signers exist yet, so this genesis was signed
//! by a throwaway key whose private half was discarded: nobody can approve a
//! trust-list update for it, and it names no real CSCA. It exists so the
//! mechanism, the policy checks and the refusal of any other mainnet genesis
//! are built and tested now. [`IS_PLACEHOLDER`] stays `true` until the real
//! genesis replaces it, and clients MUST NOT join mainnet while it is.
//! Regenerate with `LOVE_WRITE_MAINNET=1 cargo test -p love-zk --test network`.

use crate::network::{self, Network, NetworkError};
use love_proto::records::NetworkId;

/// The encoded mainnet genesis bundle.
pub const BUNDLE: &[u8] = include_bytes!("mainnet-genesis.cbor");

/// Whether [`BUNDLE`] is the placeholder rather than the real mainnet genesis.
pub const IS_PLACEHOLDER: bool = true;

/// The mainnet network ID: BLAKE3 of the genesis inside [`BUNDLE`].
///
/// # Errors
/// [`NetworkError::Encoding`] if the compiled bundle does not decode.
pub fn id() -> Result<NetworkId, NetworkError> {
    love_proto::records::GenesisBundle::decode(BUNDLE)
        .map(|b| network::network_id(&b.genesis.0))
        .map_err(|_| NetworkError::Encoding)
}

/// The compiled mainnet genesis, checked as any other bundle.
///
/// # Errors
/// As [`network::open`].
pub fn network() -> Result<Network, NetworkError> {
    id().and_then(|id| network::open(BUNDLE, &id))
}

use love_proto::Record as _;
