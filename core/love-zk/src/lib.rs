//! Love personhood (LP-31, LP-33).
//!
//! - [`csca`] parses CSCA certificates and ICAO master lists and records
//!   each CSCA's issuer and key class.
//! - [`trust`] applies threshold-signed trust-list updates and checks
//!   suspensions.
//! - [`network`] and [`mainnet`] open genesis bundles and apply the policy
//!   of each network kind.
//! - [`agreement`] checks what the agreement on each epoch decides:
//!   header IDs, the history range, proposers, votes, certificates and
//!   proofs (ADR-0012).
//! - [`epoch`] signs epoch roots and finds the final ones, and
//!   [`carriage`] carries registrations and roots between anchors.
//! - [`registry`] keeps the personhood registry, a CRDT set of
//!   registrations, [`smt`] builds its sparse Merkle tree and [`state`]
//!   its state digest.
//! - [`synthetic`] issues synthetic documents and checks mock registrations
//!   on test networks.

pub mod agreement;
pub mod carriage;
pub mod csca;
pub mod epoch;
pub mod mainnet;
pub mod network;
pub mod registry;
pub mod smt;
pub mod state;
pub mod synthetic;
pub mod trust;
