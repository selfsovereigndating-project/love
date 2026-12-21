//! Love personhood (LP-31, LP-33).
//!
//! - [`csca`] parses CSCA certificates and ICAO master lists and records
//!   each CSCA's issuer and key class.
//! - [`trust`] applies threshold-signed trust-list updates and checks
//!   suspensions.

pub mod csca;
pub mod mainnet;
pub mod network;
pub mod trust;
