//! Love chat (P1.MSG.4, LP-52). Every match is an MLS group (RFC 9420) of both
//! people's devices, run by `OpenMLS`.
//!
//! This crate fixes what `OpenMLS` leaves open:
//!
//! - [`suite`] names the only cipher suite Love uses and reads its
//!   announcement in a network's genesis.
//! - [`device`] ties each leaf to a device in its owner's key event log.
//! - [`group`] creates and joins groups with that suite, on networks that
//!   announce it, adds and removes devices, and exports secrets.
//! - [`provider`] is the cryptography behind `OpenMLS`: `love-crypto`, for that
//!   suite and nothing else.

pub mod device;
pub mod group;
pub mod provider;
pub mod suite;
