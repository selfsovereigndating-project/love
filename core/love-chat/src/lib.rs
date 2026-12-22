//! Love chat (P1.MSG.4, LP-52). Every match is an MLS group (RFC 9420) of both
//! people's devices, run by `OpenMLS`.
//!
//! This crate fixes what `OpenMLS` leaves open:
//!
//! - [`suite`] names the only cipher suite Love uses and reads its
//!   announcement in a network's genesis.
//! - [`provider`] is the cryptography behind `OpenMLS`: `love-crypto`, for that
//!   suite and nothing else.

pub mod provider;
pub mod suite;
