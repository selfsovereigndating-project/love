//! Love identity (LP-30).
//!
//! - [`inception`] builds, signs and checks inception events, derives the
//!   AID and checks pre-rotation commitments (LP-30 §1).
//! - [`kel`] validates key event logs: rotation, delegation, revocation,
//!   deletion (LP-30 §2).
//! - [`name`] derives test-network names from the AID (LP-33 §4).

pub mod inception;
pub mod kel;
pub mod name;
