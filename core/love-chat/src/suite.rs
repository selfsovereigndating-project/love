//! The MLS cipher suite (LP-52 §1).

use love_proto::records::AlgPolicy;
use openmls_traits::types::Ciphersuite;

/// The only suite Love uses: `MLKEM1024-P384` with HKDF-SHA384 and
/// AES-256-GCM, SHA-384, and ML-DSA-65 signatures.
pub const SUITE: Ciphersuite = Ciphersuite::MLS_192_MLKEM1024P384_AES256GCM_SHA384_MLDSA65;

/// The suite's code point in MLS messages, from the private-use range of
/// RFC 9420 §17.1 until the IETF assigns one.
pub const CODE_POINT: u16 = 0xF014;

/// The suite's identifier in a genesis `algs` list (LP-10 §6).
pub const ALG_ID: i64 = -65801;

/// Why a network's genesis does not allow the suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuiteError {
    /// The genesis does not list the suite.
    NotAnnounced,
    /// The suite's sunset date has passed.
    Sunset,
}

impl core::fmt::Display for SuiteError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NotAnnounced => "the network's genesis does not list the MLS suite",
            Self::Sunset => "the MLS suite is past its sunset date",
        })
    }
}

impl std::error::Error for SuiteError {}

/// Checks that a genesis `algs` list allows [`SUITE`] at `now` (Unix seconds).
///
/// # Errors
/// [`SuiteError`] if the suite is not listed or is past its sunset.
// spec: LP-52-R3
pub fn check_announced(algs: &[AlgPolicy], now: u64) -> Result<(), SuiteError> {
    let policy = algs
        .iter()
        .find(|p| p.alg == ALG_ID)
        .ok_or(SuiteError::NotAnnounced)?;
    match policy.sunset {
        Some(sunset) if now >= sunset => Err(SuiteError::Sunset),
        _ => Ok(()),
    }
}
