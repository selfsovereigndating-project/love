//! Record lifetime (LP-10 §5): expiry, replacement and tombstones.
//!
//! A record is identified by its signer and its type. A node keeps at most
//! one version of it: the one with the highest `seq`, until it expires or a
//! tombstone deletes it. These functions decide; storing is the caller's.

use crate::records::{Header, Timestamp, Tombstone};

/// Clock skew tolerated between nodes, in seconds.
pub const MAX_SKEW: u64 = 300;

/// How long a tombstone outlives the record it deletes, in seconds.
pub const TOMBSTONE_MARGIN: u64 = 3600;

/// Card stubs expire at most 7 days ahead (LP-40).
pub const CARD_STUB_MAX: u64 = 7 * 24 * 3600;

/// Endpoint records expire at most 1 hour ahead (LP-21).
pub const ENDPOINT_RECORD_MAX: u64 = 3600;

/// Shard provider records expire at most 1 hour ahead (LP-40).
pub const SHARD_PROVIDER_MAX: u64 = 3600;

/// The expiry rule of a record type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiry {
    /// `exp` is required and at most this many seconds ahead. Only such
    /// records can be deleted by a tombstone.
    Required(u64),
    /// `exp` is optional and unbounded; checked only when present.
    Optional,
}

/// The expiry rule of the record type with CDDL rule name `name`.
#[must_use]
pub fn expiry(name: &str) -> Expiry {
    match name {
        "card-stub" => Expiry::Required(CARD_STUB_MAX),
        "endpoint-record" => Expiry::Required(ENDPOINT_RECORD_MAX),
        "shard-provider" => Expiry::Required(SHARD_PROVIDER_MAX),
        "tombstone" => Expiry::Required(CARD_STUB_MAX + TOMBSTONE_MARGIN),
        _ => Expiry::Optional,
    }
}

/// Why a record was refused, or a version not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifetimeError {
    /// The type requires `exp` and the header has none.
    MissingExpiry,
    /// `exp` has passed.
    Expired,
    /// `exp` is further ahead than the type allows.
    TooLong,
    /// A tombstone names a type that cannot be deleted by tombstone.
    NotDeletable,
    /// Two different versions share one `seq` (equivocation).
    Conflict,
}

impl LifetimeError {
    /// The error code used in test vectors (LP-2-R5).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::MissingExpiry => "missing-expiry",
            Self::Expired => "expired",
            Self::TooLong => "too-long",
            Self::NotDeletable => "not-deletable",
            Self::Conflict => "conflict",
        }
    }
}

impl core::fmt::Display for LifetimeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for LifetimeError {}

/// Checks the `exp` of a record of type `name` at time `now` (LP-10-R14,
/// R15).
///
/// # Errors
/// [`LifetimeError::MissingExpiry`], [`LifetimeError::Expired`] or
/// [`LifetimeError::TooLong`].
pub fn check_expiry(
    name: &str,
    exp: Option<Timestamp>,
    now: Timestamp,
) -> Result<(), LifetimeError> {
    match (expiry(name), exp) {
        (Expiry::Required(_), None) => Err(LifetimeError::MissingExpiry),
        (_, None) => Ok(()),
        (rule, Some(exp)) => check_window(rule, exp, now),
    }
}

fn check_window(rule: Expiry, exp: Timestamp, now: Timestamp) -> Result<(), LifetimeError> {
    if exp.saturating_add(MAX_SKEW) <= now {
        return Err(LifetimeError::Expired);
    }
    match rule {
        Expiry::Required(max) if exp > now.saturating_add(max + MAX_SKEW) => {
            Err(LifetimeError::TooLong)
        }
        _ => Ok(()),
    }
}

/// Checks a record's header on ingest.
///
/// # Errors
/// As [`check_expiry`].
pub fn check_header(name: &str, hdr: &Header, now: Timestamp) -> Result<(), LifetimeError> {
    check_expiry(name, hdr.exp, now)
}

/// Checks a tombstone on ingest (LP-10-R17): its own expiry, and that it
/// deletes a type with required expiry and lives at most as long as that
/// type plus [`TOMBSTONE_MARGIN`].
///
/// # Errors
/// [`LifetimeError::NotDeletable`], or as [`check_expiry`].
pub fn check_tombstone(t: &Tombstone, now: Timestamp) -> Result<(), LifetimeError> {
    let Expiry::Required(max) = expiry(&t.r#type) else {
        return Err(LifetimeError::NotDeletable);
    };
    if t.r#type == "tombstone" {
        return Err(LifetimeError::NotDeletable);
    }
    check_header("tombstone", &t.hdr, now)?;
    check_window(
        Expiry::Required(max + TOMBSTONE_MARGIN),
        t.hdr.exp.unwrap_or(0),
        now,
    )
}

/// What to do with an incoming version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replace {
    /// Store the incoming version in place of the current one.
    Take,
    /// Keep the current state; the incoming version is stale, a duplicate,
    /// or deleted.
    Keep,
}

/// Decides between the stored version `current` and an `incoming` one,
/// each given as `(seq, digest of its signed bytes)`, when a tombstone has
/// deleted every `seq` up to `deleted_up_to` (LP-10-R16, R18).
///
/// # Errors
/// [`LifetimeError::Conflict`] when both have the same `seq` but different
/// bytes; the current version is kept.
pub fn replace(
    current: Option<(u64, &[u8; 32])>,
    incoming: (u64, &[u8; 32]),
    deleted_up_to: Option<u64>,
) -> Result<Replace, LifetimeError> {
    if deleted_up_to.is_some_and(|d| incoming.0 <= d) {
        return Ok(Replace::Keep);
    }
    match current {
        None => Ok(Replace::Take),
        Some((seq, _)) if incoming.0 > seq => Ok(Replace::Take),
        Some((seq, digest)) if incoming.0 == seq && digest != incoming.1 => {
            Err(LifetimeError::Conflict)
        }
        Some(_) => Ok(Replace::Keep),
    }
}
