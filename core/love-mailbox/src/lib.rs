//! Love mailboxes (LP-51 §1–§4): store and forward without a server.
//!
//! - [`wire`] derives inbox addresses, checks envelopes and the signed
//!   authorization of fetches and acks, and encodes the requests and
//!   responses of the mailbox protocol.
//! - [`place`] ranks a shard's providers for an inbox by rendezvous
//!   hashing.
//! - [`pad`] pads messages to the size buckets.
//! - [`store`] is an anchor's side: the envelopes it holds and its answers,
//!   without I/O.
//! - [`client`] is the senders' and the owner's side, over any
//!   [`client::Courier`] that carries one request to one anchor.
//!
//! The admission rules of the intro inbox (P1.MSG.2) and of conversation
//! inboxes (P1.MSG.5) plug into [`store::Admission`].

pub mod client;
pub mod pad;
pub mod place;
pub mod store;
#[cfg(test)]
mod testing;
pub mod wire;

use love_proto::lifetime::MAX_SKEW;

/// The padding buckets: the lengths an envelope's body may have
/// (LP-51-R5).
pub const BUCKETS: [usize; 4] = [2048, 8192, 32768, 131_072];
/// How long an envelope may stay, in seconds: 30 days.
pub const MAX_TTL: u64 = 30 * 24 * 3600;
/// How far ahead of an anchor's time an envelope's `exp` may be
/// (LP-51-R5): [`MAX_TTL`] plus the clock skew of LP-10.
pub const MAX_AHEAD: u64 = MAX_TTL + MAX_SKEW;
/// How many anchors of a ranking a sender stores an envelope on
/// (LP-51-R3).
pub const REPLICAS: usize = 3;
/// How many anchors of a ranking the owner fetches from (LP-51-R4).
pub const FETCH: usize = 5;
/// The protocol name of mailbox streams, major version [`MAJOR`]
/// (LP-51-R8).
pub const PROTOCOL: &str = "mailbox";
/// The major version of the mailbox protocol.
pub const MAJOR: u32 = 1;
/// Largest request message (LP-51-R8).
pub const MAX_REQUEST: u32 = 163_840;
/// Largest response message (LP-51-R8).
pub const MAX_RESPONSE: u32 = 655_360;
/// Most bytes of encoded envelopes in one fetch response, unless the
/// first alone is larger (LP-51-R13).
pub const MAX_FETCH: usize = 524_288;
/// Most IDs in one ack (LP-51-R9).
pub const MAX_IDS: usize = 256;

/// Why a mailbox message, key or envelope was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailboxError {
    /// Not canonical CBOR, or not the message's schema.
    Malformed,
    /// Schema-valid, but without the fields of its operation (LP-51-R9,
    /// LP-51-R11).
    Invalid,
    /// Not an ML-DSA-65 + P-384 key (LP-51-R1).
    Key,
    /// Wrong record type or network, or a signature that fails
    /// (LP-51-R10).
    Signature,
    /// A body that is not one of the padding buckets (LP-51-R5).
    Size,
    /// An `exp` that has passed (LP-51-R5).
    Expired,
    /// An `exp` more than [`MAX_AHEAD`] seconds ahead (LP-51-R5).
    TooLong,
    /// An authorization for another anchor (LP-51-R10).
    WrongAnchor,
    /// An authorization signed more than 300 seconds away from the
    /// anchor's time (LP-51-R10).
    Stale,
    /// A message too long for the largest bucket (LP-51-R6).
    TooLarge,
}

impl MailboxError {
    /// The error code test vectors use.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Invalid => "invalid",
            Self::Key => "key",
            Self::Signature => "signature",
            Self::Size => "size",
            Self::Expired => "expired",
            Self::TooLong => "too-long",
            Self::WrongAnchor => "wrong-anchor",
            Self::Stale => "stale",
            Self::TooLarge => "too-large",
        }
    }
}

impl core::fmt::Display for MailboxError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "LP-51: {}", self.code())
    }
}

impl std::error::Error for MailboxError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_and_display() {
        let all = [
            (MailboxError::Malformed, "malformed"),
            (MailboxError::Invalid, "invalid"),
            (MailboxError::Key, "key"),
            (MailboxError::Signature, "signature"),
            (MailboxError::Size, "size"),
            (MailboxError::Expired, "expired"),
            (MailboxError::TooLong, "too-long"),
            (MailboxError::WrongAnchor, "wrong-anchor"),
            (MailboxError::Stale, "stale"),
            (MailboxError::TooLarge, "too-large"),
        ];
        for (e, code) in all {
            assert_eq!(e.code(), code);
            assert_eq!(e.to_string(), format!("LP-51: {code}"));
        }
    }

    #[test]
    fn limits() {
        // spec: LP-51-R5, LP-51-R8
        assert_eq!(BUCKETS, [2048, 8192, 32768, 131_072]);
        assert_eq!(MAX_AHEAD, 2_592_300);
        assert_eq!((REPLICAS, FETCH, MAX_IDS), (3, 5, 256));
        // The largest store fits a request, the largest fetch a response.
        assert!(BUCKETS[3] + 1024 < MAX_REQUEST as usize);
        assert!(MAX_FETCH + 1024 < MAX_RESPONSE as usize);
    }
}
