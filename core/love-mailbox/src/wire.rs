//! LP-51 §1–§3 on the wire: inbox addresses, envelopes, the signed
//! authorization of fetches and acks, and the protocol's messages.

use love_crypto::{
    hash::{blake3, blake3_derive_key},
    sig::{ClassicalSigner, CompositeAlg, CompositePublicKey, CompositeSigningKey},
};
use love_proto::{
    Record, cose,
    records::{
        CompositeKey, Digest, MailboxAuth, MailboxEnvelope, MailboxRequest, MailboxResponse,
        NetworkId, NodeId, Timestamp,
    },
    schema::Bytes,
};

use crate::{BUCKETS, MAX_AHEAD, MAX_IDS, MailboxError};

/// An inbox address (LP-51-R1).
pub type Address = Digest;
/// An envelope ID: the BLAKE3 digest of its encoding (LP-51-R5).
pub type EnvelopeId = Digest;

const ADDRESS: &str = "love 2026 mailbox address";
/// How far a fetch or ack may have been signed from the anchor's time
/// (LP-51-R10).
const AUTH_SKEW: u64 = love_proto::lifetime::MAX_SKEW;

/// The public key of an inbox key, if it is an ML-DSA-65 + P-384 key
/// (LP-51-R1).
fn public_key(key: &CompositeKey) -> Result<CompositePublicKey, MailboxError> {
    cose::sig_alg_from_id(key.alg)
        .filter(|alg| *alg == CompositeAlg::MlDsa65P384)
        .and_then(|alg| CompositePublicKey::from_bytes(alg, &key.pk.0).ok())
        .ok_or(MailboxError::Key)
}

/// The address of the inbox whose key is `key` on the network `net`
/// (LP-51-R1).
///
/// # Errors
/// [`MailboxError::Key`] for a key that is not ML-DSA-65 + P-384.
pub fn address(net: &NetworkId, key: &CompositeKey) -> Result<Address, MailboxError> {
    public_key(key)?;
    Ok(blake3_derive_key(
        ADDRESS,
        &[&net[..], &key.encode()].concat(),
    ))
}

/// The ID of an envelope (LP-51-R5).
#[must_use]
pub fn id(envelope: &MailboxEnvelope) -> EnvelopeId {
    blake3(&envelope.encode())
}

/// Checks an envelope against LP-51-R5 at time `now` and returns its ID.
///
/// # Errors
/// [`MailboxError::Size`] for a body outside the buckets,
/// [`MailboxError::Expired`] for an `exp` at or before `now` and
/// [`MailboxError::TooLong`] for one more than [`MAX_AHEAD`] seconds
/// after it.
pub fn check_envelope(
    envelope: &MailboxEnvelope,
    now: Timestamp,
) -> Result<EnvelopeId, MailboxError> {
    if !BUCKETS.contains(&envelope.body.0.len()) {
        return Err(MailboxError::Size);
    }
    if envelope.exp <= now {
        return Err(MailboxError::Expired);
    }
    if envelope.exp - now > MAX_AHEAD {
        return Err(MailboxError::TooLong);
    }
    Ok(id(envelope))
}

/// An inbox's signing key on one network, with its address: what an owner
/// signs fetches and acks with.
pub struct InboxKey<C: ClassicalSigner> {
    net: NetworkId,
    signing: CompositeSigningKey<C>,
    key: CompositeKey,
    address: Address,
}

impl<C: ClassicalSigner> InboxKey<C> {
    /// The inbox key `signing` on the network `net`.
    ///
    /// # Errors
    /// [`MailboxError::Key`] unless it is an ML-DSA-65 + P-384 key
    /// (LP-51-R1).
    pub fn new(net: NetworkId, signing: CompositeSigningKey<C>) -> Result<Self, MailboxError> {
        let public = signing.public_key();
        let key = CompositeKey {
            alg: cose::sig_alg_id(public.alg()),
            pk: Bytes(public.as_bytes().to_vec()),
        };
        let address = address(&net, &key)?;
        Ok(Self {
            net,
            signing,
            key,
            address,
        })
    }
}

/// What an owner needs to read and empty its inbox: the address and
/// signed authorizations (LP-51-R10).
pub trait Signer {
    /// The inbox's address.
    fn address(&self) -> Address;
    /// A signed `mailbox-auth` for the anchor `anchor` at time `time`, or
    /// `None` if signing failed.
    fn auth(&self, anchor: &NodeId, time: Timestamp) -> Option<Vec<u8>>;
}

impl<C: ClassicalSigner> Signer for InboxKey<C> {
    fn address(&self) -> Address {
        self.address
    }

    fn auth(&self, anchor: &NodeId, time: Timestamp) -> Option<Vec<u8>> {
        let record = MailboxAuth {
            anchor: *anchor,
            time,
            key: self.key.clone(),
        };
        cose::sign(&self.signing, &self.net, &record).ok()
    }
}

/// Checks the authorization of a fetch or ack sent to the anchor `anchor`
/// of the network `net` at the anchor's time `now`, and returns the
/// address of the inbox it acts on (LP-51-R10).
///
/// # Errors
/// [`MailboxError::Malformed`] if it is not a `COSE_Sign1` carrying a
/// `mailbox-auth`, [`MailboxError::Key`] for a key other than
/// ML-DSA-65 + P-384, [`MailboxError::Signature`] for another record type
/// or network or a failing signature, [`MailboxError::WrongAnchor`] and
/// [`MailboxError::Stale`].
pub fn check_auth(
    auth: &[u8],
    net: &NetworkId,
    anchor: &NodeId,
    now: Timestamp,
) -> Result<Address, MailboxError> {
    let payload = cose::unverified_payload(auth).or(Err(MailboxError::Malformed))?;
    let record = MailboxAuth::decode(&payload).or(Err(MailboxError::Malformed))?;
    let public = public_key(&record.key)?;
    // The cheap checks first: verifying costs a composite signature check.
    if record.anchor != *anchor {
        return Err(MailboxError::WrongAnchor);
    }
    if record.time.abs_diff(now) > AUTH_SKEW {
        return Err(MailboxError::Stale);
    }
    cose::verify::<MailboxAuth>(&public, net, auth).or(Err(MailboxError::Signature))?;
    address(net, &record.key)
}

/// The three operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// 0: leave an envelope.
    Store,
    /// 1: read an inbox.
    Fetch,
    /// 2: delete envelopes from an inbox.
    Ack,
}

/// A request that meets LP-51-R9.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// Store an envelope.
    Store(MailboxEnvelope),
    /// Fetch, with a signed `mailbox-auth`.
    Fetch(Vec<u8>),
    /// Ack, with a signed `mailbox-auth` and the IDs to delete.
    Ack(Vec<u8>, Vec<EnvelopeId>),
}

impl Request {
    /// The request's operation.
    #[must_use]
    pub const fn op(&self) -> Op {
        match self {
            Self::Store(_) => Op::Store,
            Self::Fetch(_) => Op::Fetch,
            Self::Ack(..) => Op::Ack,
        }
    }

    /// Canonical encoding as a `mailbox-request`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let r = match self {
            Self::Store(envelope) => MailboxRequest {
                op: 0,
                envelope: Some(envelope.clone()),
                auth: None,
                ids: None,
            },
            Self::Fetch(auth) => MailboxRequest {
                op: 1,
                envelope: None,
                auth: Some(Bytes(auth.clone())),
                ids: None,
            },
            Self::Ack(auth, ids) => MailboxRequest {
                op: 2,
                envelope: None,
                auth: Some(Bytes(auth.clone())),
                ids: Some(ids.clone()),
            },
        };
        r.encode()
    }

    /// Strict decoding (LP-51-R9).
    ///
    /// # Errors
    /// [`MailboxError::Malformed`] off schema, [`MailboxError::Invalid`]
    /// for fields that do not fit the operation, or an ack without IDs,
    /// with more than [`MAX_IDS`] or with one twice.
    pub fn decode(bytes: &[u8]) -> Result<Self, MailboxError> {
        let r = MailboxRequest::decode(bytes).or(Err(MailboxError::Malformed))?;
        match (r.op, r.envelope, r.auth, r.ids) {
            (0, Some(envelope), None, None) => Ok(Self::Store(envelope)),
            (1, None, Some(Bytes(auth)), None) => Ok(Self::Fetch(auth)),
            (2, None, Some(Bytes(auth)), Some(ids)) if ids_fit(&ids) => Ok(Self::Ack(auth, ids)),
            _ => Err(MailboxError::Invalid),
        }
    }
}

/// Whether an ack's IDs number 1 to [`MAX_IDS`] and are distinct.
fn ids_fit(ids: &[EnvelopeId]) -> bool {
    let mut sorted = ids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    (1..=MAX_IDS).contains(&ids.len()) && sorted.len() == ids.len()
}

/// A response that meets LP-51-R11 for the operation it answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Response {
    /// Store, status 0: the envelope's ID.
    Stored(EnvelopeId),
    /// Fetch, status 0: envelopes, oldest first, and whether more remain.
    Envelopes(Vec<MailboxEnvelope>, bool),
    /// Ack, status 0: how many envelopes were deleted.
    Deleted(u64),
    /// Status 1: the envelope is invalid or not admitted.
    Refused,
    /// Status 2: storing it would break a limit.
    Full,
    /// Status 3: the authorization failed.
    Unauthorized,
}

impl Response {
    /// Canonical encoding as a `mailbox-response`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let status = |status| MailboxResponse {
            status,
            ..MailboxResponse::default()
        };
        let r = match self {
            Self::Stored(id) => MailboxResponse {
                id: Some(*id),
                ..status(0)
            },
            Self::Envelopes(envelopes, more) => MailboxResponse {
                envelopes: Some(envelopes.clone()),
                more: Some(*more),
                ..status(0)
            },
            Self::Deleted(n) => MailboxResponse {
                deleted: Some(*n),
                ..status(0)
            },
            Self::Refused => status(1),
            Self::Full => status(2),
            Self::Unauthorized => status(3),
        };
        r.encode()
    }

    /// Strict decoding of the answer to a request of operation `op`
    /// (LP-51-R11).
    ///
    /// # Errors
    /// [`MailboxError::Malformed`] off schema, [`MailboxError::Invalid`]
    /// for fields that do not fit `op` and the status.
    pub fn decode(op: Op, bytes: &[u8]) -> Result<Self, MailboxError> {
        let r = MailboxResponse::decode(bytes).or(Err(MailboxError::Malformed))?;
        match (op, r.status, r.id, r.envelopes, r.more, r.deleted) {
            (Op::Store, 0, Some(id), None, None, None) => Ok(Self::Stored(id)),
            (Op::Fetch, 0, None, Some(envelopes), Some(more), None) => {
                Ok(Self::Envelopes(envelopes, more))
            }
            (Op::Ack, 0, None, None, None, Some(n)) => Ok(Self::Deleted(n)),
            (_, 1, None, None, None, None) => Ok(Self::Refused),
            (_, 2, None, None, None, None) => Ok(Self::Full),
            (_, 3, None, None, None, None) => Ok(Self::Unauthorized),
            _ => Err(MailboxError::Invalid),
        }
    }
}

#[cfg(test)]
mod tests;
