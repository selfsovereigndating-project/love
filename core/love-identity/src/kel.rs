//! The key event log and its validation state machine (LP-30 §2).
//!
//! An identity's history is its key event log: the inception event, then
//! rotations, device delegations and revocations, and at most one deletion,
//! each signed and chained to the one before by digest and sequence
//! number. [`Kel`] replays a log and accepts an event only if it is the
//! valid next one; it never holds an invalid state.

use std::collections::BTreeMap;

use love_crypto::hash::blake3;
use love_proto::{
    Record,
    cose::{self, CoseError},
    records::{
        Aid, CompositeKey, DelegationEvent, DeletionEvent, Digest, Header, NetworkId, NextKeys,
        RevocationEvent, RotationEvent, WitnessSet,
    },
};

use crate::inception::{self, IdError};

/// Why an event was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KelError {
    /// The event breaks a rule shared with inception events.
    Event(IdError),
    /// The envelope is not a key event.
    NotKeyEvent,
    /// `seq` is not one more than the last accepted event's.
    Seq,
    /// `aid` is not the log's AID.
    WrongAid,
    /// `prior` is not the digest of the last accepted event.
    Prior,
    /// The header is for another network or carries `exp`.
    Header,
    /// The log has been deleted.
    Deleted,
    /// The rotation's keys do not satisfy the previous commitment.
    Unsatisfied,
    /// The device is already delegated or is the current key, or a
    /// rotation's key is a delegated device.
    DeviceExists,
    /// The device to revoke is not delegated.
    UnknownDevice,
}

impl KelError {
    /// The error code used in test vectors (LP-2-R5).
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Event(e) => e.code(),
            Self::NotKeyEvent => "not-key-event",
            Self::Seq => "bad-seq",
            Self::WrongAid => "wrong-aid",
            Self::Prior => "bad-prior",
            Self::Header => "bad-header",
            Self::Deleted => "deleted",
            Self::Unsatisfied => "unsatisfied",
            Self::DeviceExists => "device-exists",
            Self::UnknownDevice => "unknown-device",
        }
    }
}

impl core::fmt::Display for KelError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for KelError {}

impl From<IdError> for KelError {
    fn from(e: IdError) -> Self {
        Self::Event(e)
    }
}

fn cose_err(e: CoseError) -> KelError {
    KelError::Event(IdError::Cose(e))
}

/// A delegated device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// The device's composite key.
    pub key: CompositeKey,
    /// 0 software, 1 classical half in hardware, 2 both halves in hardware.
    pub hw: u64,
}

/// The state of a valid key event log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kel {
    aid: Aid,
    net: NetworkId,
    seq: u64,
    last: Digest,
    keys: Vec<CompositeKey>,
    next: NextKeys,
    wit: WitnessSet,
    devices: BTreeMap<Digest, Device>,
    deleted: bool,
}

impl Kel {
    /// Starts a log on the network `net` from a signed inception event
    /// (LP-30 §1, LP-33-R17).
    ///
    /// # Errors
    /// As [`inception::verify`].
    pub fn incept(net: &NetworkId, envelope: &[u8]) -> Result<Self, KelError> {
        let (aid, ev) = inception::verify(envelope, net)?;
        Ok(Self {
            aid,
            net: *net,
            seq: 0,
            last: aid,
            keys: ev.keys,
            next: ev.next,
            wit: ev.wit,
            devices: BTreeMap::new(),
            deleted: false,
        })
    }

    /// Replays a whole log on the network `net`, inception first.
    ///
    /// # Errors
    /// The first event refused, as [`Kel::incept`] or [`Kel::apply`].
    pub fn replay<'a>(
        net: &NetworkId,
        events: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Self, KelError> {
        let mut it = events.into_iter();
        let mut kel = Self::incept(net, it.next().unwrap_or_default())?;
        for ev in it {
            kel.apply(ev)?;
        }
        Ok(kel)
    }

    /// The network this log belongs to.
    #[must_use]
    pub fn net(&self) -> &NetworkId {
        &self.net
    }

    /// The AID.
    #[must_use]
    pub fn aid(&self) -> &Aid {
        &self.aid
    }

    /// The sequence number of the last accepted event.
    #[must_use]
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// The digest of the last accepted event.
    #[must_use]
    pub fn last(&self) -> &Digest {
        &self.last
    }

    /// The current signing keys.
    #[must_use]
    pub fn keys(&self) -> &[CompositeKey] {
        &self.keys
    }

    /// The commitment to the next keys.
    #[must_use]
    pub fn next(&self) -> &NextKeys {
        &self.next
    }

    /// The witness set.
    #[must_use]
    pub fn witnesses(&self) -> &WitnessSet {
        &self.wit
    }

    /// The delegated devices, by key digest.
    #[must_use]
    pub fn devices(&self) -> &BTreeMap<Digest, Device> {
        &self.devices
    }

    /// Whether the identity has been deleted.
    #[must_use]
    pub fn deleted(&self) -> bool {
        self.deleted
    }

    /// Accepts the next event if it is valid (LP-30-R10 to R15). On error
    /// the log is unchanged.
    ///
    /// # Errors
    /// The first rule the event breaks.
    pub fn apply(&mut self, envelope: &[u8]) -> Result<(), KelError> {
        if self.deleted {
            return Err(KelError::Deleted);
        }
        let name = cose::unverified_type(envelope).map_err(cose_err)?;
        let payload = cose::unverified_payload(envelope).map_err(cose_err)?;
        match name.as_str() {
            "rotation-event" => self.rotate(envelope, &payload),
            "delegation-event" => self.delegate(envelope, &payload),
            "revocation-event" => self.revoke(envelope, &payload),
            "deletion-event" => self.delete(envelope, &payload),
            _ => Err(KelError::NotKeyEvent),
        }?;
        self.seq += 1;
        self.last = blake3(&payload);
        Ok(())
    }

    fn chain(&self, hdr: &Header, aid: &Aid, prior: &Digest) -> Result<(), KelError> {
        if hdr.net != self.net || hdr.exp.is_some() {
            Err(KelError::Header)
        } else if hdr.seq != self.seq.saturating_add(1) {
            Err(KelError::Seq)
        } else if aid != &self.aid {
            Err(KelError::WrongAid)
        } else if prior != &self.last {
            Err(KelError::Prior)
        } else {
            Ok(())
        }
    }

    /// Verifies `envelope` as a record of type `R` signed by `key`.
    fn signed_by<R: Record>(&self, key: &CompositeKey, envelope: &[u8]) -> Result<R, KelError> {
        inception::public_key(key)
            .map_err(KelError::Event)
            .and_then(|pk| cose::verify::<R>(&pk, &self.net, envelope).map_err(cose_err))
    }

    fn decode<R: Record>(payload: &[u8]) -> Result<R, KelError> {
        R::decode(payload).map_err(|e| KelError::Event(IdError::Schema(e)))
    }

    fn rotate(&mut self, envelope: &[u8], payload: &[u8]) -> Result<(), KelError> {
        let ev: RotationEvent = Self::decode(payload)?;
        self.chain(&ev.hdr, &ev.aid, &ev.prior)?;
        inception::check_keys(&ev.keys, ev.th)?;
        inception::check_next(&ev.next)?;
        ev.wit.as_ref().map_or(Ok(()), inception::check_witnesses)?;
        if !inception::satisfies(&self.next, &ev.keys) {
            return Err(KelError::Unsatisfied);
        }
        if ev
            .keys
            .iter()
            .any(|k| self.devices.contains_key(&inception::key_digest(k)))
        {
            return Err(KelError::DeviceExists);
        }
        self.signed_by::<RotationEvent>(&ev.keys[0], envelope)?;
        self.keys = ev.keys;
        self.next = ev.next;
        if let Some(w) = ev.wit {
            self.wit = w;
        }
        Ok(())
    }

    fn delegate(&mut self, envelope: &[u8], payload: &[u8]) -> Result<(), KelError> {
        let ev: DelegationEvent = Self::decode(payload)?;
        self.chain(&ev.hdr, &ev.aid, &ev.prior)?;
        inception::public_key(&ev.device)?;
        let d = inception::key_digest(&ev.device);
        if self.devices.contains_key(&d) || self.keys.contains(&ev.device) {
            return Err(KelError::DeviceExists);
        }
        self.signed_by::<DelegationEvent>(&self.keys[0], envelope)?;
        self.devices.insert(
            d,
            Device {
                key: ev.device,
                hw: ev.hw,
            },
        );
        Ok(())
    }

    fn revoke(&mut self, envelope: &[u8], payload: &[u8]) -> Result<(), KelError> {
        let ev: RevocationEvent = Self::decode(payload)?;
        self.chain(&ev.hdr, &ev.aid, &ev.prior)?;
        if !self.devices.contains_key(&ev.device) {
            return Err(KelError::UnknownDevice);
        }
        self.signed_by::<RevocationEvent>(&self.keys[0], envelope)?;
        self.devices.remove(&ev.device);
        Ok(())
    }

    fn delete(&mut self, envelope: &[u8], payload: &[u8]) -> Result<(), KelError> {
        let ev: DeletionEvent = Self::decode(payload)?;
        self.chain(&ev.hdr, &ev.aid, &ev.prior)?;
        self.signed_by::<DeletionEvent>(&self.keys[0], envelope)?;
        self.deleted = true;
        Ok(())
    }
}

/// A header for the event after `kel`'s last one.
#[must_use]
pub fn next_header(kel: &Kel) -> Header {
    Header {
        v: 1,
        net: kel.net,
        seq: kel.seq + 1,
        exp: None,
    }
}
