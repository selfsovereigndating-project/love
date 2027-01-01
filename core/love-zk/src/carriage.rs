//! Carrying registrations and epoch roots between anchors (LP-31-R31 to
//! R39).
//!
//! An [`Anchor`] is the registry side of one anchor, without I/O: it
//! answers requests ([`Anchor::handle`]), says what to ask other anchors
//! ([`Anchor::poll`]) and takes their answers ([`Anchor::answer`]). The
//! caller carries the messages over LP-20 streams, and its [`Sign`] keeps
//! every root it signs on durable storage before the record exists.

use std::collections::{BTreeMap, BTreeSet};

use love_proto::{
    Record,
    records::{Digest, Registration, RegistryRequest, RegistryResponse, Timestamp},
    schema::Bytes,
};

use love_crypto::hash::blake3;

use crate::{
    epoch::{Finality, Root},
    registry::{Entry, MAX_CATCH_UP, Registry, RegistryError},
    smt::End,
};

/// The most epochs one catch-up fetches, and how many of the latest
/// epochs an anchor keeps votes for (LP-31-R36, R37).
pub const CATCH_UP_EPOCHS: u64 = 64;

/// The most bytes in a request message (LP-31-R31).
pub const MAX_REQUEST: usize = 262_144;

/// The most bytes in a response message (LP-31-R31).
pub const MAX_RESPONSE: usize = 1_048_576;

/// A range holding at most this many registrations at the other anchor is
/// fetched whole rather than split (LP-31-R34).
pub const FETCH_WHOLE: u64 = 256;

/// The most bits of a registration ID a range can fix.
pub const ID_BITS: u64 = 256;

/// How many anchors a new registration is passed on to (LP-31-R33).
pub const FORWARD: usize = 3;

/// How many anchors a poll reconciles each open epoch with: entries
/// spread by pulls, and a set of a hundred needs several a poll for every
/// anchor to hold them all before it signs (LP-31-R35).
pub const RECONCILE: usize = 4;

const REGISTRATION_TAG: &[u8] = b"love/v1/registration";
const SUM_TAG: &[u8] = b"love/v1/registry-sum";

/// The most bytes in a registration's encoding an anchor holds, so that
/// any fits in a submit (LP-31-R32).
pub const MAX_REGISTRATION: usize = 262_000;

/// How many seconds a catch-up may wait for its fetches before it starts
/// again (LP-31-R37).
pub const CATCH_UP_WAIT: u64 = 8;

/// Request operations (LP-31-R31).
pub mod op {
    /// Submit a registration.
    pub const SUBMIT: u64 = 0;
    /// The count and digest of a range of registration IDs.
    pub const SUM: u64 = 1;
    /// The registrations of a range.
    pub const FETCH: u64 = 2;
    /// The `epoch-root` records held for an epoch.
    pub const ROOTS: u64 = 3;
    /// A signed `epoch-root`.
    pub const VOTE: u64 = 4;
    /// A final root and a proof for one key.
    pub const PROVE: u64 = 5;
}

/// Response statuses (LP-31-R31).
pub mod status {
    /// Served.
    pub const OK: u64 = 0;
    /// Refused.
    pub const REFUSED: u64 = 1;
    /// Busy: ask again later (LP-31-R39).
    pub const BUSY: u64 = 2;
    /// The epoch's root is not final here.
    pub const NOT_FINAL: u64 = 3;
}

/// The ID of a registration (LP-31-R32).
#[must_use]
pub fn registration_id(reg: &Registration) -> Digest {
    blake3(&[REGISTRATION_TAG, &reg.encode()].concat())
}

/// The digest of the registration IDs of a range, given in ascending
/// order (LP-31-R34).
#[must_use]
pub fn sum<'a>(ids: impl IntoIterator<Item = &'a Digest>) -> Digest {
    let mut bytes = SUM_TAG.to_vec();
    for id in ids {
        bytes.extend_from_slice(id);
    }
    blake3(&bytes)
}

/// Whether `id` begins with the first `bits` bits of `prefix`.
#[must_use]
pub fn in_range(id: &Digest, prefix: &Digest, bits: u64) -> bool {
    (0..bits.min(ID_BITS)).all(|i| bit(id, i) == bit(prefix, i))
}

/// The two halves of a range, one bit longer, or `None` for a range of
/// one ID, which has 256 fixed bits.
#[must_use]
pub fn halves(prefix: &Digest, bits: u64) -> Option<[Digest; 2]> {
    let i = usize::try_from(bits.min(ID_BITS)).unwrap_or_default();
    let mut high = *prefix;
    *high.get_mut(i / 8)? |= 0x80 >> (i % 8);
    Some([*prefix, high])
}

/// Whether a request is valid (LP-31-R31): exactly the fields of its
/// operation, and a range whose free bits are zero.
#[must_use]
pub fn valid_request(r: &RegistryRequest) -> bool {
    let fields = [
        r.reg.is_some(),
        r.epoch.is_some(),
        r.prefix.is_some(),
        r.bits.is_some(),
        r.after.is_some(),
        r.vote.is_some(),
        r.key.is_some(),
    ];
    let range = match (r.prefix, r.bits) {
        (Some(p), Some(b)) => b <= ID_BITS && (b..ID_BITS).all(|i| !bit(&p, i)),
        _ => true,
    };
    // `as-of` only on a fetch, for an epoch no later than the one named.
    let as_of = r
        .as_of
        .is_none_or(|a| r.op == op::FETCH && r.epoch.is_some_and(|e| e <= a));
    let shape: &[[bool; 7]] = match r.op {
        op::SUBMIT => &[[true, false, false, false, false, false, false]],
        op::SUM => &[[false, true, true, true, false, false, false]],
        op::FETCH => &[
            [false, true, true, true, false, false, false],
            [false, true, true, true, true, false, false],
        ],
        op::ROOTS => &[[false, true, false, false, false, false, false]],
        op::VOTE => &[[false, false, false, false, false, true, false]],
        _ => &[[false, true, false, false, false, false, true]],
    };
    range && as_of && shape.contains(&fields)
}

/// Whether a response to a request of operation `op` is well formed
/// (LP-31-R31).
#[must_use]
pub fn valid_response(op: u64, r: &RegistryResponse) -> bool {
    let fields = [
        r.count.is_some(),
        r.sum.is_some(),
        r.regs.is_some(),
        r.more.is_some(),
        r.votes.is_some(),
        r.siblings.is_some(),
    ];
    let ok = r.status == status::OK;
    let shape = match op {
        _ if !ok => [false; 6],
        op::SUM => [true, true, false, false, false, false],
        op::FETCH => [false, false, true, true, false, false],
        op::ROOTS => [false, false, false, false, true, false],
        op::PROVE => [false, false, false, false, true, true],
        _ => [false; 6],
    };
    let leaf = r.leaf_key.is_some() == r.leaf_value.is_some()
        && (op == op::PROVE && ok || r.leaf_key.is_none());
    fields == shape && leaf
}

/// Checks a registration's proof at time `at` and returns its entry, which
/// names the registration's epoch, or `None` if it does not verify. An
/// anchor passes the start of the epoch the registration names, so that
/// every anchor reaches the same verdict whenever it sees it (LP-31-R9,
/// R16).
pub type Verify = Box<dyn Fn(&Registration, Timestamp) -> Option<Entry> + Send>;

/// Signs the root of an epoch as an `epoch-root` record (LP-31-R26). It
/// MUST first keep the epoch and root on durable storage, and return
/// `None`, signing nothing, if it cannot (LP-31-R35): from the moment the
/// record exists, the anchor serves it in roots answers and votes.
pub type Sign = Box<dyn Fn(u64, Root) -> Option<Vec<u8>> + Send>;

/// The sequence number of an epoch's reference trust-list state
/// (LP-31-R9).
pub type Trust = Box<dyn Fn(u64) -> u64 + Send>;

/// Catching up to a final root (LP-31-R37).
#[derive(Debug)]
struct Catch {
    /// The anchor fetched from, which signed that root.
    peer: Digest,
    /// The latest epoch whose final root differs from this anchor's own.
    epoch: u64,
    /// That root.
    root: Root,
    /// The epochs fetched.
    epochs: Vec<u64>,
    /// The epochs still being fetched.
    waiting: BTreeSet<u64>,
    /// The registrations fetched so far.
    batch: Vec<(Registration, Entry)>,
    /// When it started.
    since: Timestamp,
}

/// A registration no longer held, kept while a signing record may still
/// need it: its entry, and the steps at which it was stored and dropped.
#[derive(Clone, Debug)]
struct Gone {
    reg: Registration,
    entry: Entry,
    added: u64,
    removed: u64,
}

/// How many of the latest open epochs a poll always reconciles: those
/// not final, signed here or not; each poll adds one older open epoch, in
/// turn (LP-31-R34).
pub const OPEN_EPOCHS: usize = 4;

/// A request for another anchor, by its node ID.
pub type Outgoing = (Digest, RegistryRequest);

/// The registry side of one anchor (LP-31-R31 to R39).
pub struct Anchor {
    me: Digest,
    peers: Vec<Digest>,
    registry: Registry,
    finality: Finality,
    regs: BTreeMap<u64, BTreeMap<Digest, Registration>>,
    /// The ID of the registration held for each entry (LP-31-R32).
    by_entry: BTreeMap<Entry, Digest>,
    /// The entry of each registration held, by ID.
    ids: BTreeMap<Digest, Entry>,
    signed: BTreeMap<u64, Root>,
    /// A step counter: it moves on each time a registration is stored.
    step: u64,
    /// The step at which each registration held was stored.
    added: BTreeMap<Digest, u64>,
    /// Registrations dropped since the earliest signing still kept, by
    /// epoch and ID: one record for each time it was dropped, so a
    /// registration dropped, taken again and dropped again stays visible
    /// to every signing that held it. Each record is seen by a signing
    /// kept, and the times one registration was held do not overlap, so
    /// it has at most one record per signing kept.
    gone: BTreeMap<u64, BTreeMap<Digest, Vec<Gone>>>,
    /// For each epoch it signed, the step it had reached then, so that it
    /// can answer with what it held (LP-31-R41).
    snapshots: BTreeMap<u64, u64>,
    /// For each epoch it signed, the IDs of the registrations it held of
    /// open epochs whose entries were active in that epoch: all a catch-up
    /// to it needs (LP-31-R41).
    actives: BTreeMap<u64, BTreeSet<Digest>>,
    /// The older open epoch the last poll reconciled: the next poll
    /// reconciles the one below it.
    older: u64,
    catching: Option<Catch>,
    settled: BTreeSet<u64>,
    verify: Verify,
    sign: Sign,
    trust: Trust,
    turn: usize,
    /// Catch-up attempts so far: each asks the next signer.
    tries: usize,
    /// The network's first epoch.
    first: u64,
}

impl core::fmt::Debug for Anchor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Anchor")
            .field("me", &self.me)
            .finish_non_exhaustive()
    }
}

impl Anchor {
    /// The anchor with node ID `me`, among the other anchors `peers` of
    /// its set, holding `registry` and counting votes with `finality`.
    /// `signed` is the signing record kept on durable storage
    /// (LP-31-R35), empty the first time, and `first` the network's first
    /// epoch, before which a catch-up fetches nothing (LP-31-R37).
    #[must_use]
    pub fn new(
        me: Digest,
        peers: Vec<Digest>,
        registry: Registry,
        finality: Finality,
        signed: BTreeMap<u64, Root>,
        first: u64,
        (verify, sign, trust): (Verify, Sign, Trust),
    ) -> Self {
        // Epochs it signed before a restart stay open until final
        // (LP-31-R29); the signing record keeps it from signing them again.
        Self {
            me,
            peers: peers.into_iter().filter(|p| *p != me).collect(),
            registry,
            finality,
            regs: BTreeMap::new(),
            by_entry: BTreeMap::new(),
            ids: BTreeMap::new(),
            signed,
            step: 0,
            added: BTreeMap::new(),
            gone: BTreeMap::new(),
            snapshots: BTreeMap::new(),
            actives: BTreeMap::new(),
            older: 0,
            catching: None,
            settled: BTreeSet::new(),
            verify,
            sign,
            trust,
            // Each anchor starts its turns elsewhere: were all to ask the
            // same peer each round, what that peer lacks would spread to
            // nobody else.
            turn: usize::from(u16::from_be_bytes([me[0], me[1]])),
            tries: 0,
            first,
        }
    }

    /// The registry.
    #[must_use]
    pub const fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Records that the document signer with key hash `issuer` is revoked
    /// from `epoch` on, as a trust-list update says (LP-31-R24): its
    /// entries leave the trees of that epoch and later ones. Every anchor
    /// applies it before it signs that epoch.
    ///
    /// A revocation that reaches it late still takes effect from
    /// `epoch`, as the trust list fixes it (LP-31-R25): the tree of an
    /// epoch it signed then differs from its signed root, which it never
    /// signs again (LP-31-R35), and catching up to the final root of an
    /// epoch matches the other anchors'.
    ///
    /// # Errors
    /// As [`Registry::revoke`].
    pub fn revoke(&mut self, issuer: Digest, epoch: u64) -> Result<(), RegistryError> {
        self.registry.revoke(issuer, epoch)
    }

    /// The roots this anchor has signed, by epoch: keep them on durable
    /// storage (LP-31-R35).
    #[must_use]
    pub const fn signed(&self) -> &BTreeMap<u64, Root> {
        &self.signed
    }

    /// The final root of `epoch` here, if any.
    #[must_use]
    pub fn final_root(&self, epoch: u64) -> Option<Root> {
        self.finality.final_root(epoch, (self.trust)(epoch))
    }

    /// The registrations held for `epoch`, by ID.
    #[must_use]
    pub fn registrations(&self, epoch: u64) -> Option<&BTreeMap<Digest, Registration>> {
        self.regs.get(&epoch)
    }

    /// Verifies `reg` at the start of the epoch it names (LP-31-R9, R16).
    fn check(&self, reg: &Registration) -> Option<Entry> {
        Self::check_with(&self.verify, &self.registry, reg)
    }

    fn check_with(verify: &Verify, registry: &Registry, reg: &Registration) -> Option<Entry> {
        registry
            .start(reg.epoch)
            .ok()
            .and_then(|at| verify(reg, at))
    }

    /// The latest epoch that has started at `now`.
    fn started(&self, now: Timestamp) -> u64 {
        now / self.registry.epoch_len()
    }

    /// The next `n` other anchors, in turn.
    fn next_peers(&mut self, n: usize) -> Vec<Digest> {
        let len = self.peers.len();
        let n = n.min(len);
        let picked = (0..n)
            .map(|i| self.peers[self.turn.wrapping_add(i) % len])
            .collect();
        self.turn = self.turn.wrapping_add(n);
        picked
    }

    /// The registration IDs held for `epoch` in a range.
    fn ids(&self, epoch: u64, prefix: &Digest, bits: u64) -> Vec<Digest> {
        self.regs.get(&epoch).map_or_else(Vec::new, |regs| {
            regs.keys()
                .filter(|id| in_range(id, prefix, bits))
                .copied()
                .collect()
        })
    }

    /// Stores a registration of `e`, an entry the registry holds: of two
    /// registrations of one entry, the one with the lower ID (LP-31-R32).
    /// Returns whether it is stored now.
    fn keep(&mut self, reg: Registration, e: Entry) -> bool {
        let id = registration_id(&reg);
        match self.by_entry.get(&e) {
            Some(old) if *old <= id => return false,
            Some(old) => {
                let old = *old;
                self.drop_reg(e.epoch, &old, e);
            }
            None => {}
        }
        self.step = self.step.wrapping_add(1);
        self.added.insert(id, self.step);
        self.regs.entry(e.epoch).or_default().insert(id, reg);
        self.by_entry.insert(e, id);
        self.ids.insert(id, e);
        true
    }

    /// Drops the registration `id` of `epoch`, for `e`, keeping it while a
    /// signing record may need it (LP-31-R41).
    fn drop_reg(&mut self, epoch: u64, id: &Digest, e: Entry) {
        // A step of its own: a signing record from before it still sees it.
        self.step = self.step.wrapping_add(1);
        let reg = self.regs.get_mut(&epoch).and_then(|h| h.remove(id));
        let removed = self.step;
        // Only one a signing record sees: of the replacements of an entry
        // between two signings, none is kept.
        let gone = reg
            .zip(self.added.remove(id))
            .map(|(reg, added)| Gone {
                reg,
                entry: e,
                added,
                removed,
            })
            .filter(|g| self.seen(g));
        if let Some(gone) = gone {
            self.gone
                .entry(epoch)
                .or_default()
                .entry(*id)
                .or_default()
                .push(gone);
        }
        self.by_entry.remove(&e);
        self.ids.remove(id);
    }

    /// The entry of the registration `id` of `epoch`, held now or dropped
    /// and kept for a signing record.
    fn entry(&self, epoch: u64, id: &Digest) -> Option<Entry> {
        self.ids.get(id).copied().or_else(|| {
            self.gone
                .get(&epoch)
                .and_then(|g| g.get(id))
                .and_then(|held| held.first())
                .map(|g| g.entry)
        })
    }

    /// How many dropped registrations it keeps for its signing records
    /// (LP-31-R41).
    #[must_use]
    pub fn kept_dropped(&self) -> usize {
        self.gone
            .values()
            .flat_map(BTreeMap::values)
            .map(Vec::len)
            .sum()
    }

    /// The latest epoch with a final root, if any: the head of the chain,
    /// never superseded itself, and later than every superseded epoch, so
    /// that "after the latest final epoch on the chain" is after it
    /// (LP-31-R29, R40).
    fn latest_final(&self) -> Option<u64> {
        self.signed
            .keys()
            .copied()
            .chain(self.finality.epochs())
            .filter(|e| self.final_root(*e).is_some())
            .max()
    }

    /// The final epochs `epoch` builds on, itself among them: its base,
    /// that epoch's base, and so on, as far as their roots are known
    /// (LP-31-R40).
    fn chain(&self, epoch: u64) -> BTreeSet<u64> {
        let mut chain = BTreeSet::from([epoch]);
        let mut at = epoch;
        // Each base is earlier than its epoch, so this ends.
        while let Some(base) = self
            .final_root(at)
            .and_then(|r| r.base)
            .filter(|b| (..at).contains(b))
            .filter(|b| self.final_root(*b).is_some())
        {
            chain.insert(base);
            at = base;
        }
        chain
    }

    /// Whether `epoch` is final and on the chain of the latest final root,
    /// so that proofs count from it (LP-31-R40).
    #[must_use]
    pub fn canonical(&self, epoch: u64) -> bool {
        self.latest_final()
            .is_some_and(|k| self.final_root(epoch).is_some() && self.chain(k).contains(&epoch))
    }

    /// Whether a signing record kept sees a dropped registration: it was
    /// held when the anchor signed.
    fn seen(&self, g: &Gone) -> bool {
        self.snapshots
            .values()
            .any(|at| g.added <= *at && *at < g.removed)
    }

    /// The registrations of `epoch` held when this anchor signed the root
    /// of `signed`, by ID, or `None` if it keeps no such record
    /// (LP-31-R41).
    fn as_of(&self, signed: u64, epoch: u64) -> Option<BTreeMap<&Digest, &Registration>> {
        let at = *self.snapshots.get(&signed)?;
        let live = self
            .regs
            .get(&epoch)
            .into_iter()
            .flatten()
            .filter(|(id, _)| self.added.get(*id).is_some_and(|a| *a <= at));
        let gone = self
            .gone
            .get(&epoch)
            .into_iter()
            .flatten()
            .flat_map(|(id, held)| held.iter().map(move |g| (id, g)))
            .filter(|(_, g)| g.added <= at && at < g.removed)
            .map(|(id, g)| (id, &g.reg));
        Some(live.chain(gone).collect())
    }

    /// The entries of the registrations `held`, from those held now or
    /// dropped.
    fn entries_of(
        &self,
        epoch: u64,
        held: &BTreeMap<&Digest, &Registration>,
    ) -> Vec<(Registration, Entry)> {
        held.iter()
            .filter_map(|(id, r)| self.entry(epoch, id).map(|e| ((*r).clone(), e)))
            .collect()
    }

    /// Whether a registration is held.
    fn holds(&self, reg: &Registration) -> bool {
        self.added.contains_key(&registration_id(reg))
    }

    /// Answers a request at time `now`, or `None` to reset the stream
    /// (LP-31-R31), with the requests it makes this anchor send.
    pub fn handle(
        &mut self,
        req: &RegistryRequest,
        now: Timestamp,
    ) -> (Option<RegistryResponse>, Vec<Outgoing>) {
        if !valid_request(req) || req.encode().len() > MAX_REQUEST {
            return (None, Vec::new());
        }
        let mut out = Vec::new();
        // A valid request carries `reg` exactly when it is a submit.
        if let Some(reg) = &req.reg {
            let r = self.submit(reg, req, now, &mut out);
            return (Some(r), out);
        }
        let r = match req.op {
            op::SUM => self.serve_sum(req),
            op::FETCH => self.serve_fetch(req),
            op::ROOTS => Self::votes(self.finality.records(req.epoch.unwrap_or(0))),
            op::VOTE => self.vote(req, now),
            _ => self.prove(req),
        };
        (Some(r), out)
    }

    /// LP-31-R33.
    fn submit(
        &mut self,
        reg: &Registration,
        req: &RegistryRequest,
        now: Timestamp,
        out: &mut Vec<Outgoing>,
    ) -> RegistryResponse {
        if self.holds(reg) {
            return Self::status(status::OK);
        }
        if reg.encode().len() > MAX_REGISTRATION {
            return Self::status(status::REFUSED);
        }
        let Some(e) = self
            .check(reg)
            .filter(|e| self.registry.admit(*e, now).is_ok())
        else {
            return Self::status(status::REFUSED);
        };
        // Passed on only when it is the registration held for its entry.
        if self.keep(reg.clone(), e) {
            for peer in self.next_peers(FORWARD) {
                out.push((peer, req.clone()));
            }
        }
        Self::status(status::OK)
    }

    /// LP-31-R34: a sum.
    fn serve_sum(&self, req: &RegistryRequest) -> RegistryResponse {
        let ids = self.ids(
            req.epoch.unwrap_or(0),
            &req.prefix.unwrap_or_default(),
            req.bits.unwrap_or(0),
        );
        RegistryResponse {
            count: Some(ids.len() as u64),
            sum: Some(sum(&ids)),
            ..Self::status(status::OK)
        }
    }

    /// LP-31-R34: a fetch, as many registrations as fit; with `as-of`, of
    /// those it held when it signed that epoch's root (LP-31-R37).
    fn serve_fetch(&self, req: &RegistryRequest) -> RegistryResponse {
        let (prefix, bits) = (req.prefix.unwrap_or_default(), req.bits.unwrap_or(0));
        let epoch = req.epoch.unwrap_or(0);
        let held: BTreeMap<&Digest, &Registration> = match req.as_of {
            None => self.regs.get(&epoch).into_iter().flatten().collect(),
            Some(as_of) => match self.as_of(as_of, epoch) {
                Some(held) => held,
                None => return Self::status(status::REFUSED),
            },
        };
        // The range first: what follows costs only what is asked for.
        let in_request =
            |id: &Digest| in_range(id, &prefix, bits) && req.after.is_none_or(|a| *id > a);
        // With `as-of`: of an open epoch then, only those whose entries
        // were active, all the final root and state can need, so that a
        // document with many registrations costs a catch-up one. Of an
        // epoch up to its base then, sealed since, not those whose entries
        // it still holds but were not active in the base: what follows from
        // the active ones is all later epochs can need. Those entries stay
        // held, for proofs of earlier epochs; one a catch-up dropped since
        // is sent as held then (LP-31-R41).
        let wanted = |id: &Digest| {
            req.as_of.is_none_or(
                |as_of| match self.signed[&as_of].base.filter(|b| epoch <= *b) {
                    None => self.actives[&as_of].contains(id),
                    Some(base) => self.entry(epoch, id).is_some_and(|e| {
                        !self.registry.holds(&e) || self.registry.active(&e.n_doc, base) == Some(e)
                    }),
                },
            )
        };
        let rest: Vec<&Registration> = held
            .into_iter()
            .filter(|(id, _)| in_request(id) && wanted(id))
            .map(|(_, reg)| reg)
            .collect();
        let mut regs = Vec::new();
        // The response without registrations, and the 2 bytes its array
        // header can grow by: fewer than 65536 registrations fit.
        let empty = RegistryResponse {
            more: Some(true),
            regs: Some(Vec::new()),
            ..Self::status(status::OK)
        };
        let mut used = empty.encode().len() + 2;
        for reg in &rest {
            let size = reg.encode().len();
            // Each registration fits (MAX_REGISTRATION), so the first does.
            if used + size > MAX_RESPONSE {
                break;
            }
            used += size;
            regs.push((*reg).clone());
        }
        RegistryResponse {
            more: Some(regs.len() < rest.len()),
            regs: Some(regs),
            ..Self::status(status::OK)
        }
    }

    /// LP-31-R36: a vote.
    fn vote(&mut self, req: &RegistryRequest, now: Timestamp) -> RegistryResponse {
        let env = req.vote.clone().unwrap_or_default();
        let started = self.started(now);
        match self.finality.add(&env.0, started) {
            Ok(epoch) if self.finality.counts(epoch, &env.0) => Self::status(status::OK),
            _ => Self::status(status::REFUSED),
        }
    }

    /// LP-31-R38.
    fn prove(&self, req: &RegistryRequest) -> RegistryResponse {
        let epoch = req.epoch.unwrap_or(0);
        let key = req.key.unwrap_or_default();
        let Some((root, records)) = self
            .finality
            .quorum(epoch, (self.trust)(epoch))
            .filter(|_| self.canonical(epoch))
        else {
            return Self::status(status::NOT_FINAL);
        };
        let tree = match self.registry.tree(epoch) {
            Ok(t) if t.root() == root.root => t,
            _ => return Self::status(status::NOT_FINAL),
        };
        let proof = tree.prove(&key);
        let (leaf_key, leaf_value) = match proof.end {
            End::Empty => (None, None),
            End::Leaf { key, value } => (Some(key), Some(value)),
        };
        RegistryResponse {
            votes: Some(records.into_iter().map(Bytes).collect()),
            siblings: Some(proof.siblings),
            leaf_key,
            leaf_value,
            ..Self::status(status::OK)
        }
    }

    fn status(status: u64) -> RegistryResponse {
        RegistryResponse {
            status,
            count: None,
            sum: None,
            regs: None,
            more: None,
            votes: None,
            siblings: None,
            leaf_key: None,
            leaf_value: None,
        }
    }

    fn votes(records: Vec<Vec<u8>>) -> RegistryResponse {
        RegistryResponse {
            votes: Some(records.into_iter().map(Bytes).collect()),
            ..Self::status(status::OK)
        }
    }

    fn request(op: u64) -> RegistryRequest {
        RegistryRequest {
            op,
            reg: None,
            epoch: None,
            prefix: None,
            bits: None,
            after: None,
            as_of: None,
            vote: None,
            key: None,
        }
    }

    fn range(
        op: u64,
        epoch: u64,
        prefix: Digest,
        bits: u64,
        after: Option<Digest>,
    ) -> RegistryRequest {
        RegistryRequest {
            epoch: Some(epoch),
            prefix: Some(prefix),
            bits: Some(bits),
            after,
            ..Self::request(op)
        }
    }

    /// What to ask other anchors at time `now`: reconcile the epochs not
    /// yet signed, sign an epoch half an epoch after it starts and send the
    /// vote, ask for roots until final, and catch up to a final root that
    /// differs from this anchor's own (LP-31-R34 to R37).
    ///
    /// When it signs, through [`Sign`], which has kept the root on durable
    /// storage (LP-31-R35), the new record is in [`Anchor::signed`] and
    /// the votes are among the requests returned.
    pub fn poll(&mut self, now: Timestamp) -> Vec<Outgoing> {
        let started = self.started(now);
        // Votes of epochs before the network's first or long past are
        // dropped and refused from then on.
        let floor = started.saturating_sub(CATCH_UP_EPOCHS).max(self.first);
        // Those of the sealed base stay, however old: its certificate and
        // what this anchor held when it signed it, so that an anchor away
        // longer can still learn it and catch up to it (LP-31-R28, R41).
        let sealed = self.registry.sealed();
        self.finality.keep(sealed);
        self.finality.forget_before(floor);
        let snapshot = sealed.and_then(|s| self.snapshots.remove_entry(&s));
        let active = sealed.and_then(|s| self.actives.remove_entry(&s));
        self.snapshots = self.snapshots.split_off(&floor);
        self.actives = self.actives.split_off(&floor);
        self.snapshots.extend(snapshot);
        self.actives.extend(active);
        // Dropped registrations no signing record kept can see.
        let mut gone = core::mem::take(&mut self.gone);
        for held in gone.values_mut() {
            for records in held.values_mut() {
                records.retain(|g| self.seen(g));
            }
            held.retain(|_, records| !records.is_empty());
        }
        gone.retain(|_, g| !g.is_empty());
        self.gone = gone;
        let mut out = Vec::new();
        // The open epochs: every one after the latest final or settled
        // one, signed here or not, however long ago, whose registrations
        // count in the next final root (LP-31-R29, R40). The latest every
        // poll, the older ones in turn, so that a split of any length
        // still heals (LP-31-R34, R40).
        let mut open: Vec<u64> = (self.first..=started.saturating_add(1))
            .rev()
            .take_while(|e| !self.settled.contains(e) && self.final_root(*e).is_none())
            .collect();
        // The older ones by epoch, the next below the last reconciled and
        // back to the latest after the earliest, so that each is reached
        // however many there are and however fast they grow.
        let older = open.split_off(open.len().min(OPEN_EPOCHS));
        let next = older
            .iter()
            .copied()
            .find(|e| *e < self.older)
            .or_else(|| older.first().copied());
        if let Some(e) = next {
            open.push(e);
            self.older = e;
        }
        for &epoch in &open {
            for peer in self.next_peers(RECONCILE) {
                out.push((peer, Self::range(op::SUM, epoch, [0; 32], 0, None)));
            }
        }
        // Rounded up: never before half an epoch has passed.
        let half = self.registry.epoch_len().div_ceil(2);
        let due = self
            .registry
            .start(started)
            .is_ok_and(|s| now >= s.saturating_add(half));
        // An epoch already sealed, its final root reached before this
        // anchor's own signing time, is not signed: its base would be the
        // epoch itself, which no verifier takes (LP-31-R40).
        if due
            && !self.signed.contains_key(&started)
            && self.registry.sealed().is_none_or(|s| s < started)
        {
            out.extend(self.sign_epoch(started));
        }
        // The roots of the epochs signed here, of the last one that ended,
        // of the ended open epochs reconciled now, and of the base the earliest
        // known root of the latest chain names, if its root is not known:
        // an epoch missed while away can be final (LP-31-R37, R40).
        let ended = started.checked_sub(1);
        let missing = self
            .latest_final()
            .and_then(|k| self.chain(k).first().copied())
            .and_then(|low| self.final_root(low))
            .and_then(|r| r.base);
        // Those before the vote window too, but for the epochs signed here:
        // a certificate is taken whatever its age (LP-31-R28, R36).
        // The missing base is asked even once settled: a catch-up settles
        // epochs whose roots it never learned, and without that root the
        // chain, and so every proof before it, stops there (LP-31-R38).
        let asked: BTreeSet<u64> = self
            .signed
            .keys()
            .copied()
            .filter(|e| *e >= floor)
            .chain(ended)
            .chain(open.into_iter().filter(|e| *e < started))
            .filter(|e| !self.settled.contains(e))
            .chain(missing)
            .filter(|e| *e >= self.first && self.final_root(*e).is_none())
            .collect();
        for epoch in asked {
            for peer in self.next_peers(1) {
                out.push((
                    peer,
                    RegistryRequest {
                        epoch: Some(epoch),
                        ..Self::request(op::ROOTS)
                    },
                ));
            }
        }
        out.extend(self.start_catch_up(now));
        out
    }

    /// Signs the root of `epoch`, seals it and sends the vote to every
    /// other anchor (LP-31-R35).
    fn sign_epoch(&mut self, epoch: u64) -> Vec<Outgoing> {
        // A started epoch has a start, so its tree can be built.
        let tree = self.registry.tree(epoch).unwrap_or_default();
        let root = Root {
            root: tree.root(),
            state: self.registry.state(epoch).unwrap_or_default(),
            count: tree.len() as u64,
            trust: (self.trust)(epoch),
            // Built on the last final epoch it settled (LP-31-R40).
            base: self.registry.sealed(),
        };
        let Some(env) = (self.sign)(epoch, root) else {
            return Vec::new();
        };
        self.signed.insert(epoch, root);
        // What it held, for a catch-up of another anchor and its own
        // (LP-31-R37, R41). A step of its own, as each drop takes: a
        // record never shares a step with a drop.
        self.step = self.step.wrapping_add(1);
        self.snapshots.insert(epoch, self.step);
        let active = self
            .by_entry
            .iter()
            .filter(|(e, _)| root.base.is_none_or(|b| e.epoch > b))
            .filter(|(e, _)| self.registry.active(&e.n_doc, epoch) == Some(**e))
            .map(|(_, id)| *id)
            .collect();
        self.actives.insert(epoch, active);
        let _ = self.finality.add(&env, epoch);
        let vote = RegistryRequest {
            vote: Some(Bytes(env)),
            ..Self::request(op::VOTE)
        };
        self.peers.iter().map(|p| (*p, vote.clone())).collect()
    }

    /// Starts catching up to the latest final root that differs from this
    /// anchor's own, fetching that epoch and every earlier one after the
    /// latest settled one, but those settled, from an anchor that signed
    /// it, unless a catch-up started less than [`CATCH_UP_WAIT`] seconds
    /// ago (LP-31-R37).
    fn start_catch_up(&mut self, now: Timestamp) -> Vec<Outgoing> {
        if self
            .catching
            .as_ref()
            .is_some_and(|c| now < c.since.saturating_add(CATCH_UP_WAIT))
        {
            return Vec::new();
        }
        self.catching = None;
        // Only the latest final root counts: the history is the chain of
        // bases back from it, and a final epoch off that chain is
        // superseded (LP-31-R40).
        let Some(epoch) = self.latest_final() else {
            return Vec::new();
        };
        let Some(root) = self
            .final_root(epoch)
            .filter(|_| !self.settled.contains(&epoch))
        else {
            return Vec::new();
        };
        let root = &root;
        if self.registry.tree(epoch).map(|t| t.root()) == Ok(root.root)
            && self.registry.state(epoch) == Ok(root.state)
        {
            // Final and this anchor's own: nothing more to do for it, and
            // sealed (LP-31-R29).
            self.registry.seal(epoch);
            self.settled.insert(epoch);
            return Vec::new();
        }
        // Every epoch after the latest one settled on the chain, at most
        // CATCH_UP_EPOCHS of them: an epoch missed here can have no final
        // root known. One settled off the chain is fetched again.
        let chain = self.chain(epoch);
        let floor = self
            .settled
            .iter()
            .rev()
            .find(|s| chain.contains(s))
            .copied();
        let mut epochs: Vec<u64> = (floor.map_or(self.first, |f| f.saturating_add(1))..=epoch)
            .rev()
            .take(usize::try_from(CATCH_UP_EPOCHS).unwrap_or(usize::MAX))
            .collect();
        epochs.reverse();
        // A root it signed itself: what it held then makes it.
        if self.signed.get(&epoch) == Some(root) {
            let held: Option<Vec<(Registration, Entry)>> = epochs
                .iter()
                .map(|e| self.as_of(epoch, *e).map(|h| self.entries_of(*e, &h)))
                .collect::<Option<Vec<_>>>()
                .map(|v| v.into_iter().flatten().collect());
            // Should it fail, it fetches from another signer (LP-31-R37).
            if held.is_some_and(|b| self.finish_catch_up(epoch, root, b, &epochs, true)) {
                return Vec::new();
            }
        }
        // Only an anchor that lost its registry has signed the final root
        // and no longer holds it; with no other signer it cannot catch up.
        let signers: Vec<Digest> = self
            .finality
            .signers(epoch, root)
            .into_iter()
            .filter(|s| *s != self.me)
            .collect();
        let Some(&peer) = signers.get(self.tries % signers.len().max(1)) else {
            return Vec::new();
        };
        self.tries = self.tries.wrapping_add(1);
        let out = epochs
            .iter()
            .map(|e| {
                let fetch = RegistryRequest {
                    as_of: Some(epoch),
                    ..Self::range(op::FETCH, *e, [0; 32], 0, None)
                };
                (peer, fetch)
            })
            .collect();
        self.catching = Some(Catch {
            peer,
            epoch,
            root: *root,
            waiting: epochs.iter().copied().collect(),
            epochs,
            batch: Vec::new(),
            since: now,
        });
        out
    }

    /// Takes the answer `resp` of `peer` to the request `req` at time
    /// `now`, with the requests it leads to (LP-31-R34 to R37).
    pub fn answer(
        &mut self,
        peer: Digest,
        req: &RegistryRequest,
        resp: &RegistryResponse,
        now: Timestamp,
    ) -> Vec<Outgoing> {
        if !valid_response(req.op, resp)
            || resp.status != status::OK
            || resp.encode().len() > MAX_RESPONSE
        {
            // A failed answer to a catch-up fetch fails the catch-up.
            if req.op == op::FETCH
                && self
                    .catching
                    .as_ref()
                    .is_some_and(|c| c.peer == peer && c.waiting.contains(&req.epoch.unwrap_or(0)))
            {
                self.catching = None;
            }
            return Vec::new();
        }
        let epoch = req.epoch.unwrap_or(0);
        let prefix = req.prefix.unwrap_or_default();
        let bits = req.bits.unwrap_or(0);
        match req.op {
            op::SUM => self.compare(peer, epoch, prefix, bits, resp),
            op::FETCH => self.fetched(peer, req, resp, now),
            op::ROOTS => {
                let started = self.started(now);
                let records: Vec<Vec<u8>> =
                    resp.votes.iter().flatten().map(|v| v.0.clone()).collect();
                for r in &records {
                    let _ = self.finality.add(r, started);
                }
                // Records sent together can be a certificate: it stands
                // even if one of its signers equivocated (LP-31-R28).
                self.finality.certify(epoch, &records, started);
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    /// Compares another anchor's sum of a range with this anchor's own
    /// (LP-31-R34).
    fn compare(
        &self,
        peer: Digest,
        epoch: u64,
        prefix: Digest,
        bits: u64,
        resp: &RegistryResponse,
    ) -> Vec<Outgoing> {
        let ids = self.ids(epoch, &prefix, bits);
        if resp.sum == Some(sum(&ids)) || resp.count == Some(0) {
            return Vec::new();
        }
        let fetch = vec![(peer, Self::range(op::FETCH, epoch, prefix, bits, None))];
        if resp.count <= Some(FETCH_WHOLE) {
            return fetch;
        }
        halves(&prefix, bits).map_or(fetch, |h| {
            h.into_iter()
                .map(|p| (peer, Self::range(op::SUM, epoch, p, bits + 1, None)))
                .collect()
        })
    }

    /// Takes fetched registrations: verifies them and merges those of an
    /// open epoch, or collects them to catch up (LP-31-R34, R37).
    fn fetched(
        &mut self,
        peer: Digest,
        req: &RegistryRequest,
        resp: &RegistryResponse,
        now: Timestamp,
    ) -> Vec<Outgoing> {
        let epoch = req.epoch.unwrap_or(0);
        let prefix = req.prefix.unwrap_or_default();
        let bits = req.bits.unwrap_or(0);
        let regs = resp.regs.clone().unwrap_or_default();
        let ids: Vec<Digest> = regs.iter().map(registration_id).collect();
        // As LP-31-R34 has an anchor answer, or the page is refused.
        let sound = regs.iter().zip(&ids).all(|(r, id)| {
            r.epoch == epoch && in_range(id, &prefix, bits) && r.encode().len() <= MAX_REGISTRATION
        }) && ids.windows(2).all(|w| w[0] < w[1])
            && req.after.is_none_or(|a| ids.first().is_none_or(|f| *f > a));
        let last = ids.last().copied();
        let mut more = sound && resp.more == Some(true) && last.is_some();
        if let Some(c) = self.catching.as_mut().filter(|c| {
            c.peer == peer && bits == 0 && req.as_of == Some(c.epoch) && c.waiting.contains(&epoch)
        }) {
            // Each page is verified as it comes (LP-31-R34).
            let checked: Option<Vec<(Registration, Entry)>> = regs
                .into_iter()
                .map(|r| Self::check_with(&self.verify, &self.registry, &r).map(|e| (r, e)))
                .collect();
            let Some(checked) =
                checked.filter(|v| sound && c.batch.len() + v.len() <= MAX_CATCH_UP)
            else {
                // Failed: the next poll starts again from another signer.
                self.catching = None;
                return Vec::new();
            };
            c.batch.extend(checked);
            if !more {
                c.waiting.remove(&epoch);
            }
            if c.waiting.is_empty() {
                let (target, root, batch) = (c.epoch, c.root, core::mem::take(&mut c.batch));
                let epochs = core::mem::take(&mut c.epochs);
                self.catching = None;
                // A later final root may have superseded the target since
                // the catch-up started: then it is not sealed, and the next
                // poll catches up to the latest instead (LP-31-R40).
                if self.canonical(target) {
                    let _ = self.finish_catch_up(target, &root, batch, &epochs, false);
                }
            }
        } else if sound && self.latest_final().is_none_or(|k| epoch > k) {
            // Outside a catch-up, an epoch no later than the latest final
            // one takes no entries from others: one final, or one dropped
            // before it (LP-31-R29, R40).
            for reg in regs {
                // Only registrations that verify lead to the next page.
                let Some(e) = self.check(&reg) else {
                    more = false;
                    continue;
                };
                if self.registry.merge(e, now).is_ok() {
                    self.keep(reg, e);
                }
            }
        } else {
            // A page it does not verify leads to no next one (LP-31-R34).
            more = false;
        }
        if more {
            let next = RegistryRequest {
                after: last,
                ..req.clone()
            };
            return vec![(peer, next)];
        }
        Vec::new()
    }

    /// Ends catching up with the registrations fetched, verified, or with
    /// those it held itself when it signed (`own`), which no batch limit
    /// bounds (LP-31-R29, R37): on success every epoch fetched is settled;
    /// on failure the next poll starts again. Returns whether it succeeded.
    fn finish_catch_up(
        &mut self,
        target: u64,
        root: &Root,
        checked: Vec<(Registration, Entry)>,
        epochs: &[u64],
        own: bool,
    ) -> bool {
        let entries: Vec<Entry> = checked.iter().map(|(_, e)| *e).collect();
        let from = epochs.first().copied().unwrap_or(target);
        let done = if own {
            self.registry
                .restore(&entries, from, target, &root.root, &root.state)
        } else {
            self.registry
                .catch_up(&entries, from, target, &root.root, &root.state)
                .map(|_| ())
        };
        if done.is_ok() {
            // The registrations of those epochs become those taken. One
            // held whose entry stays is kept as it is, with the step it was
            // stored at, so what each signing held is still told
            // (LP-31-R41); of it and one taken for the same entry, the one
            // with the lower ID stays (LP-31-R32).
            let dropped: Vec<(Entry, Digest)> = self
                .by_entry
                .iter()
                .filter(|(e, _)| (from..=target).contains(&e.epoch) && !self.registry.holds(e))
                .map(|(e, id)| (*e, *id))
                .collect();
            for (e, id) in dropped {
                self.drop_reg(e.epoch, &id, e);
            }
            for (reg, e) in checked {
                if self.registry.holds(&e) {
                    self.keep(reg, e);
                }
            }
            // One settled off the chain is among these, all of them
            // settled again: it never goes past the latest final epoch.
            self.settled.extend(epochs);
        }
        done.is_ok()
    }
}

fn bit(d: &Digest, i: u64) -> bool {
    let i = usize::try_from(i).unwrap_or(usize::MAX);
    d.get(i / 8).is_some_and(|b| b & (0x80 >> (i % 8)) != 0)
}
