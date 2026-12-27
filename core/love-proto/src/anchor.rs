//! The anchor role (LP-21 §7), without I/O.
//!
//! A node takes the anchor role only with its operator's consent, on mains
//! power over a link that is not metered, when it has been up long enough
//! and when peers it never contacted reach it over direct paths. This
//! module measures those criteria and decides the role:
//!
//! - [`Uptime`] measures the share of a window the node was up (LP-21-R63).
//! - [`Reach`] gathers the evidence of direct reachability (LP-21-R64).
//! - [`Usage`] counts service traffic against the operator's [`Caps`]
//!   (LP-21-R68).
//! - [`Machine`] steps the role between [`Role::Leaf`],
//!   [`Role::Candidate`] and [`Role::Anchor`] with hysteresis (LP-21-R65,
//!   R66, R69, R70).
//!
//! The caller applies the role: server or client mode of the DHT, the
//! addresses its endpoint record lists and its shard provider records
//! (LP-21-R67).

use std::{collections::HashMap, net::IpAddr};

use crate::{
    dht::{Asn, groups},
    records::Timestamp,
};

/// The window over which uptime is measured, in seconds: 7 days
/// (LP-21-R63).
pub const WINDOW: u64 = 7 * 86_400;
/// A node counts as up only if it exchanged an authenticated message with a
/// peer within this many seconds, and a gap longer than this between two
/// observations counts as down (LP-21-R63).
pub const LIVE: u64 = 300;
/// Reachability evidence older than this many seconds no longer counts
/// (LP-21-R64).
pub const REACH_WINDOW: u64 = 3600;
/// A connection from an address the node sent to within this many seconds
/// before is no evidence (LP-21-R64).
pub const FRESH: u64 = 600;
/// Evidence from at least this many distinct ASN groups makes a node
/// directly reachable (LP-21-R64).
pub const GROUPS: usize = 3;
/// A candidate that has not been reachable this many seconds after it
/// became one returns to leaf (LP-21-R66).
pub const PROBATION: u64 = 7200;
/// A candidate or anchor that has not been reachable for this many seconds
/// leaves the role (LP-21-R69).
pub const GRACE: u64 = 1800;
/// An anchor leaves the role when its uptime falls this many per mille
/// below the genesis `min-uptime` (LP-21-R69).
pub const MARGIN: u16 = 50;
/// The first hold-down after a demotion, in seconds (LP-21-R70).
pub const HOLD: u64 = 3600;
/// The longest hold-down, in seconds (LP-21-R70).
pub const MAX_HOLD: u64 = 86_400;
/// Demotions within this many seconds double the hold-down (LP-21-R70).
pub const HOLD_MEMORY: u64 = 7 * 86_400;
/// The shortest window a devnet may use, in seconds (LP-21-R71).
pub const DEVNET_MIN_WINDOW: u64 = 600;
/// The shortest probation, grace and first hold-down a devnet may use, in
/// seconds (LP-21-R71).
pub const DEVNET_MIN_TIME: u64 = 60;
/// Service traffic is limited to the rate cap averaged over this many
/// seconds (LP-21-R68).
pub const RATE_SPAN: u64 = 10;

/// Most up intervals an [`Uptime`] keeps; dropping the oldest only counts
/// more time as down.
const MAX_INTERVALS: usize = 1024;
/// Most addresses a [`Reach`] remembers having sent to; beyond them it
/// counts no evidence for [`FRESH`] seconds.
const MAX_SENT: usize = 65_536;
/// Most groups whose evidence a [`Reach`] keeps.
const MAX_EVIDENCE: usize = 64;
/// Most recent demotions a [`Machine`] remembers.
const MAX_DEMOTIONS: usize = 8;

/// The times of the role rules: those of LP-21 §7 outside devnets, or
/// shorter ones on a devnet (LP-21-R71).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    /// The uptime window, in seconds.
    pub window: u64,
    /// The probation of a candidate, in seconds.
    pub probation: u64,
    /// How long a candidate or anchor may go without being reachable.
    pub grace: u64,
    /// The first hold-down after a demotion.
    pub hold: u64,
}

impl Timing {
    /// The times outside devnets.
    pub const NETWORK: Self = Self {
        window: WINDOW,
        probation: PROBATION,
        grace: GRACE,
        hold: HOLD,
    };

    /// Shorter times for a devnet, or `None` when one is below its least
    /// (LP-21-R71) or longer than outside devnets.
    #[must_use]
    pub fn devnet(window: u64, probation: u64, grace: u64, hold: u64) -> Option<Self> {
        let within = |v: u64, max: u64| (DEVNET_MIN_TIME..=max).contains(&v);
        ((DEVNET_MIN_WINDOW..=WINDOW).contains(&window)
            && within(probation, PROBATION)
            && within(grace, GRACE)
            && within(hold, HOLD))
        .then_some(Self {
            window,
            probation,
            grace,
            hold,
        })
    }

    /// The longest hold-down: as many first hold-downs as [`MAX_HOLD`] has
    /// of [`HOLD`].
    #[must_use]
    pub const fn max_hold(&self) -> u64 {
        self.hold * (MAX_HOLD / HOLD)
    }
}

/// The share of a window a node was up (LP-21-R63).
///
/// The node observes itself at least every [`LIVE`] seconds while it runs:
/// up when it exchanged an authenticated message with a peer within the
/// last [`LIVE`] seconds. Time between two observations a node was up at,
/// at most [`LIVE`] seconds apart, counts as up; every other time, before
/// the first observation included, counts as down.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Uptime {
    window: u64,
    /// Up intervals `(start, end]`, oldest first, none overlapping.
    intervals: Vec<(Timestamp, Timestamp)>,
    /// The latest observation and whether the node was up.
    last: Option<(Timestamp, bool)>,
}

impl Uptime {
    /// An empty record over `window` seconds.
    #[must_use]
    pub const fn new(window: u64) -> Self {
        Self {
            window,
            intervals: Vec::new(),
            last: None,
        }
    }

    /// A record kept across a restart (LP-21-R63): its up intervals and its
    /// latest observation. Intervals out of order or overlapping are
    /// dropped.
    #[must_use]
    pub fn resume(
        window: u64,
        intervals: &[(Timestamp, Timestamp)],
        last: Option<(Timestamp, bool)>,
    ) -> Self {
        let mut kept: Vec<(Timestamp, Timestamp)> = Vec::new();
        for &(start, end) in intervals {
            if start < end && kept.last().is_none_or(|&(_, e)| e <= start) {
                kept.push((start, end));
            }
        }
        let skip = kept.len().saturating_sub(MAX_INTERVALS);
        Self {
            window,
            intervals: kept.split_off(skip),
            last,
        }
    }

    /// The up intervals, oldest first, to keep across a restart.
    #[must_use]
    pub fn intervals(&self) -> &[(Timestamp, Timestamp)] {
        &self.intervals
    }

    /// The latest observation, to keep across a restart.
    #[must_use]
    pub const fn last(&self) -> Option<(Timestamp, bool)> {
        self.last
    }

    /// Record that at `now` the node was up or not.
    pub fn observe(&mut self, now: Timestamp, up: bool) {
        if let Some((then, was_up)) = self.last
            && up
            && was_up
            && now > then
            && now - then <= LIVE
        {
            // Time already counted, after a clock that went back, counts
            // once.
            match self.intervals.last_mut() {
                Some((_, end)) if *end >= then => *end = (*end).max(now),
                _ => self.intervals.push((then, now)),
            }
        }
        // A clock that went back credits nothing until the next
        // observation.
        self.last = Some((now, up));
        let since = now.saturating_sub(self.window);
        self.intervals.retain(|&(_, end)| end > since);
        let skip = self.intervals.len().saturating_sub(MAX_INTERVALS);
        self.intervals.drain(..skip);
    }

    /// Seconds up in the window `(now - window, now]`.
    #[must_use]
    pub fn up(&self, now: Timestamp) -> u64 {
        let since = now.saturating_sub(self.window);
        self.intervals
            .iter()
            .map(|&(start, end)| end.min(now).saturating_sub(start.max(since)))
            .sum()
    }

    /// Uptime in per mille of the window, rounded down.
    #[must_use]
    pub fn permille(&self, now: Timestamp) -> u16 {
        let share = u128::from(self.up(now)) * 1000 / u128::from(self.window.max(1));
        u16::try_from(share.min(1000)).unwrap_or(1000)
    }
}

/// What makes a piece of evidence count once.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Source {
    /// A globally routed address, by its ASN group.
    Group(Asn),
    /// An address exempt from the diversity limits, on a devnet only.
    Local(IpAddr),
}

/// Evidence that peers reach the node over direct paths without its help
/// (LP-21-R64).
///
/// A connection counts when it came over a direct path from an address the
/// node sent nothing to in the [`FRESH`] seconds before: through a NAT or
/// firewall that admits only answers, only an address the node contacted
/// could have opened it.
#[derive(Clone, Debug)]
pub struct Reach {
    devnet: bool,
    /// When the node last sent to each address.
    sent: HashMap<IpAddr, Timestamp>,
    /// No evidence counts before this time: `sent` overflowed.
    blind_until: Timestamp,
    /// The latest evidence from each source.
    evidence: HashMap<Source, Timestamp>,
}

impl Reach {
    /// No evidence yet. On a devnet, addresses exempt from the diversity
    /// limits count, each as a group of its own.
    #[must_use]
    pub fn new(devnet: bool) -> Self {
        Self {
            devnet,
            sent: HashMap::new(),
            blind_until: 0,
            evidence: HashMap::new(),
        }
    }

    /// Count addresses exempt from the diversity limits, or stop counting
    /// them. Forgets the evidence gathered so far, but not the addresses
    /// the node sent to.
    pub fn set_devnet(&mut self, devnet: bool) {
        self.devnet = devnet;
        self.evidence.clear();
    }

    /// Record that the node sent a packet to `ip` at `now`: it dialed it,
    /// or answered or wrote to it.
    pub fn sent(&mut self, ip: IpAddr, now: Timestamp) {
        if self.sent.len() >= MAX_SENT {
            self.sent.retain(|_, t| t.saturating_add(FRESH) >= now);
        }
        if self.sent.len() >= MAX_SENT {
            self.sent.clear();
            self.blind_until = now.saturating_add(FRESH);
        }
        self.sent.insert(ip.to_canonical(), now);
    }

    /// Record that at `now` the node accepted an authenticated connection
    /// from `ip`, over a direct path or not; `asn` is the origin AS the
    /// node's IP-to-ASN table gives for `ip`. Returns whether it counts as
    /// evidence.
    pub fn accepted(&mut self, ip: IpAddr, direct: bool, asn: Option<u32>, now: Timestamp) -> bool {
        let ip = ip.to_canonical();
        let solicited = self
            .sent
            .get(&ip)
            .is_some_and(|&t| t.saturating_add(FRESH) >= now);
        let source = match groups(ip, asn) {
            Some(g) => Some(Source::Group(g.asn)),
            None => self.devnet.then_some(Source::Local(ip)),
        };
        let Some(source) = source.filter(|_| direct && !solicited && now >= self.blind_until)
        else {
            return false;
        };
        self.evidence
            .retain(|_, t| t.saturating_add(REACH_WINDOW) > now);
        if self.evidence.len() < MAX_EVIDENCE || self.evidence.contains_key(&source) {
            self.evidence.insert(source, now);
        }
        true
    }

    /// How many distinct sources gave evidence in the [`REACH_WINDOW`]
    /// seconds up to `now`.
    #[must_use]
    pub fn sources(&self, now: Timestamp) -> usize {
        self.evidence
            .values()
            .filter(|&&t| t <= now && t.saturating_add(REACH_WINDOW) > now)
            .count()
    }

    /// Whether the node is directly reachable at `now` (LP-21-R64).
    #[must_use]
    pub fn reachable(&self, now: Timestamp) -> bool {
        self.sources(now) >= GROUPS
    }
}

/// What the operator lets the anchor role use (LP-21-R68).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    /// Bytes of data held for others.
    pub storage: u64,
    /// Bytes per second of service traffic, in and out together.
    pub rate: u64,
    /// Bytes of service traffic per calendar month (UTC).
    pub monthly: u64,
}

impl Caps {
    /// Whether `more` bytes fit next to the `held` bytes already held for
    /// others.
    #[must_use]
    pub const fn fits(&self, held: u64, more: u64) -> bool {
        match held.checked_add(more) {
            Some(total) => total <= self.storage,
            None => false,
        }
    }

    /// The relay budget: at most half of the monthly cap.
    #[must_use]
    pub const fn relay(&self) -> u64 {
        self.monthly / 2
    }
}

/// A service whose traffic counts against the caps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    /// Relayed bytes, in both directions (LP-21 §4).
    Relay,
    /// Every other service: DHT answers, mailboxes, shard sync, media.
    Other,
}

/// Why traffic was refused (LP-21-R68).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Above the rate cap: wait and try again.
    Rate,
    /// The relay budget of this month is spent; other services go on.
    Relay,
    /// The monthly cap is reached: the node leaves the role until the month
    /// ends.
    Monthly,
}

/// Service traffic counted against [`Caps`] (LP-21-R68).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Usage {
    /// The start of the month counted.
    month: Timestamp,
    total: u64,
    relay: u64,
    /// Bytes the rate cap still allows now, and when that was reckoned.
    allowance: u64,
    reckoned: Timestamp,
}

impl Usage {
    /// Nothing used yet, in the month of `now`.
    #[must_use]
    pub fn new(now: Timestamp) -> Self {
        Self {
            month: month_start(now),
            total: 0,
            relay: 0,
            // Full: the first charge sets it to the rate cap's depth.
            allowance: u64::MAX,
            reckoned: now,
        }
    }

    /// Usage kept across a restart: the month counted and its totals.
    #[must_use]
    pub fn resume(month: Timestamp, total: u64, relay: u64, now: Timestamp) -> Self {
        let mut usage = Self::new(now);
        if month_start(month) == usage.month {
            usage.total = total;
            usage.relay = relay;
        }
        usage
    }

    /// The start of the month counted.
    #[must_use]
    pub const fn month(&self) -> Timestamp {
        self.month
    }

    /// Bytes of service traffic this month.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.total
    }

    /// Bytes relayed this month.
    #[must_use]
    pub const fn relayed(&self) -> u64 {
        self.relay
    }

    /// Start a new month if `now` is past the one counted.
    fn roll(&mut self, now: Timestamp) {
        let month = month_start(now);
        if month > self.month {
            self.month = month;
            self.total = 0;
            self.relay = 0;
        }
    }

    /// Whether the monthly cap is reached at `now` (LP-21-R68).
    pub fn full(&mut self, caps: &Caps, now: Timestamp) -> bool {
        self.roll(now);
        self.total >= caps.monthly
    }

    /// Count `bytes` of `service` traffic at `now`, or refuse them. A charge
    /// that would pass the monthly cap is refused and fills the month.
    ///
    /// # Errors
    ///
    /// The [`Refusal`] that applies, checked in the order monthly, relay,
    /// rate.
    pub fn charge(
        &mut self,
        caps: &Caps,
        service: Service,
        bytes: u64,
        now: Timestamp,
    ) -> Result<(), Refusal> {
        self.roll(now);
        let depth = caps.rate.saturating_mul(RATE_SPAN);
        let elapsed = now.saturating_sub(self.reckoned);
        self.allowance = self
            .allowance
            .saturating_add(elapsed.saturating_mul(caps.rate))
            .min(depth);
        self.reckoned = self.reckoned.max(now);
        let total = self.total.saturating_add(bytes);
        if total > caps.monthly {
            self.total = caps.monthly;
            return Err(Refusal::Monthly);
        }
        let relay = self.relay.saturating_add(bytes);
        if service == Service::Relay && relay > caps.relay() {
            return Err(Refusal::Relay);
        }
        if bytes > self.allowance {
            return Err(Refusal::Rate);
        }
        self.allowance -= bytes;
        self.total = total;
        if service == Service::Relay {
            self.relay = relay;
        }
        Ok(())
    }
}

/// The days since 1970-01-01 of the first day of month `m` (1–12) of year
/// `y`, in the proleptic Gregorian calendar.
const fn days_from_civil(y: i64, m: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The year and month (1–12) of the day `days` since 1970-01-01.
const fn civil_from_days(days: i64) -> (i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    (y, m)
}

/// The year and month (1–12) of the time `t`.
fn civil(t: Timestamp) -> (i64, i64) {
    // t / 86400 is below 2^48, so it always fits.
    civil_from_days(i64::try_from(t / 86_400).unwrap_or(i64::MAX))
}

/// The time at the start of month `m` of year `y`.
fn at(y: i64, m: i64) -> Timestamp {
    // A month that holds a time after 1970 starts after 1970.
    u64::try_from(days_from_civil(y, m)).unwrap_or(0) * 86_400
}

/// The start of the calendar month (UTC) that holds `t` (LP-21-R68).
#[must_use]
pub fn month_start(t: Timestamp) -> Timestamp {
    let (y, m) = civil(t);
    at(y, m)
}

/// The start of the calendar month (UTC) after the one that holds `t`.
#[must_use]
pub fn month_end(t: Timestamp) -> Timestamp {
    let (y, m) = civil(t);
    if m == 12 { at(y + 1, 1) } else { at(y, m + 1) }
}

/// A node's role (LP-21 §7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Client mode; no service for others (LP-21-R17).
    Leaf,
    /// Server mode while it gathers evidence of reachability, no other
    /// service (LP-21-R66).
    Candidate {
        /// When it became a candidate.
        since: Timestamp,
        /// When it was last reachable, if it has been since.
        reached: Option<Timestamp>,
    },
    /// Every anchor service (LP-21-R67).
    Anchor {
        /// When it was last reachable, or promoted.
        reached: Timestamp,
    },
}

impl Role {
    /// Whether the node runs its DHT in server mode.
    #[must_use]
    pub const fn serves_dht(&self) -> bool {
        !matches!(self, Self::Leaf)
    }

    /// Whether the node offers the anchor services: direct addresses in its
    /// endpoint record, shard provider records, relaying, mailboxes.
    #[must_use]
    pub const fn is_anchor(&self) -> bool {
        matches!(self, Self::Anchor { .. })
    }

    /// The role's name, for logs and vectors: `leaf`, `candidate` or
    /// `anchor`.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Leaf => "leaf",
            Self::Candidate { .. } => "candidate",
            Self::Anchor { .. } => "anchor",
        }
    }
}

/// Why the role changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// Leaf to candidate: every condition but reachability holds.
    Probe,
    /// To anchor: every condition holds.
    Promote,
    /// The operator's consent is off (LP-21-R61).
    Consent,
    /// On battery, or on a metered or unknown link (LP-21-R62).
    Power,
    /// The monthly cap is reached (LP-21-R68).
    Cap,
    /// Uptime fell below the genesis `min-uptime` less the margin
    /// (LP-21-R69).
    Uptime,
    /// Not directly reachable within the probation or the grace
    /// (LP-21-R66, R69).
    Unreachable,
}

impl Reason {
    /// The reason's name, for logs and vectors.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Probe => "probe",
            Self::Promote => "promote",
            Self::Consent => "consent",
            Self::Power => "power",
            Self::Cap => "cap",
            Self::Uptime => "uptime",
            Self::Unreachable => "unreachable",
        }
    }
}

/// What the network's genesis and the node's place in it say about the
/// role (LP-33 `anchor-rules`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// `anchors.any`: a devnet where any node may take the role with
    /// consent and caps alone (LP-21-R72).
    pub any: bool,
    /// `anchors.min-uptime`, per mille.
    pub min_uptime: u16,
    /// Whether the genesis bootstrap list names this node: it needs no
    /// uptime record (LP-21-R65).
    pub listed: bool,
    /// The times of the rules.
    pub timing: Timing,
}

/// What the node knows about itself at one moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    /// The operator's consent (LP-21-R61).
    pub consent: bool,
    /// On mains power over a link known not to be metered (LP-21-R62).
    pub mains: bool,
    /// [`Uptime::permille`].
    pub uptime: u16,
    /// [`Reach::sources`]: the node is directly reachable with at least
    /// [`GROUPS`].
    pub sources: usize,
    /// [`Usage::full`].
    pub full: bool,
}

/// A change of role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Change {
    /// The role left.
    pub from: Role,
    /// The role taken.
    pub to: Role,
    /// Why.
    pub reason: Reason,
}

/// The role, stepped by [`Machine::step`] (LP-21 §7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Machine {
    policy: Policy,
    role: Role,
    /// No candidacy or promotion before this time (LP-21-R70).
    hold_until: Timestamp,
    /// When the node was demoted for uptime or reachability, oldest first.
    demotions: Vec<Timestamp>,
}

impl Machine {
    /// A leaf under `policy`, with no hold-down.
    #[must_use]
    pub const fn new(policy: Policy) -> Self {
        Self::resume(policy, 0, Vec::new())
    }

    /// A leaf with the hold-down and the demotions kept across a restart
    /// (LP-21-R70).
    #[must_use]
    pub const fn resume(policy: Policy, hold_until: Timestamp, demotions: Vec<Timestamp>) -> Self {
        Self {
            policy,
            role: Role::Leaf,
            hold_until,
            demotions,
        }
    }

    /// The current role.
    #[must_use]
    pub const fn role(&self) -> Role {
        self.role
    }

    /// The end of the hold-down, to keep across a restart.
    #[must_use]
    pub const fn hold_until(&self) -> Timestamp {
        self.hold_until
    }

    /// The recent demotions for uptime or reachability, to keep across a
    /// restart.
    #[must_use]
    pub fn demotions(&self) -> &[Timestamp] {
        &self.demotions
    }

    fn change(&mut self, to: Role, reason: Reason) -> Change {
        let from = self.role;
        self.role = to;
        Change { from, to, reason }
    }

    /// Leave the role for a failed check, with a hold-down that doubles
    /// with each such demotion in the last [`HOLD_MEMORY`] seconds
    /// (LP-21-R70).
    fn demote(&mut self, reason: Reason, now: Timestamp) -> Change {
        self.demotions
            .retain(|&t| t <= now && t.saturating_add(HOLD_MEMORY) > now);
        let skip = self.demotions.len().saturating_sub(MAX_DEMOTIONS - 1);
        self.demotions.drain(..skip);
        self.demotions.push(now);
        let doublings = u32::try_from(self.demotions.len() - 1).unwrap_or(u32::MAX);
        let hold = self
            .policy
            .timing
            .hold
            .saturating_mul(1u64.checked_shl(doublings).unwrap_or(u64::MAX))
            .min(self.policy.timing.max_hold());
        self.hold_until = now.saturating_add(hold);
        self.change(Role::Leaf, reason)
    }

    /// Step the role at `now` given `status`; returns the change, if any.
    /// Call it at least every [`LIVE`] seconds and whenever consent, power
    /// or the link change.
    pub fn step(&mut self, now: Timestamp, status: &Status) -> Option<Change> {
        let p = self.policy;
        let leaf = self.role == Role::Leaf;
        let reachable = status.sources >= GROUPS;
        // Immediate demotions, with no hold-down (LP-21-R61, R62, R68).
        let stop = if !status.consent {
            Some(Reason::Consent)
        } else if !p.any && !status.mains {
            Some(Reason::Power)
        } else if status.full {
            Some(Reason::Cap)
        } else {
            None
        };
        if let Some(reason) = stop {
            return if leaf {
                None
            } else {
                Some(self.change(Role::Leaf, reason))
            };
        }
        if p.any {
            // LP-21-R72: consent and caps alone.
            return if leaf && now >= self.hold_until {
                Some(self.change(Role::Anchor { reached: now }, Reason::Promote))
            } else {
                None
            };
        }
        let uptime_ok = p.listed || status.uptime >= p.min_uptime;
        match self.role {
            Role::Leaf if now >= self.hold_until => Some(self.change(
                Role::Candidate {
                    since: now,
                    reached: reachable.then_some(now),
                },
                Reason::Probe,
            )),
            Role::Leaf => None,
            Role::Candidate { since, reached } => {
                let reached = if reachable { Some(now) } else { reached };
                self.role = Role::Candidate { since, reached };
                match reached {
                    None if now.saturating_sub(since) >= p.timing.probation => {
                        Some(self.demote(Reason::Unreachable, now))
                    }
                    Some(t) if now.saturating_sub(t) >= p.timing.grace => {
                        Some(self.demote(Reason::Unreachable, now))
                    }
                    Some(_) if reachable && uptime_ok => {
                        Some(self.change(Role::Anchor { reached: now }, Reason::Promote))
                    }
                    _ => None,
                }
            }
            Role::Anchor { reached } => {
                let reached = if reachable { now } else { reached };
                self.role = Role::Anchor { reached };
                if now.saturating_sub(reached) >= p.timing.grace {
                    Some(self.demote(Reason::Unreachable, now))
                } else if !p.listed && status.uptime < p.min_uptime.saturating_sub(MARGIN) {
                    Some(self.demote(Reason::Uptime, now))
                } else {
                    None
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
