//! The anchor role on a running node (LP-21 §7): measure uptime, read the
//! DHT driver's evidence of reachability and its traffic against the caps,
//! step the role and switch the DHT between client and server mode.
//!
//! The rules themselves are in [`love_proto::anchor`]. The caller still
//! owns the rest of LP-21-R67: on a change of role it publishes an endpoint
//! record with or without direct addresses, starts or stops publishing
//! shard provider records, and starts or stops relaying and taking data
//! for others.

pub use love_proto::anchor::{
    Caps, Change, LIVE, Machine, Policy, Reason, Refusal, Role, Service, Status, Timing, Uptime,
    Usage,
};
use love_proto::records::Timestamp;

use crate::dht::{Driver, Mode, Wire};

/// A node's anchor role: its uptime record and its role.
#[derive(Clone, Debug)]
pub struct Anchor {
    uptime: Uptime,
    machine: Machine,
}

impl Anchor {
    /// A leaf with no uptime record and no hold-down.
    #[must_use]
    pub const fn new(policy: Policy) -> Self {
        Self {
            uptime: Uptime::new(policy.timing.window),
            machine: Machine::new(policy),
        }
    }

    /// A leaf that resumes the uptime record, the hold-down and the recent
    /// demotions it kept across a restart (LP-21-R63, R70).
    #[must_use]
    pub fn resume(
        policy: Policy,
        intervals: &[(Timestamp, Timestamp)],
        last: Option<(Timestamp, bool)>,
        hold_until: Timestamp,
        demotions: Vec<Timestamp>,
    ) -> Self {
        Self {
            uptime: Uptime::resume(policy.timing.window, intervals, last),
            machine: Machine::resume(policy, hold_until, demotions),
        }
    }

    /// The uptime record, to keep across restarts.
    #[must_use]
    pub const fn uptime(&self) -> &Uptime {
        &self.uptime
    }

    /// The role and its hold-down, to keep across restarts.
    #[must_use]
    pub const fn machine(&self) -> &Machine {
        &self.machine
    }

    /// The current role.
    #[must_use]
    pub const fn role(&self) -> Role {
        self.machine.role()
    }

    /// Observe the node and step its role, at least every [`LIVE`] seconds
    /// and whenever consent, power or the link change: the node is up if
    /// it exchanged an authenticated message within the last [`LIVE`]
    /// seconds (LP-21-R63). `consent` is the operator's consent
    /// (LP-21-R61), `mains` whether the node knows it runs on mains power
    /// over a link that is not metered (LP-21-R62). Switches the DHT to the
    /// role's mode and returns the change, if any.
    pub fn tick<W: Wire>(&mut self, dht: &Driver<W>, consent: bool, mains: bool) -> Option<Change> {
        let now = dht.now();
        let up = dht
            .last_exchange()
            .is_some_and(|t| t <= now && now - t <= LIVE);
        self.uptime.observe(now, up);
        let status = Status {
            consent,
            mains,
            uptime: self.uptime.permille(now),
            sources: dht.sources(),
            // A node without caps may not serve (LP-21-R68).
            full: dht.full() || dht.used().is_none(),
        };
        let change = self.machine.step(now, &status);
        dht.set_mode(if self.machine.role().serves_dht() {
            Mode::Server
        } else {
            Mode::Client
        });
        change
    }
}

#[cfg(test)]
mod tests;
