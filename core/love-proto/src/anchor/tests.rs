//! The anchor role (LP-21 §7).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::*;

const T0: Timestamp = 1_800_000_000;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn policy() -> Policy {
    Policy {
        any: false,
        min_uptime: 900,
        listed: false,
        timing: Timing::NETWORK,
    }
}

fn ok() -> Status {
    Status {
        consent: true,
        mains: true,
        uptime: 1000,
        sources: GROUPS,
        full: false,
    }
}

/// Observe the node up every `step` seconds from `from` to `to`.
fn run(u: &mut Uptime, from: Timestamp, to: Timestamp, step: u64, up: bool) {
    let mut t = from;
    while t <= to {
        u.observe(t, up);
        t += step;
    }
}

#[test]
fn timing_bounds_devnet_times() {
    // spec: LP-21-R71
    assert_eq!(
        Timing::devnet(600, 60, 60, 60),
        Some(Timing {
            window: 600,
            probation: 60,
            grace: 60,
            hold: 60
        })
    );
    assert_eq!(
        Timing::devnet(WINDOW, PROBATION, GRACE, HOLD),
        Some(Timing::NETWORK)
    );
    assert_eq!(Timing::devnet(599, 60, 60, 60), None);
    assert_eq!(Timing::devnet(WINDOW + 1, 60, 60, 60), None);
    assert_eq!(Timing::devnet(600, 59, 60, 60), None);
    assert_eq!(Timing::devnet(600, PROBATION + 1, 60, 60), None);
    assert_eq!(Timing::devnet(600, 60, 59, 60), None);
    assert_eq!(Timing::devnet(600, 60, GRACE + 1, 60), None);
    assert_eq!(Timing::devnet(600, 60, 60, 59), None);
    assert_eq!(Timing::devnet(600, 60, 60, HOLD + 1), None);
    assert_eq!(Timing::NETWORK.max_hold(), MAX_HOLD);
    assert_eq!(Timing::devnet(600, 60, 60, 60).unwrap().max_hold(), 1440);
}

#[test]
fn uptime_counts_live_gaps_only() {
    // spec: LP-21-R63
    let mut u = Uptime::new(10_000);
    assert_eq!(u.permille(T0), 0);
    u.observe(T0, true);
    assert_eq!(u.up(T0), 0);
    u.observe(T0 + LIVE, true);
    assert_eq!(u.up(T0 + LIVE), LIVE);
    assert_eq!(u.intervals(), &[(T0, T0 + LIVE)]);
    // A gap longer than LIVE counts as down.
    u.observe(T0 + 2 * LIVE + 1, true);
    assert_eq!(u.up(T0 + 2 * LIVE + 1), LIVE);
    // Contiguous observations extend one interval.
    u.observe(T0 + 2 * LIVE + 101, true);
    u.observe(T0 + 2 * LIVE + 201, true);
    assert_eq!(
        u.intervals(),
        &[(T0, T0 + LIVE), (T0 + 2 * LIVE + 1, T0 + 2 * LIVE + 201)]
    );
    // Down observations credit nothing, before or after.
    u.observe(T0 + 2 * LIVE + 301, false);
    u.observe(T0 + 2 * LIVE + 401, true);
    assert_eq!(u.up(T0 + 2 * LIVE + 401), LIVE + 200);
    assert_eq!(u.last(), Some((T0 + 2 * LIVE + 401, true)));
    // Same time or a clock that went back credits nothing.
    u.observe(T0 + 2 * LIVE + 401, true);
    u.observe(T0 + 100, true);
    assert_eq!(u.up(T0 + 2 * LIVE + 401), LIVE + 200);
    // Time counted before the clock went back counts once.
    u.observe(T0 + 160, true);
    assert_eq!(u.up(T0 + 2 * LIVE + 401), LIVE + 200);
    // Past the last interval it counts again.
    u.observe(T0 + 2 * LIVE + 351, true);
    u.observe(T0 + 2 * LIVE + 451, true);
    assert_eq!(u.up(T0 + 2 * LIVE + 451), LIVE + 300);
}

#[test]
fn uptime_is_a_share_of_the_window() {
    // spec: LP-21-R63
    let mut u = Uptime::new(WINDOW);
    run(&mut u, T0, T0 + WINDOW, 60, true);
    assert_eq!(u.permille(T0 + WINDOW), 1000);
    // Time before the first observation counts as down.
    let mut fresh = Uptime::new(WINDOW);
    run(&mut fresh, T0, T0 + WINDOW / 2, 60, true);
    assert_eq!(fresh.permille(T0 + WINDOW / 2), 500);
    // A day off in the window.
    run(&mut u, T0 + WINDOW + 86_400, T0 + 2 * WINDOW, 60, true);
    assert_eq!(u.permille(T0 + 2 * WINDOW), 857);
    // Intervals that left the window are pruned and clipped.
    assert!(u.intervals().iter().all(|&(_, e)| e > T0 + WINDOW));
    assert_eq!(u.up(T0 + 2 * WINDOW + 60), WINDOW - 86_400);
    assert_eq!(u.up(T0 + 2 * WINDOW + 86_460), WINDOW - 86_400 - 60);
    // Rounded down; never above 1000.
    let mut one = Uptime::new(3);
    one.observe(T0, true);
    one.observe(T0 + 1, true);
    assert_eq!(one.permille(T0 + 1), 333);
    assert_eq!(Uptime::new(0).permille(T0), 0);
    let over = Uptime::resume(1, &[(T0, T0 + 10)], None);
    assert_eq!(over.permille(T0 + 10), 1000);
}

#[test]
fn uptime_bounds_and_resumes() {
    // spec: LP-21-R63
    let mut u = Uptime::new(WINDOW);
    // Alternate up and down so that every interval stands alone.
    for i in 0..(u64::try_from(MAX_INTERVALS).unwrap() + 10) {
        u.observe(T0 + 4 * i, true);
        u.observe(T0 + 4 * i + 1, true);
        u.observe(T0 + 4 * i + 2, false);
    }
    assert_eq!(u.intervals().len(), MAX_INTERVALS);
    assert_eq!(u.intervals()[0], (T0 + 40, T0 + 41));
    let back = Uptime::resume(WINDOW, u.intervals(), u.last());
    assert_eq!(back, u);
    // Out of order, overlapping or empty intervals are dropped.
    let messy = Uptime::resume(
        100,
        &[(5, 10), (8, 12), (10, 10), (10, 20), (3, 4)],
        Some((20, true)),
    );
    assert_eq!(messy.intervals(), &[(5, 10), (10, 20)]);
    assert_eq!(messy.last(), Some((20, true)));
    // Too many: the oldest go.
    let many: Vec<_> = (0..u64::try_from(MAX_INTERVALS).unwrap() + 3)
        .map(|i| (2 * i, 2 * i + 1))
        .collect();
    let kept = Uptime::resume(WINDOW, &many, None);
    assert_eq!(kept.intervals().len(), MAX_INTERVALS);
    assert_eq!(kept.intervals()[0], (6, 7));
}

#[test]
fn reach_needs_three_unsolicited_direct_groups() {
    // spec: LP-21-R64
    let mut r = Reach::new(false);
    assert!(r.accepted(ip("198.51.100.1"), true, None, T0));
    assert!(r.accepted(ip("203.0.113.1"), true, None, T0));
    assert!(!r.reachable(T0));
    // One ASN group counts once: same /16, no table.
    assert!(r.accepted(ip("203.0.114.1"), true, None, T0));
    assert_eq!(r.sources(T0), 2);
    // Relayed connections are no evidence.
    assert!(!r.accepted(ip("192.0.2.1"), false, None, T0));
    assert!(!r.reachable(T0));
    assert!(r.accepted(ip("192.0.2.1"), true, None, T0 + 1));
    assert!(r.reachable(T0 + 1));
    assert_eq!(r.sources(T0 + 1), 3);
    // Evidence expires after REACH_WINDOW, and future evidence is not yet.
    assert!(r.reachable(T0 + REACH_WINDOW - 1));
    assert!(!r.reachable(T0 + REACH_WINDOW));
    assert_eq!(r.sources(T0 - 1), 0);
}

#[test]
fn reach_uses_the_asn_table() {
    // spec: LP-21-R64
    let mut r = Reach::new(false);
    r.accepted(ip("198.51.100.1"), true, Some(64_500), T0);
    r.accepted(ip("203.0.113.1"), true, Some(64_500), T0);
    r.accepted(ip("192.0.2.1"), true, Some(64_500), T0);
    assert_eq!(r.sources(T0), 1);
    r.accepted(ip("2001:db8::1"), true, Some(64_501), T0);
    r.accepted(ip("::ffff:192.0.2.9"), true, Some(64_502), T0);
    assert!(r.reachable(T0));
}

#[test]
fn reach_ignores_addresses_it_contacted() {
    // spec: LP-21-R64
    let mut r = Reach::new(false);
    r.sent(ip("198.51.100.1"), T0);
    // The mapped form is the same address.
    r.sent(ip("::ffff:203.0.113.1"), T0);
    assert!(!r.accepted(ip("198.51.100.1"), true, None, T0 + FRESH));
    assert!(!r.accepted(ip("203.0.113.1"), true, None, T0 + 1));
    assert!(r.accepted(ip("198.51.100.1"), true, None, T0 + FRESH + 1));
    // A send dated after the connection (a clock that went back) counts
    // as recent.
    r.sent(ip("192.0.2.1"), T0 + 5000);
    assert!(!r.accepted(ip("192.0.2.1"), true, None, T0 + 2000));
}

#[test]
fn reach_exempt_addresses_count_on_devnets_only() {
    // spec: LP-21-R64
    // spec: LP-21-R71
    let mut net = Reach::new(false);
    assert!(!net.accepted(ip("192.168.1.2"), true, None, T0));
    assert!(!net.accepted(IpAddr::V6(Ipv6Addr::LOCALHOST), true, None, T0));
    assert_eq!(net.sources(T0), 0);
    let mut dev = Reach::new(true);
    for host in 2..5 {
        assert!(dev.accepted(IpAddr::V4(Ipv4Addr::new(192, 168, 1, host)), true, None, T0));
    }
    assert!(dev.reachable(T0));
    // Switching forgets the evidence, not the addresses sent to.
    dev.sent(ip("198.51.100.9"), T0);
    dev.set_devnet(false);
    assert_eq!(dev.sources(T0), 0);
    assert!(!dev.accepted(ip("198.51.100.9"), true, None, T0));
    assert!(dev.accepted(ip("203.0.113.9"), true, None, T0));
    assert!(!dev.accepted(ip("192.168.1.9"), true, None, T0));
}

#[test]
fn reach_is_bounded() {
    // spec: LP-21-R64
    let mut r = Reach::new(false);
    // Fill the sent map: old entries are pruned first.
    for i in 0..u32::try_from(MAX_SENT).unwrap() {
        r.sent(IpAddr::V4(Ipv4Addr::from(0x0b00_0000 + i)), T0);
    }
    r.sent(ip("198.51.100.200"), T0 + FRESH + 1);
    assert!(r.accepted(ip("203.0.113.1"), true, None, T0 + FRESH + 1));
    assert_eq!(r.sent.len(), 1);
    // Fresh entries cannot be pruned: the node goes blind for FRESH.
    for i in 0..u32::try_from(MAX_SENT).unwrap() {
        r.sent(IpAddr::V4(Ipv4Addr::from(0x0c00_0000 + i)), T0 + 2000);
    }
    r.sent(ip("198.51.100.201"), T0 + 2000);
    assert!(!r.accepted(ip("192.0.2.1"), true, None, T0 + 2000 + FRESH - 1));
    assert!(r.accepted(ip("192.0.2.1"), true, None, T0 + 2000 + FRESH));
    // At most MAX_EVIDENCE sources; known ones still refresh.
    let mut e = Reach::new(false);
    for i in 0..(u8::try_from(MAX_EVIDENCE).unwrap() + 5) {
        e.accepted(IpAddr::V4(Ipv4Addr::new(20 + i, 0, 0, 1)), true, None, T0);
    }
    assert_eq!(e.sources(T0), MAX_EVIDENCE);
    e.accepted(ip("20.0.0.9"), true, None, T0 + 10);
    assert_eq!(e.evidence[&Source::Group(Asn::V4([20, 0]))], T0 + 10);
    // Old evidence makes room.
    e.accepted(ip("150.0.0.1"), true, None, T0 + REACH_WINDOW);
    assert_eq!(e.sources(T0 + REACH_WINDOW), 2);
}

#[test]
fn caps_fit_storage() {
    // spec: LP-21-R68
    let caps = Caps {
        storage: 100,
        rate: 10,
        monthly: 1000,
    };
    assert!(caps.fits(40, 60));
    assert!(!caps.fits(40, 61));
    assert!(!caps.fits(u64::MAX, 1));
    assert_eq!(caps.relay(), 500);
}

#[test]
fn months_are_calendar_months_in_utc() {
    // spec: LP-21-R68
    // 2027-01-15 → 2027-01-01 and 2027-02-01.
    assert_eq!(month_start(1_800_000_000), 1_798_761_600);
    assert_eq!(month_end(1_800_000_000), 1_801_440_000);
    // December rolls into the next year.
    assert_eq!(month_start(1_797_000_000), 1_796_083_200);
    assert_eq!(month_end(1_797_000_000), 1_798_761_600);
    // A leap February.
    assert_eq!(month_end(1_833_000_000), 1_835_481_600);
    assert_eq!(month_start(0), 0);
    assert_eq!(month_end(0), 2_678_400);
    assert_eq!(month_start(951_782_400), 949_363_200);
    assert_eq!(month_end(951_782_399), 951_868_800);
    assert_eq!(month_start(951_868_800), 951_868_800);
}

#[test]
fn usage_enforces_rate_relay_and_month() {
    // spec: LP-21-R68
    let caps = Caps {
        storage: 0,
        rate: 100,
        monthly: 3000,
    };
    let mut u = Usage::new(T0);
    assert_eq!(u.month(), month_start(T0));
    // The bucket starts full: RATE_SPAN seconds of the rate.
    assert_eq!(u.charge(&caps, Service::Other, 1000, T0), Ok(()));
    assert_eq!(u.charge(&caps, Service::Other, 1, T0), Err(Refusal::Rate));
    assert_eq!(u.charge(&caps, Service::Relay, 100, T0 + 1), Ok(()));
    assert_eq!(
        u.charge(&caps, Service::Other, 1, T0 + 1),
        Err(Refusal::Rate)
    );
    assert_eq!((u.total(), u.relayed()), (1100, 100));
    // Refills cap at the depth.
    assert_eq!(u.charge(&caps, Service::Relay, 1000, T0 + 100), Ok(()));
    assert_eq!(
        u.charge(&caps, Service::Relay, 1, T0 + 100),
        Err(Refusal::Rate)
    );
    // The relay budget is half the month.
    assert_eq!(
        u.charge(&caps, Service::Relay, 401, T0 + 200),
        Err(Refusal::Relay)
    );
    assert_eq!(u.charge(&caps, Service::Relay, 400, T0 + 200), Ok(()));
    assert_eq!(u.relayed(), 1500);
    assert!(!u.full(&caps, T0 + 300));
    assert_eq!(u.charge(&caps, Service::Other, 500, T0 + 300), Ok(()));
    // A charge that would pass the month fills it.
    assert_eq!(
        u.charge(&caps, Service::Other, 2000, T0 + 400),
        Err(Refusal::Monthly)
    );
    assert!(u.full(&caps, T0 + 400));
    assert_eq!(
        u.charge(&caps, Service::Other, 1, T0 + 500),
        Err(Refusal::Monthly)
    );
    // A new month starts afresh.
    let next = month_end(T0);
    assert!(!u.full(&caps, next));
    assert_eq!((u.total(), u.relayed(), u.month()), (0, 0, next));
    assert_eq!(u.charge(&caps, Service::Other, 10, next), Ok(()));
    // A clock that went back refills nothing.
    assert_eq!(u.charge(&caps, Service::Other, 990, next - 50), Ok(()));
    assert_eq!(
        u.charge(&caps, Service::Other, 1, next - 50),
        Err(Refusal::Rate)
    );
    assert_eq!(u.month(), next);
}

#[test]
fn usage_resumes_within_its_month() {
    // spec: LP-21-R68
    let u = Usage::resume(T0 - 100, 500, 200, T0);
    assert_eq!((u.total(), u.relayed()), (500, 200));
    let old = Usage::resume(month_start(T0) - 1, 500, 200, T0);
    assert_eq!((old.total(), old.relayed()), (0, 0));
}

#[test]
fn roles_have_names_and_services() {
    // spec: LP-21-R60
    // spec: LP-21-R67
    let candidate = Role::Candidate {
        since: 0,
        reached: None,
    };
    let anchor = Role::Anchor { reached: 0 };
    assert_eq!(
        [Role::Leaf.name(), candidate.name(), anchor.name()],
        ["leaf", "candidate", "anchor"]
    );
    assert!(!Role::Leaf.serves_dht() && candidate.serves_dht() && anchor.serves_dht());
    assert!(!Role::Leaf.is_anchor() && !candidate.is_anchor() && anchor.is_anchor());
    let names: Vec<_> = [
        Reason::Probe,
        Reason::Promote,
        Reason::Consent,
        Reason::Power,
        Reason::Cap,
        Reason::Uptime,
        Reason::Unreachable,
    ]
    .iter()
    .map(Reason::name)
    .collect();
    assert_eq!(
        names,
        [
            "probe",
            "promote",
            "consent",
            "power",
            "cap",
            "uptime",
            "unreachable"
        ]
    );
}

#[test]
fn promotion_needs_every_condition() {
    // spec: LP-21-R60
    // spec: LP-21-R65
    // spec: LP-21-R66
    let mut m = Machine::new(policy());
    assert_eq!(m.role(), Role::Leaf);
    // Unreachable and short of uptime: candidate only.
    let low = Status {
        uptime: 899,
        sources: 0,
        ..ok()
    };
    let c = m.step(T0, &low).unwrap();
    assert_eq!(
        (c.from, c.to, c.reason),
        (
            Role::Leaf,
            Role::Candidate {
                since: T0,
                reached: None
            },
            Reason::Probe
        )
    );
    assert_eq!(m.step(T0 + 60, &low), None);
    // Reachable now, uptime still short: stays a candidate.
    let reach = Status {
        sources: GROUPS,
        ..low
    };
    assert_eq!(m.step(T0 + 120, &reach), None);
    assert_eq!(
        m.role(),
        Role::Candidate {
            since: T0,
            reached: Some(T0 + 120)
        }
    );
    // Reached once, past the probation, still within the grace.
    let lost = Status { sources: 0, ..low };
    let t = T0 + 120 + GRACE - 1;
    assert_eq!(m.step(t, &lost), None);
    // Reachable again, uptime still short.
    assert_eq!(m.step(t + 10, &reach), None);
    // Uptime met, but not reachable at this moment: no promotion yet.
    let up = Status {
        uptime: 900,
        sources: 0,
        ..ok()
    };
    assert_eq!(m.step(t + 20, &up), None);
    let c = m.step(t + 30, &ok()).unwrap();
    assert_eq!(
        (c.to, c.reason),
        (Role::Anchor { reached: t + 30 }, Reason::Promote)
    );
    assert_eq!(m.step(t + 40, &ok()), None);
}

#[test]
fn reachable_leaf_starts_reached() {
    // spec: LP-21-R66
    let mut m = Machine::new(policy());
    let short = Status { uptime: 0, ..ok() };
    m.step(T0, &short);
    assert_eq!(
        m.role(),
        Role::Candidate {
            since: T0,
            reached: Some(T0)
        }
    );
}

#[test]
fn listed_nodes_need_no_uptime() {
    // spec: LP-21-R65
    let mut m = Machine::new(Policy {
        listed: true,
        ..policy()
    });
    let fresh = Status { uptime: 0, ..ok() };
    m.step(T0, &fresh);
    assert!(m.step(T0 + 1, &fresh).unwrap().to.is_anchor());
    // Nor are they demoted for it.
    assert_eq!(m.step(T0 + 2, &fresh), None);
}

#[test]
fn probation_ends_and_holds_down() {
    // spec: LP-21-R66
    // spec: LP-21-R70
    let mut m = Machine::new(policy());
    let unreach = Status { sources: 0, ..ok() };
    m.step(T0, &unreach);
    assert_eq!(m.step(T0 + PROBATION - 1, &unreach), None);
    let c = m.step(T0 + PROBATION, &unreach).unwrap();
    assert_eq!((c.to, c.reason), (Role::Leaf, Reason::Unreachable));
    assert_eq!(m.hold_until(), T0 + PROBATION + HOLD);
    assert_eq!(m.demotions(), &[T0 + PROBATION]);
    // Held down: no candidacy until the hold ends.
    assert_eq!(m.step(T0 + PROBATION + HOLD - 1, &ok()), None);
    assert!(m.step(T0 + PROBATION + HOLD, &ok()).is_some());
}

#[test]
fn candidate_loses_reach_after_grace() {
    // spec: LP-21-R69
    let mut m = Machine::new(policy());
    let short = Status { uptime: 0, ..ok() };
    m.step(T0, &short);
    let lost = Status {
        sources: 0,
        ..short
    };
    assert_eq!(m.step(T0 + GRACE - 1, &lost), None);
    let c = m.step(T0 + GRACE, &lost).unwrap();
    assert_eq!(c.reason, Reason::Unreachable);
}

#[test]
fn anchors_demote_with_hysteresis() {
    // spec: LP-21-R69
    let mut m = Machine::new(policy());
    m.step(T0, &ok());
    m.step(T0 + 1, &ok());
    assert!(m.role().is_anchor());
    // Below min-uptime but within the margin: stays.
    let dip = Status {
        uptime: 900 - MARGIN,
        ..ok()
    };
    assert_eq!(m.step(T0 + 2, &dip), None);
    let low = Status {
        uptime: 900 - MARGIN - 1,
        ..ok()
    };
    let c = m.step(T0 + 3, &low).unwrap();
    assert_eq!((c.to, c.reason), (Role::Leaf, Reason::Uptime));
    // Unreachable for less than the grace: stays; then leaves.
    let mut m = Machine::new(policy());
    m.step(T0, &ok());
    m.step(T0 + 1, &ok());
    let lost = Status { sources: 0, ..ok() };
    assert_eq!(m.step(T0 + GRACE, &lost), None);
    assert_eq!(m.step(T0 + 1 + GRACE - 1, &lost), None);
    // Reachable again resets the grace.
    assert_eq!(m.step(T0 + 1000, &ok()), None);
    assert_eq!(m.step(T0 + 1000 + GRACE - 1, &lost), None);
    let c = m.step(T0 + 1000 + GRACE, &lost).unwrap();
    assert_eq!(c.reason, Reason::Unreachable);
    // An anchor with min-uptime below the margin is never demoted for it.
    let mut m = Machine::new(Policy {
        min_uptime: 10,
        ..policy()
    });
    let zero = Status { uptime: 10, ..ok() };
    m.step(T0, &zero);
    m.step(T0 + 1, &zero);
    assert_eq!(m.step(T0 + 2, &Status { uptime: 0, ..ok() }), None);
}

#[test]
fn hold_down_doubles_and_resumes() {
    // spec: LP-21-R70
    let mut m = Machine::new(policy());
    let unreach = Status { sources: 0, ..ok() };
    let mut t = T0;
    let mut holds = Vec::new();
    for _ in 0..8 {
        m.step(t, &unreach);
        t += PROBATION;
        m.step(t, &unreach);
        holds.push(m.hold_until() - t);
        t = m.hold_until();
    }
    assert_eq!(
        holds,
        [3600, 7200, 14_400, 28_800, 57_600, 86_400, 86_400, 86_400]
    );
    assert_eq!(m.demotions().len(), MAX_DEMOTIONS.min(holds.len()));
    // Demotions older than HOLD_MEMORY are forgotten; future ones too.
    let mut m = Machine::resume(policy(), 0, vec![T0, T0 + 10, T0 + 99_999_999]);
    m.step(T0 + HOLD_MEMORY + 5, &unreach);
    m.step(T0 + HOLD_MEMORY + 5 + PROBATION, &unreach);
    assert_eq!(m.demotions(), &[T0 + HOLD_MEMORY + 5 + PROBATION]);
    assert_eq!(m.hold_until(), T0 + HOLD_MEMORY + 5 + PROBATION + HOLD);
    // A demotion exactly HOLD_MEMORY ago is forgotten.
    let mut m = Machine::resume(policy(), 0, vec![T0]);
    m.step(T0 + HOLD_MEMORY - PROBATION, &unreach);
    m.step(T0 + HOLD_MEMORY, &unreach);
    assert_eq!(m.demotions(), &[T0 + HOLD_MEMORY]);
    assert_eq!(m.hold_until(), T0 + HOLD_MEMORY + HOLD);
    // A kept hold-down survives a restart.
    let mut m = Machine::resume(policy(), T0 + 100, vec![]);
    assert_eq!(m.step(T0 + 99, &ok()), None);
    assert!(m.step(T0 + 100, &ok()).is_some());
    // At most MAX_DEMOTIONS remembered.
    let many: Vec<_> = (0..20).map(|i| T0 + i).collect();
    let mut m = Machine::resume(policy(), 0, many);
    m.step(T0 + 100, &unreach);
    m.step(T0 + 100 + PROBATION, &unreach);
    assert_eq!(m.demotions().len(), MAX_DEMOTIONS);
    assert_eq!(m.hold_until(), T0 + 100 + PROBATION + MAX_HOLD);
}

#[test]
fn consent_power_and_caps_demote_at_once() {
    // spec: LP-21-R61
    // spec: LP-21-R62
    // spec: LP-21-R68
    for (status, reason) in [
        (
            Status {
                consent: false,
                ..ok()
            },
            Reason::Consent,
        ),
        (
            Status {
                mains: false,
                ..ok()
            },
            Reason::Power,
        ),
        (Status { full: true, ..ok() }, Reason::Cap),
    ] {
        // A leaf stays a leaf.
        let mut m = Machine::new(policy());
        assert_eq!(m.step(T0, &status), None);
        assert_eq!(m.role(), Role::Leaf);
        // A candidate and an anchor leave at once, with no hold-down.
        m.step(T0, &ok());
        let c = m.step(T0 + 1, &status).unwrap();
        assert_eq!((c.to, c.reason), (Role::Leaf, reason));
        m.step(T0 + 2, &ok());
        m.step(T0 + 3, &ok());
        assert!(m.role().is_anchor());
        let c = m.step(T0 + 4, &status).unwrap();
        assert_eq!((c.to, c.reason), (Role::Leaf, reason));
        assert_eq!(m.hold_until(), 0);
    }
}

#[test]
fn any_devnets_need_consent_and_caps_only() {
    // spec: LP-21-R72
    let mut m = Machine::new(Policy {
        any: true,
        ..policy()
    });
    let phone = Status {
        consent: true,
        mains: false,
        uptime: 0,
        sources: 0,
        full: false,
    };
    let c = m.step(T0, &phone).unwrap();
    assert_eq!(
        (c.to, c.reason),
        (Role::Anchor { reached: T0 }, Reason::Promote)
    );
    assert_eq!(m.step(T0 + GRACE * 10, &phone), None);
    let c = m
        .step(
            T0 + GRACE * 10 + 1,
            &Status {
                consent: false,
                ..phone
            },
        )
        .unwrap();
    assert_eq!(c.reason, Reason::Consent);
    m.step(T0 + GRACE * 10 + 2, &phone);
    let c = m
        .step(
            T0 + GRACE * 10 + 3,
            &Status {
                full: true,
                ..phone
            },
        )
        .unwrap();
    assert_eq!(c.reason, Reason::Cap);
    // A kept hold-down still applies.
    let mut m = Machine::resume(
        Policy {
            any: true,
            ..policy()
        },
        T0 + 10,
        vec![],
    );
    assert_eq!(m.step(T0, &phone), None);
    assert!(m.step(T0 + 10, &phone).is_some());
}

#[test]
fn civil_months_round_trip() {
    // spec: LP-21-R68
    let mut before = (1969, 12);
    for y in 1970..2500 {
        for m in 1..=12 {
            let day = days_from_civil(y, m);
            assert_eq!(civil_from_days(day), (y, m));
            assert_eq!(civil_from_days(day - 1), before);
            before = (y, m);
        }
    }
}

#[test]
fn uptime_counts_nothing_twice_or_empty() {
    // spec: LP-21-R63
    let mut u = Uptime::new(WINDOW);
    u.observe(T0, true);
    u.observe(T0, true);
    assert_eq!(u.intervals(), &[]);
    u.observe(T0 + 100, true);
    u.observe(T0 + 200, true);
    assert_eq!(u.intervals(), &[(T0, T0 + 200)]);
    // After a clock that went back, the counted time is not counted again.
    u.observe(T0 + 150, true);
    u.observe(T0 + 200, true);
    assert_eq!(u.intervals(), &[(T0, T0 + 200)]);
    u.observe(T0 + 250, true);
    assert_eq!(u.intervals(), &[(T0, T0 + 250)]);
}
