//! The anchor role on a driver over an in-memory wire, on native targets
//! only, as the driver's own tests are.
#![cfg(not(target_arch = "wasm32"))]

use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use love_proto::dht::{Contact, Request, Response};

use super::*;
use crate::{
    Error,
    dht::{Answer, NoAsn, NoRules},
};

const T0: u64 = 1_800_000_000;

/// Every contact answers a ping from its first address.
struct Pong;

impl Wire for Pong {
    async fn send(&self, to: &Contact, _: &[u8]) -> Result<Answer, Error> {
        Ok(Answer {
            response: Response::Pong.encode(),
            from: Some(to.addrs[0]),
        })
    }
}

fn setup() -> (Driver<Pong>, Arc<AtomicU64>) {
    let time = Arc::new(AtomicU64::new(T0));
    let clock = Arc::clone(&time);
    let dht = Driver::new(
        Pong,
        [0; 32],
        Mode::Client,
        Box::new(NoAsn),
        Box::new(NoRules),
        Box::new(move || clock.load(Ordering::Relaxed)),
    );
    dht.set_caps(Some(roomy()));
    (dht, time)
}

fn roomy() -> Caps {
    Caps {
        storage: 1 << 30,
        rate: 1 << 30,
        monthly: 1 << 40,
    }
}

fn policy() -> Policy {
    Policy {
        any: false,
        min_uptime: 900,
        listed: false,
        timing: Timing::devnet(600, 900, 60, 60).unwrap(),
    }
}

fn server(n: u8) -> Contact {
    Contact {
        node: [n; 32],
        ep: [n; 32],
        addrs: vec![SocketAddr::from(([60, n, 1, 1], 7000))],
    }
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[tokio::test]
async fn promotes_and_switches_modes() {
    // spec: LP-21-R63, LP-21-R64, LP-21-R65, LP-21-R66, LP-21-R67
    let (dht, time) = setup();
    let mut a = Anchor::new(policy());
    assert_eq!(a.role(), Role::Leaf);
    // Candidate at once: server mode.
    let c = a.tick(&dht, true, true).unwrap();
    assert_eq!(c.reason, Reason::Probe);
    assert_eq!(dht.mode(), Mode::Server);
    // Up while it exchanges messages: a server answers every minute.
    for _ in 0..10 {
        time.fetch_add(60, Ordering::Relaxed);
        dht.request(&server(1), &Request::Ping).await.unwrap();
        assert_eq!(a.tick(&dht, true, true), None);
    }
    assert_eq!(a.uptime().permille(dht.now()), 900);
    // Unsolicited direct connections from three groups; the server it
    // asked does not count.
    assert!(!dht.accepted(ip("60.1.1.1"), true));
    for peer in ["198.51.100.1", "203.0.113.1", "192.0.2.1"] {
        assert!(dht.accepted(ip(peer), true));
    }
    let c = a.tick(&dht, true, true).unwrap();
    assert_eq!(c.reason, Reason::Promote);
    assert!(a.role().is_anchor());
    assert_eq!(dht.mode(), Mode::Server);
    assert_eq!(a.machine().role(), a.role());
}

#[tokio::test]
async fn demotes_on_cap_consent_and_silence() {
    // spec: LP-21-R61, LP-21-R63, LP-21-R68, LP-21-R69
    let (dht, time) = setup();
    let mut a = Anchor::new(Policy {
        listed: true,
        ..policy()
    });
    for peer in ["198.51.100.1", "203.0.113.1", "192.0.2.1"] {
        dht.accepted(ip(peer), true);
    }
    a.tick(&dht, true, true);
    assert!(a.tick(&dht, true, true).unwrap().to.is_anchor());
    // The month fills: leaf, client mode.
    dht.set_caps(Some(Caps {
        storage: 0,
        rate: 1000,
        monthly: 100,
    }));
    assert_eq!(dht.charge(Service::Other, 101), Err(Refusal::Monthly));
    let c = a.tick(&dht, true, true).unwrap();
    assert_eq!(c.reason, Reason::Cap);
    assert_eq!(dht.mode(), Mode::Client);
    dht.set_caps(Some(roomy()));
    // Consent off while a candidate.
    assert_eq!(a.tick(&dht, true, true).unwrap().reason, Reason::Probe);
    assert_eq!(a.tick(&dht, false, true).unwrap().reason, Reason::Consent);
    assert_eq!(dht.mode(), Mode::Client);
    // Not up without a recent exchange, nor with one dated in the future.
    let (quiet, clock) = setup();
    let mut b = Anchor::new(policy());
    b.tick(&quiet, true, true);
    clock.fetch_add(60, Ordering::Relaxed);
    b.tick(&quiet, true, true);
    assert_eq!(b.uptime().up(quiet.now()), 0);
    quiet.request(&server(1), &Request::Ping).await.unwrap();
    clock.fetch_sub(30, Ordering::Relaxed);
    b.tick(&quiet, true, true);
    assert_eq!(b.uptime().last(), Some((T0 + 30, false)));
    clock.fetch_add(30 + LIVE + 1, Ordering::Relaxed);
    b.tick(&quiet, true, true);
    assert_eq!(b.uptime().last(), Some((T0 + 61 + LIVE, false)));
    drop(time);
}

#[test]
fn resumes_its_records() {
    // spec: LP-21-R63, LP-21-R70
    let (dht, _) = setup();
    let mut a = Anchor::resume(
        policy(),
        &[(T0 - 600, T0)],
        Some((T0, true)),
        T0 + 10,
        vec![T0 - 5],
    );
    assert_eq!(a.uptime().permille(T0), 1000);
    assert_eq!(a.machine().hold_until(), T0 + 10);
    assert_eq!(a.machine().demotions(), &[T0 - 5]);
    // Held down: stays a leaf, in client mode.
    assert_eq!(a.tick(&dht, true, true), None);
    assert_eq!(dht.mode(), Mode::Client);
}

#[test]
fn no_caps_no_service() {
    // spec: LP-21-R68
    let (dht, _) = setup();
    let mut a = Anchor::new(Policy {
        listed: true,
        ..policy()
    });
    dht.set_caps(None);
    assert_eq!(a.tick(&dht, true, true), None);
    assert_eq!(a.role(), Role::Leaf);
    dht.set_caps(Some(roomy()));
    assert_eq!(a.tick(&dht, true, true).unwrap().reason, Reason::Probe);
}
