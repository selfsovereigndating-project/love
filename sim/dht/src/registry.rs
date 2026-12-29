//! The LP-31 registry scenario (P1.ZK.4), run by `sim/shadow/registry.py`:
//!
//! ```text
//! love-dhtnode registrar <i>   registry anchor i, a DHT server
//! love-dhtnode registrant 0    submits registrations to random anchors
//! ```
//!
//! [`ANCHORS`] anchors carry the registry over LP-20 QUIC with the epochs
//! of a mock network, [`E`] seconds long; the last ten join when
//! epoch [`FIRST`] + 3 starts and catch up. The registrant submits
//! [`REGISTRATIONS`] registrations, each to [`love_zk::carriage::FORWARD`]
//! anchors picked at random, and every fourth names the issuer [`REVOKED`],
//! which a trust-list update revokes from epoch [`FIRST`] + 5 on: every
//! anchor applies it once epoch [`FIRST`] + 4 has started, before it signs
//! that epoch.
//!
//! Each anchor prints one `final epoch=<k> root=<hex> leaves=<n>` line per
//! epoch whose root it sees become final, and the registrant one
//! `registered n=<i> epoch=<k> revoked=<0|1> anchors=<n>` line per
//! registration. Proofs are checked by a stand-in until mock proofs run in
//! Shadow (P1.QA.5): a registration verifies when its proof system is 0,
//! and its issuer is the registration's `issuer`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    net::SocketAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use futures_util::{StreamExt, stream};
use love_crypto::sig::SoftwareEcdsa;
use love_dhtnode::{
    Res, anchor_addr, anchor_node, anchor_signing, client_addr, client_node, contact, network_id,
};
use love_net::{
    Listener, Options, RelayMap,
    dht::{Contact, Driver, Mode, NoAsn, Service},
    endpoint::{EndpointRules, Publisher},
    registry::{Carrier, RegistryAnchor, submit},
};
use love_proto::{
    endpoint::Reach,
    records::{Digest, Header, NodeId, Proof, Registration},
    schema::Bytes,
};
use love_zk::{
    carriage::Anchor,
    epoch::{self, AnchorSet, Finality},
    registry::{Entry, NEVER, Registry},
};
use tokio::time::sleep;

/// Anchors in the set.
pub const ANCHORS: u16 = 100;
/// The epoch length of a mock network, in seconds (P1.ZK.4).
pub const E: u64 = 15;
/// The first epoch: the one Shadow's clock starts in, at
/// 2000-01-01T00:00:00Z.
pub const FIRST: u64 = 946_684_800 / E;
/// Registrations the registrant submits.
pub const REGISTRATIONS: u64 = 40;
/// The issuer that the trust-list update revokes.
pub const REVOKED: Digest = [0x58; 32];
/// The first epoch without the revoked issuer's entries.
pub const REVOKED_FROM: u64 = FIRST + 5;
/// How often an anchor republishes its endpoint record, in seconds
/// (LP-21-R36).
const REPUBLISH: u64 = 25 * 60;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Sleep until `at` seconds after Shadow's start.
async fn until(at: u64) {
    let at = FIRST * E + at;
    sleep(Duration::from_secs(at.saturating_sub(now()))).await;
}

fn options(addr: SocketAddr) -> Options {
    Options {
        port_mapping: false,
        bind: vec![SocketAddr::from(([0, 0, 0, 0], addr.port()))],
        ..Options::default()
    }
}

fn dht<'a>(
    listener: &'a Listener<'a, SoftwareEcdsa>,
    mode: Mode,
) -> Driver<&'a Listener<'a, SoftwareEcdsa>> {
    Driver::quic(
        listener,
        mode,
        Box::new(NoAsn),
        Box::new(EndpointRules::new(network_id(), true)),
    )
}

/// The DHT's bootstrap anchors: the first three.
fn seeds(own: &NodeId) -> Res<Vec<Contact>> {
    (0..3)
        .map(|i| Ok(contact(&anchor_node(i)?, anchor_addr(i))))
        .filter(|c: &Res<Contact>| c.as_ref().map_or(true, |c| c.node != *own))
        .collect()
}

fn ids() -> Res<Vec<NodeId>> {
    (0..ANCHORS).map(|i| Ok(anchor_node(i)?.id())).collect()
}

fn hex(d: &Digest) -> String {
    d.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The anchor's state machine, with the stand-in proof check and a signer
/// that keeps its record in memory: no anchor restarts in this scenario.
fn state(i: u16) -> Res<Anchor> {
    let me = anchor_node(i)?.id();
    let keys = (0..ANCHORS)
        .map(|j| Ok(anchor_node(j)?.key()))
        .collect::<Res<Vec<_>>>()?;
    let signer = anchor_signing(i)?;
    let net = network_id();
    Ok(Anchor::new(
        me,
        ids()?,
        Registry::new(E)?,
        Finality::new(AnchorSet::new(&keys), net),
        BTreeMap::new(),
        FIRST,
        (
            Box::new(|r: &Registration, _| {
                (r.reg.sys == 0).then_some(Entry {
                    n_doc: r.n_doc,
                    c: r.c,
                    epoch: r.epoch,
                    exp: NEVER,
                    issuer: r.issuer,
                })
            }),
            Box::new(move |k, root| epoch::sign(&signer, &net, k, root).ok()),
            Box::new(|_| 1),
        ),
    ))
}

/// Registry anchor `i`.
pub async fn anchor(i: u16) -> Res<()> {
    let node = anchor_node(i)?;
    let listener = node
        .listen_with_options(RelayMap::empty(), &options(anchor_addr(i)))
        .await?;
    let dht = dht(&listener, Mode::Server);
    let registry = RegistryAnchor::new(state(i)?);
    let carrier = Carrier::new(&listener);
    let reach = Reach {
        ep: *node.peer().endpoint.as_bytes(),
        quic: vec![anchor_addr(i)],
        ..Reach::default()
    };
    let all = ids()?;
    let work = async {
        let answered = dht.bootstrap(&seeds(&node.id())?).await;
        let mut publisher = Publisher::new(Mode::Server, true);
        let stored = publisher.publish(&node, &dht, &reach).await?;
        println!("published bootstrap={answered} stored={stored}");
        let mut last_published = now();
        let mut known = 0;
        let mut next_lookup = 0;
        let mut revoked = false;
        let mut reported = BTreeSet::new();
        loop {
            // Look up the anchors not found yet, every ten seconds: late
            // ones publish their records only once they start.
            if known < all.len() && now() >= next_lookup {
                let missing: Vec<NodeId> =
                    all.iter().filter(|n| !carrier.knows(n)).copied().collect();
                carrier.resolve(&dht, &network_id(), true, &missing).await;
                known = all.iter().filter(|n| carrier.knows(n)).count();
                next_lookup = now() + 10;
            }
            if now() >= last_published + REPUBLISH {
                publisher.publish(&node, &dht, &reach).await?;
                last_published = now();
            }
            if !revoked && now() / E >= REVOKED_FROM - 1 {
                registry.with_anchor(|a| a.revoke(REVOKED, REVOKED_FROM))?;
                println!("revoked epoch={REVOKED_FROM} known={known}");
                revoked = true;
            }
            registry.step(&carrier).await;
            for k in FIRST..=now() / E {
                if reported.contains(&k) {
                    continue;
                }
                if let Some(root) = registry.with_anchor(|a| a.final_root(k)) {
                    println!(
                        "final epoch={k} root={} leaves={}",
                        hex(&root.root),
                        root.count
                    );
                    reported.insert(k);
                }
            }
            sleep(Duration::from_secs(2)).await;
        }
    };
    let services: [&dyn Service; 1] = [&registry];
    tokio::select! {
        e = dht.serve_with(&services) => Err(format!("serving stopped: {e}").into()),
        r = work => r,
    }
}

/// A small deterministic generator, to pick anchors at random.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// Registration `n`, for the epoch after the one now.
fn registration(n: u64) -> Registration {
    let d = |tag: u8| {
        let mut x = [tag; 32];
        x[..8].copy_from_slice(&n.to_be_bytes());
        x
    };
    Registration {
        hdr: Header {
            v: 1,
            net: network_id(),
            seq: 0,
            exp: None,
        },
        epoch: now() / E + 1,
        n_doc: d(1),
        c: d(2),
        issuer: Some(if n.is_multiple_of(4) { REVOKED } else { d(3) }),
        reg: Proof {
            sys: 0,
            pi: Bytes(Vec::new()),
        },
    }
}

/// The registrant: from second 5 on, a registration every 2.5 seconds,
/// each to anchors picked at random among those it found.
pub async fn registrant() -> Res<()> {
    let node = client_node(2)?;
    let listener = node
        .listen_with_options(RelayMap::empty(), &options(client_addr(2)))
        .await?;
    let dht = dht(&listener, Mode::Client);
    println!(
        "bootstrap anchors={}",
        dht.bootstrap(&seeds(&node.id())?).await
    );
    // A dozen anchors of those there from the start, found at once: each
    // registration goes to anchors picked at random among them.
    let mut rng = Rng(0x5eed);
    let mut wanted: Vec<NodeId> = ids()?.into_iter().take(90).collect();
    for k in (1..wanted.len()).rev() {
        let j = usize::try_from(rng.next() % (k as u64 + 1))?;
        wanted.swap(k, j);
    }
    wanted.truncate(12);
    let net = network_id();
    let mut found: Vec<_> = stream::iter(&wanted)
        .map(|id| dht.resolve(&net, true, id))
        .buffer_unordered(4)
        .filter_map(|r| async move { r })
        .collect()
        .await;
    println!("found anchors={}", found.len());
    for n in 0..REGISTRATIONS {
        until(5 + n * 5 / 2).await;
        for k in (1..found.len()).rev() {
            let j = usize::try_from(rng.next() % (k as u64 + 1))?;
            found.swap(k, j);
        }
        let anchors = &found;
        let reg = registration(n);
        let took = submit(&listener, anchors, &reg, true)
            .await
            .map_or(0, |t| t.len());
        println!(
            "registered n={n} epoch={} revoked={} anchors={took}",
            reg.epoch,
            u8::from(reg.issuer == Some(REVOKED))
        );
    }
    println!("done");
    std::future::pending().await
}
