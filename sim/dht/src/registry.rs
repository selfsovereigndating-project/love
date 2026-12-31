//! The LP-31 registry scenario (P1.ZK.4), run by `sim/shadow/registry.py`:
//!
//! ```text
//! love-dhtnode registrar <i>   registry anchor i, a DHT server
//! love-dhtnode registrant 0    submits registrations to random anchors
//! ```
//!
//! [`ANCHORS`] anchors carry the registry over LP-20 QUIC with the epochs
//! of a mock network, [`E`] seconds long; the last ten join when
//! epoch `FIRST` + 3 starts and catch up. From the start of epoch `FIRST`,
//! while the anchors are still finding one another, the registrant submits
//! [`REGISTRATIONS`] registrations, each to [`love_zk::carriage::FORWARD`]
//! anchors picked at random, and every fourth names the issuer [`REVOKED`],
//! which a trust-list update revokes from epoch `FIRST` + 7 on: every
//! anchor applies it once epoch `FIRST` + 6 has started, before it signs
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
use love_crypto::sig::{CompositeAlg, CompositePublicKey};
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
    Record, cose,
    dht::Prefix,
    endpoint::{Reach, Resolved},
    records::{Digest, EpochRoot, Header, NetworkId, NodeId, Proof, Registration},
    schema::Bytes,
};
use love_zk::{
    carriage::Anchor,
    epoch::{self, AnchorSet, EpochError, Finality, Root},
    registry::{Entry, NEVER, Registry},
};
use tokio::time::sleep;

/// Anchors in the set.
pub const ANCHORS: u16 = 100;

/// The anchors of this run: [`ANCHORS`], or fewer with `LOVE_SIM_ANCHORS`
/// set, to try the scenario on a small machine.
fn anchors() -> u16 {
    std::env::var("LOVE_SIM_ANCHORS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(ANCHORS)
}
/// The epoch length of a mock network, in seconds (P1.ZK.4).
pub const E: u64 = 15;

/// The epoch length of this run: [`E`], or longer with `LOVE_SIM_EPOCH`
/// set, to run the scenario on a machine slower than Shadow's clock.
fn e() -> u64 {
    std::env::var("LOVE_SIM_EPOCH")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(E)
}

/// The first epoch of this run: the one Shadow's clock starts in, at
/// 2000-01-01T00:00:00Z.
fn first() -> u64 {
    946_684_800 / e()
}

/// Epoch `FIRST + k` of this run.
fn at(k: u64) -> u64 {
    first() + k
}
/// Registrations the registrant submits.
pub const REGISTRATIONS: u64 = 40;
/// The issuer that the trust-list update revokes.
pub const REVOKED: Digest = [0x58; 32];

/// The first epoch without the revoked issuer's entries.
fn revoked_from() -> u64 {
    at(7)
}
/// The epoch for which the anchors are split in two halves, from the start
/// of the epoch before, when its registrations come in, until it ends: each
/// half signs its own root, so it misses finality and its registrations
/// carry into the next (LP-31-R40). The epoch before is final all the same,
/// with registrations that came in before the split.
fn split() -> u64 {
    at(5)
}

/// The registry service of anchor `i`, which, during [`split`], answers
/// only anchors of its own half: the first half of the set or the rest.
struct Halves<'a> {
    inner: &'a RegistryAnchor,
    left: BTreeSet<NodeId>,
    mine: bool,
}

impl<'a> Halves<'a> {
    fn new(inner: &'a RegistryAnchor, all: &[NodeId], me: &NodeId) -> Self {
        let left: BTreeSet<NodeId> = all.iter().take(all.len() / 2).copied().collect();
        Self {
            inner,
            mine: left.contains(me),
            left,
        }
    }
}

impl Service for Halves<'_> {
    fn protocol(&self) -> (&str, u32) {
        self.inner.protocol()
    }

    fn limits(&self) -> (u32, u32) {
        self.inner.limits()
    }

    fn answer(&self, request: &[u8], peer: &NodeId, from: Option<Prefix>) -> Option<Vec<u8>> {
        if (split() - 1..=split()).contains(&(now() / e())) && self.left.contains(peer) != self.mine
        {
            return None;
        }
        self.inner.answer(request, peer, from)
    }
}

/// How often an anchor republishes its endpoint record, in seconds
/// (LP-21-R36).
const REPUBLISH: u64 = 25 * 60;

/// Seconds since 1970 on the scenario's clock: Shadow's, which starts at
/// 2000-01-01, or outside Shadow the same, counted from `LOVE_SIM_T0`, the
/// Unix time at which the run started.
fn now() -> u64 {
    let real = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    std::env::var("LOVE_SIM_T0")
        .ok()
        .and_then(|t| t.parse::<u64>().ok())
        .map_or(real, |t0| first() * e() + real.saturating_sub(t0))
}

/// Sleep until `at` seconds after Shadow's start.
async fn until(at: u64) {
    let at = first() * e() + at;
    sleep(Duration::from_secs(at.saturating_sub(now()))).await;
}

fn options(addr: SocketAddr) -> Options {
    Options {
        port_mapping: false,
        // Its own address: outside Shadow, the hosts share one machine.
        bind: vec![addr],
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
    (0..anchors()).map(|i| Ok(anchor_node(i)?.id())).collect()
}

fn hex(d: &Digest) -> String {
    d.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// A stand-in for [`epoch::check`] that reads a record without checking
/// its signature: with `LOVE_SIM_UNSIGNED` set, for local runs of many
/// anchors on one machine (`sim/shadow/local.sh`), whose processors the
/// signature checks would saturate, which Shadow does not model. Never in
/// Shadow: it would let unsigned votes make a root final.
fn unsigned(
    _: &AnchorSet,
    net: &NetworkId,
    envelope: &[u8],
) -> Result<(u64, Digest, Root), EpochError> {
    let payload = cose::unverified_payload(envelope).map_err(|_| EpochError::Malformed)?;
    let r = EpochRoot::decode(&payload).map_err(|_| EpochError::Malformed)?;
    if r.hdr.net != *net {
        return Err(EpochError::Header);
    }
    let vote = Root {
        root: r.root,
        state: r.state,
        count: r.count,
        trust: r.trust,
        base: r.base,
    };
    Ok((r.epoch, r.anchor, vote))
}

/// The anchor's state machine, with the stand-in proof check and a signer
/// that keeps its record in memory: no anchor restarts in this scenario.
fn state(i: u16) -> Res<Anchor> {
    let me = anchor_node(i)?.id();
    let keys = (0..anchors())
        .map(|j| Ok(anchor_node(j)?.key()))
        .collect::<Res<Vec<_>>>()?;
    let signer = anchor_signing(i)?;
    let net = network_id();
    Ok(Anchor::new(
        me,
        ids()?,
        Registry::new(e())?,
        if std::env::var_os("LOVE_SIM_UNSIGNED").is_some() {
            Finality::with_check(AnchorSet::new(&keys), net, unsigned)
        } else {
            Finality::new(AnchorSet::new(&keys), net)
        },
        BTreeMap::new(),
        first(),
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
    let registry = RegistryAnchor::with_clock(state(i)?, Box::new(now));
    let carrier = Carrier::new(&listener);
    let reach = Reach {
        ep: *node.peer().endpoint.as_bytes(),
        quic: vec![anchor_addr(i)],
        ..Reach::default()
    };
    let all = ids()?;
    // Finding the others runs beside the rounds, which must not wait on
    // lookups: an anchor signs each epoch half an epoch after it starts.
    let find = async {
        // Until its record is stored somewhere: the seeds may not be up yet.
        let mut publisher = Publisher::new(Mode::Server, true);
        loop {
            let answered = dht.bootstrap(&seeds(&node.id())?).await;
            let stored = publisher.publish(&node, &dht, &reach).await?;
            println!("published bootstrap={answered} stored={stored}");
            if stored > 0 {
                break;
            }
            sleep(Duration::from_secs(2)).await;
        }
        let mut last_published = now();
        hand_out(&carrier)?;
        // Late anchors publish their records only once they start.
        loop {
            let missing: Vec<NodeId> = all.iter().filter(|n| !carrier.knows(n)).copied().collect();
            if !missing.is_empty() {
                let began = std::time::Instant::now();
                carrier.resolve(&dht, &network_id(), true, &missing).await;
                let known = all.iter().filter(|n| carrier.knows(n)).count();
                println!(
                    "known={known} at={} lookup_ms={}",
                    now() - first() * e(),
                    began.elapsed().as_millis()
                );
            }
            if now() >= last_published + REPUBLISH {
                publisher.publish(&node, &dht, &reach).await?;
                last_published = now();
            }
            sleep(Duration::from_secs(2)).await;
        }
    };
    let work = async {
        let mut revoked = false;
        let mut reported = BTreeSet::new();
        let mut signs = BTreeSet::new();
        loop {
            if !revoked && now() / e() >= revoked_from() - 1 {
                let known = all.iter().filter(|n| carrier.knows(n)).count();
                let from = revoked_from();
                registry.with_anchor(|a| a.revoke(REVOKED, from))?;
                println!("revoked epoch={from} known={known}");
                revoked = true;
            }
            let began = std::time::Instant::now();
            registry.step(&carrier).await;
            let took = began.elapsed().as_millis();
            let signed: Vec<(u64, u64)> =
                registry.with_anchor(|a| a.signed().iter().map(|(k, r)| (*k, r.count)).collect());
            for (k, n) in signed {
                if signs.insert(k) {
                    println!(
                        "signed epoch={k} leaves={n} at={} step_ms={took}",
                        now() - first() * e()
                    );
                }
            }
            if took > 3000 {
                println!("slow step_ms={took} at={}", now() - first() * e());
            }
            for k in first()..=now() / e() {
                if reported.contains(&k) {
                    continue;
                }
                if let Some(root) = registry.with_anchor(|a| a.final_root(k)) {
                    println!(
                        "final epoch={k} root={} leaves={} at={}",
                        hex(&root.root),
                        root.count,
                        now() - first() * e()
                    );
                    reported.insert(k);
                }
            }
            sleep(Duration::from_secs(2)).await;
        }
    };
    let halves = Halves::new(&registry, &all, &node.id());
    let services: [&dyn Service; 1] = [&halves];
    tokio::select! {
        e = dht.serve_with(&services) => Err(format!("serving stopped: {e}").into()),
        r = work => r,
        r = find => r,
    }
}

/// Whether anchors are handed one another's records instead of looking
/// them up through the DHT: with `LOVE_SIM_DIRECT` set, for local runs of
/// many anchors on one machine, where the lookups' handshakes would
/// saturate its processors. Shadow runs always look them up.
fn direct() -> bool {
    std::env::var_os("LOVE_SIM_DIRECT").is_some()
}

/// The record of anchor `i`, as its endpoint record would give it.
fn record(i: u16) -> Res<Resolved> {
    let node = anchor_node(i)?;
    Ok(Resolved {
        node: node.id(),
        key: CompositePublicKey::from_bytes(CompositeAlg::MlDsa65P384, &node.key().pk.0)?,
        seq: 0,
        exp: u64::MAX,
        reach: Reach {
            ep: *node.peer().endpoint.as_bytes(),
            quic: vec![anchor_addr(i)],
            ..Reach::default()
        },
    })
}

/// With [`direct`], give `carrier` every anchor's record.
fn hand_out<C: love_crypto::sig::ClassicalSigner>(carrier: &Carrier<'_, C>) -> Res<()> {
    if direct() {
        for j in 0..anchors() {
            carrier.know(record(j)?);
        }
    }
    Ok(())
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
        epoch: now() / e() + 1,
        n_doc: d(1),
        c: d(2),
        issuer: Some(if n.is_multiple_of(4) { REVOKED } else { d(3) }),
        reg: Proof {
            sys: 0,
            pi: Bytes(Vec::new()),
        },
    }
}

/// The registrant: from the start of epoch `FIRST`, while the anchors are
/// still finding one another, a registration every 2.5 seconds,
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
    let starting = usize::from(anchors() - anchors() / 10);
    let mut wanted: Vec<NodeId> = ids()?.into_iter().take(starting).collect();
    for k in (1..wanted.len()).rev() {
        let j = usize::try_from(rng.next() % (k as u64 + 1))?;
        wanted.swap(k, j);
    }
    wanted.truncate(12);
    let net = network_id();
    // Again until most are found: their records may not be stored yet.
    let mut found = Vec::new();
    if direct() {
        let picked: Vec<_> = wanted.iter().collect();
        for i in 0..anchors() {
            let r = record(i)?;
            if picked.contains(&&r.node) {
                found.push(r);
            }
        }
    }
    for _ in 0..10 {
        if found.len() >= 9 {
            break;
        }
        found = stream::iter(&wanted)
            .map(|id| dht.resolve(&net, true, id))
            .buffer_unordered(4)
            .filter_map(|r| async move { r })
            .collect()
            .await;
        println!("found anchors={}", found.len());
        if found.len() >= 9 {
            break;
        }
        dht.bootstrap(&seeds(&node.id())?).await;
        sleep(Duration::from_secs(2)).await;
    }
    for n in 0..REGISTRATIONS {
        until(n * 5 / 2).await;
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
