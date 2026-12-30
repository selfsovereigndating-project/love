//! The LP-51 mailbox scenario (P1.MSG.1), run by `sim/shadow/mailbox.py`:
//!
//! ```text
//! love-dhtnode anchor <i>   mailbox anchor i, a DHT server
//! love-dhtnode sender 0     stores envelopes on days 0 and 3
//! love-dhtnode owner 0      offline until day 7, then fetches them all
//! ```
//!
//! Anchors 0 to [`ANCHORS`] − 1 run from the start; the two that rank
//! first for the inbox leave on day 1, and [`JOINERS`] more join on day 2.
//! The mailbox clock runs [`SPEED`] times faster than the simulated one,
//! the DHT's at its pace, so that endpoint records stay fresh while 7 days
//! of mailbox time pass in under three hours of simulated time. An owner's
//! authorization holds for 300 mailbox seconds (LP-51-R10), 5 simulated
//! ones: enough for a fetch from five anchors.

use std::{
    future::pending,
    net::SocketAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use love_crypto::sig::SoftwareEcdsa;
use love_dhtnode::{
    Res, anchor_addr, anchor_node, client_addr, client_node, contact, inbox_signing, network,
};
use love_mailbox::{
    MAX_TTL,
    client::{Owner, deliver},
    place::rank,
    store::{Limits, Mailboxes, Open},
    wire::{InboxKey, Signer},
};
use love_net::{
    Listener, Node, Options, RelayMap,
    dht::{Contact, Driver, Mode, NoAsn},
    endpoint::{EndpointRules, Publisher},
    mailbox::{Anchor, QuicCourier},
};
use love_proto::{
    endpoint::Reach,
    records::{MailboxEnvelope, NodeId},
    schema::Bytes,
};
use tokio::time::sleep;

/// Anchors from the start.
pub const ANCHORS: u16 = 10;
/// Anchors that join on day 2.
pub const JOINERS: u16 = 3;
/// Mailbox seconds per simulated second.
pub const SPEED: u64 = 60;
/// Envelopes stored on day 0 and on day 3.
/// In thousandths of a day.
const BATCHES: [(u64, u8); 2] = [(50, 3), (3000, 2)];
/// The mailbox time when the simulation starts.
const T0: u64 = 1_800_000_000;
/// Shadow starts every host's clock at 2000-01-01T00:00:00Z.
const SHADOW_EPOCH_MS: u64 = 946_684_800_000;
/// How often an anchor republishes its endpoint record, in simulated
/// seconds (LP-21-R36).
const REPUBLISH: Duration = Duration::from_mins(25);

fn system_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The mailbox clock, in seconds.
fn clock() -> u64 {
    T0 + system_ms().saturating_sub(SHADOW_EPOCH_MS) * SPEED / 1000
}

/// Sleep until mailbox time `milli` thousandths of a day after the start.
async fn until_day(milli: u64) {
    let at = SHADOW_EPOCH_MS + milli * 86_400 / SPEED;
    sleep(Duration::from_millis(at.saturating_sub(system_ms()))).await;
}

fn options(addr: SocketAddr) -> Options {
    Options {
        port_mapping: false,
        bind: vec![SocketAddr::from(([0, 0, 0, 0], addr.port()))],
        ..Options::default()
    }
}

/// A courier with a throwaway node of its own (LP-51-R18), on any port.
async fn courier<'a, 'l>(
    dht: &'a Driver<&'l Listener<'l, SoftwareEcdsa>>,
) -> Res<QuicCourier<'a, &'l Listener<'l, SoftwareEcdsa>>> {
    let any = options(SocketAddr::from(([0, 0, 0, 0], 0)));
    Ok(QuicCourier::new(network(), RelayMap::empty(), &any, dht, true).await?)
}

fn inbox() -> Res<InboxKey<SoftwareEcdsa>> {
    Ok(InboxKey::new(love_dhtnode::network_id(), inbox_signing()?)?)
}

/// The node IDs of anchors `from..to`.
fn providers(from: u16, to: u16) -> Res<Vec<NodeId>> {
    (from..to).map(|i| Ok(anchor_node(i)?.id())).collect()
}

/// The anchors that leave on day 1: the two that rank first among those
/// of the start.
fn leavers() -> Res<Vec<NodeId>> {
    let ranking = rank(
        &love_dhtnode::network_id(),
        &inbox()?.address(),
        &providers(0, ANCHORS)?,
    );
    Ok(ranking[..2].to_vec())
}

/// The DHT's bootstrap anchors: the first three mailbox anchors.
fn seeds(own: &NodeId) -> Res<Vec<Contact>> {
    (0..3)
        .map(|i| Ok(contact(&anchor_node(i)?, anchor_addr(i))))
        .filter(|c: &Res<Contact>| c.as_ref().map_or(true, |c| c.node != *own))
        .collect()
}

fn dht<'a>(
    listener: &'a Listener<'a, SoftwareEcdsa>,
    mode: Mode,
) -> Driver<&'a Listener<'a, SoftwareEcdsa>> {
    Driver::quic(
        listener,
        mode,
        Box::new(NoAsn),
        Box::new(EndpointRules::new(love_dhtnode::network_id(), true)),
    )
}

/// Mailbox anchor `i`.
pub async fn anchor(i: u16) -> Res<()> {
    let node = anchor_node(i)?;
    let leaves = leavers()?.contains(&node.id());
    serve_anchor(&node, i, leaves).await?;
    // A leaver's endpoint is closed; it stays idle to the end.
    println!("left");
    pending().await
}

async fn serve_anchor(node: &Node<SoftwareEcdsa>, i: u16, leaves: bool) -> Res<()> {
    let net = *node.net();
    let listener = node
        .listen_with_options(RelayMap::empty(), &options(anchor_addr(i)))
        .await?;
    let dht = dht(&listener, Mode::Server);
    let anchor = Anchor::with_clock(
        Mailboxes::new(net, node.id(), Limits::default()),
        Box::new(Open),
        Box::new(clock),
    );
    anchor.set_providing(true);
    let reach = Reach {
        ep: *node.peer().endpoint.as_bytes(),
        quic: vec![anchor_addr(i)],
        ..Reach::default()
    };
    let work = async {
        let answered = dht.bootstrap(&seeds(&node.id())?).await;
        let mut publisher = Publisher::new(Mode::Server, true);
        loop {
            let stored = publisher.publish(node, &dht, &reach).await?;
            println!("published bootstrap={answered} stored={stored}");
            if leaves {
                until_day(1000).await;
                let held = anchor.with_mailboxes(|m| m.len());
                println!("leaving held={held}");
                return Ok::<(), Box<dyn std::error::Error>>(());
            }
            sleep(REPUBLISH).await;
        }
    };
    let services: [&dyn love_net::dht::Service; 1] = [&anchor];
    tokio::select! {
        e = dht.serve_with(&services) => Err(format!("serving stopped: {e}").into()),
        r = work => r,
    }
}

/// The sender: on day 0 it knows the anchors of the start, on day 3 all of
/// them, those that left too. It stores each envelope from a throwaway node
/// of its own (LP-51-R18), resolving anchors through its DHT.
pub async fn sender() -> Res<()> {
    let node = client_node(0)?;
    let listener = node
        .listen_with_options(RelayMap::empty(), &options(client_addr(0)))
        .await?;
    let dht = dht(&listener, Mode::Client);
    let to = inbox()?.address();
    println!(
        "bootstrap anchors={}",
        dht.bootstrap(&seeds(&node.id())?).await
    );
    let mut fill = 0;
    for (day, count) in BATCHES {
        until_day(day).await;
        let known = if day < 2000 {
            ANCHORS
        } else {
            ANCHORS + JOINERS
        };
        let ranking = rank(node.net(), &to, &providers(0, known)?);
        for _ in 0..count {
            fill += 1;
            let envelope = MailboxEnvelope {
                to,
                exp: clock() + MAX_TTL,
                body: Bytes(vec![fill; 2048]),
            };
            let courier = courier(&dht).await?;
            let found = courier.resolve(&ranking).await;
            let stored = deliver(&courier, &ranking, &envelope).await;
            println!(
                "stored milliday={day} resolved={found} replicas={}",
                stored.len()
            );
        }
    }
    Ok(())
}

/// The owner, started on day 7: it knows the anchors that are still there.
/// It fetches from a throwaway node (LP-51-R18), after resolving the
/// anchors, so that its signed fetches arrive within their 300 mailbox
/// seconds (LP-51-R10).
pub async fn owner() -> Res<()> {
    let node = client_node(1)?;
    let listener = node
        .listen_with_options(RelayMap::empty(), &options(client_addr(1)))
        .await?;
    let dht = dht(&listener, Mode::Client);
    let courier = courier(&dht).await?;
    let key = inbox()?;
    println!(
        "bootstrap anchors={}",
        dht.bootstrap(&seeds(&node.id())?).await
    );
    let gone = leavers()?;
    let mut providers = providers(0, ANCHORS + JOINERS)?;
    providers.retain(|n| !gone.contains(n));
    let ranking = rank(node.net(), &key.address(), &providers);
    let found = courier.resolve(&ranking).await;
    println!("resolved anchors={found} of {}", ranking.len());
    let mut owner = Owner::new();
    let mut fetched = 0;
    loop {
        let batch = owner.fetch(&courier, &key, &ranking, clock()).await;
        fetched += batch.envelopes.len();
        let deleted = owner.ack(&courier, &key, &batch, clock()).await;
        println!(
            "batch envelopes={} deleted={deleted}",
            batch.envelopes.len()
        );
        if !batch.more {
            break;
        }
    }
    let left = owner.fetch(&courier, &key, &ranking, clock()).await;
    println!("fetched envelopes={fetched} left={}", left.envelopes.len());
    Ok(())
}
