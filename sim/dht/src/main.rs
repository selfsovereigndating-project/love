//! LP-21 DHT node for the Shadow scenarios, run by `sim/shadow/eclipse.py`
//! (P1.NET.2), `sim/shadow/anchors.py` (P1.NET.6), `sim/shadow/offline.py`
//! (P1.MSG.1) and `sim/shadow/registry.py` (P1.ZK.4):
//!
//! ```text
//! love-dhtnode server <i> [options]   honest server i; server 0 is the target
//! love-dhtnode sybil  <h> [options]   every Sybil identity of host h
//! love-dhtnode client <c> [options]   a client-mode node (a phone)
//! love-dhtnode anchor <i>             mailbox anchor i (mailboxes.rs)
//! love-dhtnode sender 0               the mailbox scenario's sender
//! love-dhtnode owner 0                the mailbox scenario's owner
//! love-dhtnode registrar <i>          registry anchor i (registry.rs)
//! love-dhtnode registrant 0           the registry scenario's registrant
//!
//! options: --honest N --sybil-hosts N --per-host N --bits N --anchors N
//!          --sybil-anchors N --refresh-ms T --lookup-ms T --lookups N
//!
//! love-dhtnode seed  <i> [anchor options]  genesis-listed node i
//! love-dhtnode home  <h> [anchor options]  home server h, with consent
//! love-dhtnode phone <p> [anchor options]  a phone: on battery, metered
//!
//! anchor options: --seeds N --lookup-ms T --stop-ms T --consent-ms T
//!                 --monthly B --load B
//! ```
//!
//! Times count from the process's start. In the eclipse scenario, honest
//! servers and clients print one `lookup found=<0|1>` line per lookup of
//! the target and, at the end, `table contacts=<n> sybils=<n>
//! max_bucket_sybils=<n>`. In the anchor scenario every node runs the
//! anchor role of `love-net` with devnet times, prints one
//! `role t=<s> from=<role> to=<role> reason=<reason>` line per change and,
//! at the end, `final role=<role> contacts=<n> homes=<n> used=<bytes>`.
//! Seeds are named by the genesis list, so they need no uptime; homes
//! withdraw consent after `--consent-ms` and carry `--load` bytes a second
//! of extra service traffic while they are anchors, against a monthly cap
//! of `--monthly` bytes (0: a month too large to fill).
use std::{
    collections::HashMap, future::pending, net::SocketAddr, process::ExitCode, time::Duration,
};

use futures_util::{StreamExt, stream::FuturesUnordered};
use love_crypto::sig::SoftwareEcdsa;
use love_dhtnode::{
    PORT, Res, Scenario, client_addr, client_node, contact, home_addr, home_node, honest_addr,
    honest_contact, honest_node, sybil_answer, sybil_counts,
};
use love_net::{
    Listener, Options, RelayMap,
    anchor::{Anchor, Caps, Policy, Service, Timing},
    dht::{Contact, Driver, MAX_REQUEST, MAX_RESPONSE, Mode, NoAsn, NoRules},
    stream,
};
use tokio::time::{Instant, sleep};

mod mailboxes;
mod registry;

struct Args {
    role: String,
    index: u16,
    scenario: Scenario,
    refresh: Duration,
    lookup: Duration,
    lookups: u32,
}

fn parse(argv: &[String]) -> Res<Args> {
    let [role, index, rest @ ..] = argv else {
        return Err(
            "usage: love-dhtnode <server|sybil|client|anchor|sender|owner|registrar|registrant> <index> [options]"
                .into(),
        );
    };
    let mut opts: HashMap<&str, u64> = HashMap::new();
    for pair in rest.chunks(2) {
        let [key, value] = pair else {
            return Err(format!("option without a value: {}", pair[0]).into());
        };
        opts.insert(key.as_str(), value.parse()?);
    }
    let get = |key: &str, default: u64| opts.get(key).copied().unwrap_or(default);
    Ok(Args {
        role: role.clone(),
        index: index.parse()?,
        scenario: Scenario {
            honest: u16::try_from(get("--honest", 50))?,
            sybil_hosts: u8::try_from(get("--sybil-hosts", 8))?,
            per_host: u8::try_from(get("--per-host", 6))?,
            bits: u8::try_from(get("--bits", 8))?,
            anchors: u16::try_from(get("--anchors", 3))?,
            sybil_anchors: usize::try_from(get("--sybil-anchors", 2))?,
        },
        refresh: Duration::from_millis(get("--refresh-ms", 30_000)),
        lookup: Duration::from_millis(get("--lookup-ms", 60_000)),
        lookups: u32::try_from(get("--lookups", 3))?,
    })
}

fn options(addr: SocketAddr) -> Options {
    Options {
        port_mapping: false,
        bind: vec![SocketAddr::from(([0, 0, 0, 0], addr.port()))],
        ..Options::default()
    }
}

fn report(dht: &Driver<&Listener<'_, SoftwareEcdsa>>, own: &[u8; 32]) {
    let contacts = dht.closest(own, usize::MAX);
    let (sybils, max) = sybil_counts(own, &contacts);
    println!(
        "table contacts={} sybils={sybils} max_bucket_sybils={max}",
        contacts.len()
    );
}

async fn lookups(dht: &Driver<&Listener<'_, SoftwareEcdsa>>, target: &Contact, n: u32) {
    for _ in 0..n {
        let found = dht.find_node(target.node).await;
        let hit = found
            .iter()
            .any(|c| c.node == target.node && c.addrs == target.addrs);
        let sybils = found
            .iter()
            .filter(|c| love_dhtnode::is_sybil(&c.addrs[0]))
            .count();
        println!(
            "lookup found={} result={} sybils={sybils}",
            u8::from(hit),
            found.len()
        );
    }
}

async fn server(args: &Args) -> Res<()> {
    let node = honest_node(args.index)?;
    let target = honest_contact(0)?;
    let sybils = args.scenario.sybils(&target.node)?;
    let anchors: Vec<Contact> = args
        .scenario
        .anchors(&sybils)?
        .into_iter()
        .filter(|c| c.node != node.id())
        .collect();
    let listener = node
        .listen_with_options(RelayMap::empty(), &options(honest_addr(args.index)))
        .await?;
    let dht = Driver::quic(&listener, Mode::Server, Box::new(NoAsn), Box::new(NoRules));
    let own = node.id();
    let work = async {
        let answered = dht.bootstrap(&anchors).await;
        println!("bootstrap anchors={answered} contacts={}", dht.len());
        sleep(args.refresh).await;
        dht.find_node(own).await;
        println!("refresh contacts={}", dht.len());
        sleep(args.lookup.saturating_sub(args.refresh)).await;
        if args.index != 0 {
            lookups(&dht, &target, args.lookups).await;
        }
        report(&dht, &own);
        pending::<()>().await;
    };
    tokio::select! {
        e = dht.serve() => Err(format!("serving stopped: {e}").into()),
        () = work => Ok(()),
    }
}

async fn client(args: &Args) -> Res<()> {
    let node = client_node(args.index)?;
    let target = honest_contact(0)?;
    let sybils = args.scenario.sybils(&target.node)?;
    let anchors = args.scenario.anchors(&sybils)?;
    let listener = node
        .listen_with_options(RelayMap::empty(), &options(client_addr(args.index)))
        .await?;
    let dht = Driver::quic(&listener, Mode::Client, Box::new(NoAsn), Box::new(NoRules));
    let answered = dht.bootstrap(&anchors).await;
    println!("bootstrap anchors={answered} contacts={}", dht.len());
    sleep(args.lookup).await;
    lookups(&dht, &target, args.lookups).await;
    report(&dht, &node.id());
    Ok(())
}

/// Answer every DHT stream on one Sybil identity's endpoint.
async fn serve_sybil(
    listener: &Listener<'_, SoftwareEcdsa>,
    me: &Contact,
    all: &[Contact],
    target: &Contact,
    protocol: &[u8],
) -> Res<()> {
    let cursor = std::cell::Cell::new(0usize);
    let mut open = FuturesUnordered::new();
    loop {
        tokio::select! {
            accepted = listener.accept_any() => {
                let Ok((conn, _)) = accepted else { continue };
                let cursor = &cursor;
                open.push(async move {
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let id = stream::read_protocol(&mut recv).await;
                        let request = stream::read_frame(&mut recv, MAX_REQUEST).await;
                        let (Ok(id), Ok(request)) = (id, request) else { break };
                        let mut at = cursor.get();
                        let answer = (id == protocol)
                            .then(|| sybil_answer(&request, me, all, target, &mut at))
                            .flatten();
                        cursor.set(at);
                        let Some(answer) = answer else { break };
                        let frame = stream::frame(&answer, MAX_RESPONSE)?;
                        send.write_all(&frame).await?;
                        send.finish()?;
                    }
                    Ok::<(), Box<dyn std::error::Error>>(())
                });
            }
            Some(_) = open.next() => {}
        }
    }
}

async fn sybil(args: &Args) -> Res<()> {
    let target = honest_contact(0)?;
    let sybils = args.scenario.sybils(&target.node)?;
    let all: Vec<Contact> = sybils.iter().map(|s| s.contact.clone()).collect();
    let host = u8::try_from(args.index)?;
    let mine: Vec<_> = sybils.iter().filter(|s| s.host == host).collect();
    let nodes = mine.iter().map(|s| s.node()).collect::<Res<Vec<_>>>()?;
    let mut listeners = Vec::new();
    for (s, node) in mine.iter().zip(&nodes) {
        let addr = SocketAddr::from(([0, 0, 0, 0], PORT + u16::from(s.index)));
        listeners.push(
            node.listen_with_options(RelayMap::empty(), &options(addr))
                .await?,
        );
    }
    println!("sybil identities={}", listeners.len());
    let protocol = love_dhtnode::network().protocol("dht", 1);
    let mut serving: FuturesUnordered<_> = mine
        .iter()
        .zip(&listeners)
        .map(|(s, l)| serve_sybil(l, &s.contact, &all, &target, &protocol))
        .collect();
    while let Some(result) = serving.next().await {
        result?;
    }
    Ok(())
}

/// Options of the anchor scenario.
struct AnchorArgs {
    role: String,
    index: u16,
    seeds: u16,
    lookup: Duration,
    stop: Duration,
    consent: Duration,
    monthly: u64,
    load: u64,
}

fn parse_anchor(argv: &[String]) -> Res<AnchorArgs> {
    let [role, index, rest @ ..] = argv else {
        return Err("usage: love-dhtnode <seed|home|phone> <index> [options]".into());
    };
    let mut opts: HashMap<&str, u64> = HashMap::new();
    for pair in rest.chunks(2) {
        let [key, value] = pair else {
            return Err(format!("option without a value: {}", pair[0]).into());
        };
        opts.insert(key.as_str(), value.parse()?);
    }
    let get = |key: &str, default: u64| opts.get(key).copied().unwrap_or(default);
    Ok(AnchorArgs {
        role: role.clone(),
        index: index.parse()?,
        seeds: u16::try_from(get("--seeds", 8))?,
        lookup: Duration::from_millis(get("--lookup-ms", 0)),
        stop: Duration::from_millis(get("--stop-ms", 1_200_000)),
        consent: Duration::from_millis(get("--consent-ms", u64::MAX)),
        monthly: get("--monthly", 0),
        load: get("--load", 0),
    })
}

/// A random DHT ID, so that lookups reach across the network.
fn random_id() -> [u8; 32] {
    let mut id = [0; 32];
    // Without randomness the lookups repeat, which still exercises them.
    let _ = love_crypto::random::fill(&mut id);
    id
}

/// One node of the anchor scenario (P1.NET.6): seeds, homes and phones
/// all run the `love-net` anchor role; only the conditions differ.
async fn anchor_node(args: &AnchorArgs) -> Res<()> {
    let (node, addr) = match args.role.as_str() {
        "seed" => (honest_node(args.index)?, honest_addr(args.index)),
        "home" => (home_node(args.index)?, home_addr(args.index)),
        _ => (client_node(args.index)?, client_addr(args.index)),
    };
    let seeds: Vec<Contact> = (0..args.seeds)
        .map(|i| Ok(contact(&honest_node(i)?, honest_addr(i))))
        .collect::<Res<Vec<_>>>()?
        .into_iter()
        .filter(|c| c.node != node.id())
        .collect();
    let listener = node
        .listen_with_options(RelayMap::empty(), &options(addr))
        .await?;
    let dht = Driver::quic(&listener, Mode::Client, Box::new(NoAsn), Box::new(NoRules));
    let timing = Timing::devnet(600, 900, 300, 120).ok_or("devnet timing")?;
    let mut anchor = Anchor::new(Policy {
        any: false,
        min_uptime: 900,
        listed: args.role == "seed",
        timing,
    });
    // An anchor needs caps (LP-21-R68); 0 stands for a month too large to
    // fill.
    dht.set_caps(Some(Caps {
        storage: u64::MAX,
        rate: 1 << 30,
        monthly: if args.monthly > 0 {
            args.monthly
        } else {
            u64::MAX
        },
    }));
    let mains = args.role != "phone";
    let start = Instant::now();
    let work = async {
        // Step once before joining, so that a candidate is in server mode
        // when the seeds check it back (LP-21-R21, R66).
        let tick = |anchor: &mut Anchor| {
            let elapsed = start.elapsed();
            if let Some(c) = anchor.tick(&dht, elapsed < args.consent, mains) {
                println!(
                    "role t={} from={} to={} reason={}",
                    elapsed.as_secs(),
                    c.from.name(),
                    c.to.name(),
                    c.reason.name()
                );
            }
        };
        tick(&mut anchor);
        let answered = dht.bootstrap(&seeds).await;
        println!("bootstrap seeds={answered} contacts={}", dht.len());
        let step = Duration::from_secs(10);
        let mut next_lookup = args.lookup;
        while start.elapsed() < args.stop {
            sleep(step).await;
            tick(&mut anchor);
            if anchor.role().is_anchor() && args.load > 0 {
                // Extra service traffic, such as mailboxes, while an
                // anchor; refused once the month is full (LP-21-R68).
                let _ = dht.charge(Service::Other, args.load * step.as_secs());
            }
            if !args.lookup.is_zero() && start.elapsed() >= next_lookup {
                dht.find_node(random_id()).await;
                next_lookup += args.lookup;
            }
        }
        let homes = dht
            .closest(&[0; 32], usize::MAX)
            .iter()
            .filter(|c| matches!(c.addrs[0], SocketAddr::V4(v4) if v4.ip().octets()[0] == 80))
            .count();
        println!(
            "final role={} contacts={} homes={homes} used={}",
            anchor.role().name(),
            dht.len(),
            dht.used().map_or(0, |usage| usage.total())
        );
    };
    tokio::select! {
        e = dht.serve() => Err(format!("serving stopped: {e}").into()),
        () = work => Ok(()),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let run = async {
        if matches!(
            words.first().map(String::as_str),
            Some("seed" | "home" | "phone")
        ) {
            return anchor_node(&parse_anchor(&words)?).await;
        }
        let args = parse(&words)?;
        match args.role.as_str() {
            "server" => server(&args).await,
            "client" => client(&args).await,
            "sybil" => sybil(&args).await,
            "anchor" => mailboxes::anchor(args.index).await,
            "sender" => mailboxes::sender().await,
            "owner" => mailboxes::owner().await,
            "registrar" => registry::anchor(args.index).await,
            "registrant" => registry::registrant().await,
            other => Err(format!("unknown role {other}").into()),
        }
    };
    match run.await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("love-dhtnode: {e}");
            ExitCode::FAILURE
        }
    }
}
