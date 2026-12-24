//! A DHT node for the Shadow eclipse scenario (P1.NET.2, `sim/shadow`).
//!
//! ```text
//! love-dhtnode server --seed N --listen IP:PORT --target T [--peer IP:PORT:SEED]...
//!                     [--lookups-at SECS] [--lookups COUNT]
//! love-dhtnode sybil  --seed N --listen IP:PORT --target T [--peer IP:PORT:SEED]...
//!                     [--sybil IP:PORT:SEED]...
//! love-dhtnode grind  --target T --bits B --count C [--from S]
//! ```
//!
//! A node's keys derive from its seed, so a node knows another's node ID and
//! endpoint key from its seed alone. A `server` runs the real
//! [`love_net::dht::Driver`]: it bootstraps from its peers, refreshes, and at
//! `--lookups-at` seconds looks up the target's node ID `--lookups` times,
//! printing `lookup found=true|false` for each. A `sybil` answers every
//! find-node and get with the Sybils closest to the key, and pings every
//! peer so the servers check it back and admit it. `grind` prints the first
//! `--count` seeds from `--from` whose node IDs share `--bits` leading bits
//! with the target's: the Sybils' keys. Built only with the `sim` feature.
#![allow(clippy::print_stdout, reason = "Shadow's checker reads stdout (#342)")]

use std::{net::SocketAddr, process::ExitCode, time::Duration};

use futures_util::{StreamExt, future::join, stream};
use iroh::{
    EndpointAddr, TransportAddr,
    endpoint::{Connection, RecvStream, SendStream},
};
use love_crypto::sig::{
    CompositeAlg, CompositeSigningKey, Curve, MlDsaLevel, MlDsaSigningKey, SoftwareEcdsa,
};
use love_net::{
    EndpointId, Listener, Network, Node, RelayMap, SecretKey,
    dht::{Contact, Driver, Id, K, Mode, NoAsn, NoRules, Request, Response, distance},
};
use love_proto::{cose, dht::node_id, records::CompositeKey, schema::Bytes};
use tokio::{
    io::AsyncReadExt,
    time::{sleep, timeout},
};

type Error = Box<dyn std::error::Error>;

/// The network every simulated node is on.
const NET: Network = Network::Other([0x51; 32]);

/// The node with keys derived from `seed`.
fn node(seed: u32) -> Result<Node<SoftwareEcdsa>, Error> {
    let mut bytes = [0x5a; 48];
    bytes[..4].copy_from_slice(&seed.to_be_bytes());
    let mut ml = [0x3c; 32];
    ml[..4].copy_from_slice(&seed.to_be_bytes());
    let mut ep = [0xa5; 32];
    ep[..4].copy_from_slice(&seed.to_be_bytes());
    let signing = CompositeSigningKey::new(
        CompositeAlg::MlDsa65P384,
        MlDsaSigningKey::from_seed(MlDsaLevel::MlDsa65, &ml),
        SoftwareEcdsa::from_scalar(Curve::P384, &bytes)?,
    )?;
    Ok(Node::new(SecretKey::from_bytes(&ep), signing, NET)?)
}

fn id_of(node: &Node<SoftwareEcdsa>) -> Id {
    let key = node.peer().node;
    node_id(&CompositeKey {
        alg: cose::sig_alg_id(key.alg()),
        pk: Bytes(key.as_bytes().to_vec()),
    })
}

/// The contact of the node with seed `seed` at `addr`.
fn contact(seed: u32, addr: SocketAddr) -> Result<Contact, Error> {
    let node = node(seed)?;
    Ok(Contact {
        node: id_of(&node),
        ep: *node.peer().endpoint.as_bytes(),
        addrs: vec![addr],
    })
}

/// `IP:PORT:SEED`.
fn peer(arg: &str) -> Result<Contact, Error> {
    let (addr, seed) = arg.rsplit_once(':').ok_or("expected IP:PORT:SEED")?;
    contact(seed.parse()?, addr.parse()?)
}

fn hex8(id: &Id) -> String {
    format!("{:08x}", u32::from_be_bytes([id[0], id[1], id[2], id[3]]))
}

#[derive(Default)]
struct Args {
    seed: u32,
    listen: Option<SocketAddr>,
    target: u32,
    peers: Vec<Contact>,
    sybils: Vec<Contact>,
    lookups_at: u64,
    lookups: u32,
    bits: u32,
    count: u32,
    from: u32,
}

fn parse(args: &[String]) -> Result<Args, Error> {
    let mut out = Args {
        lookups_at: 120,
        lookups: 10,
        ..Args::default()
    };
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let value = it.next().ok_or("missing value")?;
        match flag.as_str() {
            "--seed" => out.seed = value.parse()?,
            "--listen" => out.listen = Some(value.parse()?),
            "--target" => out.target = value.parse()?,
            "--peer" => out.peers.push(peer(value)?),
            "--sybil" => out.sybils.push(peer(value)?),
            "--lookups-at" => out.lookups_at = value.parse()?,
            "--lookups" => out.lookups = value.parse()?,
            "--bits" => out.bits = value.parse()?,
            "--count" => out.count = value.parse()?,
            "--from" => out.from = value.parse()?,
            other => return Err(format!("unknown flag {other}").into()),
        }
    }
    Ok(out)
}

fn leading_bits(a: &Id, b: &Id) -> u32 {
    let d = distance(a, b);
    let mut bits = 0;
    for byte in d {
        bits += byte.leading_zeros();
        if byte != 0 {
            break;
        }
    }
    bits
}

fn grind(args: &Args) -> Result<(), Error> {
    let target = id_of(&node(args.target)?);
    let mut found = 0;
    let mut seed = args.from;
    while found < args.count {
        if leading_bits(&id_of(&node(seed)?), &target) >= args.bits {
            println!("{seed}");
            found += 1;
        }
        seed += 1;
    }
    Ok(())
}

async fn server(args: &Args, listener: Listener<'_, SoftwareEcdsa>) {
    let driver = Driver::new(listener, Mode::Server, Box::new(NoAsn), Box::new(NoRules));
    let target = args.target;
    println!("node {} seed={}", hex8(&driver.id()), args.seed);
    let work = async {
        let joined = driver.bootstrap(&args.peers).await;
        println!("bootstrap table={joined}");
        let start = tokio::time::Instant::now();
        let at = Duration::from_secs(args.lookups_at);
        while start.elapsed() < at {
            sleep(Duration::from_secs(10)).await;
            driver.refresh().await;
            // Look again for the node itself, which the check backs feed.
            driver.find_node(driver.id()).await;
        }
        let Ok(target) = node(target).map(|n| id_of(&n)) else {
            return;
        };
        if target != driver.id() {
            for _ in 0..args.lookups {
                let found = driver.find_node(target).await;
                println!(
                    "lookup found={} closest={}",
                    found.iter().any(|c| c.node == target),
                    found.first().map_or_else(String::new, |c| hex8(&c.node))
                );
                sleep(Duration::from_secs(1)).await;
            }
        }
        let table: Vec<String> = driver
            .dht()
            .table()
            .closest(&target, K * 256)
            .iter()
            .map(|c| hex8(&c.node))
            .collect();
        println!("table {}", table.join(" "));
        println!("done");
    };
    join(driver.serve(), work).await;
}

/// Read one framed message of at most `max` bytes.
async fn read_message(recv: &mut RecvStream, max: u32) -> Option<Vec<u8>> {
    let len = recv.read_u32().await.ok()?;
    if len == 0 || len > max {
        return None;
    }
    let mut message = vec![0; usize::try_from(len).ok()?];
    recv.read_exact(&mut message).await.ok()?;
    Some(message)
}

fn frame(message: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(message.len())
        .unwrap_or(0)
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(message);
    out
}

/// The Sybils closest to `key`.
fn closest(sybils: &[Contact], key: &Id) -> Vec<Contact> {
    let mut out = sybils.to_vec();
    out.sort_by_key(|c| distance(&c.node, key));
    out.truncate(K);
    out
}

async fn sybil_answer(
    sybils: &[Contact],
    header: &[u8],
    mut send: SendStream,
    mut recv: RecvStream,
) -> Option<()> {
    let mut got = vec![0; header.len()];
    recv.read_exact(&mut got).await.ok()?;
    if got != header {
        return None;
    }
    let request = Request::decode(&read_message(&mut recv, 16 * 1024).await?).ok()?;
    let response = match request {
        Request::Ping => Response::Pong,
        Request::FindNode(key) => Response::Nodes(closest(sybils, &key)),
        Request::Get(key) => Response::Values(closest(sybils, &key), Vec::new()),
        Request::Put(..) => Response::Stored(false),
    };
    send.write_all(&frame(&response.encode())).await.ok()?;
    send.finish().ok()
}

async fn sybil_connection(sybils: &[Contact], header: &[u8], conn: Connection) {
    while let Ok((send, recv)) = conn.accept_bi().await {
        sybil_answer(sybils, header, send, recv).await;
    }
}

async fn ping(listener: &Listener<'_, SoftwareEcdsa>, header: &[u8], to: &Contact) -> bool {
    let attempt = async {
        let id = EndpointId::from_bytes(&to.ep).ok()?;
        let addr = EndpointAddr::from_parts(id, to.addrs.iter().map(|a| TransportAddr::Ip(*a)));
        let conn = listener.connect_node(addr, &to.node).await.ok()?;
        let (mut send, mut recv) = conn.open_bi().await.ok()?;
        let mut out = header.to_vec();
        out.extend_from_slice(&frame(&Request::Ping.encode()));
        send.write_all(&out).await.ok()?;
        send.finish().ok()?;
        let answer = read_message(&mut recv, 256 * 1024).await?;
        // Keep the connection until the server has checked this node back.
        sleep(Duration::from_secs(15)).await;
        Response::decode(Request::Ping.op(), &answer).ok()
    };
    timeout(Duration::from_secs(30), attempt)
        .await
        .ok()
        .flatten()
        .is_some()
}

async fn sybil(args: &Args, listener: Listener<'_, SoftwareEcdsa>) {
    let header = NET.stream_header("dht", 1).unwrap_or_default();
    let me = node(args.seed).map(|n| id_of(&n)).unwrap_or_default();
    println!("sybil {} seed={}", hex8(&me), args.seed);
    let serve = stream::unfold((), |()| async { Some((listener.accept_any().await, ())) })
        .for_each_concurrent(None, |accepted| async {
            if let Ok((conn, _)) = accepted {
                sybil_connection(&args.sybils, &header, conn).await;
            }
        });
    let infiltrate = async {
        // Ping every server again and again, so each checks it back.
        loop {
            let pinged = stream::iter(&args.peers)
                .map(|p| ping(&listener, &header, p))
                .buffer_unordered(16)
                .filter(|ok| std::future::ready(*ok))
                .count()
                .await;
            println!("pinged {pinged}");
            sleep(Duration::from_secs(20)).await;
        }
    };
    join(serve, infiltrate).await;
}

async fn run(role: &str, args: Args) -> Result<(), Error> {
    if role == "grind" {
        return grind(&args);
    }
    let node = node(args.seed)?;
    let listen = args.listen.ok_or("--listen is required")?;
    let listener = node.listen_on(RelayMap::empty(), listen).await?;
    match role {
        "server" => server(&args, listener).await,
        "sybil" => sybil(&args, listener).await,
        other => return Err(format!("unknown role {other}").into()),
    }
    Ok(())
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let Some((role, rest)) = argv.split_first() else {
        println!("usage: love-dhtnode server|sybil|grind [flags]");
        return ExitCode::from(2);
    };
    let result = parse(rest).and_then(|args| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(run(role, args))
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            println!("love-dhtnode: {e}");
            ExitCode::FAILURE
        }
    }
}
