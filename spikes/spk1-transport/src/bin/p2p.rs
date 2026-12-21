//! rust-libp2p side of the spike: QUIC, circuit relay v2 and DCUtR hole punching.
//!   p2p relay  <ip> <port> <addr-file>
//!   p2p listen <relay-addr-file> <id-file>
//!   p2p dial   <relay-addr-file> <id-file> <pair> <timeout-s>
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use futures::{AsyncReadExt, StreamExt};
use libp2p::{
    core::multiaddr::{Multiaddr, Protocol},
    dcutr, identify, ping, relay,
    swarm::{NetworkBehaviour, SwarmEvent},
    tls, yamux, PeerId, StreamProtocol, SwarmBuilder,
};
use spk1_transport::{file, ping as echo, publish, serve, wait_for, Run};

const PROTO: StreamProtocol = StreamProtocol::new("/love-spike/echo/1");

/// Idle tuning for the battery input: SPK1_KA_S sets the QUIC keep-alive
/// interval (libp2p default 5 s) and SPK1_PING_S the libp2p ping interval
/// (default 15 s). The QUIC idle timeout follows at four keep-alives.
fn secs(var: &str) -> Option<Duration> {
    std::env::var(var).ok()?.parse().ok().map(Duration::from_secs)
}

fn quic_cfg(mut c: libp2p::quic::Config) -> libp2p::quic::Config {
    if let Some(ka) = secs("SPK1_KA_S") {
        c.keep_alive_interval = ka;
        c.max_idle_timeout = (ka.as_millis() as u32).saturating_mul(4).max(10_000);
    }
    c
}

fn ping_cfg() -> ping::Config {
    let c = ping::Config::new();
    match secs("SPK1_PING_S") {
        Some(d) => c.with_interval(d),
        None => c,
    }
}

#[derive(NetworkBehaviour)]
struct Peer {
    relay_client: relay::client::Behaviour,
    identify: identify::Behaviour,
    dcutr: dcutr::Behaviour,
    ping: ping::Behaviour,
    stream: libp2p_stream::Behaviour,
}

#[derive(NetworkBehaviour)]
struct Server {
    relay: relay::Behaviour,
    identify: identify::Behaviour,
    ping: ping::Behaviour,
}

fn idcfg(key: &libp2p::identity::Keypair) -> identify::Config {
    identify::Config::new("/love-spike/1".into(), key.public())
}

async fn relay_server(ip: &str, port: &str, out: &str) -> Result<()> {
    let mut swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_quic_config(quic_cfg)
        .with_behaviour(|key| Server {
            relay: relay::Behaviour::new(key.public().to_peer_id(), relay::Config {
                max_circuit_duration: Duration::from_secs(600),
                max_circuit_bytes: 0,
                ..Default::default()
            }),
            identify: identify::Behaviour::new(idcfg(key)),
            ping: ping::Behaviour::new(ping_cfg()),
        })?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(600)))
        .build();
    let addr: Multiaddr = format!("/ip4/{ip}/udp/{port}/quic-v1").parse()?;
    // Bind every interface; advertise the given (public) address.
    swarm.listen_on(format!("/ip4/0.0.0.0/udp/{port}/quic-v1").parse()?)?;
    swarm.add_external_address(addr.clone());
    let full = addr.with(Protocol::P2p(*swarm.local_peer_id()));
    publish(out, &full.to_string())?;
    loop {
        swarm.select_next_some().await;
    }
}

fn peer_swarm() -> Result<libp2p::Swarm<Peer>> {
    Ok(SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_quic_config(quic_cfg)
        // Relayed circuits need their own security; TLS 1.3 rather than Noise,
        // as Love's transport is TLS (LP-20).
        .with_relay_client(tls::Config::new, yamux::Config::default)?
        .with_behaviour(|key, relay_client| Peer {
            relay_client,
            identify: identify::Behaviour::new(idcfg(key)),
            dcutr: dcutr::Behaviour::new(key.public().to_peer_id()),
            ping: ping::Behaviour::new(ping_cfg()),
            stream: libp2p_stream::Behaviour::new(),
        })?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(120)))
        .build())
}

/// Connect to the relay; its identify reply tells us our observed address.
async fn join(swarm: &mut libp2p::Swarm<Peer>, relay: &Multiaddr) -> Result<PeerId> {
    swarm.listen_on("/ip4/0.0.0.0/udp/0/quic-v1".parse()?)?;
    let relay_id = match relay.iter().last() {
        Some(Protocol::P2p(id)) => id,
        _ => anyhow::bail!("relay address without peer id"),
    };
    swarm.dial(relay.clone())?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let ev = tokio::time::timeout_at(deadline, swarm.select_next_some()).await.context("relay identify")?;
        log(&ev);
        // Do not confirm the observed address here: the swarm drops candidates
        // that are already confirmed, and DCUtR learns its hole-punch
        // addresses only from candidates.
        if let SwarmEvent::Behaviour(PeerEvent::Identify(identify::Event::Received { peer_id, .. })) = ev {
            if peer_id == relay_id {
                return Ok(relay_id);
            }
        }
    }
}

async fn listen(relay_file: &str, id_file: &str) -> Result<()> {
    let relay: Multiaddr = wait_for(relay_file, Duration::from_secs(30)).await?.parse()?;
    let mut swarm = peer_swarm()?;
    join(&mut swarm, &relay).await?;
    swarm.listen_on(relay.clone().with(Protocol::P2pCircuit))?;
    let mut incoming = swarm.behaviour().stream.new_control().accept(PROTO)?;
    tokio::spawn(async move {
        while let Some((_, s)) = incoming.next().await {
            tokio::spawn(async move {
                let (r, w) = s.split();
                let _ = serve(r, w).await;
            });
        }
    });
    let mut published = false;
    loop {
        let ev = swarm.select_next_some().await;
        match &ev {
            SwarmEvent::Behaviour(PeerEvent::Dcutr(e)) => tracing::info!("dcutr: {e:?}"),
            SwarmEvent::NewExternalAddrCandidate { address } => tracing::info!("candidate: {address}"),
            _ => {}
        }
        if let SwarmEvent::Behaviour(PeerEvent::RelayClient(relay::client::Event::ReservationReqAccepted { .. })) = ev {
            if !published {
                publish(id_file, &swarm.local_peer_id().to_string())?;
                published = true;
            }
        }
    }
}

fn log(ev: &SwarmEvent<PeerEvent>) {
    match ev {
        SwarmEvent::Behaviour(PeerEvent::Dcutr(e)) => tracing::info!("dcutr: {e:?}"),
        SwarmEvent::NewExternalAddrCandidate { address } => tracing::info!("candidate: {address}"),
        SwarmEvent::ExternalAddrConfirmed { address } => tracing::info!("confirmed: {address}"),
        SwarmEvent::OutgoingConnectionError { error, .. } => tracing::info!("dial error: {error}"),
        _ => {}
    }
}

fn is_relayed(a: &Multiaddr) -> bool {
    a.iter().any(|p| p == Protocol::P2pCircuit)
}

async fn dial(relay_file: &str, id_file: &str, pair: &str, timeout: u64) -> Result<Run> {
    let mut run = Run::new("libp2p", pair);
    let relay: Multiaddr = wait_for(relay_file, Duration::from_secs(30)).await?.parse()?;
    let target: PeerId = wait_for(id_file, Duration::from_secs(60)).await?.parse()?;
    let mut swarm = peer_swarm()?;
    join(&mut swarm, &relay).await?;
    let control = swarm.behaviour().stream.new_control();
    let t0 = Instant::now();
    swarm.dial(relay.clone().with(Protocol::P2pCircuit).with(Protocol::P2p(target)))?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout);
    let mut relayed_conn = None;
    let mut direct_conn = None;
    let mut pinged = false;
    // Drive the swarm until the first byte arrives and a direct path forms, or time runs out.
    while tokio::time::Instant::now() < deadline && (direct_conn.is_none() || !pinged) {
        let ev = tokio::select! {
            ev = swarm.select_next_some() => ev,
            _ = tokio::time::sleep_until(deadline) => break,
        };
        log(&ev);
        match ev {
            SwarmEvent::ConnectionEstablished { peer_id, connection_id, endpoint, .. } if peer_id == target => {
                if is_relayed(endpoint.get_remote_address()) {
                    relayed_conn = Some(connection_id);
                    run.connected = true;
                } else {
                    direct_conn = Some(connection_id);
                    run.connected = true;
                    run.direct = true;
                    run.direct_ms = Some(t0.elapsed().as_millis());
                }
            }
            _ => {}
        }
        if run.connected && !pinged {
            // Measure the first byte on whatever connection exists now, polling
            // the swarm concurrently so the stream can open.
            let mut c = control.clone();
            let fut = async move {
                let s = c.open_stream(target, PROTO).await?;
                let (r, w) = s.split();
                anyhow::Ok(echo(r, w).await?)
            };
            tokio::pin!(fut);
            loop {
                tokio::select! {
                    res = &mut fut => { res?; break; }
                    ev = swarm.select_next_some() => {
                        log(&ev);
                        if let SwarmEvent::ConnectionEstablished { peer_id, connection_id, endpoint, .. } = ev {
                            if peer_id == target && !is_relayed(endpoint.get_remote_address()) {
                                direct_conn = Some(connection_id);
                                run.direct = true;
                                run.direct_ms = Some(t0.elapsed().as_millis());
                            }
                        }
                    }
                }
            }
            run.ttfb_ms = Some(t0.elapsed().as_millis());
            pinged = true;
        }
    }
    if !run.connected {
        run.error = Some("no connection".into());
        return Ok(run);
    }
    // File over the direct path when there is one: close the relayed connection first.
    if let (Some(_), Some(r)) = (direct_conn, relayed_conn) {
        swarm.close_connection(r);
        // Wait for it to go, or the stream may be opened on it while it closes.
        let cdl = tokio::time::Instant::now() + Duration::from_secs(5);
        while let Ok(ev) = tokio::time::timeout_at(cdl, swarm.select_next_some()).await {
            log(&ev);
            if matches!(ev, SwarmEvent::ConnectionClosed { connection_id, .. } if connection_id == r) {
                break;
            }
        }
    }
    run.file_over = if direct_conn.is_some() { "direct" } else { "relay" };
    let mut c = control.clone();
    let fut = async move {
        let s = c.open_stream(target, PROTO).await?;
        let (r, w) = s.split();
        anyhow::Ok(file(r, w).await?)
    };
    tokio::pin!(fut);
    let fdl = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        tokio::select! {
            res = &mut fut => { match res { Ok(m) => run.file_mbps = Some(m), Err(e) => run.error = Some(format!("file: {e}")) } break; }
            ev = swarm.select_next_some() => log(&ev),
            _ = tokio::time::sleep_until(fdl) => { run.error = Some("file: timeout".into()); break; }
        }
    }
    Ok(run)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).with_writer(std::io::stderr).init();
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("relay") => relay_server(&a[2], &a[3], &a[4]).await,
        Some("listen") => listen(&a[2], &a[3]).await,
        Some("dial") => {
            let timeout = a.get(5).and_then(|t| t.parse().ok()).unwrap_or(20);
            let run = match dial(&a[2], &a[3], &a[4], timeout).await {
                Ok(r) => r,
                Err(e) => { let mut r = Run::new("libp2p", &a[4]); r.error = Some(e.to_string()); r }
            };
            println!("{}", run.json());
            Ok(())
        }
        _ => anyhow::bail!("usage: p2p relay|listen|dial ..."),
    }
}
