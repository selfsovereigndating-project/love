//! NAT probe for the real networks of the spike: how long the network keeps an
//! idle UDP and TCP mapping, and whether its UDP mapping depends on the
//! destination port. The keep-alives of both stacks have to sit below the
//! shortest mapping timeout seen (docs/spikes/spk1-transport.md, idle tuning).
//!
//!   natprobe serve <udp-port> <tcp-port>      on the relay host; UDP on <udp-port> and <udp-port>+1
//!   natprobe probe <host> <udp-port> <tcp-port> <label> [max-s]
//!   natprobe whoami <host> <udp-port>         this machine's public address as the server sees it,
//!                                             for field.sh to notice a network change; never stored
//!
//! The probe opens one UDP socket and one TCP connection per waiting time
//! (15 s up to max-s, default 300), all at once. Each says "call me back after
//! T seconds", exchanges two messages three seconds apart (so the NAT sees a
//! two-way flow, as with a real keep-alive), then stays silent. The server
//! answers after T seconds from the same port; an answer that arrives means the
//! mapping lived for T seconds. The result is one JSON line with no addresses
//! in it. The server logs nothing.
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result};
use spk1_transport::{class, jstr};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{lookup_host, TcpListener, TcpStream, UdpSocket},
};

const LADDER: &[u64] = &[15, 25, 35, 50, 65, 90, 120, 180, 240, 300, 450, 600, 900, 1200, 1800];
/// Gap between the two opening messages of a probe.
const OPEN_GAP: Duration = Duration::from_secs(3);
/// How long past T the probe waits for the answer.
const GRACE: Duration = Duration::from_secs(5);

async fn serve_udp(port: u16) -> Result<()> {
    let sock = Arc::new(UdpSocket::bind(("0.0.0.0", port)).await?);
    // Latest generation per (peer, token): a repeated "wait" restarts the timer.
    let gens: Arc<Mutex<HashMap<(SocketAddr, String), u64>>> = Default::default();
    let mut buf = [0u8; 256];
    loop {
        let (n, from) = sock.recv_from(&mut buf).await?;
        let msg = String::from_utf8_lossy(&buf[..n]).to_string();
        let mut it = msg.split_whitespace();
        match (it.next(), it.next(), it.next()) {
            (Some("obs"), _, _) => {
                let _ = sock.send_to(format!("obs {from}").as_bytes(), from).await;
            }
            (Some("wait"), Some(secs), Some(tok)) => {
                let Ok(secs) = secs.parse::<u64>() else { continue };
                if secs > 3600 {
                    continue;
                }
                let key = (from, tok.to_string());
                let gen = {
                    let mut g = gens.lock().unwrap();
                    let e = g.entry(key.clone()).or_insert(0);
                    *e += 1;
                    *e
                };
                let _ = sock.send_to(format!("ack {tok}").as_bytes(), from).await;
                let (sock, gens) = (sock.clone(), gens.clone());
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(secs)).await;
                    let latest = {
                        let mut g = gens.lock().unwrap();
                        let latest = g.get(&key) == Some(&gen);
                        if latest {
                            g.remove(&key);
                        }
                        latest
                    };
                    if latest {
                        let _ = sock.send_to(format!("back {}", key.1).as_bytes(), key.0).await;
                    }
                });
            }
            _ => {}
        }
    }
}

async fn serve_tcp(port: u16) -> Result<()> {
    let l = TcpListener::bind(("0.0.0.0", port)).await?;
    loop {
        let (s, _) = l.accept().await?;
        tokio::spawn(async move {
            let (r, mut w) = s.into_split();
            let mut lines = BufReader::new(r).lines();
            // "wait T" opens, "wait T" again three seconds later restarts the timer.
            let mut secs = None;
            for _ in 0..2 {
                let Ok(Ok(Some(line))) = tokio::time::timeout(Duration::from_secs(30), lines.next_line()).await else { return };
                secs = line.strip_prefix("wait ").and_then(|v| v.trim().parse::<u64>().ok()).filter(|v| *v <= 3600);
                if secs.is_none() || w.write_all(b"ack\n").await.is_err() {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_secs(secs.unwrap_or(0))).await;
            let _ = w.write_all(b"back\n").await;
        });
    }
}

async fn serve(udp: u16, tcp: u16) -> Result<()> {
    tokio::try_join!(serve_udp(udp), serve_udp(udp + 1), serve_tcp(tcp))?;
    Ok(())
}

/// One UDP probe: true if the answer came back after `secs` of silence.
async fn udp_probe(server: SocketAddr, secs: u64) -> Result<bool> {
    let sock = UdpSocket::bind(if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await?;
    sock.connect(server).await?;
    let tok = format!("t{secs}");
    let mut buf = [0u8; 256];
    for _ in 0..2 {
        // Retry the opening message a few times: UDP may drop it.
        let mut acked = false;
        for _ in 0..5 {
            sock.send(format!("wait {secs} {tok}").as_bytes()).await?;
            if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(1), sock.recv(&mut buf)).await {
                if buf[..n].starts_with(b"ack") {
                    acked = true;
                    break;
                }
            }
        }
        anyhow::ensure!(acked, "no answer from the probe server over UDP");
        tokio::time::sleep(OPEN_GAP).await;
    }
    // The last "wait" restarted the timer OPEN_GAP ago.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs) + GRACE;
    loop {
        match tokio::time::timeout_at(deadline, sock.recv(&mut buf)).await {
            Ok(Ok(n)) if buf[..n].starts_with(b"back") => return Ok(true),
            Ok(_) => continue,
            Err(_) => return Ok(false),
        }
    }
}

/// One TCP probe: true if the answer came back after `secs` of silence.
async fn tcp_probe(server: SocketAddr, secs: u64) -> Result<bool> {
    let s = TcpStream::connect(server).await?;
    let (r, mut w) = s.into_split();
    let mut lines = BufReader::new(r).lines();
    for _ in 0..2 {
        w.write_all(format!("wait {secs}\n").as_bytes()).await?;
        let ack = tokio::time::timeout(Duration::from_secs(10), lines.next_line()).await;
        anyhow::ensure!(matches!(ack, Ok(Ok(Some(ref l))) if l == "ack"), "no answer from the probe server over TCP");
        tokio::time::sleep(OPEN_GAP).await;
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs) + GRACE;
    // A reset (the NAT forgot the flow) or silence both mean the mapping died.
    Ok(matches!(tokio::time::timeout_at(deadline, lines.next_line()).await, Ok(Ok(Some(ref l))) if l == "back"))
}

/// Mapping behaviour: does the public port change with the destination port?
/// Also whether the NAT kept the local port, and the class of the public address.
async fn mapping(server: SocketAddr) -> Result<(String, bool, &'static str)> {
    let sock = UdpSocket::bind(if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await?;
    let local = sock.local_addr()?.port();
    let mut seen = Vec::new();
    for port in [server.port(), server.port() + 1] {
        let to = SocketAddr::new(server.ip(), port);
        let mut buf = [0u8; 256];
        let mut got = None;
        for _ in 0..5 {
            sock.send_to(b"obs", to).await?;
            if let Ok(Ok((n, from))) = tokio::time::timeout(Duration::from_secs(1), sock.recv_from(&mut buf)).await {
                if from == to {
                    got = String::from_utf8_lossy(&buf[..n]).strip_prefix("obs ").and_then(|a| a.parse::<SocketAddr>().ok());
                    if got.is_some() {
                        break;
                    }
                }
            }
        }
        seen.push(got.context("no answer from the probe server over UDP")?);
    }
    let kind = if seen[0] == seen[1] { "endpoint-independent" } else { "varies-by-destination-port" };
    Ok((kind.into(), seen[0].port() == local, class(seen[0].ip(), Some(server.ip()))))
}

/// The public address the server sees for this machine (no port).
async fn whoami(server: SocketAddr) -> Result<IpAddr> {
    let sock = UdpSocket::bind(if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await?;
    let mut buf = [0u8; 256];
    for _ in 0..5 {
        sock.send_to(b"obs", server).await?;
        if let Ok(Ok((n, from))) = tokio::time::timeout(Duration::from_secs(1), sock.recv_from(&mut buf)).await {
            if from == server {
                if let Some(a) = String::from_utf8_lossy(&buf[..n]).strip_prefix("obs ").and_then(|a| a.parse::<SocketAddr>().ok()) {
                    return Ok(a.ip());
                }
            }
        }
    }
    anyhow::bail!("no answer from the probe server over UDP")
}

async fn resolve(host: &str, port: u16) -> Result<IpAddr> {
    Ok(match host.parse() {
        Ok(ip) => ip,
        Err(_) => lookup_host((host, port)).await?.next().context("host not found")?.ip(),
    })
}

/// Largest T that came back and smallest that did not; null where none.
fn bounds(results: &[(u64, Result<bool>)]) -> (String, String, Vec<String>) {
    let alive = results.iter().filter(|(_, r)| matches!(r, Ok(true))).map(|(t, _)| *t).max();
    let dead = results.iter().filter(|(_, r)| matches!(r, Ok(false))).map(|(t, _)| *t).min();
    let errors = results.iter().filter_map(|(t, r)| r.as_ref().err().map(|e| format!("{t}s: {e}"))).collect();
    let o = |v: Option<u64>| v.map_or("null".into(), |v| v.to_string());
    (o(alive), o(dead), errors)
}

async fn probe(host: &str, udp: u16, tcp: u16, label: &str, max: u64) -> Result<()> {
    let ip = resolve(host, udp).await?;
    let (usrv, tsrv) = (SocketAddr::new(ip, udp), SocketAddr::new(ip, tcp));
    let ladder: Vec<u64> = LADDER.iter().copied().filter(|t| *t <= max).collect();
    eprintln!("natprobe: about {} s; keep this device on the same network and awake", max + 15);
    let map = mapping(usrv).await;
    let u = futures::future::join_all(ladder.iter().map(|t| async move { (*t, udp_probe(usrv, *t).await) }));
    let t = futures::future::join_all(ladder.iter().map(|t| async move { (*t, tcp_probe(tsrv, *t).await) }));
    let (u, t) = tokio::join!(u, t);
    let (ua, ud, mut errs) = bounds(&u);
    let (ta, td, te) = bounds(&t);
    errs.extend(te);
    let (kind, preserved, public) = match map {
        Ok((k, p, c)) => (jstr(&k), p.to_string(), jstr(c)),
        Err(e) => {
            errs.push(format!("mapping: {e}"));
            ("null".into(), "null".into(), "null".into())
        }
    };
    let errs: Vec<String> = errs.iter().map(|e| jstr(e)).collect();
    println!(
        "{{\"probe\":\"nat\",\"network\":{},\"udp_mapping\":{kind},\"port_preserved\":{preserved},\"public_addr\":{public},\
         \"max_s\":{max},\"udp_alive_s\":{ua},\"udp_dead_s\":{ud},\"tcp_alive_s\":{ta},\"tcp_dead_s\":{td},\"errors\":[{}]}}",
        jstr(label),
        errs.join(",")
    );
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().collect();
    let port = |i: usize| -> Result<u16> { a.get(i).context("missing port")?.parse().context("bad port") };
    match a.get(1).map(String::as_str) {
        Some("serve") => serve(port(2)?, port(3)?).await,
        Some("whoami") => {
            let host = a.get(2).context("missing host")?;
            let p = port(3)?;
            println!("{}", whoami(SocketAddr::new(resolve(host, p).await?, p)).await?);
            Ok(())
        }
        Some("probe") => {
            let max = a.get(6).and_then(|m| m.parse().ok()).unwrap_or(300);
            probe(a.get(2).context("missing host")?, port(3)?, port(4)?, a.get(5).context("missing label")?, max).await
        }
        _ => anyhow::bail!("usage: natprobe serve <udp-port> <tcp-port> | probe <host> <udp-port> <tcp-port> <label> [max-s] | whoami <host> <udp-port>"),
    }
}
