//! NAT-lab peer for the LP-20 connectivity matrix (P1.NET.3), run by
//! `sim/natlab/ladder.sh` inside network namespaces:
//!
//! ```text
//! love-natlab-peer relay  <ip> <dir>          relay on <ip>: HTTPS :443, HTTP :80, QUIC :7842
//!                                             (LADDER_HTTPS_PORT, LADDER_HTTP_PORT move the first two)
//! love-natlab-peer listen <dir> [no-portmap]  listener, echoes one stream per connection
//! love-natlab-peer dial   <dir> <pair> <timeout-s> [no-portmap]
//! ```
//!
//! The dialer prints one JSON line per run. Both peers authenticate with the
//! full LP-20 binding, know each other's pins from fixed seeds, and learn
//! each other's addresses only through the relay. Every TLS session, the
//! relay's included, offers only `SecP384r1MLKEM1024` (LP-20-R1). Lines carry
//! path classes, never addresses (LP-20-R9).
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use iroh::{EndpointAddr, RelayConfig, RelayMap, RelayUrl};
use iroh_relay::{RelayQuicConfig, server as rs};
use love_crypto::sig::{
    CompositeAlg, CompositeSigningKey, Curve, MlDsaLevel, MlDsaSigningKey, SoftwareEcdsa,
};
use love_net::{Network, Node, Options, Peer, SecretKey, watch};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const QUIC_PORT: u16 = 7842;
const DIALER: u8 = 1;
const LISTENER: u8 = 2;

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    p.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::SECP384R1MLKEM1024];
    Arc::new(p)
}

fn node(seed: u8) -> Res<Node<SoftwareEcdsa>> {
    let signing = CompositeSigningKey::new(
        CompositeAlg::MlDsa65P384,
        MlDsaSigningKey::from_seed(MlDsaLevel::MlDsa65, &[seed; 32]),
        SoftwareEcdsa::from_scalar(Curve::P384, &[seed; 48])?,
    )?;
    // A lab network of its own: its ALPN never matches a real one.
    Ok(Node::new(
        SecretKey::from_bytes(&[seed; 32]),
        signing,
        Network::Other([0x1a; 32]),
    )?)
}

fn pin(seed: u8) -> Res<Peer> {
    Ok(node(seed)?.peer())
}

/// Wait for a file another namespace writes, and read it.
async fn wait_for(path: &Path, within: Duration) -> Res<Vec<u8>> {
    let start = Instant::now();
    loop {
        if let Ok(bytes) = tokio::fs::read(path).await {
            return Ok(bytes);
        }
        if start.elapsed() > within {
            return Err(format!("{} never appeared", path.display()).into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Write a file another namespace waits for, whole or not at all:
/// `wait_for` reads a file as soon as it exists, and a plain write creates
/// it empty before filling it.
async fn publish(path: &Path, bytes: &[u8]) -> Res<()> {
    let mut part = path.as_os_str().to_owned();
    part.push(".part");
    tokio::fs::write(&part, bytes).await?;
    tokio::fs::rename(&part, path).await?;
    Ok(())
}

async fn relay(ip: &str, dir: &Path) -> Res<()> {
    let ip: IpAddr = ip.parse()?;
    let cert = rcgen::generate_simple_self_signed(vec![ip.to_string()])?;
    let der = cert.cert.der().clone();
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    let tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![der.clone()], key)?;
    // LADDER_HTTP_PORT and LADDER_HTTPS_PORT move the relay off 80 and 443,
    // for a smoke test on loopback without root.
    let port = |name: &str, default: u16| {
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    };
    let (http, https) = (port("LADDER_HTTP_PORT", 80), port("LADDER_HTTPS_PORT", 443));
    let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let url: RelayUrl = format!("https://{ip}:{https}").parse()?;
    let mut relay = rs::RelayConfig::new(SocketAddr::new(any, http));
    relay.tls = Some(rs::TlsConfig::new(
        SocketAddr::new(any, https),
        rs::CertConfig::Manual {
            server_config: tls.clone(),
        },
    ));
    relay.relay_urls = Some(rs::RelayUrls::new([url.clone()]).map_err(|e| format!("{e:?}"))?);
    let mut quic = rs::QuicConfig::new(SocketAddr::new(any, QUIC_PORT));
    quic.server_config = Some(tls);
    let mut config = rs::ServerConfig::default();
    config.relay = Some(relay);
    config.quic = Some(quic);
    let _server = rs::Server::spawn(config).await?;
    publish(&dir.join("relay.der"), der.as_ref()).await?;
    publish(&dir.join("relay.url"), url.as_str().as_bytes()).await?;
    std::future::pending::<()>().await;
    Ok(())
}

async fn options(dir: &Path, port_mapping: bool) -> Res<(RelayMap, Options, RelayUrl)> {
    let url: RelayUrl =
        String::from_utf8(wait_for(&dir.join("relay.url"), Duration::from_secs(30)).await?)?
            .parse()?;
    let der = wait_for(&dir.join("relay.der"), Duration::from_secs(5)).await?;
    let map: RelayMap = RelayConfig::new(url.clone(), Some(RelayQuicConfig::new(QUIC_PORT))).into();
    let options = Options {
        port_mapping,
        relay_roots: Some(vec![CertificateDer::from(der)]),
        ..Options::default()
    };
    Ok((map, options, url))
}

async fn listen(dir: &Path, port_mapping: bool) -> Res<()> {
    let me = node(LISTENER)?;
    let dialer = pin(DIALER)?;
    let (map, options, _) = options(dir, port_mapping).await?;
    let listener = me.listen_with_options(map, &options).await?;
    // Reachable once the endpoint has picked its home relay and lists it.
    let start = Instant::now();
    while listener.addr().relay_urls().next().is_none() {
        // iroh picks a home relay after its first network report; a report
        // that times out is repeated after a pause, so allow for two.
        if start.elapsed() > Duration::from_secs(45) {
            return Err("relay not reached".into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::fs::write(dir.join("listening"), b"").await?;
    loop {
        let Ok(conn) = listener.accept(&dialer).await else {
            continue;
        };
        tokio::spawn(async move {
            if let Ok((mut send, mut recv)) = conn.accept_bi().await
                && let Ok(ping) = recv.read_to_end(64).await
            {
                drop(send.write_all(&ping).await);
                drop(send.finish());
            }
            conn.closed().await;
        });
    }
}

struct Run {
    pair: String,
    port_mapping: bool,
    connected: bool,
    ttfb_ms: Option<u128>,
    report: Option<love_net::PathReport>,
    error: Option<String>,
}

impl Run {
    fn json(&self) -> String {
        let opt = |v: Option<u128>| v.map_or("null".to_owned(), |v| v.to_string());
        let class = |c: Option<love_net::PathClass>| {
            c.map_or("null".to_owned(), |c| format!("\"{}\"", c.name()))
        };
        let report = self.report.unwrap_or_default();
        format!(
            "{{\"pair\":\"{}\",\"portmap\":{},\"connected\":{},\"ttfb_ms\":{},\"first\":{},\"path\":{},\"direct\":{},\"direct_after_ms\":{},\"error\":{}}}",
            self.pair,
            self.port_mapping,
            self.connected,
            opt(self.ttfb_ms),
            class(report.first),
            class(report.last),
            report.direct_after.is_some(),
            opt(report.direct_after.map(|d| d.as_millis())),
            self.error
                .as_ref()
                .map_or("null".to_owned(), |e| format!("{e:?}")),
        )
    }
}

async fn dial(dir: &Path, run: &mut Run, within: Duration) -> Res<()> {
    let me = node(DIALER)?;
    let listener = pin(LISTENER)?;
    let (map, options, url) = options(dir, run.port_mapping).await?;
    let endpoint = me.listen_with_options(map, &options).await?;
    wait_for(&dir.join("listening"), Duration::from_mins(1)).await?;
    // Relay URL only: both sides learn each other's candidates through the
    // relay, as a node does that knows only a peer's endpoint record.
    let addr = EndpointAddr::new(listener.endpoint).with_relay_url(url);
    let start = Instant::now();
    let conn = tokio::time::timeout(within, endpoint.connect(addr, &listener)).await??;
    run.connected = true;
    // Watch from the moment the handshake completes, so the report shows
    // the path the connection started on (LP-20-R8), while the echo runs.
    let left = within.saturating_sub(start.elapsed());
    let echo = async {
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(b"ping").await?;
        send.finish()?;
        let echoed = recv.read_to_end(64).await?;
        if echoed != b"ping" {
            return Err::<_, Box<dyn std::error::Error + Send + Sync>>("echo differs".into());
        }
        Ok(start.elapsed().as_millis())
    };
    let (report, ttfb) = tokio::join!(watch(&conn, left), echo);
    run.report = Some(report);
    run.ttfb_ms = Some(ttfb?);
    conn.close(0u32.into(), b"done");
    Ok(())
}

#[tokio::main]
async fn main() -> Res<()> {
    let args: Vec<String> = std::env::args().collect();
    let arg = |i: usize| args.get(i).map(String::as_str);
    let port_mapping = !args.iter().any(|a| a == "no-portmap");
    match (arg(1), arg(2), arg(3), arg(4)) {
        (Some("relay"), Some(ip), Some(dir), _) => relay(ip, Path::new(dir)).await,
        (Some("listen"), Some(dir), _, _) => listen(Path::new(dir), port_mapping).await,
        (Some("dial"), Some(dir), Some(pair), Some(secs)) => {
            let dir = PathBuf::from(dir);
            let mut run = Run {
                pair: pair.to_owned(),
                port_mapping,
                connected: false,
                ttfb_ms: None,
                report: None,
                error: None,
            };
            if let Err(e) = dial(&dir, &mut run, Duration::from_secs(secs.parse()?)).await {
                run.error = Some(e.to_string());
            }
            println!("{}", run.json());
            Ok(())
        }
        _ => Err("usage: love-natlab-peer relay <ip> <dir> | listen <dir> [no-portmap] | dial <dir> <pair> <timeout-s> [no-portmap]".into()),
    }
}
