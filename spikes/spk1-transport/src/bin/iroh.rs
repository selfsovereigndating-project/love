//! iroh side of the spike: QUIC with a home relay and hole punching to a direct path.
//!   iroh relay  <ip> <addr-file>            HTTPS relay on :443 (SPK1_HTTPS_PORT), HTTP on :80 (SPK1_HTTP_PORT),
//!                                           QUIC address discovery on :7842; binds every interface, advertises <ip>
//!   iroh listen <relay-file> <id-file>
//!   iroh dial   <relay-file> <id-file> <pair> <timeout-s>
//! Every TLS session, relay included, offers only SecP384r1MLKEM1024 (ADR-0002).
//! SPK1_IROH_PORTMAP=0 turns off iroh's UPnP/NAT-PMP/PCP port mapping, which
//! the libp2p side does not have, for a like-for-like hole-punching comparison.
use std::{net::{IpAddr, SocketAddr}, sync::Arc, time::{Duration, Instant}};

use anyhow::{Context, Result};
use futures::StreamExt;
use iroh::{
    endpoint::{presets::Empty, PortmapperConfig},
    tls::CaTlsConfig,
    Endpoint, EndpointAddr, EndpointId, RelayConfig, RelayMap, RelayMode, RelayUrl, TransportAddr, Watcher,
};
use iroh_relay::{server as rs, RelayQuicConfig};
use spk1_transport::{class, file, jlist, jstr, no_file, ping, publish, seed_bytes, serve, setup, wait_for, Run};
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};

const ALPN: &[u8] = b"love-spike/echo/1";
const QUIC_PORT: u16 = 7842;

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    p.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::SECP384R1MLKEM1024];
    Arc::new(p)
}

async fn relay(ip: &str, out: &str) -> Result<()> {
    let ip: std::net::IpAddr = ip.parse()?;
    let cert = rcgen::generate_simple_self_signed(vec![ip.to_string()])?;
    let key = rustls::pki_types::PrivateKeyDer::from(rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    let tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key)?;
    // Real networks: bind every interface (the host may sit behind a port
    // forward) and take the ports from the environment when 80/443 are taken.
    let port = |k: &str, d: u16| std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d);
    let (http, https) = (port("SPK1_HTTP_PORT", 80), port("SPK1_HTTPS_PORT", 443));
    let any: std::net::IpAddr = std::net::Ipv4Addr::UNSPECIFIED.into();
    let url: RelayUrl = if https == 443 { format!("https://{ip}") } else { format!("https://{ip}:{https}") }.parse()?;
    let mut relay = rs::RelayConfig::new(SocketAddr::new(any, http));
    relay.tls = Some(rs::TlsConfig::new(SocketAddr::new(any, https), rs::CertConfig::Manual { server_config: tls.clone() }));
    relay.relay_urls = Some(rs::RelayUrls::new([url.clone().into()]).map_err(|e| anyhow::anyhow!("{e:?}"))?);
    let mut quic = rs::QuicConfig::new(SocketAddr::new(any, QUIC_PORT));
    quic.server_config = Some(tls);
    let mut config = rs::ServerConfig::default();
    config.relay = Some(relay);
    config.quic = Some(quic);
    let _server = rs::Server::spawn(config).await?;
    publish(out, url.as_str())?;
    std::future::pending::<()>().await;
    Ok(())
}

fn portmap() -> bool {
    std::env::var("SPK1_IROH_PORTMAP").as_deref() != Ok("0")
}

/// The listener's tag for its seeded key: port mapping on or off.
fn tag() -> &'static str {
    if portmap() { "iroh" } else { "iroh0" }
}

fn relay_ip(relay: &RelayUrl) -> Option<IpAddr> {
    relay.host_str()?.trim_matches(|c| c == '[' || c == ']').parse().ok()
}

/// What the endpoint knows about itself, as address classes: how the relay
/// sees it (QAD, iroh's address discovery through the relay), its own
/// addresses, and whether it has a public address beyond the one the relay
/// reports, which is what a port mapping adds.
struct SelfView {
    seen_by_relay: Option<&'static str>,
    /// The address the relay sees; never written out.
    seen_ip: Option<IpAddr>,
    own: Vec<&'static str>,
    extra_public: bool,
}

async fn self_view(ep: &Endpoint, relay: Option<IpAddr>) -> SelfView {
    let mut w = ep.net_report();
    let report = tokio::time::timeout(Duration::from_secs(5), w.initialized()).await.ok();
    let global: Vec<SocketAddr> = report
        .iter()
        .flat_map(|r| [r.global_v4.map(SocketAddr::V4), r.global_v6.map(SocketAddr::V6)])
        .flatten()
        .collect();
    let seen_by_relay = global.first().map(|a| class(a.ip(), relay));
    // Port mapping lands a moment after the relay: give it a little time.
    tokio::time::sleep(Duration::from_secs(if portmap() { 3 } else { 0 })).await;
    let addrs: Vec<SocketAddr> = ep.addr().ip_addrs().copied().collect();
    let own = addrs.iter().map(|a| class(a.ip(), relay)).collect();
    // IPv4 only: a host's global IPv6 addresses are public without any port
    // mapping and would make every IPv6 host look mapped.
    let extra_public = addrs
        .iter()
        .any(|a| a.is_ipv4() && matches!(class(a.ip(), relay), "public" | "relay-ip") && !global.contains(a));
    SelfView { seen_by_relay, seen_ip: global.first().map(|a| a.ip()), own, extra_public }
}

async fn endpoint(relay: &RelayUrl, listen: bool) -> Result<Endpoint> {
    let map: RelayMap = RelayConfig::new(relay.clone(), Some(RelayQuicConfig::new(QUIC_PORT))).into();
    let mut b = Endpoint::builder(Empty)
        .crypto_provider(provider())
        .ca_tls_config(CaTlsConfig::insecure_skip_verify())
        .relay_mode(RelayMode::Custom(map));
    if !portmap() {
        b = b.portmapper_config(PortmapperConfig::Disabled);
    }
    if listen {
        if let Some(k) = seed_bytes(tag()) {
            b = b.secret_key(iroh::SecretKey::from_bytes(&k));
        }
    }
    if listen {
        b = b.alpns(vec![ALPN.to_vec()]);
    }
    let ep = b.bind().await?;
    tokio::time::timeout(Duration::from_secs(15), ep.online()).await.context("relay not reached")?;
    Ok(ep)
}

async fn listen(relay_file: &str, id_file: &str) -> Result<()> {
    let relay: RelayUrl = wait_for(relay_file, Duration::from_secs(30)).await?.parse()?;
    let ep = endpoint(&relay, true).await?;
    let v = self_view(&ep, relay_ip(&relay)).await;
    println!(
        "{{\"role\":\"listener\",\"stack\":\"iroh\",\"event\":\"setup\",\"setup\":\"{}\",\"seen_by_relay\":\"{}\",\"own_addrs\":{},\"extra_public\":{},\"portmap\":{}}}",
        setup("listener", v.seen_by_relay), v.seen_by_relay.unwrap_or("none"), jlist(v.own.iter().copied()), v.extra_public, portmap()
    );
    publish(id_file, &ep.id().to_string())?;
    while let Some(inc) = ep.accept().await {
        tokio::spawn(async move {
            let Ok(conn) = async { inc.accept()?.await.map_err(anyhow::Error::from) }.await else { return };
            while let Ok((w, r)) = conn.accept_bi().await {
                tokio::spawn(async move { let _ = serve(r.compat(), w.compat_write()).await; });
            }
        });
    }
    Ok(())
}

async fn dial(relay_file: &str, id_file: &str, pair: &str, timeout: u64) -> Result<Run> {
    let mut run = Run::new("iroh", pair);
    let relay: RelayUrl = wait_for(relay_file, Duration::from_secs(30)).await?.parse()?;
    let id: EndpointId = wait_for(id_file, Duration::from_secs(60)).await?.parse()?;
    let ep = endpoint(&relay, false).await?;
    let rip = relay_ip(&relay);
    let v = self_view(&ep, rip).await;
    run.note("setup", jstr(setup("dialer", v.seen_by_relay)));
    run.note("seen_by_relay", jstr(v.seen_by_relay.unwrap_or("none")));
    run.note("own_addrs", jlist(v.own.iter().copied()));
    run.note("extra_public", v.extra_public.to_string());
    run.note("portmap", portmap().to_string());
    // Keep the diagnostics on failed runs too: they say why.
    if let Err(e) = dial_inner(&ep, relay, id, timeout, v.seen_ip, &mut run).await {
        run.error = Some(format!("{e:#}"));
    }
    if let Some(info) = ep.remote_info(id).await {
        let cs: Vec<_> = info
            .addrs()
            .filter_map(|a| match a.addr() { TransportAddr::Ip(s) => Some(class(s.ip(), rip)), _ => None })
            .collect();
        run.note("remote_addrs", jlist(cs));
    }
    ep.close().await;
    Ok(run)
}

async fn dial_inner(ep: &Endpoint, relay: RelayUrl, id: EndpointId, timeout: u64, me: Option<IpAddr>, run: &mut Run) -> Result<()> {
    let rip = relay_ip(&relay);
    // Relay URL only, no IP addresses: both sides learn each other's
    // candidates through the relay and punch, as libp2p does with DCUtR.
    let addr = EndpointAddr::new(id).with_relay_url(relay);
    let t0 = Instant::now();
    let conn = tokio::time::timeout(Duration::from_secs(timeout), ep.connect(addr, ALPN)).await.context("connect timeout")??;
    run.connected = true;
    let (w, r) = conn.open_bi().await?;
    ping(r.compat(), w.compat_write()).await?;
    run.ttfb_ms = Some(t0.elapsed().as_millis());
    let left = Duration::from_secs(timeout).saturating_sub(t0.elapsed());
    let mut paths = conn.paths_stream();
    let direct = tokio::time::timeout(left, async {
        while let Some(p) = paths.next().await {
            if let Some(path) = p.iter().find(|p| p.is_ip()) {
                if let TransportAddr::Ip(s) = path.remote_addr() {
                    // `own-ip`: the path goes to this peer's own public address,
                    // so both peers sit behind one router.
                    return Some(if Some(s.ip()) == me { "own-ip" } else { class(s.ip(), rip) });
                }
            }
        }
        None
    }).await.ok().flatten();
    if let Some(c) = direct {
        run.direct = true;
        run.direct_ms = Some(t0.elapsed().as_millis());
        run.note("path", jstr(c));
    }
    run.file_over = if direct.is_some() { "direct" } else { "relay" };
    if no_file() {
        run.file_over = "skipped";
        conn.close(0u32.into(), b"done");
        return Ok(());
    }
    let (w, r) = conn.open_bi().await?;
    match tokio::time::timeout(Duration::from_secs(60), file(r.compat(), w.compat_write())).await {
        Ok(Ok(m)) => run.file_mbps = Some(m),
        Ok(Err(e)) => run.error = Some(format!("file: {e}")),
        Err(_) => run.error = Some("file: timeout".into()),
    }
    conn.close(0u32.into(), b"done");
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).with_writer(std::io::stderr).init();
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("relay") => relay(&a[2], &a[3]).await,
        Some("listen") => listen(&a[2], &a[3]).await,
        // The seeded listener id for <tag> (iroh, or iroh0 without port mapping).
        Some("id") => {
            let k = seed_bytes(&a[2]).ok_or_else(|| anyhow::anyhow!("SPK1_SEED is not set"))?;
            println!("{}", iroh::SecretKey::from_bytes(&k).public());
            Ok(())
        }
        Some("dial") => {
            let timeout = a.get(5).and_then(|t| t.parse().ok()).unwrap_or(20);
            let run = match dial(&a[2], &a[3], &a[4], timeout).await {
                Ok(r) => r,
                Err(e) => { let mut r = Run::new("iroh", &a[4]); r.error = Some(format!("{e:#}")); r }
            };
            println!("{}", run.json());
            Ok(())
        }
        _ => anyhow::bail!("usage: iroh relay|listen|dial ..."),
    }
}
