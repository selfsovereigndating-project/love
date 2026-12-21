//! iroh side of the spike: QUIC with a home relay and hole punching to a direct path.
//!   iroh relay  <ip> <addr-file>            HTTPS relay on :443 (SPK1_HTTPS_PORT), HTTP on :80 (SPK1_HTTP_PORT),
//!                                           QUIC address discovery on :7842; binds every interface, advertises <ip>
//!   iroh listen <relay-file> <id-file>
//!   iroh dial   <relay-file> <id-file> <pair> <timeout-s>
//! Every TLS session, relay included, offers only SecP384r1MLKEM1024 (ADR-0002).
use std::{net::SocketAddr, sync::Arc, time::{Duration, Instant}};

use anyhow::{Context, Result};
use futures::StreamExt;
use iroh::{
    endpoint::presets::Empty, tls::CaTlsConfig, Endpoint, EndpointAddr, EndpointId, RelayConfig, RelayMap,
    RelayMode, RelayUrl,
};
use iroh_relay::{server as rs, RelayQuicConfig};
use spk1_transport::{file, ping, publish, serve, wait_for, Run};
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

async fn endpoint(relay: &RelayUrl, listen: bool) -> Result<Endpoint> {
    let map: RelayMap = RelayConfig::new(relay.clone(), Some(RelayQuicConfig::new(QUIC_PORT))).into();
    let mut b = Endpoint::builder(Empty)
        .crypto_provider(provider())
        .ca_tls_config(CaTlsConfig::insecure_skip_verify())
        .relay_mode(RelayMode::Custom(map));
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
            if p.iter().any(|p| p.is_ip()) {
                return true;
            }
        }
        false
    }).await.unwrap_or(false);
    if direct {
        run.direct = true;
        run.direct_ms = Some(t0.elapsed().as_millis());
    }
    run.file_over = if direct { "direct" } else { "relay" };
    let (w, r) = conn.open_bi().await?;
    match tokio::time::timeout(Duration::from_secs(60), file(r.compat(), w.compat_write())).await {
        Ok(Ok(m)) => run.file_mbps = Some(m),
        Ok(Err(e)) => run.error = Some(format!("file: {e}")),
        Err(_) => run.error = Some("file: timeout".into()),
    }
    conn.close(0u32.into(), b"done");
    ep.close().await;
    Ok(run)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).with_writer(std::io::stderr).init();
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("relay") => relay(&a[2], &a[3]).await,
        Some("listen") => listen(&a[2], &a[3]).await,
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
