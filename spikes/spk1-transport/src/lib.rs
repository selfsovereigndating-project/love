//! Shared pieces of the transport spike: the measurement record and the
//! echo-and-file exchange both stacks run over a bidirectional stream.
use std::{
    net::IpAddr,
    time::{Duration, Instant},
};

use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Bytes sent in the file part of a run.
pub const FILE_BYTES: usize = 8 * 1024 * 1024;

/// One run between a dialer and a listener, printed as a JSON line.
pub struct Run {
    pub stack: &'static str,
    pub pair: String,
    pub connected: bool,
    pub ttfb_ms: Option<u128>,
    pub direct: bool,
    pub direct_ms: Option<u128>,
    pub file_mbps: Option<f64>,
    pub file_over: &'static str,
    pub error: Option<String>,
    /// Diagnostics added after the first real-network pair: each value is
    /// already JSON. Addresses appear only as classes (see [`class`]).
    pub extra: Vec<(&'static str, String)>,
}

impl Run {
    pub fn new(stack: &'static str, pair: &str) -> Self {
        Run { stack, pair: pair.into(), connected: false, ttfb_ms: None, direct: false, direct_ms: None, file_mbps: None, file_over: "none", error: None, extra: Vec::new() }
    }
    /// Add a diagnostic field; `value` must already be JSON.
    pub fn note(&mut self, key: &'static str, value: String) {
        self.extra.retain(|(k, _)| *k != key);
        self.extra.push((key, value));
    }
    pub fn json(&self) -> String {
        let o = |v: Option<u128>| v.map_or("null".into(), |v| v.to_string());
        let extra: String = self.extra.iter().map(|(k, v)| format!(",\"{k}\":{v}")).collect();
        format!(
            "{{\"stack\":\"{}\",\"pair\":\"{}\",\"connected\":{},\"ttfb_ms\":{},\"direct\":{},\"direct_ms\":{},\"file_mbps\":{},\"file_over\":\"{}\",\"error\":{}{extra}}}",
            self.stack, self.pair, self.connected, o(self.ttfb_ms), self.direct, o(self.direct_ms),
            self.file_mbps.map_or("null".into(), |v| format!("{v:.1}")), self.file_over,
            self.error.as_ref().map_or("null".into(), |e| format!("{:?}", e)),
        )
    }
}

/// Listener side: echo a 1-byte ping, then read a file to the end and answer
/// with one byte. Works for any futures-io stream pair.
pub async fn serve<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(mut r: R, mut w: W) -> anyhow::Result<()> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b).await?;
    match b[0] {
        b'p' => w.write_all(b"p").await?,
        b'f' => {
            let mut buf = vec![0u8; 64 * 1024];
            let mut n = 0;
            while n < FILE_BYTES {
                let k = r.read(&mut buf).await?;
                anyhow::ensure!(k > 0, "file ended early");
                n += k;
            }
            w.write_all(b"k").await?;
        }
        x => anyhow::bail!("unknown request {x}"),
    }
    w.flush().await?;
    w.close().await?;
    Ok(())
}

/// Dialer side: one ping; returns the round trip.
pub async fn ping<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(mut r: R, mut w: W) -> anyhow::Result<Duration> {
    let t = Instant::now();
    w.write_all(b"p").await?;
    w.flush().await?;
    let mut b = [0u8; 1];
    r.read_exact(&mut b).await?;
    Ok(t.elapsed())
}

/// Dialer side: send FILE_BYTES, wait for the acknowledgement; returns Mbit/s.
pub async fn file<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(mut r: R, mut w: W) -> anyhow::Result<f64> {
    let t = Instant::now();
    w.write_all(b"f").await?;
    let chunk = vec![0x5au8; 64 * 1024];
    let mut n = 0;
    while n < FILE_BYTES {
        w.write_all(&chunk).await?;
        n += chunk.len();
    }
    w.flush().await?;
    let mut b = [0u8; 1];
    r.read_exact(&mut b).await?;
    Ok(FILE_BYTES as f64 * 8.0 / t.elapsed().as_secs_f64() / 1e6)
}

/// Write a value to a file atomically, for handing addresses between namespaces.
pub fn publish(path: &str, value: &str) -> anyhow::Result<()> {
    let tmp = format!("{path}.tmp");
    std::fs::write(&tmp, value)?;
    std::fs::rename(tmp, path)?;
    Ok(())
}

/// Wait for a file another process publishes. An argument starting with `=`
/// is the value itself, for runs across real networks.
pub async fn wait_for(path: &str, timeout: Duration) -> anyhow::Result<String> {
    if let Some(v) = path.strip_prefix('=') {
        return Ok(v.to_string());
    }
    let t = Instant::now();
    loop {
        if let Ok(s) = std::fs::read_to_string(path) {
            return Ok(s.trim().to_string());
        }
        anyhow::ensure!(t.elapsed() < timeout, "timed out waiting for {path}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Kind of an address, so results can be published without addresses:
/// `relay-ip` (the relay's own public address, i.e. same network as the
/// relay), `loopback`, `private` (RFC 1918, IPv6 ULA), `cgnat` (100.64/10),
/// `link-local` or `public`.
pub fn class(ip: IpAddr, relay: Option<IpAddr>) -> &'static str {
    if Some(ip) == relay {
        return "relay-ip";
    }
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            if v.is_loopback() {
                "loopback"
            } else if v.is_private() {
                "private"
            } else if o[0] == 100 && (o[1] & 0xc0) == 64 {
                "cgnat"
            } else if v.is_link_local() {
                "link-local"
            } else {
                "public"
            }
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            if v.is_loopback() {
                "loopback"
            } else if (s[0] & 0xfe00) == 0xfc00 {
                "private"
            } else if (s[0] & 0xffc0) == 0xfe80 {
                "link-local"
            } else if let Some(v4) = v.to_ipv4_mapped() {
                class(IpAddr::V4(v4), relay)
            } else {
                "public"
            }
        }
    }
}

/// A JSON string.
pub fn jstr(s: &str) -> String {
    format!("{s:?}")
}

/// A sorted, de-duplicated JSON list of strings.
pub fn jlist<I: IntoIterator<Item = S>, S: Into<String>>(items: I) -> String {
    let mut v: Vec<String> = items.into_iter().map(Into::into).collect();
    v.sort();
    v.dedup();
    format!("[{}]", v.iter().map(|s| jstr(s)).collect::<Vec<_>>().join(","))
}

/// Setup check for real networks. The relay must see a peer from outside the
/// peer's own network: if it sees a private address or its own public address,
/// the peer shares a network (or a router) with the relay, and the addresses
/// it learns for hole punching are LAN addresses. The first real-network pair
/// ran that way (docs/spikes/spk1-transport.md). Returns `ok`, `same-network`
/// (with a warning), `unknown` (no observed address yet) or `skipped`
/// (`SPK1_SETUP_CHECK=0`, which lab.sh sets: its public peers sit on routed
/// private addresses).
pub fn setup(role: &str, seen_by_relay: Option<&'static str>) -> &'static str {
    if std::env::var("SPK1_SETUP_CHECK").as_deref() == Ok("0") {
        return "skipped";
    }
    let verdict = match seen_by_relay {
        Some("public") | Some("cgnat") => "ok",
        None => "unknown",
        Some(_) => "same-network",
    };
    if verdict != "ok" {
        eprintln!(
            "WARNING: the relay sees this {role} as {}. If relay and {role} share a network or router, \
             hole-punching results are not valid: run the relay on a separate public host.",
            seen_by_relay.unwrap_or("nothing (no observed address)")
        );
    }
    verdict
}

/// Listener keys from a seed shared in advance (`SPK1_SEED`), so a dialer
/// knows the listener's id without reaching the listener's machine: a
/// machine on a mobile network cannot be reached to hand over its id. `tag`
/// tells the listeners on one machine apart. Spike only: a seeded key is no
/// secret.
pub fn seed_bytes(tag: &str) -> Option<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let seed = std::env::var("SPK1_SEED").ok().filter(|s| !s.is_empty())?;
    Some(Sha256::digest(format!("love-spike/{seed}/{tag}").as_bytes()).into())
}

/// `SPK1_NO_FILE=1` skips the 8 MiB transfer: on a mobile uplink it only
/// measures the uplink and makes each run wait out its timeout.
pub fn no_file() -> bool {
    std::env::var("SPK1_NO_FILE").as_deref() == Ok("1")
}
