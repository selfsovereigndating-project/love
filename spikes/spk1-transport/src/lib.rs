//! Shared pieces of the transport spike: the measurement record and the
//! echo-and-file exchange both stacks run over a bidirectional stream.
use std::time::{Duration, Instant};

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
}

impl Run {
    pub fn new(stack: &'static str, pair: &str) -> Self {
        Run { stack, pair: pair.into(), connected: false, ttfb_ms: None, direct: false, direct_ms: None, file_mbps: None, file_over: "none", error: None }
    }
    pub fn json(&self) -> String {
        let o = |v: Option<u128>| v.map_or("null".into(), |v| v.to_string());
        format!(
            "{{\"stack\":\"{}\",\"pair\":\"{}\",\"connected\":{},\"ttfb_ms\":{},\"direct\":{},\"direct_ms\":{},\"file_mbps\":{},\"file_over\":\"{}\",\"error\":{}}}",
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
