//! The anchor of the browser end-to-end check (P1.NET.9, the `Target
//! (wasm32)` CI job): serves WebTransport on the address given as the only
//! argument (default `127.0.0.1:4433`) and writes one line per session to
//! standard output, `session: <error>` or `session: authenticated`.
//!
//! The anchor's transport key is `[2; 32]` and it pins the peer whose keys
//! come from seed 1, as `tests/browser_e2e.rs` expects. It is a test
//! harness, never a real anchor.
#[cfg(not(target_arch = "wasm32"))]
pub use native::main;

/// The anchor is native; wasm32 builds of the examples get an empty one.
#[cfg(target_arch = "wasm32")]
fn main() {}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use futures_util::{StreamExt, stream::FuturesUnordered};
    use std::{error::Error, io::Write, net::SocketAddr};

    use love_crypto::sig::{
        CompositeAlg, CompositeSigningKey, Curve, MlDsaLevel, MlDsaSigningKey, SoftwareEcdsa,
    };
    use love_net::{Network, Node, SecretKey};

    fn node(seed: u8) -> Result<Node<SoftwareEcdsa>, Box<dyn Error>> {
        let signing = CompositeSigningKey::new(
            CompositeAlg::MlDsa65P384,
            MlDsaSigningKey::from_seed(MlDsaLevel::MlDsa65, &[seed; 32]),
            SoftwareEcdsa::from_scalar(Curve::P384, &[seed; 48])?,
        )?;
        // A test network of its own: its ALPN never matches a real one.
        Ok(Node::new(
            SecretKey::from_bytes(&[seed; 32]),
            signing,
            Network::Other([0xe2; 32]),
        )?)
    }

    /// Serve until killed.
    #[tokio::main(flavor = "current_thread")]
    pub async fn main() -> Result<(), Box<dyn Error>> {
        let addr: SocketAddr = std::env::args()
            .nth(1)
            .unwrap_or_else(|| "127.0.0.1:4433".into())
            .parse()?;
        let anchor = node(2)?;
        let browser = node(1)?.peer();
        let mut listener = anchor.listen_webtransport(addr)?;
        let mut out = std::io::stdout();
        writeln!(out, "listening on {}", listener.local_addr()?)?;
        // Inner handshakes run while the listener sets up the next ones.
        let mut accepts = FuturesUnordered::new();
        loop {
            tokio::select! {
                session = listener.next() => match session {
                    Some(session) => accepts.push(session.accept(&browser)),
                    None => return Ok(()),
                },
                Some(done) = accepts.next() => match done {
                    Ok(_) => writeln!(out, "session: authenticated")?,
                    Err(error) => writeln!(out, "session: {error:?}")?,
                },
            }
        }
    }
}
