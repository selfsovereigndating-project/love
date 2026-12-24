//! LP-20 transport and the LP-21 DHT engine ([`dht`]). Only a completed TLS
//! handshake followed by a verified composite binding yields a connection to
//! application code (ADR-0009).

#[cfg(target_arch = "wasm32")]
mod browser;
pub mod dht;
#[cfg(target_arch = "wasm32")]
pub use browser::BrowserByteStream;
#[cfg(not(target_arch = "wasm32"))]
mod ladder;
#[cfg(not(target_arch = "wasm32"))]
pub use ladder::{Families, Options, PathClass, PathReport, class, watch};
#[cfg(not(target_arch = "wasm32"))]
mod quic;
mod tls;
#[cfg(not(target_arch = "wasm32"))]
mod websocket;
#[cfg(not(target_arch = "wasm32"))]
mod webtransport;

#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;
use std::time::Duration;

#[cfg(not(target_arch = "wasm32"))]
pub use iroh::{EndpointAddr, RelayMap};
pub use iroh_base::{EndpointId, SecretKey};
use love_crypto::sig::{ClassicalSigner, CompositeAlg, CompositePublicKey, CompositeSigningKey};
pub use love_proto::transport::Network;
use love_proto::{
    cose,
    dht::node_id,
    records::{CompositeKey, NetworkId, NodeId},
    schema::Bytes,
    transport::{parse_proof, proof},
};
#[cfg(not(target_arch = "wasm32"))]
pub use quic::Listener;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(not(target_arch = "wasm32"))]
pub use websocket::ByteStream;
#[cfg(not(target_arch = "wasm32"))]
pub use webtransport::webtransport_certificate;

const LABEL: &[u8] = b"EXPORTER-love-transport-binding";
const TYPE: &str = "transport-binding";
const LIMIT: u16 = 8192;
const TIMEOUT: Duration = Duration::from_secs(15);

/// Reasons a transport was refused. Never include secret material or proofs.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// Browser-only carrier requested by a native dialer.
    Carrier,
    /// Underlying transport failed or closed.
    Io,
    /// TLS negotiation, peer key, ALPN or exporter failed.
    Tls,
    /// Wrong node algorithm, malformed proof or failed channel binding.
    Binding,
    /// Handshake or proof exchange exceeded the deadline.
    Timeout,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LP-20 transport: {self:?}")
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self::Io
    }
}

/// Reliable ordered byte carriers for inner TLS. QUIC uses its own TLS session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carrier {
    /// TCP with TLS 1.3.
    Tcp,
    /// Binary WebSocket tunnel over HTTPS.
    WebSocket,
    /// Browser WebTransport stream.
    WebTransport,
    /// Ordered, reliable browser WebRTC data channel.
    WebRtc,
}

impl Carrier {
    fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::WebSocket => "websocket",
            Self::WebTransport => "webtransport",
            Self::WebRtc => "webrtc",
        }
    }
}

/// Peer pins obtained from an authenticated source, never from the binding itself.
#[derive(Clone, Debug)]
pub struct Peer {
    /// Expected Ed25519 transport identity.
    pub endpoint: EndpointId,
    /// Expected ML-DSA-65 + P-384 node key.
    pub node: CompositePublicKey,
}

/// The record form of a node key, as a proof frame carries it and as node
/// IDs hash it (LP-21-R1).
fn composite_key(key: &CompositePublicKey) -> CompositeKey {
    CompositeKey {
        alg: cose::sig_alg_id(key.alg()),
        pk: Bytes(key.as_bytes().to_vec()),
    }
}

/// What a side requires of the node key the peer's proof frame carries.
#[derive(Clone, Copy, Debug)]
enum Pin<'a> {
    /// Exactly this key: a peer from authenticated discovery.
    Key(&'a CompositePublicKey),
    /// A key with this node ID: a contact from the DHT (LP-21-R1).
    Id(&'a NodeId),
    /// Any node key: an acceptor serving nodes it has no pin for.
    Any,
}

impl Pin<'_> {
    fn admits(self, key: &CompositePublicKey) -> bool {
        match self {
            Self::Key(pinned) => pinned == key,
            Self::Id(id) => node_id(&composite_key(key)) == *id,
            Self::Any => true,
        }
    }
}

/// The peer a binding expects: its TLS-authenticated endpoint key and a pin
/// on its node key.
#[derive(Clone, Copy, Debug)]
struct Target<'a> {
    endpoint: EndpointId,
    pin: Pin<'a>,
}

impl<'a> From<&'a Peer> for Target<'a> {
    fn from(peer: &'a Peer) -> Self {
        Self {
            endpoint: peer.endpoint,
            pin: Pin::Key(&peer.node),
        }
    }
}

/// Per-device transport key, node signer and network-specific protocol ID.
pub struct Node<C: ClassicalSigner> {
    secret: SecretKey,
    signing: CompositeSigningKey<C>,
    alpn: Vec<u8>,
    net: NetworkId,
    network: Network,
}

#[cfg(not(target_arch = "wasm32"))]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    p.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::SECP384R1MLKEM1024];
    Arc::new(p)
}

#[derive(Clone, Copy)]
enum Side {
    Dialer,
    Acceptor,
}

impl Side {
    fn opposite(self) -> Self {
        match self {
            Self::Dialer => Self::Acceptor,
            Self::Acceptor => Self::Dialer,
        }
    }
}

struct Channel {
    exporter: [u8; 32],
    carrier: &'static str,
}

impl Channel {
    fn payload(&self, side: Side, endpoint: EndpointId) -> Vec<u8> {
        love_proto::transport::binding(
            self.carrier,
            matches!(side, Side::Acceptor),
            endpoint.as_bytes(),
            &self.exporter,
        )
    }
}

impl<C: ClassicalSigner> Node<C> {
    /// Create a transport for the given genesis hash.
    ///
    /// # Errors
    /// Rejects signing keys outside the LP-20 node profile.
    pub fn new(
        secret: SecretKey,
        signing: CompositeSigningKey<C>,
        network: Network,
    ) -> Result<Self, Error> {
        if signing.alg() != CompositeAlg::MlDsa65P384 {
            return Err(Error::Binding);
        }
        let alpn = network.alpn();
        Ok(Self {
            secret,
            signing,
            alpn,
            net: network.id(),
            network,
        })
    }

    /// Public pins to distribute through authenticated discovery.
    #[must_use]
    pub fn peer(&self) -> Peer {
        Peer {
            endpoint: self.secret.public(),
            node: self.signing.public_key(),
        }
    }

    /// Exchange proof frames and return the peer's verified node key.
    async fn bind<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        channel: Channel,
        side: Side,
        target: Target<'_>,
    ) -> Result<CompositePublicKey, Error> {
        let other_profile =
            matches!(target.pin, Pin::Key(key) if key.alg() != CompositeAlg::MlDsa65P384);
        if other_profile || target.endpoint == self.secret.public() {
            return Err(Error::Binding);
        }
        // Signing waits until the exchange needs the proof, so an acceptor
        // signs only after it has verified the dialer.
        let sign = || {
            cose::sign_payload(
                &self.signing,
                &self.net,
                TYPE,
                &channel.payload(side, self.secret.public()),
            )
            .ok()
            .map(|sign1| proof(&composite_key(&self.signing.public_key()), &sign1))
        };
        let verify = |frame: &[u8]| {
            let (key, sign1) = parse_proof(frame)?;
            let alg =
                cose::sig_alg_from_id(key.alg).filter(|alg| *alg == CompositeAlg::MlDsa65P384)?;
            let key = CompositePublicKey::from_bytes(alg, &key.pk.0).ok()?;
            let expected = channel.payload(side.opposite(), target.endpoint);
            (target.pin.admits(&key)
                && cose::verify_payload(&key, &self.net, TYPE, &sign1)
                    .is_ok_and(|payload| payload == expected))
            .then_some(key)
        };
        exchange(stream, side, &sign, &verify).await
    }
}

/// Send this side's proof frame and check the peer's, in the order `side`
/// sets, returning the peer's node key. Not generic over the signer, so one
/// carrier type exercises every path.
async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    side: Side,
    sign: &dyn Fn() -> Option<Vec<u8>>,
    verify: &dyn Fn(&[u8]) -> Option<CompositePublicKey>,
) -> Result<CompositePublicKey, Error> {
    let send = async |io: &mut S| -> Result<(), Error> {
        // A hardware signer may refuse. The key and composite proof are
        // always below LIMIT, which the receiving side enforces.
        let proof = sign()
            .filter(|proof| proof.len() <= usize::from(LIMIT))
            .ok_or(Error::Binding)?;
        let mut frame = u16::try_from(proof.len())
            .unwrap_or(LIMIT)
            .to_be_bytes()
            .to_vec();
        frame.extend_from_slice(&proof);
        let wrote = io.write_all(&frame).await;
        let flushed = io.flush().await;
        Ok(wrote.and(flushed)?)
    };
    let receive = async |io: &mut S| -> Result<CompositePublicKey, Error> {
        let len = io.read_u16().await?;
        if !(1..=LIMIT).contains(&len) {
            return Err(Error::Binding);
        }
        let mut proof = vec![0; usize::from(len)];
        io.read_exact(&mut proof).await?;
        verify(&proof).ok_or(Error::Binding)
    };
    match side {
        Side::Dialer => {
            send(stream).await?;
            receive(stream).await
        }
        Side::Acceptor => {
            let key = receive(stream).await?;
            send(stream).await.map(|()| key)
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
