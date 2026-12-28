//! LP-20 transport, the LP-21 DHT engine ([`dht`]), endpoint records
//! ([`endpoint`]), their copies on the Mainline DHT (`mainline`, native
//! only), the bootstrap sources beyond the genesis ([`bootstrap`]) and the
//! anchor role ([`anchor`]). Only a completed TLS handshake followed by a
//! verified composite binding yields a connection to application code
//! (ADR-0009).

pub mod anchor;
pub mod bootstrap;
#[cfg(target_arch = "wasm32")]
mod browser;
pub mod dht;
pub mod endpoint;
#[cfg(not(target_arch = "wasm32"))]
pub mod mailbox;
#[cfg(not(target_arch = "wasm32"))]
pub mod mainline;
#[cfg(not(target_arch = "wasm32"))]
pub mod registry;
#[cfg(target_arch = "wasm32")]
pub use browser::BrowserByteStream;
#[cfg(not(target_arch = "wasm32"))]
mod ladder;
#[cfg(not(target_arch = "wasm32"))]
pub use ladder::{Families, Options, PathClass, PathReport, class, watch};
#[cfg(not(target_arch = "wasm32"))]
mod quic;
#[cfg(not(target_arch = "wasm32"))]
mod relay_dns;
pub mod runtime;
pub mod stream;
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
    Record, Value, cose,
    records::{CompositeKey, NetworkId, NodeId},
    schema::{Bytes, FromValue, ToValue},
};
#[cfg(not(target_arch = "wasm32"))]
pub use quic::Listener;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(not(target_arch = "wasm32"))]
pub use websocket::ByteStream;
#[cfg(not(target_arch = "wasm32"))]
pub use webtransport::{
    WebTransportListener, WebTransportSession, WebTransportStream, webtransport_certificate,
};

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

/// What one side must find in the other's binding proof (LP-20-R3).
#[derive(Clone, Copy, Debug)]
#[cfg_attr(
    target_arch = "wasm32",
    expect(
        dead_code,
        reason = "only native QUIC dials by node ID or accepts any node"
    )
)]
pub(crate) enum Expect<'a> {
    /// The pinned endpoint and node key.
    Peer(&'a Peer),
    /// The pinned endpoint and node ID (LP-21-R1), as a DHT contact gives
    /// them.
    Node(EndpointId, &'a NodeId),
    /// Any node, at the endpoint TLS authenticated: a DHT server answering
    /// clients it has never heard of.
    Any(EndpointId),
}

impl Expect<'_> {
    const fn endpoint(self) -> EndpointId {
        match self {
            Self::Peer(peer) => peer.endpoint,
            Self::Node(endpoint, _) | Self::Any(endpoint) => endpoint,
        }
    }

    /// Whether `key`, carried by the peer's proof, is the one pinned.
    fn admits(self, key: &CompositeKey, public: &CompositePublicKey) -> bool {
        match self {
            Self::Peer(peer) => &peer.node == public,
            Self::Node(_, id) => &love_proto::dht::node_id(key) == id,
            Self::Any(_) => true,
        }
    }
}

/// The record form of a node key (LP-30 `composite-key`).
fn composite_key(public: &CompositePublicKey) -> CompositeKey {
    CompositeKey {
        alg: cose::sig_alg_id(public.alg()),
        pk: Bytes(public.as_bytes().to_vec()),
    }
}

/// A proof frame's body: the canonical CBOR array `[key, proof]`, the
/// signer's `composite-key` and its `COSE_Sign1` (LP-20-R4).
fn proof_body(key: &CompositeKey, proof: Vec<u8>) -> Vec<u8> {
    love_proto::encode(&Value::Array(vec![key.to_value(), Value::Bytes(proof)]))
}

/// The key and proof of a proof frame's body, if it is canonical and the
/// key is an ML-DSA-65 + P-384 node key.
fn parse_body(body: &[u8]) -> Option<(CompositeKey, CompositePublicKey, Vec<u8>)> {
    let Ok(Value::Array(items)) = love_proto::decode(body) else {
        return None;
    };
    let [key, Value::Bytes(proof)] = <[Value; 2]>::try_from(items).ok()? else {
        return None;
    };
    let key = CompositeKey::from_value(&key).ok()?;
    let public = cose::sig_alg_from_id(key.alg)
        .filter(|alg| *alg == CompositeAlg::MlDsa65P384)
        .and_then(|alg| CompositePublicKey::from_bytes(alg, &key.pk.0).ok())?;
    Some((key, public, proof))
}

mod sealed {
    /// Keeps [`super::NodeRecord`] to the types listed here.
    pub trait Sealed {}

    impl Sealed for love_proto::records::ShardProvider {}
}

/// A record type a node signs about itself with its node key through
/// [`Node::sign`]: shard provider records (LP-40 §3). Sealed, so no other
/// crate can add a type, such as one named like the transport binding.
pub trait NodeRecord: Record + sealed::Sealed {}

impl NodeRecord for love_proto::records::ShardProvider {}

/// Per-device transport key, node signer and network-specific protocol ID.
pub struct Node<C: ClassicalSigner> {
    secret: SecretKey,
    signing: CompositeSigningKey<C>,
    alpn: Vec<u8>,
    network: Network,
    net: NetworkId,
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
            network,
            net: network.id(),
        })
    }

    /// This node's ID (LP-21-R1): BLAKE3 of its node key as a
    /// `composite-key`.
    #[must_use]
    pub fn id(&self) -> NodeId {
        love_proto::dht::node_id(&composite_key(&self.signing.public_key()))
    }

    /// The ID of this node's network (LP-33).
    #[must_use]
    pub const fn net(&self) -> &NetworkId {
        &self.net
    }

    /// This node's key in the form records carry it, a `composite-key`
    /// (LP-30); its digest is [`Node::id`].
    #[must_use]
    pub fn key(&self) -> CompositeKey {
        composite_key(&self.signing.public_key())
    }

    /// `record` signed with the node key for this node's network, as
    /// LP-10-R10 describes. Only the record types a node publishes about
    /// itself with its node key ([`NodeRecord`]) can be signed this way, so
    /// it cannot sign a transport binding (LP-20-R4) or an endpoint record
    /// outside [`endpoint::Publisher`].
    ///
    /// # Errors
    /// As [`cose::sign`].
    pub fn sign<R: NodeRecord>(&self, record: &R) -> Result<Vec<u8>, cose::CoseError> {
        cose::sign(&self.signing, &self.net, record)
    }

    /// The ID of protocol `name`, major version `major`, on this node's
    /// network: what an application stream's protocol-ID frame carries.
    #[must_use]
    pub fn protocol(&self, name: &str, major: u32) -> Vec<u8> {
        self.network.protocol(name, major)
    }

    /// Public pins to distribute through authenticated discovery.
    #[must_use]
    pub fn peer(&self) -> Peer {
        Peer {
            endpoint: self.secret.public(),
            node: self.signing.public_key(),
        }
    }

    #[cfg(test)]
    async fn bind<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        channel: Channel,
        side: Side,
        peer: &Peer,
    ) -> Result<(), Error> {
        self.bind_pin(stream, channel, side, Expect::Peer(peer))
            .await
            .map(drop)
    }

    /// Exchange binding proofs and return the peer they authenticate.
    async fn bind_pin<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        channel: Channel,
        side: Side,
        pin: Expect<'_>,
    ) -> Result<Peer, Error> {
        let endpoint = pin.endpoint();
        let profile = match pin {
            Expect::Peer(peer) => peer.node.alg() == CompositeAlg::MlDsa65P384,
            Expect::Node(..) | Expect::Any(_) => true,
        };
        if !profile || endpoint == self.secret.public() {
            return Err(Error::Binding);
        }
        let own = composite_key(&self.signing.public_key());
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
            .map(|proof| proof_body(&own, proof))
        };
        let verify = |body: &[u8]| {
            let (key, public, proof) = parse_body(body)?;
            let expected = channel.payload(side.opposite(), endpoint);
            (pin.admits(&key, &public)
                && cose::verify_payload(&public, &self.net, TYPE, &proof)
                    .is_ok_and(|payload| payload == expected))
            .then_some(public)
        };
        let node = exchange(stream, side, &sign, &verify).await?;
        Ok(Peer { endpoint, node })
    }
}

/// Send this side's proof and check the peer's, in the order `side` sets,
/// returning the node key the peer's proof carried. Not generic over the
/// signer, so one carrier type exercises every path.
async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    side: Side,
    sign: &dyn Fn() -> Option<Vec<u8>>,
    verify: &dyn Fn(&[u8]) -> Option<CompositePublicKey>,
) -> Result<CompositePublicKey, Error> {
    let send = async |io: &mut S| -> Result<(), Error> {
        // A hardware signer may refuse. The composite proof is always far
        // below LIMIT, which the receiving side enforces.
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
            let node = receive(stream).await?;
            send(stream).await.map(|()| node)
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
