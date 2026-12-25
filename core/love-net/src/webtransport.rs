//! The anchor side of the LP-20 WebTransport carrier: the derived outer
//! certificate (LP-20-R20) and the HTTP/3 server that presents it and hands
//! the session's first stream to the inner TLS acceptor (LP-20-R24, R25).
mod h3;

use super::{Carrier, ClassicalSigner, EndpointId, Error, Node, Peer, TIMEOUT};
use futures_util::{
    FutureExt, StreamExt, TryFutureExt,
    future::{self, BoxFuture, Either, try_join},
    stream::FuturesUnordered,
};
use love_proto::webtransport::{
    certificate,
    request::{self, ACCEPTED, ALPN, CONTROL},
    window,
};
use noq::{RecvStream, SendStream, VarInt, crypto::rustls::QuicServerConfig};
use rustls::{
    crypto::{
        CryptoProvider,
        aws_lc_rs::{default_provider, kx_group, sign::any_ecdsa_type},
    },
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivateSec1KeyDer};
#[cfg(test)]
use std::time::Duration;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::{Pin, pin},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::{Context, Poll},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, Join, ReadBuf, join},
    time::timeout,
};
use tokio_rustls::TlsStream;

// RFC 5915 ECPrivateKey: version 1, the scalar and the P-256 curve OID.
const SEC1_HEAD: [u8; 7] = [0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20];
const SEC1_CURVE: [u8; 12] = [
    0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
];

/// Bytes of browser datagrams buffered and never read: the anchor must
/// accept them (`SETTINGS_H3_DATAGRAM`), but LP-20-R22 sends none.
const DATAGRAMS: usize = 2048;

/// Receive windows, per stream and per connection: what a browser can make
/// the anchor buffer, unauthenticated, on the streams it never reads (the
/// browser's control and QPACK streams and the rest of its request).
const STREAM_WINDOW: u32 = 262_144;
const CONNECTION_WINDOW: u32 = 524_288;

/// The outer certificate and key an anchor with transport identity
/// `endpoint` presents on WebTransport at Unix time `unix` (seconds): the
/// one for the window that contains `unix`. Rebuild it when the window
/// changes. Its key is public by design; never use it for anything else.
///
/// # Errors
/// [`Error::Tls`] outside the windows LP-20-R20 defines.
pub fn webtransport_certificate(endpoint: EndpointId, unix: u64) -> Result<CertifiedKey, Error> {
    certificate(endpoint.as_bytes(), window(unix))
        .and_then(|cert| {
            let sec1 = [&SEC1_HEAD[..], &cert.key, &SEC1_CURVE].concat();
            any_ecdsa_type(&PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(sec1)))
                .ok()
                .map(|key| CertifiedKey::new(vec![CertificateDer::from(cert.der)], key))
        })
        .ok_or(Error::Tls)
}

/// Presents the certificate of the current window to every handshake.
#[derive(Debug)]
struct Current(EndpointId);

impl ResolvesServerCert for Current {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        webtransport_certificate(self.0, unix).ok().map(Arc::new)
    }
}

/// The outer QUIC and TLS configuration: TLS 1.3, ALPN `h3`, the current
/// certificate, no tickets or early data, stream limits for one session
/// (the CONNECT stream and the carrier; the control and two QPACK streams)
/// and small receive windows.
fn outer(endpoint: EndpointId, crypto: CryptoProvider) -> Result<noq::ServerConfig, Error> {
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(crypto))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .or(Err(Error::Tls))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Current(endpoint)));
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.send_tls13_tickets = 0;
    let quic = QuicServerConfig::try_from(tls).or(Err(Error::Tls))?;
    let mut transport = noq::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(2u8.into())
        .max_concurrent_uni_streams(3u8.into())
        .stream_receive_window(VarInt::from_u32(STREAM_WINDOW))
        .receive_window(VarInt::from_u32(CONNECTION_WINDOW))
        .datagram_receive_buffer_size(Some(DATAGRAMS));
    let mut config = noq::ServerConfig::with_crypto(Arc::new(quic));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// The groups the outer TLS accepts from a browser, hybrids first (R23).
fn browser_groups() -> CryptoProvider {
    let mut crypto = default_provider();
    crypto.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::SECP256R1MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ];
    crypto
}

/// An anchor's WebTransport endpoint (LP-20-R26). A browser first proves
/// its address with a QUIC Retry. Its connection then holds a slot, at most
/// 64 in all and 8 from one IPv4 /24 or IPv6 /48, until its inner session is
/// authenticated or it ends; sessions are set up concurrently, and a setup
/// that fails or takes longer than the transport deadline is dropped
/// without a word.
pub struct WebTransportListener<'a, C: ClassicalSigner> {
    endpoint: noq::Endpoint,
    node: &'a Node<C>,
    /// Setups in progress, and one future that never finishes, so that
    /// waiting on the set never returns at once.
    pending: FuturesUnordered<BoxFuture<'static, Option<(WebTransportStream, Slot)>>>,
    slots: Arc<Mutex<Slots>>,
    max_pending: usize,
    per_source: usize,
}

/// Connections that hold a slot, in all and per source.
#[derive(Default)]
struct Slots {
    total: usize,
    sources: HashMap<IpAddr, usize>,
}

fn lock(slots: &Mutex<Slots>) -> MutexGuard<'_, Slots> {
    slots.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A connection's slot, from its setup to the end of its inner handshake;
/// dropping it frees the slot.
struct Slot {
    slots: Arc<Mutex<Slots>>,
    source: IpAddr,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut slots = lock(&self.slots);
        slots.total -= 1;
        let count = slots.sources.entry(self.source).or_default();
        *count -= 1;
        if *count == 0 {
            slots.sources.remove(&self.source);
        }
    }
}

/// Connections holding a slot beyond which new ones are refused.
const MAX_PENDING: usize = 64;
/// Connections from one source holding a slot beyond which its new ones
/// are refused. Firefox opens two connections at once.
const PER_SOURCE: usize = 8;

/// Where a connection comes from, for the per-source limit: the /24 of
/// its IPv4 address or the /48 of its IPv6 address, the groups the DHT
/// limits too, since one customer may hold a whole /48.
fn source(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from(u32::from(v4) >> 8 << 8)),
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) >> 80 << 80)),
    }
}

impl<C: ClassicalSigner> Node<C> {
    /// Serve WebTransport on the UDP address `addr`, presenting the
    /// derived certificate of the current window (LP-20-R20, R24).
    ///
    /// # Errors
    /// [`Error::Io`] when the socket cannot be bound or no Tokio runtime
    /// is running.
    pub fn listen_webtransport(
        &self,
        addr: SocketAddr,
    ) -> Result<WebTransportListener<'_, C>, Error> {
        outer(self.secret.public(), browser_groups()).and_then(|config| {
            let pending = FuturesUnordered::new();
            pending.push(future::pending().boxed());
            Ok(WebTransportListener {
                endpoint: noq::Endpoint::server(config, addr)?,
                node: self,
                pending,
                slots: Arc::default(),
                max_pending: MAX_PENDING,
                per_source: PER_SOURCE,
            })
        })
    }
}

impl<'a, C: ClassicalSigner> WebTransportListener<'a, C> {
    /// The bound UDP address, to advertise with the endpoint's key.
    ///
    /// # Errors
    /// [`Error::Io`] if the socket has no local address.
    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        self.endpoint.local_addr().map_err(Error::from)
    }

    /// Wait for the next browser session whose carrier is open. Its peer
    /// is not authenticated yet: run [`WebTransportSession::accept`] on it,
    /// while calling this again for the next one. `None` once the endpoint
    /// is closed.
    ///
    /// Setups make progress only while this is awaited, so run `accept`
    /// concurrently with it, never between two calls.
    pub async fn next(&mut self) -> Option<WebTransportSession<'a, C>> {
        loop {
            let event =
                match future::select(pin!(self.endpoint.accept()), self.pending.next()).await {
                    Either::Left((incoming, _)) => Ok(incoming),
                    Either::Right((done, _)) => Err(done),
                };
            match event {
                Ok(incoming) => self.admit(incoming?),
                Err(done) => {
                    if let Some(Some((stream, slot))) = done {
                        return Some(WebTransportSession {
                            stream,
                            node: self.node,
                            _slot: slot,
                        });
                    }
                }
            }
        }
    }

    fn admit(&mut self, incoming: noq::Incoming) {
        if !incoming.remote_address_validated() {
            // A Retry proves the source address before the connection takes
            // a slot; a refused Retry drops the connection.
            incoming.retry().ok();
            return;
        }
        let source = source(incoming.remote_address().ip());
        let mut slots = lock(&self.slots);
        let count = slots.sources.get(&source).copied().unwrap_or(0);
        if slots.total >= self.max_pending || count >= self.per_source {
            drop(slots);
            incoming.refuse();
        } else {
            slots.total += 1;
            slots.sources.insert(source, count + 1);
            drop(slots);
            let slot = Slot {
                slots: Arc::clone(&self.slots),
                source,
            };
            self.pending.push(
                timeout(TIMEOUT, session(incoming))
                    .map(move |done| done.ok().and_then(Result::ok).map(|stream| (stream, slot)))
                    .boxed(),
            );
        }
    }
}

/// A browser session whose carrier is open but whose peer is not yet
/// authenticated. It yields no bytes until [`Self::accept`] succeeds.
pub struct WebTransportSession<'a, C: ClassicalSigner> {
    stream: WebTransportStream,
    node: &'a Node<C>,
    /// Held until the inner handshake ends, so that a source's connections
    /// count against its limit while they authenticate.
    _slot: Slot,
}

impl<C: ClassicalSigner> WebTransportSession<'_, C> {
    /// Run the inner TLS session and binding as acceptor (LP-20-R5, R24)
    /// against the pinned peer.
    ///
    /// # Errors
    /// Fails if TLS or node authentication fails or times out; the session
    /// is closed.
    pub async fn accept(self, peer: &Peer) -> Result<TlsStream<WebTransportStream>, Error> {
        self.node
            .accept(self.stream, Carrier::WebTransport, peer)
            .await
    }
}

/// Write `bytes` to a stream and hand it back.
async fn write(mut stream: SendStream, bytes: &'static [u8]) -> Result<SendStream, Error> {
    stream
        .write_all(bytes)
        .await
        .map(|()| stream)
        .map_err(io::Error::from)
        .map_err(Error::from)
}

/// Accept one WebTransport session over HTTP/3 (LP-20-R24) and return its
/// first bidirectional stream, past the stream header.
async fn session(incoming: noq::Incoming) -> Result<WebTransportStream, Error> {
    let conn = incoming.await.or(Err(Error::Tls))?;
    // The browser sends its request only after the anchor's SETTINGS.
    let (control, (connect, mut request)) = try_join(
        conn.open_uni()
            .map_err(io::Error::from)
            .err_into()
            .and_then(|control| write(control, &CONTROL)),
        conn.accept_bi().map_err(io::Error::from).err_into(),
    )
    .await?;
    let section = h3::headers(&mut request).await?;
    request::is_session(&section)
        .then_some(())
        .ok_or(Error::Io)?;
    let id = u64::from(request.id());
    let (connect, (send, mut recv)) = try_join(
        write(connect, &ACCEPTED),
        conn.accept_bi().map_err(io::Error::from).err_into(),
    )
    .await?;
    h3::stream_header(&mut recv, id).await?;
    Ok(WebTransportStream {
        stream: join(recv, send),
        _session: (control, connect, request, conn),
    })
}

/// The carrier of one WebTransport session: its first bidirectional
/// stream. It holds the HTTP/3 control stream, the CONNECT stream and the
/// connection, so dropping it ends the session.
pub struct WebTransportStream {
    stream: Join<RecvStream, SendStream>,
    _session: (SendStream, SendStream, RecvStream, noq::Connection),
}

impl AsyncRead for WebTransportStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for WebTransportStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SecretKey;
    use crate::{Side, tests::node};
    use love_crypto::hash::sha256;
    use love_proto::webtransport::{LAST_WINDOW, PERIOD, hashes};
    use noq::crypto::rustls::QuicClientConfig;
    use rustls::{
        ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme,
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        crypto::{WebPkiSupportedAlgorithms, aws_lc_rs, verify_tls13_signature},
        pki_types::{ServerName, UnixTime},
        sign::SingleCertAndKey,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    /// What a browser checks with `serverCertificateHashes`: one certificate
    /// whose SHA-256 is offered, and a valid `CertificateVerify` by its key.
    #[derive(Debug)]
    struct Hashes(Vec<[u8; 32]>, WebPkiSupportedAlgorithms);

    impl ServerCertVerifier for Hashes {
        fn verify_server_cert(
            &self,
            cert: &CertificateDer<'_>,
            chain: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            assert!(chain.is_empty());
            if self.0.contains(&sha256(cert)) {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::UnknownIssuer,
                ))
            }
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::Tls12NotOffered,
            ))
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            sig: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            assert_eq!(sig.scheme, SignatureScheme::ECDSA_NISTP256_SHA256);
            verify_tls13_signature(message, cert, sig, &self.1)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ECDSA_NISTP256_SHA256]
        }
    }

    /// The outer handshake between an anchor with transport identity
    /// `anchor` and a browser that dials `dialed`, at their own clocks.
    async fn handshake(
        anchor: EndpointId,
        dialed: EndpointId,
        anchor_time: u64,
        browser_time: u64,
    ) -> Result<(), rustls::Error> {
        let key = webtransport_certificate(anchor, anchor_time).unwrap();
        let provider = Arc::new(aws_lc_rs::default_provider());
        let mut server = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(key)));
        server.alpn_protocols = vec![b"h3".to_vec()];
        let algorithms = provider.signature_verification_algorithms;
        let offer = hashes(dialed.as_bytes(), browser_time);
        let mut client = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Hashes(offer, algorithms)))
            .with_no_client_auth();
        client.alpn_protocols = vec![b"h3".to_vec()];
        let (a, b) = duplex(16 * 1024);
        let accept = tokio::spawn(async move {
            // A refused handshake fails here too; the client reports why.
            if let Ok(mut tls) = TlsAcceptor::from(Arc::new(server)).accept(b).await {
                tls.write_all(b"ok").await.unwrap();
                tls.shutdown().await.unwrap();
            }
        });
        let name = ServerName::IpAddress(std::net::Ipv4Addr::LOCALHOST.into());
        let connected = TlsConnector::from(Arc::new(client)).connect(name, a).await;
        let result = match connected {
            Ok(mut tls) => {
                let mut reply = Vec::new();
                tls.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply, b"ok");
                Ok(())
            }
            Err(error) => Err(*error
                .into_inner()
                .unwrap()
                .downcast::<rustls::Error>()
                .unwrap()),
        };
        accept.await.unwrap();
        result
    }

    const REFUSED: rustls::Error =
        rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer);

    // spec: LP-20-R20, LP-20-R21
    #[tokio::test]
    async fn a_browser_offer_accepts_the_anchor_certificate() {
        let anchor = SecretKey::from_bytes(&[3; 32]).public();
        let now = 2973 * PERIOD + 100;
        assert_eq!(handshake(anchor, anchor, now, now).await, Ok(()));
        // Clocks a few minutes apart across a window boundary still meet.
        assert_eq!(handshake(anchor, anchor, now - 200, now).await, Ok(()));
        assert_eq!(handshake(anchor, anchor, now, now - 200).await, Ok(()));
        // Another anchor's certificate, or one two windows off, is refused.
        let other = SecretKey::from_bytes(&[4; 32]).public();
        assert_eq!(handshake(other, anchor, now, now).await, Err(REFUSED));
        assert_eq!(
            handshake(anchor, anchor, now + 2 * PERIOD, now).await,
            Err(REFUSED)
        );
    }

    #[test]
    fn the_browser_model_refuses_tls_1_2() {
        use rustls::internal::msgs::codec::Codec;
        let hashes = Hashes(
            Vec::new(),
            aws_lc_rs::default_provider().signature_verification_algorithms,
        );
        let sig = DigitallySignedStruct::read_bytes(&[4, 3, 0, 0]).unwrap();
        assert!(
            hashes
                .verify_tls12_signature(b"", &CertificateDer::from(Vec::new()), &sig)
                .is_err()
        );
    }

    // spec: LP-20-R20
    #[test]
    fn the_certificate_is_the_window_certificate() {
        let endpoint = SecretKey::from_bytes(&[3; 32]).public();
        let key = webtransport_certificate(endpoint, 2973 * PERIOD).unwrap();
        let cert = certificate(endpoint.as_bytes(), 2973).unwrap();
        assert_eq!(key.cert, [CertificateDer::from(cert.der)]);
        assert_eq!(
            webtransport_certificate(endpoint, PERIOD - 1).err(),
            Some(Error::Tls)
        );
        assert_eq!(
            webtransport_certificate(endpoint, (LAST_WINDOW + 1) * PERIOD).err(),
            Some(Error::Tls)
        );
    }

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// QUIC and TLS as a browser dials an anchor with transport identity
    /// `anchor`: ALPN `h3` and the hashes of LP-20-R21.
    async fn dial(
        endpoint: &noq::Endpoint,
        addr: SocketAddr,
        anchor: EndpointId,
    ) -> Result<noq::Connection, noq::ConnectionError> {
        let provider = Arc::new(aws_lc_rs::default_provider());
        let verifier = Hashes(
            hashes(anchor.as_bytes(), now()),
            provider.signature_verification_algorithms,
        );
        let mut tls = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let config = noq::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
        endpoint
            .connect_with(config, addr, "127.0.0.1")
            .unwrap()
            .await
    }

    fn client() -> noq::Endpoint {
        noq::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap()
    }

    /// The browser's side of LP-20-R24 up to the carrier: the extended
    /// CONNECT, the anchor's answer and the first bidirectional stream.
    async fn open(conn: &noq::Connection, path: &[u8]) -> (SendStream, RecvStream) {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&h3::tests::request(path)).await.unwrap();
        let mut answer = [0; ACCEPTED.len()];
        recv.read_exact(&mut answer).await.unwrap();
        assert_eq!(answer, ACCEPTED);
        let (mut send, recv) = conn.open_bi().await.unwrap();
        send.write_all(&[0x40, 0x41, 0x00]).await.unwrap();
        (send, recv)
    }

    /// Wait for the anchor's control stream and check its SETTINGS.
    async fn settings(conn: &noq::Connection) {
        let mut control = conn.accept_uni().await.unwrap();
        let mut received = [0; CONTROL.len()];
        control.read_exact(&mut received).await.unwrap();
        assert_eq!(received, CONTROL);
    }

    // spec: LP-20-R24
    #[tokio::test]
    async fn a_browser_session_carries_the_inner_handshake() {
        within(async {
            let (a, b) = (node(1).unwrap(), node(2).unwrap());
            let (alice, bob) = (a.peer(), b.peer());
            let mut listener = b
                .listen_webtransport("127.0.0.1:0".parse().unwrap())
                .unwrap();
            let addr = listener.local_addr().unwrap();
            let browser = client();
            let (server, client) = tokio::join!(
                async { listener.next().await.unwrap().accept(&alice).await },
                async {
                    let conn = dial(&browser, addr, bob.endpoint).await.unwrap();
                    settings(&conn).await;
                    let (send, recv) = open(&conn, b"/love/1").await;
                    let inner = a
                        .handshake(join(recv, send), Carrier::WebTransport, &bob, Side::Dialer)
                        .await;
                    (inner, conn)
                }
            );
            let (mut server, (client, _conn)) = (server.unwrap(), client);
            let mut client = client.unwrap();
            client.write_all(b"ping").await.unwrap();
            client.flush().await.unwrap();
            let mut received = [0; 4];
            server.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"ping");
            server.write_all(b"pong").await.unwrap();
            server.shutdown().await.unwrap();
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"pong");
        })
        .await;
    }

    // Shutting the carrier down finishes the browser's stream.
    // spec: LP-20-R24
    #[tokio::test]
    async fn shutdown_finishes_the_carrier_stream() {
        within(async {
            let b = node(2).unwrap();
            let bob = b.peer();
            let mut listener = b
                .listen_webtransport("127.0.0.1:0".parse().unwrap())
                .unwrap();
            let addr = listener.local_addr().unwrap();
            let browser = client();
            let (session, (mut recv, _conn)) = tokio::join!(listener.next(), async {
                let conn = dial(&browser, addr, bob.endpoint).await.unwrap();
                settings(&conn).await;
                let (_send, recv) = open(&conn, b"/love/1").await;
                (recv, conn)
            });
            let mut stream = session.unwrap().stream;
            stream.write_all(b"end").await.unwrap();
            stream.shutdown().await.unwrap();
            assert_eq!(recv.read_to_end(16).await.unwrap(), b"end");
            drop(stream);
        })
        .await;
    }

    /// Run one browser against [`session`] and return how the anchor ended.
    async fn setup(browser: impl AsyncFnOnce(&noq::Connection)) -> Option<Error> {
        let anchor = SecretKey::from_bytes(&[2; 32]).public();
        let config = outer(anchor, browser_groups()).unwrap();
        let server = noq::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = server.local_addr().unwrap();
        let endpoint = client();
        let (ended, ()) = tokio::join!(
            async { session(server.accept().await.unwrap()).await.err() },
            async {
                let conn = dial(&endpoint, addr, anchor).await.unwrap();
                browser(&conn).await;
                // Keep the connection until the anchor has decided.
                conn.closed().await;
            }
        );
        ended
    }

    // spec: LP-20-R24
    #[tokio::test]
    async fn setups_fail_closed() {
        within(async {
            // A browser that leaves after the SETTINGS, without a request.
            let left = setup(async |conn| {
                settings(conn).await;
                conn.close(0u8.into(), b"");
            });
            assert_eq!(left.await, Some(Error::Io));
            // DATA before HEADERS.
            let data = setup(async |conn| {
                let (mut send, _recv) = conn.open_bi().await.unwrap();
                send.write_all(&h3::tests::frame(0x00, b"")).await.unwrap();
                conn.closed().await;
            });
            assert_eq!(data.await, Some(Error::Io));
            // Another path.
            let path = setup(async |conn| {
                let (mut send, _recv) = conn.open_bi().await.unwrap();
                send.write_all(&h3::tests::request(b"/love/2"))
                    .await
                    .unwrap();
                conn.closed().await;
            });
            assert_eq!(path.await, Some(Error::Io));
            // A browser that leaves after the answer, without a stream.
            let answered = setup(async |conn| {
                let (mut send, mut recv) = conn.open_bi().await.unwrap();
                send.write_all(&h3::tests::request(b"/love/1"))
                    .await
                    .unwrap();
                let mut answer = [0; ACCEPTED.len()];
                recv.read_exact(&mut answer).await.unwrap();
                conn.close(0u8.into(), b"");
            });
            assert_eq!(answered.await, Some(Error::Io));
            // A stream for another session.
            let stream = setup(async |conn| {
                let (mut send, mut recv) = conn.open_bi().await.unwrap();
                send.write_all(&h3::tests::request(b"/love/1"))
                    .await
                    .unwrap();
                let mut answer = [0; ACCEPTED.len()];
                recv.read_exact(&mut answer).await.unwrap();
                let (mut send, _recv) = conn.open_bi().await.unwrap();
                send.write_all(&[0x40, 0x41, 0x04]).await.unwrap();
                conn.closed().await;
            });
            assert_eq!(stream.await, Some(Error::Io));
            // A carrier that opens, for comparison.
            let opened = setup(async |conn| {
                let (_send, _recv) = open(conn, b"/love/1").await;
                conn.closed().await;
            });
            assert_eq!(opened.await, None);
        })
        .await;
    }

    // spec: LP-20-R20
    #[tokio::test]
    async fn a_browser_with_other_hashes_is_refused() {
        within(async {
            let anchor = SecretKey::from_bytes(&[2; 32]).public();
            let config = outer(anchor, browser_groups()).unwrap();
            let server = noq::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = server.local_addr().unwrap();
            let other = SecretKey::from_bytes(&[3; 32]).public();
            let endpoint = client();
            let (ended, dialed) = tokio::join!(
                async { session(server.accept().await.unwrap()).await.err() },
                dial(&endpoint, addr, other)
            );
            assert_eq!(ended, Some(Error::Tls));
            assert!(dialed.is_err());
        })
        .await;
    }

    // Firefox opens two connections and leaves one idle.
    // spec: LP-20-R26
    #[tokio::test]
    async fn idle_or_failed_setups_do_not_hold_up_a_session() {
        within(async {
            let b = node(2).unwrap();
            let bob = b.peer();
            let mut listener = b
                .listen_webtransport("127.0.0.1:0".parse().unwrap())
                .unwrap();
            let addr = listener.local_addr().unwrap();
            let browser = client();
            let (session, (_idle, _failed, _conn)) = tokio::join!(listener.next(), async {
                let idle = dial(&browser, addr, bob.endpoint).await.unwrap();
                let failed = dial(&browser, addr, bob.endpoint).await.unwrap();
                let (mut send, _recv) = failed.open_bi().await.unwrap();
                send.write_all(&h3::tests::request(b"/")).await.unwrap();
                failed.closed().await;
                let conn = dial(&browser, addr, bob.endpoint).await.unwrap();
                let streams = open(&conn, b"/love/1").await;
                (idle, streams, conn)
            });
            let mut session = session.unwrap().stream;
            let mut header = [0; 3];
            // The stream header was consumed; nothing else was sent yet.
            assert!(
                tokio::time::timeout(Duration::from_millis(50), session.read(&mut header))
                    .await
                    .is_err()
            );
        })
        .await;
    }

    /// Whether a dial ended because the anchor refused the connection.
    fn refused<T>(dialed: &Result<T, noq::ConnectionError>) -> bool {
        matches!(dialed, Err(noq::ConnectionError::ConnectionClosed(_)))
    }

    // spec: LP-20-R26
    #[tokio::test]
    async fn connections_beyond_the_setup_limit_are_refused() {
        within(async {
            let b = node(2).unwrap();
            let bob = b.peer();
            let mut listener = b
                .listen_webtransport("127.0.0.1:0".parse().unwrap())
                .unwrap();
            assert_eq!((listener.max_pending, listener.per_source), (64, 8));
            listener.per_source = MAX_PENDING + 1;
            let addr = listener.local_addr().unwrap();
            // Idle setups never finish, so serving only stops when aborted.
            let (serving, stop) = future::abortable(listener.next());
            let browser = client();
            let (stopped, last) = tokio::join!(serving, async {
                let mut idle = Vec::new();
                for _ in 0..MAX_PENDING {
                    idle.push(dial(&browser, addr, bob.endpoint).await.unwrap());
                }
                let last = dial(&browser, addr, bob.endpoint).await;
                stop.abort();
                last
            });
            assert!(stopped.is_err());
            assert!(refused(&last));
        })
        .await;
    }

    // A new address is answered with a Retry, which a spoofed source never
    // follows, before it takes a setup slot.
    // spec: LP-20-R26
    #[tokio::test]
    async fn a_new_address_gets_a_retry_first() {
        within(async {
            let b = node(2).unwrap();
            let bob = b.peer();
            let mut listener = b
                .listen_webtransport("127.0.0.1:0".parse().unwrap())
                .unwrap();
            let addr = listener.local_addr().unwrap();
            // The browser's first datagram reaches `inbox`; `spoofer` sends
            // it on to the anchor and reads the answer.
            let inbox = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let spoofer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (serving, stop) = future::abortable(listener.next());
            let browser = client();
            let relay = async {
                let mut datagram = vec![0; 2048];
                let (len, _) = inbox.recv_from(&mut datagram).await.unwrap();
                spoofer.send_to(&datagram[..len], addr).await.unwrap();
                spoofer.recv_from(&mut datagram).await.unwrap();
                datagram[0]
            };
            let (stopped, first) = tokio::join!(serving, async {
                // The dial never completes: the browser never hears back.
                let (dialing, hang_up) =
                    future::abortable(dial(&browser, inbox.local_addr().unwrap(), bob.endpoint));
                let (_, first) = tokio::join!(dialing, async {
                    let first = relay.await;
                    hang_up.abort();
                    first
                });
                stop.abort();
                first
            });
            assert!(stopped.is_err());
            // A long header packet of type Retry (RFC 9000, section 17.2.5).
            assert_eq!(first & 0xf0, 0xf0);
        })
        .await;
    }

    // spec: LP-20-R26
    #[tokio::test]
    async fn one_source_holds_a_bounded_number_of_setups() {
        within(async {
            let b = node(2).unwrap();
            let bob = b.peer();
            let mut listener = b
                .listen_webtransport("127.0.0.1:0".parse().unwrap())
                .unwrap();
            (listener.max_pending, listener.per_source) = (2, 2);
            let addr = listener.local_addr().unwrap();
            let (serving, stop) = future::abortable(listener.next());
            let browser = client();
            let (stopped, dials) = tokio::join!(serving, async {
                let first = dial(&browser, addr, bob.endpoint).await.unwrap();
                let _second = dial(&browser, addr, bob.endpoint).await.unwrap();
                let third = dial(&browser, addr, bob.endpoint).await;
                // A setup that ends frees its slot, and only its slot, in
                // all and for its source.
                first.close(0u32.into(), b"");
                tokio::time::sleep(Duration::from_millis(100)).await;
                let fourth = dial(&browser, addr, bob.endpoint).await;
                let fifth = dial(&browser, addr, bob.endpoint).await;
                stop.abort();
                [refused(&third), refused(&fourth), refused(&fifth)]
            });
            assert!(stopped.is_err());
            assert_eq!(dials, [true, false, true]);
        })
        .await;
    }

    // An open carrier keeps its slot until its session ends.
    // spec: LP-20-R26
    #[tokio::test]
    async fn open_carriers_hold_their_slot_until_the_session_ends() {
        within(async {
            let b = node(2).unwrap();
            let bob = b.peer();
            let mut listener = b
                .listen_webtransport("127.0.0.1:0".parse().unwrap())
                .unwrap();
            listener.per_source = 1;
            let addr = listener.local_addr().unwrap();
            let browser = client();
            let (session, _carrier) = tokio::join!(listener.next(), async {
                let conn = dial(&browser, addr, bob.endpoint).await.unwrap();
                settings(&conn).await;
                let streams = open(&conn, b"/love/1").await;
                (conn, streams)
            });
            let session = session.unwrap();
            let (serving, stop) = future::abortable(listener.next());
            let (stopped, dials) = tokio::join!(serving, async {
                let second = dial(&browser, addr, bob.endpoint).await;
                drop(session);
                let third = dial(&browser, addr, bob.endpoint).await;
                stop.abort();
                [refused(&second), refused(&third)]
            });
            assert!(stopped.is_err());
            assert_eq!(dials, [true, false]);
        })
        .await;
    }

    // spec: LP-20-R26
    #[test]
    fn sources_are_prefixes() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        assert_eq!(source(ip("192.0.2.7")), ip("192.0.2.0"));
        assert_eq!(source(ip("::ffff:192.0.2.7")), ip("192.0.2.0"));
        assert_eq!(source(ip("2001:db8:1:2:3:4:5:6")), ip("2001:db8:1::"));
    }

    #[tokio::test]
    async fn a_closed_endpoint_ends_the_listener() {
        let b = node(2).unwrap();
        let mut listener = b
            .listen_webtransport("127.0.0.1:0".parse().unwrap())
            .unwrap();
        listener.endpoint.close(0u32.into(), b"");
        assert!(listener.next().await.is_none());
    }

    #[tokio::test]
    async fn binding_and_configuration_errors() {
        let b = node(2).unwrap();
        let listener = b
            .listen_webtransport("127.0.0.1:0".parse().unwrap())
            .unwrap();
        let taken = listener.local_addr().unwrap();
        assert!(matches!(b.listen_webtransport(taken), Err(Error::Io)));
        let anchor = b.peer().endpoint;
        let mut none = default_provider();
        none.cipher_suites.clear();
        assert!(matches!(outer(anchor, none), Err(Error::Tls)));
        let mut no_initial = default_provider();
        no_initial
            .cipher_suites
            .retain(|suite| suite.suite() == rustls::CipherSuite::TLS13_AES_256_GCM_SHA384);
        assert!(matches!(outer(anchor, no_initial), Err(Error::Tls)));
    }

    /// Fail a test that hangs instead of waiting for it.
    async fn within(work: impl Future<Output = ()>) {
        tokio::time::timeout(Duration::from_secs(10), work)
            .await
            .unwrap();
    }
}
