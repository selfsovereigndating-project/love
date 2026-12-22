//! Binary WebSocket transport for inner TLS on port 443.
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{Sink, Stream};
use httparse::{EMPTY_HEADER, Header, Request, Response, Status};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::TlsConnector;
use tokio_websockets::{ClientBuilder, Limits, Message, Payload, ServerBuilder, WebSocketStream};

use super::{Carrier, ClassicalSigner, Error, Node, Peer, TIMEOUT, provider};

const MAX_MESSAGE: usize = 32 * 1024;
const PATH: &str = "/love/1";
/// Largest HTTP request or response head accepted during the upgrade.
const MAX_HEAD: usize = 8 * 1024;
const MAX_HEADERS: usize = 64;
/// Pings answered without the peer taking the replies before it is dropped.
const MAX_PONGS: usize = 64;

/// Carrier below the WebSocket framing that counts unsent pongs.
///
/// tokio-websockets queues a pong for every ping and has no limit. It flushes
/// its carrier only once that queue is empty, so a flush resets the count.
pub(super) struct Guard<S> {
    io: S,
    pongs: usize,
}

impl<S: AsyncRead + Unpin> AsyncRead for Guard<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, out)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Guard<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, input)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.pongs = 0;
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

pub(super) struct Tunnel<S> {
    ws: WebSocketStream<Guard<S>>,
    pending: Option<(Payload, usize)>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Tunnel<S> {
    /// Frame a stream whose upgrade request has been answered.
    pub(super) fn acceptor(io: S) -> Self {
        let ws = ServerBuilder::new()
            .limits(limits())
            .serve(Guard { io, pongs: 0 });
        Self { ws, pending: None }
    }
}

fn limits() -> Limits {
    Limits::default().max_payload_len(Some(MAX_MESSAGE))
}

/// Read one HTTP head and nothing after it. The caller sets the deadline.
async fn read_head(io: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>, Error> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() == MAX_HEAD {
            return Err(Error::Io);
        }
        head.push(io.read_u8().await?);
    }
    Ok(head)
}

/// The value of a header that must occur exactly once.
fn single<'a>(headers: &[Header<'a>], name: &str) -> Option<&'a [u8]> {
    let mut values = headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case(name))
        .map(|header| header.value);
    values.next().filter(|_| values.next().is_none())
}

/// Whether a comma-separated header lists `token`, ignoring case.
fn lists(headers: &[Header<'_>], name: &str, token: &str) -> bool {
    headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case(name))
        .flat_map(|header| header.value.split(|byte| *byte == b','))
        .any(|item| item.trim_ascii().eq_ignore_ascii_case(token.as_bytes()))
}

fn upgrades(headers: &[Header<'_>]) -> bool {
    lists(headers, "Upgrade", "websocket") && lists(headers, "Connection", "Upgrade")
}

/// `Sec-WebSocket-Accept` for a key (RFC 6455, section 4.2.2).
pub(super) fn accept_value(key: &[u8]) -> String {
    let mut hash = sha1_smol::Sha1::from(key);
    hash.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    STANDARD.encode(hash.digest().bytes())
}

/// Check an upgrade request and return its path and the accept value.
pub(super) fn check_request(head: &[u8]) -> Option<(&str, String)> {
    let mut headers = [EMPTY_HEADER; MAX_HEADERS];
    let mut request = Request::new(&mut headers);
    if !matches!(request.parse(head), Ok(Status::Complete(_))) {
        return None;
    }
    let key = single(request.headers, "Sec-WebSocket-Key")?;
    let valid = request.method == Some("GET")
        && request.version == Some(1)
        && upgrades(request.headers)
        && single(request.headers, "Sec-WebSocket-Version") == Some(b"13")
        && STANDARD.decode(key).is_ok_and(|nonce| nonce.len() == 16);
    // A complete request always has a path, and split yields at least one part.
    let path = request.path.unwrap_or_default();
    let path = path.split('?').next().unwrap_or_default();
    valid.then(|| (path, accept_value(key)))
}

/// Check the reply to an upgrade request sent with `key`.
pub(super) fn check_response(head: &[u8], key: &str) -> bool {
    let mut headers = [EMPTY_HEADER; MAX_HEADERS];
    let mut response = Response::new(&mut headers);
    matches!(response.parse(head), Ok(Status::Complete(_)))
        && response.version == Some(1)
        && response.code == Some(101)
        && upgrades(response.headers)
        && single(response.headers, "Sec-WebSocket-Accept")
            == Some(accept_value(key.as_bytes()).as_bytes())
}

async fn send(io: &mut (impl AsyncWrite + Unpin), text: &str) -> Result<(), Error> {
    let wrote = io.write_all(text.as_bytes()).await;
    let flushed = io.flush().await;
    Ok(wrote.and(flushed)?)
}

/// Answer the upgrade request on `io`, or refuse it with an HTTP error.
async fn answer_upgrade(io: &mut (impl AsyncRead + AsyncWrite + Unpin)) -> Result<(), Error> {
    let head = read_head(io).await?;
    let (status, error) = match check_request(&head) {
        Some((PATH, accept)) => {
            return send(
                io,
                &format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                     Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                ),
            )
            .await;
        }
        Some(_) => ("404 Not Found", Error::Carrier),
        None => ("400 Bad Request", Error::Io),
    };
    let reply = format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    send(io, &reply).await?;
    Err(error)
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Tunnel<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while out.remaining() > 0 {
            if let Some((data, offset)) = &mut this.pending {
                let end = data.len().min(*offset + out.remaining());
                out.put_slice(&data[*offset..end]);
                *offset = end;
                if end == data.len() {
                    this.pending = None;
                }
                break;
            }
            let Some(frame) = ready!(Pin::new(&mut this.ws).poll_next(cx)) else {
                break;
            };
            let msg = frame.map_err(io::Error::other)?;
            if msg.is_close() {
                break;
            }
            if msg.is_text() {
                return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
            }
            if msg.is_ping() {
                let guard = this.ws.get_mut();
                if guard.pongs == MAX_PONGS {
                    return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                }
                guard.pongs += 1;
            }
            if msg.is_binary() && !msg.as_payload().is_empty() {
                this.pending = Some((msg.into_payload(), 0));
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Tunnel<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut ws = Pin::new(&mut self.ws);
        let ready = ready!(ws.as_mut().poll_ready(cx));
        let n = input.len().min(MAX_MESSAGE);
        Poll::Ready(
            ready
                .and_then(|()| ws.start_send(Message::binary(input[..n].to_vec())))
                .map(|()| n)
                .map_err(io::Error::other),
        )
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ws)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ws)
            .poll_close(cx)
            .map_err(io::Error::other)
    }
}

impl<C: ClassicalSigner> Node<C> {
    /// Connect to a TCP/TLS or HTTPS WebSocket fallback on port 443.
    /// The HTTPS host must have a trusted certificate. Inner TLS always
    /// uses the peer's raw key.
    ///
    /// # Errors
    /// Refuses browser carriers, failed connections, upgrades or authentication.
    pub async fn connect_443(
        &self,
        host: &str,
        carrier: Carrier,
        peer: &Peer,
    ) -> Result<Box<dyn ByteStream>, Error> {
        self.connect_to(host, 443, carrier, peer, &|| https_config(provider()))
            .await
    }

    pub(super) async fn connect_to(
        &self,
        host: &str,
        port: u16,
        carrier: Carrier,
        peer: &Peer,
        https: &dyn Fn() -> Result<ClientConfig, Error>,
    ) -> Result<Box<dyn ByteStream>, Error> {
        timeout(TIMEOUT, async {
            match carrier {
                Carrier::Tcp => {
                    let socket = TcpStream::connect((host, port)).await?;
                    Ok(Box::new(self.dial(socket, carrier, peer).await?) as Box<dyn ByteStream>)
                }
                Carrier::WebSocket => {
                    let https = TlsConnector::from(Arc::new(https()?));
                    let name = ServerName::try_from(host.to_owned()).map_err(|_| Error::Tls)?;
                    let socket = TcpStream::connect((host, port)).await?;
                    let https = https.connect(name, socket).await.map_err(|_| Error::Tls)?;
                    Ok(Box::new(self.dial_websocket(https, host, peer).await?)
                        as Box<dyn ByteStream>)
                }
                Carrier::WebTransport | Carrier::WebRtc => Err(Error::Carrier),
            }
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    pub(super) async fn dial_websocket<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut io: S,
        host: &str,
        peer: &Peer,
    ) -> Result<tokio_rustls::TlsStream<Tunnel<S>>, Error> {
        // The handshake is done here because `connect_on` has no limit on the
        // reply and panics on some of them. The builder still checks the host.
        let mut nonce = [0; 16];
        // The system random source does not fail once the process runs.
        let filled = provider()
            .secure_random
            .fill(&mut nonce)
            .or(Err(Error::Tls));
        let builder = filled
            .and(
                ClientBuilder::new()
                    .uri(&format!("wss://{host}{PATH}"))
                    .or(Err(Error::Carrier)),
            )?
            .limits(limits());
        let key = STANDARD.encode(nonce);
        send(
            &mut io,
            &format!(
                "GET {PATH} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\n\
                 Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n\
                 Sec-WebSocket-Version: 13\r\n\r\n"
            ),
        )
        .await?;
        if !check_response(&read_head(&mut io).await?, &key) {
            return Err(Error::Io);
        }
        let ws = builder.take_over(Guard { io, pongs: 0 });
        self.dial(Tunnel { ws, pending: None }, Carrier::WebSocket, peer)
            .await
    }

    /// Upgrade an HTTPS stream and authenticate the inner TLS connection.
    ///
    /// # Errors
    /// Rejects invalid upgrades, paths and failed peer authentication.
    pub async fn accept_websocket<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut https: S,
        peer: &Peer,
    ) -> Result<impl AsyncRead + AsyncWrite + Unpin + use<S, C>, Error> {
        timeout(TIMEOUT, async {
            // `ServerBuilder::accept` panics on some requests, so it is not used.
            answer_upgrade(&mut https).await?;
            self.accept(Tunnel::acceptor(https), Carrier::WebSocket, peer)
                .await
        })
        .await
        .map_err(|_| Error::Timeout)?
    }
}

/// Outer HTTPS client configuration: TLS 1.3 to a publicly trusted host.
pub(super) fn https_config(
    crypto: Arc<rustls::crypto::CryptoProvider>,
) -> Result<ClientConfig, Error> {
    Ok(ClientConfig::builder_with_provider(crypto)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Error::Tls)?
        .with_root_certificates(
            webpki_roots::TLS_SERVER_ROOTS
                .iter()
                .cloned()
                .collect::<RootCertStore>(),
        )
        .with_no_client_auth())
}

/// Authenticated, ordered transport returned by the port 443 dialer.
pub trait ByteStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ByteStream for T {}
