//! Reliable browser streams feeding the LP-20 inner TLS engine, and the
//! WebTransport carrier to anchors (LP-20 browser carriers).
use super::{Carrier, EndpointId, Error, TIMEOUT};
use js_sys::{Array, Promise, Uint8Array};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, FuturesAsyncWriteCompatExt};
use wasm_bindgen::{JsCast, JsValue, prelude::wasm_bindgen};
use wasm_bindgen_futures::{JsFuture, spawn_local};
use wasm_streams::{
    ReadableStream as Reader, WritableStream as Writer, readable::IntoAsyncRead,
    writable::IntoAsyncWrite,
};
use web_sys::{ReadableStream, RtcDataChannel, WritableStream};

// A single TLS write may span several ordered data-channel messages.
const MAX_CHUNK: usize = 16 * 1024;

#[wasm_bindgen(module = "/browser/carriers.js")]
extern "C" {
    #[wasm_bindgen(catch, js_name = rtcStreams)]
    fn rtc_streams(channel: &RtcDataChannel) -> Result<Array, JsValue>;
    #[wasm_bindgen(catch, js_name = openWebTransport)]
    fn open_web_transport(url: &str, hashes: &Array) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch, js_name = firstStream)]
    fn first_stream(transport: &JsValue) -> Result<Promise, JsValue>;
    #[wasm_bindgen(js_name = closeSession)]
    fn close_session(transport: &JsValue);
}

/// An established WebTransport or WebRTC carrier, with bounded writes and
/// asynchronous backpressure. Dropping it cancels reads and aborts writes.
pub struct BrowserByteStream {
    reader: Compat<IntoAsyncRead<'static>>,
    writer: Option<Compat<IntoAsyncWrite<'static>>>,
    writable: WritableStream,
    session: Option<JsValue>,
    pub(super) carrier: Carrier,
}

impl BrowserByteStream {
    /// Wrap the readable and writable byte streams of an established
    /// WebTransport bidirectional stream opened by the caller; see
    /// [`Self::connect_webtransport`] for the LP-20 way to open one.
    ///
    /// # Errors
    /// Rejects locked streams and readable streams without byte-reader support.
    pub fn webtransport(readable: ReadableStream, writable: WritableStream) -> Result<Self, Error> {
        Self::new(readable, writable, Carrier::WebTransport)
    }

    /// Open a WebTransport carrier to the anchor at `addr` whose transport
    /// identity is `endpoint`, both from an authenticated endpoint or
    /// bootstrap entry: no domain and no CA. Only the outer certificates
    /// derived for `endpoint` are accepted (LP-20-R21), and the carrier is
    /// the session's first bidirectional stream (LP-20-R22). Run
    /// [`crate::Node::dial_browser`] on it next. Dropping it closes the session.
    ///
    /// # Errors
    /// [`Error::Io`] if the session or stream cannot be opened,
    /// [`Error::Carrier`] if the clock is outside every certificate window
    /// or the browser returns unusable streams.
    pub async fn connect_webtransport(
        addr: SocketAddr,
        endpoint: EndpointId,
    ) -> Result<Self, Error> {
        // Whole seconds since 1970; a clock before 1970 counts as 1970.
        let seconds = JsValue::from_f64((js_sys::Date::now() / 1000.0).floor());
        let unix = js_sys::BigInt::new(&seconds)
            .ok()
            .and_then(|big| u64::try_from(big).ok())
            .unwrap_or(0);
        Self::connect_webtransport_at(addr, endpoint, unix).await
    }

    async fn connect_webtransport_at(
        addr: SocketAddr,
        endpoint: EndpointId,
        unix: u64,
    ) -> Result<Self, Error> {
        // An IPv4-mapped address is the IPv4 address it carries (as in R9).
        let url = match addr.ip().to_canonical() {
            IpAddr::V4(ip) => format!("https://{ip}:{}/love/1", addr.port()),
            IpAddr::V6(ip) => format!("https://[{ip}]:{}/love/1", addr.port()),
        };
        let hashes = love_proto::webtransport::hashes(endpoint.as_bytes(), unix)
            .iter()
            .map(|hash| Uint8Array::from(&hash[..]))
            .collect::<Array>();
        // Without hashes the browser would fall back to CA validation.
        if hashes.length() == 0 {
            return Err(Error::Carrier);
        }
        // The guard closes the session on every early return, and when the
        // caller drops this future before the stream opens.
        let transport = open_web_transport(&url, &hashes).map_err(|_| Error::Io)?;
        let mut session = Session(Some(transport.clone()));
        let pending = first_stream(&transport).map_err(|_| Error::Io)?;
        let streams: Array = JsFuture::from(pending)
            .await
            .map_err(|_| Error::Io)?
            .dyn_into()
            .map_err(|_| Error::Carrier)?;
        let readable = streams.get(0).dyn_into().map_err(|_| Error::Carrier)?;
        let writable = streams.get(1).dyn_into().map_err(|_| Error::Carrier)?;
        let mut io = Self::new(readable, writable, Carrier::WebTransport)?;
        io.session = session.0.take();
        Ok(io)
    }

    /// Take ownership of an established, reliable, ordered RTC data channel.
    /// # Errors
    /// Rejects closed, unordered or partially reliable data channels.
    pub fn webrtc(channel: &RtcDataChannel) -> Result<Self, Error> {
        let streams = rtc_streams(channel).map_err(|_| Error::Carrier)?;
        let readable = streams.get(0).dyn_into().map_err(|_| Error::Carrier)?;
        let writable = streams.get(1).dyn_into().map_err(|_| Error::Carrier)?;
        Self::new(readable, writable, Carrier::WebRtc)
    }

    fn new(
        readable: ReadableStream,
        writable: WritableStream,
        carrier: Carrier,
    ) -> Result<Self, Error> {
        let reader = Reader::from_raw(readable)
            .try_into_async_read()
            .map_err(|_| Error::Carrier)?;
        let writer = Writer::from_raw(writable.clone())
            .try_into_async_write()
            .map_err(|_| Error::Carrier)?;
        Ok(Self {
            reader: reader.compat(),
            writer: Some(writer.compat_write()),
            writable,
            session: None,
            carrier,
        })
    }

    fn writer(&mut self) -> io::Result<&mut Compat<IntoAsyncWrite<'static>>> {
        self.writer
            .as_mut()
            .ok_or_else(|| io::ErrorKind::BrokenPipe.into())
    }
}

impl AsyncRead for BrowserByteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.reader).poll_read(cx, out)
    }
}

impl AsyncWrite for BrowserByteStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.writer()?).poll_write(cx, &input[..input.len().min(MAX_CHUNK)])
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.writer()?).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.writer()?).poll_shutdown(cx)
    }
}

impl Drop for BrowserByteStream {
    fn drop(&mut self) {
        // Release the writer lock before aborting the underlying stream.
        drop(self.writer.take());
        let abort = self.writable.abort();
        spawn_local(async move {
            let _ = JsFuture::from(abort).await;
        });
        drop(Session(self.session.take()));
        // IntoAsyncRead cancels its underlying reader when dropped.
    }
}

/// A WebTransport session that is closed when dropped unless taken.
struct Session(Option<JsValue>);

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(session) = self.0.take() {
            close_session(&session);
        }
    }
}

/// Inner TLS deadline on a browser timer; tokio has no timer in wasm32.
pub(super) async fn deadline<T>(work: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
    use futures_util::future::{Either, select};
    let timer = gloo_timers::future::TimeoutFuture::new(
        u32::try_from(TIMEOUT.as_millis()).map_err(|_| Error::Timeout)?,
    );
    match select(Box::pin(work), timer).await {
        Either::Left((result, _)) => result,
        Either::Right(_) => Err(Error::Timeout),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use js_sys::Uint8Array;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use wasm_bindgen_test::wasm_bindgen_test;

    // Run in a JS host with real WHATWG byte streams. This test exercises
    // the Rust/WASM adapter, independently of signalling and TLS providers.
    #[wasm_bindgen(inline_js = r#"
        export function testStreams() {
            const bytes = Uint8Array.from({ length: 65537 }, (_, i) => i % 251);
            const readable = new ReadableStream({
                type: "bytes",
                start(controller) {
                    controller.enqueue(bytes);
                    controller.close();
                },
            });
            const written = [];
            const writable = new WritableStream({
                write(chunk) {
                    if (chunk.length > 16384) throw new Error("Unbounded write");
                    written.push(...chunk);
                }
            });
            return [readable, writable, written];
        }
    "#)]
    extern "C" {
        #[wasm_bindgen(js_name = testStreams)]
        fn test_streams() -> Array;
    }

    // spec: LP-21-R35
    #[wasm_bindgen_test]
    fn the_browser_clock_counts_milliseconds() {
        // Between 2023 and 2286: endpoint records take their seq from it.
        let ms = crate::endpoint::millis();
        assert!(ms > 1_700_000_000_000 && ms < 10_000_000_000_000, "{ms}");
    }

    #[wasm_bindgen_test]
    async fn wasm_byte_stream() -> Result<(), JsValue> {
        let streams = test_streams();
        let readable = streams.get(0).dyn_into()?;
        let writable = streams.get(1).dyn_into()?;
        let mut io = BrowserByteStream::webtransport(readable, writable)
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        let expected = (0u8..251).cycle().take(65_537).collect::<Vec<_>>();
        let mut received = vec![0; expected.len()];
        io.read_exact(&mut received)
            .await
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        assert_eq!(received, expected);
        let mut end = [0; 1];
        assert_eq!(
            io.read(&mut end)
                .await
                .map_err(|error| JsValue::from_str(&error.to_string()))?,
            0
        );
        io.write_all(&expected)
            .await
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        io.flush()
            .await
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        assert_eq!(Uint8Array::new(&streams.get(2)).to_vec(), expected);
        io.shutdown()
            .await
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        Ok(())
    }

    #[wasm_bindgen(inline_js = r#"
        export function fakeWebTransport(mode) {
            const record = { url: null, options: null, closed: false, streams: 0 };
            globalThis.WebTransport = class {
                constructor(url, options) {
                    record.url = url;
                    record.options = options;
                    this.closed = new Promise(() => {});
                    this.ready = mode === "pending"
                        ? new Promise(() => {})
                        : Promise.resolve().then(() => {
                            if (mode === "refuse") throw new Error("opening handshake failed");
                        });
                }
                async createBidirectionalStream() {
                    record.streams += 1;
                    if (mode === "unusable") return { readable: 1, writable: 2 };
                    return {
                        readable: new ReadableStream({
                            type: "bytes",
                            start(c) {
                                c.enqueue(new Uint8Array([1, 2, 3]));
                                c.close();
                            },
                        }),
                        writable: new WritableStream(),
                    };
                }
                close() {
                    record.closed = true;
                }
            };
            return record;
        }
        export function offered(record) {
            const hex = (v) => Array.from(v, (b) => b.toString(16).padStart(2, "0")).join("");
            const options = record.options;
            return [
                String(options.allowPooling),
                String(options.requireUnreliable),
                ...options.serverCertificateHashes.map((h) => h.algorithm + ":" + hex(h.value)),
            ].join(",");
        }
    "#)]
    extern "C" {
        #[wasm_bindgen(js_name = fakeWebTransport)]
        fn fake_web_transport(mode: &str) -> JsValue;
        fn offered(record: &JsValue) -> String;
    }

    fn field(record: &JsValue, name: &str) -> JsValue {
        js_sys::Reflect::get(record, &JsValue::from_str(name)).unwrap_or(JsValue::UNDEFINED)
    }

    fn expected_offer(endpoint: EndpointId, unix: u64) -> String {
        use std::fmt::Write as _;
        let hashes = love_proto::webtransport::hashes(endpoint.as_bytes(), unix);
        let mut parts = vec!["false".to_owned(), "false".to_owned()];
        for hash in &hashes {
            let mut entry = String::from("sha-256:");
            for byte in hash {
                let _ = write!(entry, "{byte:02x}");
            }
            parts.push(entry);
        }
        assert_eq!(hashes.len(), 3);
        parts.join(",")
    }

    // spec: LP-20-R21, LP-20-R22
    #[wasm_bindgen_test]
    async fn webtransport_pins_the_derived_hashes() -> Result<(), JsValue> {
        let fail = |error: Error| JsValue::from_str(&error.to_string());
        let endpoint = iroh_base::SecretKey::from_bytes(&[5; 32]).public();
        let unix = 2973 * love_proto::webtransport::PERIOD + 7;
        let record = fake_web_transport("open");
        let addr = "192.0.2.7:4433".parse().map_err(|_| JsValue::NULL)?;
        let mut io = BrowserByteStream::connect_webtransport_at(addr, endpoint, unix)
            .await
            .map_err(fail)?;
        assert_eq!(field(&record, "url"), "https://192.0.2.7:4433/love/1");
        assert_eq!(offered(&record), expected_offer(endpoint, unix));
        assert_eq!(field(&record, "streams"), 1);
        let mut received = [0; 3];
        io.read_exact(&mut received)
            .await
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
        assert_eq!(received, [1, 2, 3]);
        assert_eq!(field(&record, "closed"), false);
        drop(io);
        assert_eq!(field(&record, "closed"), true);

        let record = fake_web_transport("open");
        let addr = "[2001:db8::1]:443".parse().map_err(|_| JsValue::NULL)?;
        let io = BrowserByteStream::connect_webtransport(addr, endpoint)
            .await
            .map_err(fail)?;
        assert_eq!(field(&record, "url"), "https://[2001:db8::1]:443/love/1");
        assert_eq!(io.carrier, Carrier::WebTransport);

        let record = fake_web_transport("open");
        let addr = "[::ffff:192.0.2.9]:443"
            .parse()
            .map_err(|_| JsValue::NULL)?;
        let _io = BrowserByteStream::connect_webtransport(addr, endpoint)
            .await
            .map_err(fail)?;
        assert_eq!(field(&record, "url"), "https://192.0.2.9:443/love/1");
        Ok(())
    }

    // spec: LP-20-R21, LP-20-R22
    #[wasm_bindgen_test]
    async fn failed_webtransport_sessions_are_closed() -> Result<(), JsValue> {
        let endpoint = iroh_base::SecretKey::from_bytes(&[5; 32]).public();
        let addr = "192.0.2.7:4433".parse().map_err(|_| JsValue::NULL)?;
        for (mode, error) in [("refuse", Error::Io), ("unusable", Error::Carrier)] {
            let record = fake_web_transport(mode);
            let result = BrowserByteStream::connect_webtransport(addr, endpoint).await;
            assert_eq!(result.err(), Some(error));
            assert_eq!(field(&record, "closed"), true);
        }
        // A dial dropped before the session is ready closes it.
        let record = fake_web_transport("pending");
        let dial = BrowserByteStream::connect_webtransport(addr, endpoint);
        assert!(futures_util::FutureExt::now_or_never(dial).is_none());
        assert_eq!(field(&record, "closed"), true);
        let record = fake_web_transport("open");
        let late = BrowserByteStream::connect_webtransport_at(addr, endpoint, u64::MAX).await;
        assert_eq!(late.err(), Some(Error::Carrier));
        assert_eq!(field(&record, "url"), JsValue::NULL);
        Ok(())
    }

    mod handshake {
        use super::*;
        use crate::{Carrier, Error, Network, Node};
        use love_crypto::sig::{
            CompositeAlg, CompositeSigningKey, Curve, MlDsaLevel, MlDsaSigningKey, SoftwareEcdsa,
        };
        use rustls::crypto::{
            ActiveKeyExchange, CryptoProvider, KeyProvider, SecureRandom, SupportedKxGroup,
            WebPkiSupportedAlgorithms,
        };
        use rustls::{NamedGroup, pki_types::PrivateKeyDer, sign::SigningKey};
        use std::sync::Arc;

        /// A key exchange group that names a group but cannot run.
        #[derive(Debug)]
        struct Named(NamedGroup);
        impl SupportedKxGroup for Named {
            fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
                Err(rustls::Error::General("test group".into()))
            }
            fn name(&self) -> NamedGroup {
                self.0
            }
        }
        #[derive(Debug)]
        struct NoRandom;
        impl SecureRandom for NoRandom {
            fn fill(&self, _: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
                Err(rustls::crypto::GetRandomFailed)
            }
        }
        #[derive(Debug)]
        struct NoKeys;
        impl KeyProvider for NoKeys {
            fn load_private_key(
                &self,
                _: PrivateKeyDer<'static>,
            ) -> Result<Arc<dyn SigningKey>, rustls::Error> {
                Err(rustls::Error::General("test keys".into()))
            }
        }
        static HYBRID: Named = Named(NamedGroup::secp384r1MLKEM1024);
        static CLASSICAL: Named = Named(NamedGroup::secp384r1);

        fn provider(groups: Vec<&'static dyn SupportedKxGroup>) -> CryptoProvider {
            CryptoProvider {
                cipher_suites: Vec::new(),
                kx_groups: groups,
                signature_verification_algorithms: WebPkiSupportedAlgorithms {
                    all: &[],
                    mapping: &[],
                },
                secure_random: &NoRandom,
                key_provider: &NoKeys,
            }
        }

        fn node(n: u8) -> Result<Node<SoftwareEcdsa>, JsValue> {
            let fail = |error: &dyn std::fmt::Display| JsValue::from_str(&error.to_string());
            let signing = CompositeSigningKey::new(
                CompositeAlg::MlDsa65P384,
                MlDsaSigningKey::from_seed(MlDsaLevel::MlDsa65, &[n; 32]),
                SoftwareEcdsa::from_scalar(Curve::P384, &[n; 48]).map_err(|e| fail(&e))?,
            )
            .map_err(|e| fail(&e))?;
            Node::new(
                iroh_base::SecretKey::from_bytes(&[n; 32]),
                signing,
                Network::Other([42; 32]),
            )
            .map_err(|e| fail(&e))
        }

        fn stream(carrier: Carrier) -> Result<BrowserByteStream, JsValue> {
            let streams = test_streams();
            let mut io = BrowserByteStream::webtransport(
                streams.get(0).dyn_into()?,
                streams.get(1).dyn_into()?,
            )
            .map_err(|error| JsValue::from_str(&error.to_string()))?;
            io.carrier = carrier;
            Ok(io)
        }

        fn error<T>(result: Result<T, Error>) -> Option<Error> {
            result.err()
        }

        // spec: LP-20-R1
        #[wasm_bindgen_test]
        async fn accept_browser_takes_only_webrtc() -> Result<(), JsValue> {
            let (a, b) = (node(1)?, node(2)?);
            let peer = b.peer();
            let wrong = a
                .accept_browser(
                    stream(Carrier::WebTransport)?,
                    &peer,
                    provider(vec![&HYBRID]),
                )
                .await;
            assert!(matches!(error(wrong), Some(Error::Carrier)));
            let classical = a
                .accept_browser(stream(Carrier::WebRtc)?, &peer, provider(vec![&CLASSICAL]))
                .await;
            assert!(matches!(error(classical), Some(Error::Tls)));
            Ok(())
        }

        // spec: LP-20-R1
        #[wasm_bindgen_test]
        async fn dial_browser_needs_the_hybrid_group() -> Result<(), JsValue> {
            let (a, b) = (node(1)?, node(2)?);
            let peer = b.peer();
            let classical = a
                .dial_browser(
                    stream(Carrier::WebTransport)?,
                    &peer,
                    provider(vec![&CLASSICAL]),
                )
                .await;
            assert!(matches!(error(classical), Some(Error::Tls)));
            let both = crate::tls::browser_provider(provider(vec![&CLASSICAL, &HYBRID]))
                .map_err(|error| JsValue::from_str(&error.to_string()))?;
            assert_eq!(both.kx_groups.len(), 1);
            assert_eq!(both.kx_groups[0].name(), NamedGroup::secp384r1MLKEM1024);
            Ok(())
        }
    }
}
