//! Reliable browser streams feeding the LP-20 inner TLS engine.
use super::{Carrier, Error, TIMEOUT};
use js_sys::Array;
use std::{
    io,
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
}

/// An established WebTransport or WebRTC carrier, with bounded writes and
/// asynchronous backpressure. Dropping it cancels reads and aborts writes.
pub struct BrowserByteStream {
    reader: Compat<IntoAsyncRead<'static>>,
    writer: Option<Compat<IntoAsyncWrite<'static>>>,
    writable: WritableStream,
    pub(super) carrier: Carrier,
}

impl BrowserByteStream {
    /// Wrap the readable and writable byte streams of an established
    /// WebTransport bidirectional stream. Carrier establishment and pinning
    /// belong to P1.NET.9.
    ///
    /// # Errors
    /// Rejects locked streams and readable streams without byte-reader support.
    pub fn webtransport(readable: ReadableStream, writable: WritableStream) -> Result<Self, Error> {
        Self::new(readable, writable, Carrier::WebTransport)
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
        // IntoAsyncRead cancels its underlying reader when dropped.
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
