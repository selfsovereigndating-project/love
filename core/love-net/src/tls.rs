//! Mutual raw public key TLS over ordered streams. Never trust carrier TLS
//! for the node identity, ALPN or exporter.
#[cfg(not(target_arch = "wasm32"))]
use super::TIMEOUT;
#[cfg(not(target_arch = "wasm32"))]
use super::provider;
use super::{
    Carrier, Channel, ClassicalSigner, EndpointId, Error, Expect, LABEL, Node, Peer, SecretKey,
    Side,
};
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme,
    client::{
        AlwaysResolvesClientRawPublicKeys,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{CryptoProvider, WebPkiSupportedAlgorithms},
    server::{
        AlwaysResolvesServerRawPublicKeys,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
    sign::{CertifiedKey, Signer, SigningKey, public_key_to_spki},
};
use rustls_pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime, alg_id};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};

fn spki(id: EndpointId) -> SubjectPublicKeyInfoDer<'static> {
    public_key_to_spki(&alg_id::ED25519, id.as_bytes())
}

#[derive(Clone, Debug)]
struct Key(SecretKey);

impl SigningKey for Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ED25519)
            .then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }
    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        rustls::SignatureAlgorithm::ED25519
    }
}

impl Signer for Key {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        Ok(self.0.sign(msg).to_bytes().to_vec())
    }
}

#[derive(Debug)]
pub(super) struct Pin(pub(super) EndpointId, pub(super) WebPkiSupportedAlgorithms);

impl Pin {
    fn check(
        &self,
        cert: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
    ) -> Result<(), rustls::Error> {
        if chain.is_empty() && spki(self.0).as_ref() == cert.as_ref() {
            Ok(())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
        }
    }
}

// Both directions must apply identical restrictions to CertificateVerify.
macro_rules! raw_key_checks {
    () => {
        fn requires_raw_public_keys(&self) -> bool {
            true
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ED25519]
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
            rustls::crypto::verify_tls13_signature_with_raw_key(
                message,
                &SubjectPublicKeyInfoDer::from(cert.as_ref()),
                sig,
                &self.1,
            )
        }
    };
}

impl ServerCertVerifier for Pin {
    raw_key_checks!();
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.check(cert, chain)?;
        Ok(ServerCertVerified::assertion())
    }
}

impl ClientCertVerifier for Pin {
    raw_key_checks!();
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        cert: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.check(cert, chain)?;
        Ok(ClientCertVerified::assertion())
    }
}

impl<C: ClassicalSigner> Node<C> {
    fn certified(&self) -> Arc<CertifiedKey> {
        Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(spki(self.secret.public()).to_vec())],
            Arc::new(Key(self.secret.clone())),
        ))
    }

    pub(super) fn client_config(
        &self,
        peer: &Peer,
        crypto: Arc<rustls::crypto::CryptoProvider>,
    ) -> Result<ClientConfig, Error> {
        let algorithms = crypto.signature_verification_algorithms;
        let mut config = ClientConfig::builder_with_provider(crypto)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| Error::Tls)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Pin(peer.endpoint, algorithms)))
            .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(
                self.certified(),
            )));
        config.enable_sni = false;
        config.alpn_protocols = vec![self.alpn.clone()];
        Ok(config)
    }

    pub(super) fn server_config_with_provider(
        &self,
        peer: &Peer,
        crypto: Arc<CryptoProvider>,
    ) -> Result<ServerConfig, Error> {
        let algorithms = crypto.signature_verification_algorithms;
        let mut config = ServerConfig::builder_with_provider(crypto)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| Error::Tls)?
            .with_client_cert_verifier(Arc::new(Pin(peer.endpoint, algorithms)))
            .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(
                self.certified(),
            )));
        config.send_tls13_tickets = 0;
        config.alpn_protocols = vec![self.alpn.clone()];
        Ok(config)
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(super) fn server_config(&self, peer: &Peer) -> Result<ServerConfig, Error> {
        self.server_config_with_provider(peer, provider())
    }

    /// Run inner TLS on an established browser byte carrier, then verify both node proofs.
    ///
    /// The caller owns carrier establishment and supplies the audited TLS provider
    /// for the browser build. Only the LP-20 hybrid group may be configured.
    /// This entry point is not compiled into native clients.
    ///
    /// # Errors
    /// Rejects a provider without the required group or any handshake
    /// or binding failure. The byte carrier is consumed on failure.
    #[cfg(target_arch = "wasm32")]
    pub async fn dial_browser(
        &self,
        io: super::BrowserByteStream,
        peer: &Peer,
        crypto: CryptoProvider,
    ) -> Result<TlsStream<super::BrowserByteStream>, Error> {
        let carrier = io.carrier;
        self.handshake_with_provider(io, carrier, peer, Side::Dialer, browser_provider(crypto)?)
            .await
    }

    /// Accept inner TLS over an established reliable, ordered WebRTC data channel.
    /// # Errors
    /// Rejects other carriers, incompatible providers, TLS or node binding failures
    /// and timeouts.
    #[cfg(target_arch = "wasm32")]
    pub async fn accept_browser(
        &self,
        io: super::BrowserByteStream,
        peer: &Peer,
        crypto: CryptoProvider,
    ) -> Result<TlsStream<super::BrowserByteStream>, Error> {
        if io.carrier != Carrier::WebRtc {
            return Err(Error::Carrier);
        }
        self.handshake_with_provider(
            io,
            Carrier::WebRtc,
            peer,
            Side::Acceptor,
            browser_provider(crypto)?,
        )
        .await
    }

    /// Start native TLS on TCP or inside a binary WebSocket tunnel.
    ///
    /// # Errors
    /// Browser-only carriers fail before any I/O. Negotiation, peer binding
    /// and timeout errors consume the stream without exposing plaintext.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn dial<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: S,
        carrier: Carrier,
        peer: &Peer,
    ) -> Result<TlsStream<S>, Error> {
        if matches!(carrier, Carrier::WebTransport | Carrier::WebRtc) {
            return Err(Error::Carrier);
        }
        self.handshake(io, carrier, peer, Side::Dialer).await
    }

    /// Accept inner TLS on an ordered stream, including browser carriers.
    ///
    /// # Errors
    /// Fails closed if TLS or node authentication fails or times out.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: S,
        carrier: Carrier,
        peer: &Peer,
    ) -> Result<TlsStream<S>, Error> {
        self.handshake(io, carrier, peer, Side::Acceptor).await
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: S,
        carrier: Carrier,
        peer: &Peer,
        side: Side,
    ) -> Result<TlsStream<S>, Error> {
        self.handshake_with_provider(io, carrier, peer, side, provider())
            .await
    }

    pub(super) async fn handshake_with_provider<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: S,
        carrier: Carrier,
        peer: &Peer,
        side: Side,
        crypto: Arc<CryptoProvider>,
    ) -> Result<TlsStream<S>, Error> {
        deadline(Box::pin(async {
            let mut stream = match side {
                Side::Dialer => {
                    let connector = TlsConnector::from(Arc::new(self.client_config(peer, crypto)?));
                    let name = ServerName::IpAddress(std::net::Ipv4Addr::LOCALHOST.into());
                    TlsStream::Client(connector.connect(name, io).await.map_err(|_| Error::Tls)?)
                }
                Side::Acceptor => {
                    let acceptor = TlsAcceptor::from(Arc::new(
                        self.server_config_with_provider(peer, crypto)?,
                    ));
                    TlsStream::Server(acceptor.accept(io).await.map_err(|_| Error::Tls)?)
                }
            };
            let exporter = match &stream {
                TlsStream::Client(s) => {
                    s.get_ref()
                        .1
                        .export_keying_material([0; 32], LABEL, Some(&[]))
                }
                TlsStream::Server(s) => {
                    s.get_ref()
                        .1
                        .export_keying_material([0; 32], LABEL, Some(&[]))
                }
            }
            // Fails only for an oversized output, and this one is 32 bytes.
            .ok();
            let (_, state) = stream.get_ref();
            let exporter = exporter
                .filter(|_| {
                    state.alpn_protocol() == Some(&self.alpn)
                        && state
                            .negotiated_key_exchange_group()
                            .map(rustls::crypto::SupportedKxGroup::name)
                            == Some(rustls::NamedGroup::secp384r1MLKEM1024)
                })
                .ok_or(Error::Tls)?;
            self.bind_pin(
                &mut stream,
                Channel {
                    exporter,
                    carrier: carrier.name(),
                },
                side,
                Expect::Peer(peer),
            )
            .await?;
            Ok(stream)
        }))
        .await
    }
}

#[cfg(not(target_arch = "wasm32"))]
async fn deadline<T>(work: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
    tokio::time::timeout(TIMEOUT, work)
        .await
        .map_err(|_| Error::Timeout)?
}

// The browser caller supplies the provider, but never chooses the group.
// Keep exactly one implementation of the named LP-20 group.
#[cfg(any(test, target_arch = "wasm32"))]
pub(super) fn browser_provider(mut crypto: CryptoProvider) -> Result<Arc<CryptoProvider>, Error> {
    crypto
        .kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::secp384r1MLKEM1024);
    if crypto.kx_groups.len() != 1 {
        return Err(Error::Tls);
    }
    Ok(Arc::new(crypto))
}

#[cfg(target_arch = "wasm32")]
use super::browser::deadline;
