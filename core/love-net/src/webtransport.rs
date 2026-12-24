//! The anchor side of the LP-20 WebTransport carrier: the derived outer
//! certificate as a rustls key (LP-20-R20). The HTTP/3 server that presents
//! it is P1.NET.9 part 2 (#355).
use super::{EndpointId, Error};
use love_proto::webtransport::{certificate, window};
use rustls::{crypto::aws_lc_rs::sign::any_ecdsa_type, sign::CertifiedKey};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivateSec1KeyDer};

// RFC 5915 ECPrivateKey: version 1, the scalar and the P-256 curve OID.
const SEC1_HEAD: [u8; 7] = [0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20];
const SEC1_CURVE: [u8; 12] = [
    0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
];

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SecretKey;
    use love_crypto::hash::sha256;
    use love_proto::webtransport::{LAST_WINDOW, PERIOD, hashes};
    use rustls::{
        ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme,
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        crypto::{WebPkiSupportedAlgorithms, aws_lc_rs, verify_tls13_signature},
        pki_types::{ServerName, UnixTime},
        sign::SingleCertAndKey,
    };
    use std::sync::Arc;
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
    async fn outer(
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
        assert_eq!(outer(anchor, anchor, now, now).await, Ok(()));
        // Clocks a few minutes apart across a window boundary still meet.
        assert_eq!(outer(anchor, anchor, now - 200, now).await, Ok(()));
        assert_eq!(outer(anchor, anchor, now, now - 200).await, Ok(()));
        // Another anchor's certificate, or one two windows off, is refused.
        let other = SecretKey::from_bytes(&[4; 32]).public();
        assert_eq!(outer(other, anchor, now, now).await, Err(REFUSED));
        assert_eq!(
            outer(anchor, anchor, now + 2 * PERIOD, now).await,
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
}
