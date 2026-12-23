// Fixed, publicly known keys for interoperability probes only.
use love_crypto::sig::{
    CompositeAlg, CompositeSigningKey, Curve, MlDsaLevel, MlDsaSigningKey, SoftwareEcdsa,
};
use love_net::{Network, Node, SecretKey};

pub fn node(n: u8, network: Network) -> Result<Node<SoftwareEcdsa>, Box<dyn std::error::Error>> {
    let signing = CompositeSigningKey::new(
        CompositeAlg::MlDsa65P384,
        MlDsaSigningKey::from_seed(MlDsaLevel::MlDsa65, &[n; 32]),
        SoftwareEcdsa::from_scalar(Curve::P384, &[n; 48])?,
    )?;
    Ok(Node::new(
        SecretKey::from_bytes(&[n; 32]),
        signing,
        network,
    )?)
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use super::*;
    use love_net::{BrowserByteStream, Peer};
    use rustls::NamedGroup;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use wasm_bindgen::prelude::*;
    use web_sys::{ReadableStream, RtcDataChannel, WritableStream};

    fn js(error: impl std::fmt::Display) -> JsValue {
        JsValue::from_str(&error.to_string())
    }

    fn provider(scenario: &str) -> rustls::crypto::CryptoProvider {
        let mut provider = rustls_provider_rustcrypto_pq::provider();
        if scenario == "classical" {
            provider
                .kx_groups
                .retain(|group| group.name() == NamedGroup::secp384r1);
        }
        provider
    }

    async fn exchange(io: BrowserByteStream, scenario: &str, rtc: bool) -> Result<String, JsValue> {
        let network = if scenario == "wrong-network" {
            Network::Other([99; 32])
        } else {
            Network::Other([42; 32])
        };
        let client = node(1, network).map_err(js)?;
        let mut peer: Peer = node(2, Network::Other([42; 32])).map_err(js)?.peer();
        if scenario == "wrong-endpoint" {
            peer.endpoint = node(3, Network::Other([42; 32]))
                .map_err(js)?
                .peer()
                .endpoint;
        }
        if scenario == "wrong-node" {
            peer.node = node(3, Network::Other([42; 32])).map_err(js)?.peer().node;
        }
        let mut tls = client
            .dial_browser(io, &peer, provider(scenario))
            .await
            .map_err(js)?;
        tls.write_all(b"hello").await.map_err(js)?;
        tls.flush().await.map_err(js)?;
        let mut reply = [0; 5];
        tls.read_exact(&mut reply).await.map_err(js)?;
        if &reply != b"world" {
            return Err(JsValue::from_str("reply mismatch"));
        }
        if rtc {
            tls.write_all(b"ack").await.map_err(js)?;
            tls.flush().await.map_err(js)?;
        }
        tls.shutdown().await.map_err(js)?;
        Ok("authenticated TLS and composite binding".into())
    }

    /// Exercise rejection of malformed key shares using the experimental
    /// provider's own group implementation. No Love cryptographic code added.
    #[wasm_bindgen]
    pub fn reject_malformed_shares() -> Result<u32, JsValue> {
        let candidate = provider("ok");
        if candidate
            .cipher_suites
            .iter()
            .any(|suite| !matches!(suite, rustls::SupportedCipherSuite::Tls13(_)))
        {
            return Err(JsValue::from_str(
                "non-TLS-1.3 suite in experimental profile",
            ));
        }
        if candidate
            .signature_verification_algorithms
            .mapping
            .iter()
            .any(|(scheme, _)| {
                matches!(
                    scheme,
                    rustls::SignatureScheme::RSA_PSS_SHA256
                        | rustls::SignatureScheme::RSA_PSS_SHA384
                        | rustls::SignatureScheme::RSA_PSS_SHA512
                        | rustls::SignatureScheme::RSA_PKCS1_SHA1
                        | rustls::SignatureScheme::RSA_PKCS1_SHA256
                        | rustls::SignatureScheme::RSA_PKCS1_SHA384
                        | rustls::SignatureScheme::RSA_PKCS1_SHA512
                )
            })
        {
            return Err(JsValue::from_str("RSA verifier in experimental profile"));
        }
        let group = candidate
            .kx_groups
            .iter()
            .copied()
            .find(|group| group.name() == NamedGroup::secp384r1MLKEM1024)
            .ok_or_else(|| JsValue::from_str("required hybrid group missing"))?;
        let initial = group.start().map_err(js)?;
        let share = initial.pub_key().to_vec();
        let server = group.start_and_complete(&share).map_err(js)?;

        let mut malformed_ec = share.clone();
        malformed_ec[0] = 0xff;
        let mut malformed_kem = share.clone();
        // The P-384 uncompressed point occupies the first 97 bytes.
        malformed_kem[97..].fill(0xff);

        for bad in [
            &[][..],
            &share[..share.len() - 1],
            &malformed_ec,
            &malformed_kem,
        ] {
            if group.start_and_complete(bad).is_ok() {
                return Err(JsValue::from_str("malformed client share accepted"));
            }
        }
        let truncated = &server.pub_key[..server.pub_key.len() - 1];
        if initial.complete(truncated).is_ok() {
            return Err(JsValue::from_str("truncated server share accepted"));
        }
        Ok(5)
    }

    #[wasm_bindgen]
    pub async fn probe(
        read: ReadableStream,
        write: WritableStream,
        scenario: String,
    ) -> Result<String, JsValue> {
        let io = BrowserByteStream::webtransport(read, write).map_err(js)?;
        exchange(io, &scenario, false).await
    }

    #[wasm_bindgen]
    pub async fn rtc_dial(channel: RtcDataChannel) -> Result<String, JsValue> {
        exchange(BrowserByteStream::webrtc(&channel).map_err(js)?, "ok", true).await
    }

    #[wasm_bindgen]
    pub async fn rtc_accept(channel: RtcDataChannel) -> Result<String, JsValue> {
        let n = Network::Other([42; 32]);
        let acceptor = node(2, n).map_err(js)?;
        let peer = node(1, n).map_err(js)?.peer();
        let io = BrowserByteStream::webrtc(&channel).map_err(js)?;
        let mut stream = acceptor
            .accept_browser(io, &peer, provider("ok"))
            .await
            .map_err(js)?;
        let mut request = [0; 5];
        stream.read_exact(&mut request).await.map_err(js)?;
        if &request != b"hello" {
            return Err(JsValue::from_str("request mismatch"));
        }
        stream.write_all(b"world").await.map_err(js)?;
        stream.flush().await.map_err(js)?;
        let mut ack = [0; 3];
        stream.read_exact(&mut ack).await.map_err(js)?;
        if &ack != b"ack" {
            return Err(JsValue::from_str("ack mismatch"));
        }
        let mut end = [0; 1];
        if stream.read(&mut end).await.map_err(js)? != 0 {
            return Err(JsValue::from_str("unexpected bytes"));
        }
        Ok("authenticated TLS and composite binding".into())
    }
}
