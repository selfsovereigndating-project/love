//! LP-20 transport identifiers and the canonical COSE binding payload.
use crate::{Value, encode, records::NetworkId};

/// Network selected by the local genesis policy (LP-33).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    /// Hash of the compiled mainnet genesis. The ALPN omits it.
    Mainnet(NetworkId),
    /// Full BLAKE3 genesis hash for any other network.
    Other(NetworkId),
}

impl Network {
    /// Network ID carried by signed envelopes (LP-10-R10).
    #[must_use]
    pub const fn id(self) -> NetworkId {
        match self {
            Self::Mainnet(id) | Self::Other(id) => id,
        }
    }

    /// Protocol ID sent as the only ALPN offer.
    #[must_use]
    pub fn alpn(self) -> Vec<u8> {
        use std::fmt::Write as _;
        let mut id = String::from("/love");
        if let Self::Other(hash) = self {
            id.push('-');
            for byte in hash {
                let _ = write!(id, "{byte:02x}");
            }
        }
        id.push_str("/transport/1");
        id.into_bytes()
    }
}

/// LP-20-R3. Both peers construct the expected bytes from local TLS state.
#[must_use]
pub fn binding(carrier: &str, acceptor: bool, endpoint: &[u8; 32], exporter: &[u8; 32]) -> Vec<u8> {
    encode(&Value::Array(vec![
        Value::Text(carrier.to_owned()),
        Value::Uint(u64::from(acceptor)),
        Value::Bytes(endpoint.to_vec()),
        Value::Bytes(exporter.to_vec()),
    ]))
}
