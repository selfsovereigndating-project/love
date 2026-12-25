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

    /// Protocol ID sent as the only ALPN offer (LP-20-R2).
    #[must_use]
    pub fn alpn(self) -> Vec<u8> {
        self.protocol("transport", 1)
    }

    /// Protocol ID `/love/<name>/<major>` on mainnet or
    /// `/love-<net>/<name>/<major>` elsewhere, as ALPN and the protocol-ID
    /// frame of an application stream carry it (LP-20).
    #[must_use]
    pub fn protocol(self, name: &str, major: u32) -> Vec<u8> {
        use std::fmt::Write as _;
        let mut id = String::from("/love");
        if let Self::Other(hash) = self {
            id.push('-');
            for byte in hash {
                let _ = write!(id, "{byte:02x}");
            }
        }
        let _ = write!(id, "/{name}/{major}");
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

/// What carries a connection's path, named in reports and logs in place of
/// its address (LP-20-R9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathClass {
    /// Through a relay.
    Relay,
    /// Direct to an address that is not routed on the internet: loopback,
    /// private, link-local, unique local or carrier-shared. Both peers are
    /// on one network.
    Local,
    /// Direct over public IPv4.
    Ipv4,
    /// Direct over public IPv6.
    Ipv6,
}

impl PathClass {
    /// Class of a direct path to `ip`. An IPv4-mapped IPv6 address counts as
    /// the IPv4 address it carries.
    #[must_use]
    pub fn of_ip(ip: std::net::IpAddr) -> Self {
        use std::net::IpAddr;
        match ip {
            IpAddr::V4(v4) => {
                let [a, b, ..] = v4.octets();
                // 100.64.0.0/10 is shared carrier space (RFC 6598).
                let shared = a == 100 && b & 0xc0 == 64;
                if v4.is_private() || v4.is_loopback() || v4.is_link_local() || shared {
                    Self::Local
                } else {
                    Self::Ipv4
                }
            }
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => Self::of_ip(IpAddr::V4(v4)),
                None if v6.is_loopback() || v6.is_unicast_link_local() || v6.is_unique_local() => {
                    Self::Local
                }
                None => Self::Ipv6,
            },
        }
    }

    /// Name used in reports and test vectors.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Relay => "relay",
            Self::Local => "local",
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
        }
    }

    /// Whether the path is direct, not relayed.
    #[must_use]
    pub const fn is_direct(self) -> bool {
        !matches!(self, Self::Relay)
    }
}
