//! Connectivity ladder for native QUIC (LP-20 §Connectivity): port mapping,
//! both address families, relay first with an upgrade to a direct path, and
//! path reports that name a class instead of an address.
use std::{fmt, future::Future, time::Duration};

use futures_util::{Stream, StreamExt};
use iroh::{
    Endpoint, TransportAddr,
    endpoint::{Connection, PortmapperConfig, presets::Empty},
    tls::CaTlsConfig,
};
pub use love_proto::transport::PathClass;
use rustls_pki_types::CertificateDer;
use tokio::time::{Instant, timeout};

use super::{ClassicalSigner, Error, Listener, Node, RelayMap};

/// Settings for the native ladder. The defaults follow ADR-0009.
#[derive(Clone, Debug)]
pub struct Options {
    /// Ask the router for a port mapping with PCP, NAT-PMP or `UPnP` IGD
    /// (LP-20-R6). On by default; a node that turns it off is reached
    /// through relays more often, and its user should be told so.
    pub port_mapping: bool,
    /// Trust only these roots for relay TLS, in place of the compiled-in
    /// web roots: for relays with a certificate authority of their own.
    pub relay_roots: Option<Vec<CertificateDer<'static>>>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            port_mapping: true,
            relay_roots: None,
        }
    }
}

impl Options {
    fn portmapper(&self) -> PortmapperConfig {
        if self.port_mapping {
            PortmapperConfig::default()
        } else {
            PortmapperConfig::Disabled
        }
    }

    fn ca(&self) -> Option<CaTlsConfig> {
        self.relay_roots
            .as_ref()
            .map(|roots| CaTlsConfig::custom_roots(roots.iter().cloned()))
    }

    fn builder(&self) -> iroh::endpoint::Builder {
        let builder = Endpoint::builder(Empty).portmapper_config(self.portmapper());
        match self.ca() {
            Some(ca) => builder.ca_tls_config(ca),
            None => builder,
        }
    }
}

impl<C: ClassicalSigner> Node<C> {
    /// Bind a QUIC endpoint like [`Node::listen`], with explicit ladder
    /// settings.
    ///
    /// # Errors
    /// Returns an I/O error when the endpoint cannot bind or a relay root
    /// is not a usable certificate.
    pub async fn listen_with_options(
        &self,
        relays: RelayMap,
        options: &Options,
    ) -> Result<Listener<'_, C>, Error> {
        self.listen_with(relays, options.builder()).await
    }
}

impl<C: ClassicalSigner> Listener<'_, C> {
    /// Wait up to `within` until the endpoint is connected to a home relay,
    /// so that peers can reach it through the relay. Returns whether it is.
    /// Without relays it never is.
    pub async fn online(&self, within: Duration) -> bool {
        timeout(within, self.endpoint.online()).await.is_ok()
    }

    /// Address families this endpoint is bound on, IPv4 first (LP-20-R7).
    #[must_use]
    pub fn families(&self) -> Families {
        let bound = self.endpoint.bound_sockets();
        Families {
            ipv4: bound.iter().any(std::net::SocketAddr::is_ipv4),
            ipv6: bound.iter().any(std::net::SocketAddr::is_ipv6),
        }
    }
}

/// Address families an endpoint is bound on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Families {
    /// Bound on IPv4.
    pub ipv4: bool,
    /// Bound on IPv6.
    pub ipv6: bool,
}

/// Class of the path to `addr`. Anything that is not an IP path goes
/// through an intermediary and counts as relayed.
#[must_use]
pub fn class(addr: &TransportAddr) -> PathClass {
    match addr {
        TransportAddr::Ip(socket) => PathClass::of_ip(socket.ip()),
        _ => PathClass::Relay,
    }
}

/// How a connection's traffic travelled while it was watched (LP-20-R9).
/// It holds classes and a duration only, never an address, so it can be
/// logged as it is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PathReport {
    /// Class of the first path selected for sending.
    pub first: Option<PathClass>,
    /// Class of the path selected when watching stopped.
    pub last: Option<PathClass>,
    /// Time from the start of watching until a direct path was selected.
    pub direct_after: Option<Duration>,
}

impl fmt::Display for PathReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = |class: Option<PathClass>| class.map_or("none", PathClass::name);
        write!(f, "first={} last={}", name(self.first), name(self.last))?;
        match self.direct_after {
            Some(after) => write!(f, " direct_after_ms={}", after.as_millis()),
            None => write!(f, " direct_after_ms=none"),
        }
    }
}

/// Watch a connection's selected path until it is direct, the connection
/// closes, or `within` has passed, and report it (LP-20-R8, R9). A
/// connection that starts direct reports at once.
pub fn watch(conn: &Connection, within: Duration) -> impl Future<Output = PathReport> + '_ {
    let selected = conn.paths_stream().map(|paths| {
        paths
            .iter()
            .find(iroh::endpoint::Path::is_selected)
            .map(|path| class(path.remote_addr()))
    });
    report(selected, within)
}

/// The watching logic, over any stream of selected-path snapshots.
async fn report(selected: impl Stream<Item = Option<PathClass>>, within: Duration) -> PathReport {
    let start = Instant::now();
    let mut out = PathReport::default();
    let watching = async {
        let mut selected = std::pin::pin!(selected);
        while let Some(snapshot) = selected.next().await {
            let Some(class) = snapshot else { continue };
            out.first.get_or_insert(class);
            out.last = Some(class);
            if class.is_direct() {
                out.direct_after = Some(start.elapsed());
                break;
            }
        }
    };
    // Running out of time is a normal outcome: the path stayed relayed.
    drop(timeout(within, watching).await);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::stream;

    // spec: LP-20-R6
    #[test]
    fn port_mapping_is_on_by_default_and_can_be_turned_off() {
        let on = Options::default();
        assert!(on.port_mapping);
        assert!(matches!(on.portmapper(), PortmapperConfig::Enabled { .. }));
        let off = Options {
            port_mapping: false,
            ..Options::default()
        };
        assert!(matches!(off.portmapper(), PortmapperConfig::Disabled));
    }

    #[test]
    fn relay_roots_replace_the_web_roots_only_when_given() {
        assert!(Options::default().ca().is_none());
        let custom = Options {
            relay_roots: Some(vec![CertificateDer::from(vec![0x30, 0x00])]),
            ..Options::default()
        };
        assert!(custom.ca().is_some());
    }

    // spec: LP-20-R9
    #[test]
    fn paths_are_classed_without_addresses() -> Result<(), Box<dyn std::error::Error>> {
        let relay = TransportAddr::Relay("https://relay.invalid".parse()?);
        assert_eq!(class(&relay), PathClass::Relay);
        let lan = TransportAddr::Ip("192.168.1.2:4433".parse()?);
        assert_eq!(class(&lan), PathClass::Local);
        let v6 = TransportAddr::Ip("[2001:db8::1]:4433".parse()?);
        assert_eq!(class(&v6), PathClass::Ipv6);
        Ok(())
    }

    // spec: LP-20-R9
    #[test]
    fn reports_print_classes_and_time_only() {
        assert_eq!(
            PathReport::default().to_string(),
            "first=none last=none direct_after_ms=none"
        );
        let upgraded = PathReport {
            first: Some(PathClass::Relay),
            last: Some(PathClass::Ipv4),
            direct_after: Some(Duration::from_millis(1234)),
        };
        assert_eq!(
            upgraded.to_string(),
            "first=relay last=ipv4 direct_after_ms=1234"
        );
    }

    // spec: LP-20-R8
    #[tokio::test(start_paused = true)]
    async fn a_relayed_connection_reports_its_upgrade() {
        let snapshots = stream::iter([None, Some(PathClass::Relay), Some(PathClass::Relay)])
            .chain(stream::once(async {
                tokio::time::sleep(Duration::from_millis(250)).await;
                Some(PathClass::Ipv6)
            }))
            .chain(stream::iter([Some(PathClass::Relay)]));
        let got = report(snapshots, Duration::from_secs(5)).await;
        assert_eq!(
            got,
            PathReport {
                first: Some(PathClass::Relay),
                last: Some(PathClass::Ipv6),
                direct_after: Some(Duration::from_millis(250)),
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_that_stays_relayed_reports_at_the_deadline() {
        let start = Instant::now();
        let snapshots = stream::iter([Some(PathClass::Relay)]).chain(stream::pending());
        let got = report(snapshots, Duration::from_secs(5)).await;
        assert_eq!(start.elapsed(), Duration::from_secs(5));
        assert_eq!(
            got,
            PathReport {
                first: Some(PathClass::Relay),
                last: Some(PathClass::Relay),
                direct_after: None,
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_closed_connection_stops_the_watch() {
        let start = Instant::now();
        let got = report(
            stream::iter([Some(PathClass::Relay)]),
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_eq!(got.last, Some(PathClass::Relay));
        assert_eq!(got.direct_after, None);
    }
}

#[cfg(test)]
mod sockets {
    use super::*;
    use love_crypto::sig::{
        CompositeAlg, CompositeSigningKey, Curve, MlDsaLevel, MlDsaSigningKey, SoftwareEcdsa,
    };

    type Test = Result<(), Box<dyn std::error::Error>>;

    fn node(n: u8) -> Result<Node<SoftwareEcdsa>, Box<dyn std::error::Error>> {
        let signing = CompositeSigningKey::new(
            CompositeAlg::MlDsa65P384,
            MlDsaSigningKey::from_seed(MlDsaLevel::MlDsa65, &[n; 32]),
            SoftwareEcdsa::from_scalar(Curve::P384, &[n; 48])?,
        )?;
        Ok(Node::new(
            crate::SecretKey::from_bytes(&[n; 32]),
            signing,
            crate::Network::Other([43; 32]),
        )?)
    }

    fn quiet() -> Options {
        Options {
            port_mapping: false,
            ..Options::default()
        }
    }

    // spec: LP-20-R7
    #[tokio::test]
    async fn endpoints_bind_both_families_where_the_host_has_them() -> Test {
        let a = node(11)?;
        let listener = a.listen_with_options(RelayMap::empty(), &quiet()).await?;
        let families = listener.families();
        assert!(families.ipv4);
        // CI and developer hosts have IPv6 loopback; a host without any
        // IPv6 can only bind IPv4.
        let host_v6 = std::net::UdpSocket::bind("[::1]:0").is_ok();
        assert_eq!(families.ipv6, host_v6);
        // Without relays an endpoint never comes online.
        assert!(!listener.online(Duration::from_millis(20)).await);
        Ok(())
    }

    // spec: LP-20-R8, LP-20-R9
    #[tokio::test]
    async fn a_direct_connection_reports_at_once() -> Test {
        let (a, b) = (node(12)?, node(13)?);
        let (alice, bob) = (a.peer(), b.peer());
        let client = a.listen_with_options(RelayMap::empty(), &quiet()).await?;
        let server = b.listen_with_options(RelayMap::empty(), &quiet()).await?;
        let (left, right) = timeout(Duration::from_secs(15), async {
            tokio::join!(client.connect(server.addr(), &bob), server.accept(&alice))
        })
        .await?;
        let (conn, _server) = (left?, right?);
        let got = timeout(Duration::from_secs(5), watch(&conn, Duration::from_mins(1))).await?;
        assert_eq!(got.first, Some(PathClass::Local));
        assert_eq!(got.last, Some(PathClass::Local));
        assert!(got.direct_after.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn an_unusable_relay_root_fails_to_bind() -> Test {
        let a = node(14)?;
        let bad = Options {
            port_mapping: false,
            relay_roots: Some(vec![CertificateDer::from(vec![0x30, 0x00])]),
        };
        let relay: iroh::RelayUrl = "https://relay.invalid".parse()?;
        let bound = a.listen_with_options(RelayMap::from(relay), &bad).await;
        assert!(matches!(bound, Err(Error::Io)));
        Ok(())
    }
}
