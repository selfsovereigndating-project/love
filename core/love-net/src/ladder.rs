//! Connectivity ladder for native QUIC (LP-20 §Connectivity): port mapping,
//! both address families, relay first with an upgrade to a direct path, and
//! path reports that name a class instead of an address.
use std::{fmt, net::SocketAddr, time::Duration};

use futures_util::{Stream, StreamExt};
use iroh::{
    Endpoint, TransportAddr,
    dns::DnsResolver,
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
    /// Bind exactly these sockets, one per address family, in place of
    /// every interface of both families on ports the system picks: for a
    /// node at a fixed address, such as an anchor or a simulated node.
    pub bind: Vec<SocketAddr>,
    /// Let relay names resolve to addresses an endpoint record may list
    /// only on a devnet, such as loopback or the LAN (LP-21-R46): for a
    /// devnet. Off by default, so such answers are dropped.
    pub local_relays: bool,
    /// Bind no IP socket at all, so that every connection goes through a
    /// relay and the endpoint can never learn or offer a direct path: for
    /// a client whose address an anchor must not see, such as one that
    /// submits a registration (PLAN §8.3). Overrides `bind`; with no relay,
    /// the endpoint has no transport and does not bind.
    pub relay_only: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            port_mapping: true,
            relay_roots: None,
            bind: Vec::new(),
            local_relays: false,
            relay_only: false,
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

    fn builder(&self) -> Result<iroh::endpoint::Builder, Error> {
        let dns = crate::relay_dns::resolver(DnsResolver::new(), self.local_relays);
        let builder = Endpoint::builder(Empty)
            .portmapper_config(self.portmapper())
            .dns_resolver(dns);
        let builder = match self.ca() {
            Some(ca) => builder.ca_tls_config(ca),
            None => builder,
        };
        if self.relay_only {
            return Ok(builder.clear_ip_transports());
        }
        if self.bind.is_empty() {
            return Ok(builder);
        }
        self.bind
            .iter()
            .try_fold(builder.clear_ip_transports(), |builder, addr| {
                builder.bind_addr(*addr)
            })
            .or(Err(Error::Io))
    }
}

impl<C: ClassicalSigner> Node<C> {
    /// Bind a QUIC endpoint like [`Node::listen`], with explicit ladder
    /// settings.
    ///
    /// # Errors
    /// Returns an I/O error when the endpoint cannot bind, a relay root is
    /// not a usable certificate, or `bind` names two sockets of one family.
    pub async fn listen_with_options(
        &self,
        relays: RelayMap,
        options: &Options,
    ) -> Result<Listener<'_, C>, Error> {
        self.listen_with(relays, options.builder()?).await
    }
}

impl<C: ClassicalSigner> Listener<'_, C> {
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
    /// Class of the path selected for sending when watching started.
    pub first: Option<PathClass>,
    /// Class of the path selected when watching stopped.
    pub last: Option<PathClass>,
    /// Time from the start of watching until a direct path was selected.
    pub direct_after: Option<Duration>,
}

impl fmt::Display for PathReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = |class: Option<PathClass>| class.map_or("none", PathClass::name);
        let after = self
            .direct_after
            .map_or_else(|| "none".to_owned(), |after| after.as_millis().to_string());
        write!(
            f,
            "first={} last={} direct_after_ms={after}",
            name(self.first),
            name(self.last)
        )
    }
}

/// Watch a connection's selected path until it is direct, the connection
/// closes, or `within` has passed, and report it (LP-20-R8, R9). Call it as
/// soon as `connect` or `accept` returns: the report starts when it is
/// called, so a path that went direct during the handshake and binding
/// reports as direct from the start, at once.
pub async fn watch(conn: &Connection, within: Duration) -> PathReport {
    let mut selected = std::pin::pin!(conn.paths_stream().map(|paths| {
        paths
            .iter()
            .find(iroh::endpoint::Path::is_selected)
            .map(|path| class(path.remote_addr()))
    }));
    report(&mut selected, within).await
}

/// The watching logic, over a stream of selected-path snapshots. Not
/// generic, so the tests' streams exercise the same code as live paths.
async fn report(
    selected: &mut (dyn Stream<Item = Option<PathClass>> + Unpin + '_),
    within: Duration,
) -> PathReport {
    let start = Instant::now();
    let mut out = PathReport::default();
    let watching = async {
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
mod tests;
