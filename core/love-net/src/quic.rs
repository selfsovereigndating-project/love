//! Native QUIC. The first client-initiated bidirectional stream is reserved.
use futures_util::{FutureExt, TryFutureExt, future::ready};
use iroh::{
    Endpoint, RelayMode,
    dns::DnsResolver,
    endpoint::{Connection, Incoming, presets::Empty},
};
use love_proto::records::NodeId;
use tokio::{
    io::{AsyncWriteExt, join},
    time::timeout,
};

use super::{
    Channel, ClassicalSigner, EndpointAddr, Error, Expect, LABEL, Node, Peer, RelayMap, Side,
    TIMEOUT, provider,
};

/// Native endpoint. The underlying iroh endpoint stays private so callers
/// cannot opt into early data or bypass either half of authentication.
pub struct Listener<'a, C: ClassicalSigner> {
    pub(super) endpoint: Endpoint,
    pub(crate) node: &'a Node<C>,
}

impl<C: ClassicalSigner> Node<C> {
    /// Bind a QUIC endpoint using only the supplied relays. An empty map
    /// disables relaying and leaves direct connections available. Relay
    /// names resolve only to global addresses (LP-21-R46); a devnet whose
    /// relays have local names uses [`Node::listen_with_options`].
    ///
    /// # Errors
    /// Returns an I/O error when the endpoint cannot bind.
    pub async fn listen(&self, relays: RelayMap) -> Result<Listener<'_, C>, Error> {
        let dns = crate::relay_dns::resolver(DnsResolver::new(), false);
        self.listen_with(relays, Endpoint::builder(Empty).dns_resolver(dns))
            .await
    }

    pub(super) async fn listen_with(
        &self,
        relays: RelayMap,
        builder: iroh::endpoint::Builder,
    ) -> Result<Listener<'_, C>, Error> {
        let mode = if relays.is_empty() {
            RelayMode::Disabled
        } else {
            RelayMode::Custom(relays)
        };
        let endpoint = builder
            .crypto_provider(provider())
            .max_tls_tickets(0)
            .secret_key(self.secret.clone())
            .alpns(vec![self.alpn.clone()])
            .relay_mode(mode)
            .bind()
            .await
            .or(Err(Error::Io))?;
        Ok(Listener {
            endpoint,
            node: self,
        })
    }
}

impl<C: ClassicalSigner> Listener<'_, C> {
    /// Current addresses to publish for this endpoint.
    #[must_use]
    pub fn addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    /// Dial a pinned peer using QUIC, with no 0-RTT.
    ///
    /// # Errors
    /// Fails on a wrong destination, TLS error, invalid proof or timeout.
    pub async fn connect(&self, addr: EndpointAddr, peer: &Peer) -> Result<Connection, Error> {
        if addr.id != peer.endpoint {
            return Err(Error::Tls);
        }
        self.dial(addr, Expect::Peer(peer))
            .await
            .map(|(conn, _)| conn)
    }

    /// Dial the node with ID `node` at the endpoint `addr` names, as a DHT
    /// contact lists them (LP-21-R1): the peer's proof carries its node key,
    /// which must hash to `node` (LP-20-R3). Returns the connection and the
    /// peer's keys.
    ///
    /// # Errors
    /// Fails on a TLS error, an invalid proof, another node, or a timeout.
    pub async fn connect_node(
        &self,
        addr: EndpointAddr,
        node: &NodeId,
    ) -> Result<(Connection, Peer), Error> {
        let endpoint = addr.id;
        self.dial(addr, Expect::Node(endpoint, node)).await
    }

    async fn dial(&self, addr: EndpointAddr, pin: Expect<'_>) -> Result<(Connection, Peer), Error> {
        timeout(TIMEOUT, async {
            let conn = self
                .endpoint
                .connect(addr, &self.node.alpn)
                .await
                .map_err(|_| Error::Tls)?;
            self.authenticate(conn, Side::Dialer, pin).await
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    /// Wait for a connection from a pinned peer. The handshake deadline
    /// starts when a connection arrives.
    ///
    /// # Errors
    /// Fails on closure, TLS error, invalid proof or timeout.
    pub async fn accept(&self, peer: &Peer) -> Result<Connection, Error> {
        let incoming = self.incoming().await?;
        self.handshake(incoming, Some(peer))
            .await
            .map(|(conn, _)| conn)
    }

    /// Wait for a connection from any node, for a server such as a DHT
    /// server that answers nodes it has never heard of. The peer's proof
    /// carries its node key (LP-20-R3); returns the connection and the
    /// peer's keys.
    ///
    /// # Errors
    /// Fails on closure, TLS error, invalid proof or timeout.
    pub async fn accept_any(&self) -> Result<(Connection, Peer), Error> {
        let incoming = self.incoming().await?;
        self.handshake(incoming, None).await
    }

    /// The next incoming connection, before any handshake.
    pub(crate) async fn incoming(&self) -> Result<Incoming, Error> {
        self.endpoint.accept().await.ok_or(Error::Io)
    }

    /// Complete TLS and the binding for an incoming connection, from `peer`
    /// or, without one, from any node. The deadline starts now.
    pub(crate) async fn handshake(
        &self,
        incoming: Incoming,
        peer: Option<&Peer>,
    ) -> Result<(Connection, Peer), Error> {
        timeout(TIMEOUT, async {
            let accepting = incoming.accept().or(Err(Error::Tls));
            let conn = ready(accepting)
                .and_then(|accepting| accepting.map(|done| done.or(Err(Error::Tls))))
                .await?;
            let pin = peer.map_or_else(|| Expect::Any(conn.remote_id()), Expect::Peer);
            self.authenticate(conn, Side::Acceptor, pin).await
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    async fn authenticate(
        &self,
        conn: Connection,
        side: Side,
        pin: Expect<'_>,
    ) -> Result<(Connection, Peer), Error> {
        // The endpoint offers and accepts only this node's ALPN, so iroh has
        // already refused any other protocol.
        if conn.remote_id() != pin.endpoint() {
            return Err(Error::Tls);
        }
        let streams = match side {
            Side::Dialer => conn.open_bi().await,
            Side::Acceptor => conn.accept_bi().await,
        }
        .map_err(|_| Error::Io);
        let mut exporter = [0; 32];
        // Fails only for an oversized output, and this one is 32 bytes.
        let (send, recv) = conn
            .export_keying_material(&mut exporter, LABEL, &[])
            .or(Err(Error::Tls))
            .and(streams)?;
        // Each side takes the first bidirectional stream: the dialer opens it
        // and the acceptor's `accept_bi` returns streams in order.
        let mut stream = join(recv, send);
        let peer = self
            .node
            .bind_pin(
                &mut stream,
                Channel {
                    exporter,
                    carrier: "quic",
                },
                side,
                pin,
            )
            .await?;
        // Both proofs are verified. Finishing the stream fails only if the
        // connection is already gone, which the caller sees on first use.
        drop(stream.shutdown().await);
        Ok((conn, peer))
    }
}
