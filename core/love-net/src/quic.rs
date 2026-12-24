//! Native QUIC. The first client-initiated bidirectional stream is reserved.
use futures_util::{FutureExt, TryFutureExt, future::ready};
use iroh::{
    Endpoint, RelayMode,
    endpoint::{Connection, Incoming, presets::Empty},
};
use tokio::{
    io::{AsyncWriteExt, join},
    time::timeout,
};

use super::{
    Channel, ClassicalSigner, CompositePublicKey, EndpointAddr, Error, LABEL, Node, NodeId, Peer,
    Pin, RelayMap, Side, TIMEOUT, Target, provider,
};

/// Native endpoint. The underlying iroh endpoint stays private so callers
/// cannot opt into early data or bypass either half of authentication.
pub struct Listener<'a, C: ClassicalSigner> {
    pub(crate) endpoint: Endpoint,
    pub(crate) node: &'a Node<C>,
}

impl<C: ClassicalSigner> Node<C> {
    /// Bind a QUIC endpoint using only the supplied relays. An empty map
    /// disables relaying and leaves direct connections available.
    ///
    /// # Errors
    /// Returns an I/O error when the endpoint cannot bind.
    pub async fn listen(&self, relays: RelayMap) -> Result<Listener<'_, C>, Error> {
        self.listen_with(relays, Endpoint::builder(Empty)).await
    }

    /// Bind a QUIC endpoint at `addr` only, as a server with a known
    /// address does, using only the supplied relays.
    ///
    /// # Errors
    /// Returns an I/O error when the endpoint cannot bind there.
    pub async fn listen_on(
        &self,
        relays: RelayMap,
        addr: std::net::SocketAddr,
    ) -> Result<Listener<'_, C>, Error> {
        // A socket address always parses, so only binding can fail.
        let builder = Endpoint::builder(Empty)
            .clear_ip_transports()
            .bind_addr(addr)
            .or(Err(Error::Io));
        ready(builder)
            .and_then(|builder| self.listen_with(relays, builder))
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

    /// The local socket addresses the endpoint is bound to.
    #[must_use]
    pub fn sockets(&self) -> Vec<std::net::SocketAddr> {
        self.endpoint.bound_sockets()
    }

    /// Dial a pinned peer using QUIC, with no 0-RTT.
    ///
    /// # Errors
    /// Fails on a wrong destination, TLS error, invalid proof or timeout.
    pub async fn connect(&self, addr: EndpointAddr, peer: &Peer) -> Result<Connection, Error> {
        if addr.id != peer.endpoint {
            return Err(Error::Tls);
        }
        self.dial(addr, Pin::Key(&peer.node)).await
    }

    /// Dial the node with ID `node` at `addr`, as a DHT contact lists it:
    /// its proof frame must carry a node key with that ID (LP-20-R4).
    ///
    /// # Errors
    /// Fails on a wrong destination, TLS error, invalid proof or timeout.
    pub async fn connect_node(
        &self,
        addr: EndpointAddr,
        node: &NodeId,
    ) -> Result<Connection, Error> {
        self.dial(addr, Pin::Id(node)).await
    }

    async fn dial(&self, addr: EndpointAddr, pin: Pin<'_>) -> Result<Connection, Error> {
        let endpoint = addr.id;
        timeout(TIMEOUT, async {
            let conn = self
                .endpoint
                .connect(addr, &self.node.alpn)
                .await
                .map_err(|_| Error::Tls)?;
            let target = Target { endpoint, pin };
            self.authenticate(conn, Side::Dialer, target).await
        })
        .await
        .map_err(|_| Error::Timeout)?
        .map(|(conn, _)| conn)
    }

    /// Wait for a connection from a pinned peer. The handshake deadline
    /// starts when a connection arrives.
    ///
    /// # Errors
    /// Fails on closure, TLS error, invalid proof or timeout.
    pub async fn accept(&self, peer: &Peer) -> Result<Connection, Error> {
        self.receive(Some(peer)).await.map(|(conn, _)| conn)
    }

    /// Wait for a connection from any node, as a DHT server serves nodes it
    /// has no pin for, and return it with the node key the peer proved
    /// (LP-20-R4). The handshake deadline starts when a connection arrives.
    ///
    /// # Errors
    /// Fails on closure, TLS error, invalid proof or timeout.
    pub async fn accept_any(&self) -> Result<(Connection, CompositePublicKey), Error> {
        self.receive(None).await
    }

    async fn receive(
        &self,
        peer: Option<&Peer>,
    ) -> Result<(Connection, CompositePublicKey), Error> {
        let incoming = self.endpoint.accept().await.ok_or(Error::Io)?;
        self.handshake(incoming, peer).await
    }

    /// Authenticate an incoming connection, from `peer` or, without one,
    /// from any node.
    pub(crate) async fn handshake(
        &self,
        incoming: Incoming,
        peer: Option<&Peer>,
    ) -> Result<(Connection, CompositePublicKey), Error> {
        timeout(TIMEOUT, async {
            let accepting = incoming.accept().or(Err(Error::Tls));
            let conn = ready(accepting)
                .and_then(|accepting| accepting.map(|done| done.or(Err(Error::Tls))))
                .await?;
            // Without a pin, the endpoint key is whichever TLS authenticated.
            let target = peer.map_or(
                Target {
                    endpoint: conn.remote_id(),
                    pin: Pin::Any,
                },
                Target::from,
            );
            self.authenticate(conn, Side::Acceptor, target).await
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    async fn authenticate(
        &self,
        conn: Connection,
        side: Side,
        target: Target<'_>,
    ) -> Result<(Connection, CompositePublicKey), Error> {
        // The endpoint offers and accepts only this node's ALPN, so iroh has
        // already refused any other protocol.
        if conn.remote_id() != target.endpoint {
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
        let key = self
            .node
            .bind(
                &mut stream,
                Channel {
                    exporter,
                    carrier: "quic",
                },
                side,
                target,
            )
            .await?;
        // Both proofs are verified. Finishing the stream fails only if the
        // connection is already gone, which the caller sees on first use.
        drop(stream.shutdown().await);
        Ok((conn, key))
    }
}
