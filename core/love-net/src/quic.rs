//! Native QUIC. The first client-initiated bidirectional stream is reserved.
use futures_util::{FutureExt, TryFutureExt, future::ready};
use iroh::{
    Endpoint, RelayMode,
    endpoint::{Connection, presets::Empty},
};
use tokio::{
    io::{AsyncWriteExt, join},
    time::timeout,
};

use super::{
    Channel, ClassicalSigner, EndpointAddr, Error, LABEL, Node, Peer, RelayMap, Side, TIMEOUT,
    provider,
};

/// Native endpoint. The underlying iroh endpoint stays private so callers
/// cannot opt into early data or bypass either half of authentication.
pub struct Listener<'a, C: ClassicalSigner> {
    pub(super) endpoint: Endpoint,
    node: &'a Node<C>,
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
        timeout(TIMEOUT, async {
            let conn = self
                .endpoint
                .connect(addr, &self.node.alpn)
                .await
                .map_err(|_| Error::Tls)?;
            self.authenticate(conn, Side::Dialer, peer).await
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
        let incoming = self.endpoint.accept().await.ok_or(Error::Io)?;
        timeout(TIMEOUT, async {
            let accepting = incoming.accept().or(Err(Error::Tls));
            let conn = ready(accepting)
                .and_then(|accepting| accepting.map(|done| done.or(Err(Error::Tls))))
                .await?;
            self.authenticate(conn, Side::Acceptor, peer).await
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    async fn authenticate(
        &self,
        conn: Connection,
        side: Side,
        peer: &Peer,
    ) -> Result<Connection, Error> {
        // The endpoint offers and accepts only this node's ALPN, so iroh has
        // already refused any other protocol.
        if conn.remote_id() != peer.endpoint {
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
        self.node
            .bind(
                &mut stream,
                Channel {
                    exporter,
                    carrier: "quic",
                },
                side,
                peer,
            )
            .await?;
        // Both proofs are verified. Finishing the stream fails only if the
        // connection is already gone, which the caller sees on first use.
        drop(stream.shutdown().await);
        Ok(conn)
    }
}
