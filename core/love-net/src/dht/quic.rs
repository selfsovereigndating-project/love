//! The DHT on LP-20 QUIC: each request on a bidirectional stream of its
//! own, which starts with the DHT's protocol-ID frame and carries one
//! request frame one way and one response frame the other (LP-21 §2.2).
//! The same connections may carry the streams of other protocols, such as
//! an anchor's mailboxes (LP-51), each answered by a [`Service`].

use std::{
    net::SocketAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use futures_util::{StreamExt, TryFutureExt, future::ready, stream::FuturesUnordered};
use iroh::{
    EndpointAddr, TransportAddr,
    endpoint::{Connection, RecvStream, SendStream, VarInt},
};
use love_proto::{dht::Prefix, records::NodeId};
use tokio::time::timeout;

use super::{
    AsnTable, Contact, Mode, Rules,
    driver::{Answer, Driver, MAX_REQUEST, MAX_RESPONSE, Slot, Wire},
};
use crate::{ClassicalSigner, EndpointId, Error, Listener, stream};

/// How long a request may take before its server counts as failed, and
/// how long a server waits for a request (LP-21-R8).
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// The QUIC application error code with which a node resets a DHT stream
/// it will not answer.
const REFUSED: VarInt = VarInt::from_u32(1);

/// Another protocol that a DHT server answers on the connections it
/// accepts, chosen by each stream's protocol ID (LP-20-R10): one request
/// message and one response message per stream, like the DHT's own
/// (LP-21 §2.2), and only in server mode.
pub trait Service: Sync {
    /// The protocol's name and major version (LP-20-R10).
    fn protocol(&self) -> (&str, u32);
    /// The largest request and the largest response it takes, in bytes
    /// (LP-20-R11).
    fn limits(&self) -> (u32, u32);
    /// The answer to `request`, which came from the node `peer` over a
    /// connection from prefix group `from` (LP-21-R6; `None` for a relayed
    /// or exempt one), or `None` to reset the stream. `peer` is for
    /// protocols that budget per node; the mailboxes ignore it, and their
    /// requesters dial under throwaway identities (LP-51-R18).
    fn answer(&self, request: &[u8], peer: &NodeId, from: Option<Prefix>) -> Option<Vec<u8>>;
}

/// The address of `addr` if it is a direct path, `None` for a relay.
pub(crate) fn direct(addr: &TransportAddr) -> Option<SocketAddr> {
    match addr {
        TransportAddr::Ip(ip) => Some(*ip),
        _ => None,
    }
}

/// The address of the connection's selected path, if that path is direct.
fn observed(conn: &Connection) -> Option<SocketAddr> {
    conn.paths()
        .iter()
        .filter(iroh::endpoint::Path::is_selected)
        .find_map(|path| direct(path.remote_addr()))
}

/// The prefix group of `ip` (LP-21-R6), `None` if it is exempt.
fn prefix_of(ip: std::net::IpAddr) -> Option<Prefix> {
    love_proto::dht::groups(ip, None).map(|g| g.prefix)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl<C: ClassicalSigner> Listener<'_, C> {
    /// Send `request` on a new stream of `conn` and read the response.
    async fn converse(&self, conn: &Connection, request: &[u8]) -> Result<Vec<u8>, Error> {
        self.exchange(conn, ("dht", 1), request, (MAX_REQUEST, MAX_RESPONSE))
            .await
    }

    /// Send `request` on a new stream of `conn` opened with `protocol`, a
    /// name and a major version (LP-20-R10), finish it and read the
    /// response; `limits` are the largest request and response.
    ///
    /// # Errors
    /// [`Error::Io`] if the stream fails, and [`Error::Binding`] for a
    /// request or a response over its limit or a stream reset without one.
    pub async fn exchange(
        &self,
        conn: &Connection,
        protocol: (&str, u32),
        request: &[u8],
        limits: (u32, u32),
    ) -> Result<Vec<u8>, Error> {
        let frames = stream::protocol_frame(&self.node.protocol(protocol.0, protocol.1))
            .and_then(|id| stream::frame(request, limits.0).map(|frame| [id, frame].concat()));
        let opened = conn.open_bi().await.or(Err(Error::Io));
        ready(frames.and_then(|frames| opened.map(|streams| (frames, streams))))
            .and_then(
                async |(frames, (mut send, mut recv)): (Vec<u8>, (SendStream, RecvStream))| {
                    let sent = send.write_all(&frames).await.or(Err(Error::Io));
                    let finished = send.finish().or(Err(Error::Io));
                    let response = stream::read_frame(&mut recv, limits.1).await;
                    sent.and(finished).and(response)
                },
            )
            .await
    }
}

impl<C: ClassicalSigner> Wire for Listener<'_, C> {
    async fn send(&self, to: &Contact, request: &[u8]) -> Result<Answer, Error> {
        let endpoint = EndpointId::from_bytes(&to.ep).or(Err(Error::Tls))?;
        let addr = EndpointAddr::new(endpoint)
            .with_addrs(to.addrs.first().copied().map(TransportAddr::Ip));
        timeout(REQUEST_TIMEOUT, async {
            let (conn, _) = self.connect_node(addr, &to.node).await?;
            let response = self.converse(&conn, request).await;
            let from = observed(&conn);
            conn.close(VarInt::from_u32(0), b"");
            response.map(|response| Answer { response, from })
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    async fn known(&self, ep: &[u8; 32]) -> Vec<SocketAddr> {
        let Ok(endpoint) = EndpointId::from_bytes(ep) else {
            return Vec::new();
        };
        self.endpoint
            .remote_info(endpoint)
            .await
            .into_iter()
            .flat_map(iroh::endpoint::RemoteInfo::into_addrs)
            .filter_map(|info| direct(info.addr()))
            .collect()
    }
}

impl<'a, C: ClassicalSigner> Driver<&'a Listener<'a, C>> {
    /// The DHT of the node behind `listener`, on LP-20 QUIC, with the system
    /// clock. Leaves run in client mode (LP-21-R17).
    #[must_use]
    pub fn quic(
        listener: &'a Listener<'a, C>,
        mode: Mode,
        asn: Box<dyn AsnTable + Send + Sync>,
        rules: Box<dyn Rules + Send + Sync>,
    ) -> Self {
        Self::new(
            listener,
            listener.node.id(),
            mode,
            asn,
            rules,
            Box::new(now),
        )
    }

    /// Accept connections from any node and answer the DHT streams on them
    /// until the endpoint closes; returns that error. A node in client mode
    /// resets every DHT stream instead (LP-21-R17), and every node resets
    /// streams of other protocols.
    pub async fn serve(&self) -> Error {
        self.serve_streams(&[]).await
    }

    /// As [`Driver::serve`], and answer the streams of each of `services`'
    /// protocols too, the first that matches, with the same connection,
    /// prefix-group and stream limits for all; a node in client mode resets
    /// those as well.
    pub async fn serve_with(&self, services: &[&dyn Service]) -> Error {
        self.serve_streams(services).await
    }

    async fn serve_streams(&self, services: &[&dyn Service]) -> Error {
        let mut served = FuturesUnordered::new();
        loop {
            tokio::select! {
                incoming = self.wire.incoming(), if served.len() < self.max_served => match incoming {
                    Ok(incoming) => {
                        let first = direct(&incoming.remote_addr().into());
                        let prefix = first.and_then(|at| prefix_of(at.ip()));
                        if let Some(slot) = self.slot(prefix) {
                            served.push(self.serve_connection(incoming, first, prefix, slot, services));
                        } else {
                            incoming.refuse();
                        }
                    }
                    Err(e) => return e,
                },
                Some(()) = served.next() => {}
            }
        }
    }

    /// Serve one connection's DHT streams. Once it ends, check back a node
    /// that sent a request this server answered (LP-21-R21): ping it at the
    /// address the connection came from, which admits it if it answers
    /// over a direct path (LP-21-R4).
    async fn serve_connection(
        &self,
        incoming: iroh::endpoint::Incoming,
        first: Option<SocketAddr>,
        prefix: Option<Prefix>,
        slot: Slot<'_>,
        services: &[&dyn Service],
    ) {
        let Ok((conn, peer)) = self.wire.handshake(incoming, None).await else {
            return;
        };
        // Evidence of reachability, if it arrived over a direct path, and
        // not a path found later (LP-21-R64).
        self.inbound(peer.endpoint.as_bytes(), first, observed(&conn));
        let talk = self.talk(*peer.endpoint.as_bytes());
        let contact = Contact {
            node: love_proto::dht::node_id(&crate::composite_key(&peer.node)),
            ep: *peer.endpoint.as_bytes(),
            addrs: observed(&conn).into_iter().collect(),
        };
        // A connection ends after `max_streams` streams, `idle` without a
        // new one or `lifetime` in all, so that idle or trickling
        // connections do not hold the slots.
        let mut answered = false;
        drop(
            timeout(self.lifetime, async {
                for _ in 0..self.max_streams {
                    let Ok(Ok((send, recv))) = timeout(self.idle, conn.accept_bi()).await else {
                        break;
                    };
                    let from = (&contact.node, prefix);
                    answered |= self.serve_stream(send, recv, services, from).await;
                }
                // Let the last answer arrive: the peer closes once it has it.
                drop(timeout(self.idle, conn.closed()).await);
            })
            .await,
        );
        // Path validation may have sent to the peer until now, on the
        // selected path or any other it knows (LP-21-R64).
        self.wrote(observed(&conn));
        for at in self.wire.known(peer.endpoint.as_bytes()).await {
            self.wrote(Some(at));
        }
        conn.close(VarInt::from_u32(0), b"");
        drop(talk);
        drop(slot);
        if answered && self.check_back(contact.node, prefix) {
            self.ping(&contact).await;
        }
    }

    /// Answer one stream; returns whether it was a DHT request that got an
    /// answer.
    /// Count `bytes` of a service's traffic; whether the caps allow them.
    fn counted(&self, bytes: usize) -> bool {
        self.charge(
            love_proto::anchor::Service::Other,
            u64::try_from(bytes).unwrap_or(u64::MAX),
        )
        .is_ok()
    }

    async fn serve_stream(
        &self,
        mut send: SendStream,
        mut recv: RecvStream,
        services: &[&dyn Service],
        (peer, prefix): (&NodeId, Option<Prefix>),
    ) -> bool {
        let node = &self.wire.node;
        let answer = timeout(REQUEST_TIMEOUT, async {
            let protocol = stream::read_protocol(&mut recv).await?;
            if protocol == node.protocol("dht", 1) {
                let request = stream::read_frame(&mut recv, MAX_REQUEST).await?;
                let response = self.answer(&request).ok_or(Error::Binding)?;
                return stream::frame(&response, MAX_RESPONSE).map(|frame| (frame, true));
            }
            // Reset a stream of another protocol before reading on, and
            // every stream of the service in client mode.
            let service = services
                .iter()
                .find(|s| protocol == node.protocol(s.protocol().0, s.protocol().1))
                .filter(|_| self.dht().mode == Mode::Server)
                .ok_or(Error::Binding)?;
            let (max_request, max_response) = service.limits();
            // The service's traffic counts against the operator's caps like
            // the DHT's: the request before it is answered, the response
            // before it is given back (LP-21-R68).
            let request = stream::read_frame(&mut recv, max_request).await?;
            let response = Some(request)
                .filter(|r| self.counted(r.len()))
                .and_then(|r| service.answer(&r, peer, prefix))
                .filter(|r| self.counted(r.len()))
                .ok_or(Error::Binding)?;
            stream::frame(&response, max_response).map(|frame| (frame, false))
        })
        .await;
        if let Ok(Ok((frame, dht))) = answer {
            drop(send.write_all(&frame).await);
            drop(send.finish());
            dht
        } else {
            drop(send.reset(REFUSED));
            drop(recv.stop(REFUSED));
            false
        }
    }
}

#[cfg(test)]
mod tests;
