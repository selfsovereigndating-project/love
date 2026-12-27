use super::*;
use love_crypto::sig::{Curve, MlDsaLevel, MlDsaSigningKey, SoftwareEcdsa};
use tokio::io::duplex;

type Test = Result<(), Box<dyn std::error::Error>>;

/// Fail a test that hangs, as a mutated loop can, instead of waiting for it.
async fn within<T>(work: impl Future<Output = T>) -> Result<T, tokio::time::error::Elapsed> {
    tokio::time::timeout(Duration::from_secs(10), work).await
}

pub(crate) fn node(n: u8) -> Result<Node<SoftwareEcdsa>, Box<dyn std::error::Error>> {
    let signing = CompositeSigningKey::new(
        CompositeAlg::MlDsa65P384,
        MlDsaSigningKey::from_seed(MlDsaLevel::MlDsa65, &[n; 32]),
        SoftwareEcdsa::from_scalar(Curve::P384, &[n; 48])?,
    )?;
    Ok(Node::new(
        SecretKey::from_bytes(&[n; 32]),
        signing,
        Network::Other([42; 32]),
    )?)
}

/// A proof frame body as `node` sends it: its node key and `proof`.
fn body(node: &Node<SoftwareEcdsa>, proof: Vec<u8>) -> Vec<u8> {
    proof_body(&composite_key(&node.signing.public_key()), proof)
}

#[tokio::test]
async fn authenticated_streams() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    let (alice, bob) = (a.peer(), b.peer());
    for carrier in [
        Carrier::Tcp,
        Carrier::WebSocket,
        Carrier::WebTransport,
        Carrier::WebRtc,
    ] {
        let (x, y) = duplex(512);
        // Model the browser side with the same inner TLS engine.
        let (left, right) = tokio::join!(
            a.handshake(x, carrier, &bob, Side::Dialer),
            b.accept(y, carrier, &alice)
        );
        let (mut client, mut server) = (left?, right?);
        client.write_all(b"hello").await?;
        client.flush().await?;
        let mut received = [0; 5];
        server.read_exact(&mut received).await?;
        assert_eq!(&received, b"hello");
    }
    Ok(())
}

#[test]
fn browser_requires_exact_hybrid_group() -> Test {
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    let mut mixed = default_provider();
    mixed.kx_groups = vec![kx_group::SECP384R1, kx_group::SECP384R1MLKEM1024];
    let selected = tls::browser_provider(mixed)?;
    assert_eq!(selected.kx_groups.len(), 1);
    assert_eq!(
        selected.kx_groups[0].name(),
        rustls::NamedGroup::secp384r1MLKEM1024
    );

    let mut classical = default_provider();
    classical.kx_groups = vec![kx_group::SECP384R1];
    assert!(matches!(tls::browser_provider(classical), Err(Error::Tls)));

    let mut duplicate = default_provider();
    duplicate.kx_groups = vec![kx_group::SECP384R1MLKEM1024, kx_group::SECP384R1MLKEM1024];
    assert!(matches!(tls::browser_provider(duplicate), Err(Error::Tls)));
    Ok(())
}

#[tokio::test]
async fn native_refuses_browser_without_writing() -> Test {
    // spec: LP-20-R5
    let a = node(1)?;
    let bob = node(2)?.peer();
    for carrier in [Carrier::WebTransport, Carrier::WebRtc] {
        let (x, mut y) = duplex(64);
        assert!(matches!(
            a.dial(x, carrier, &bob).await,
            Err(Error::Carrier)
        ));
        assert_eq!(y.read(&mut [0]).await?, 0);
        assert!(matches!(
            a.connect_443("test.invalid", carrier, &bob).await,
            Err(Error::Carrier)
        ));
    }
    Ok(())
}

#[tokio::test]
async fn failed_tls_never_sends_a_binding() -> Test {
    let b = node(2)?;
    let alice = node(1)?.peer();
    for carrier in [
        Carrier::Tcp,
        Carrier::WebSocket,
        Carrier::WebTransport,
        Carrier::WebRtc,
    ] {
        let (mut x, y) = duplex(1024);
        x.write_all(b"not TLS").await?;
        x.shutdown().await?;
        assert!(matches!(
            b.accept(y, carrier, &alice).await,
            Err(Error::Tls)
        ));
        let mut reply = Vec::new();
        x.read_to_end(&mut reply).await?;
        // A TLS fatal alert may precede EOF.
        assert!(reply.is_empty() || (reply.len() == 7 && reply[0] == 21));
    }
    Ok(())
}

#[tokio::test]
async fn classical_only_offer_fails() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    let (alice, bob) = (a.peer(), b.peer());
    // spec: LP-20-R1
    assert_eq!(provider().kx_groups.len(), 1);
    assert_eq!(
        provider().kx_groups[0].name(),
        rustls::NamedGroup::secp384r1MLKEM1024
    );
    let mut classical = rustls::crypto::aws_lc_rs::default_provider();
    classical.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::SECP384R1];
    let cfg = a.client_config(&bob, Arc::new(classical))?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    for carrier in [
        Carrier::Tcp,
        Carrier::WebSocket,
        Carrier::WebTransport,
        Carrier::WebRtc,
    ] {
        let (x, y) = duplex(8192);
        let (left, right) = tokio::join!(
            connector.connect("test.invalid".try_into()?, x),
            b.accept(y, carrier, &alice)
        );
        assert!(left.is_err());
        assert!(matches!(right, Err(Error::Tls)));
    }
    Ok(())
}

#[tokio::test]
async fn rejects_wrong_network_transport_and_node_keys() -> Test {
    // spec: LP-20-R2, LP-20-R3
    let (a, mut b, other) = (node(1)?, node(2)?, node(3)?);
    let (alice, bob) = (a.peer(), b.peer());
    for case in 0..4 {
        let mut pin = alice.clone();
        let mut carrier = Carrier::Tcp;
        match case {
            0 => pin.endpoint = other.peer().endpoint,
            1 => pin.node = other.peer().node,
            2 => carrier = Carrier::WebSocket,
            _ => b.alpn = Network::Mainnet([0; 32]).alpn(),
        }
        let (x, y) = duplex(8192);
        let (left, right) = tokio::join!(a.dial(x, Carrier::Tcp, &bob), b.accept(y, carrier, &pin));
        assert!(left.is_err());
        assert_eq!(
            right.err(),
            Some(if matches!(case, 1 | 2) {
                Error::Binding
            } else {
                Error::Tls
            })
        );
    }
    Ok(())
}

#[tokio::test]
async fn rejects_replay_reflection_and_bad_lengths() -> Test {
    within(async move {
        let (a, b) = (node(1)?, node(2)?);
        let alice = a.peer();
        let channel = |byte| Channel {
            exporter: [byte; 32],
            carrier: "tcp",
        };
        for (old, role) in [(0, Side::Dialer), (1, Side::Acceptor)] {
            let payload = channel(old).payload(role, alice.endpoint);
            let signed = body(&a, cose::sign_payload(&a.signing, &a.net, TYPE, &payload)?);
            let (mut x, mut y) = duplex(8192);
            x.write_u16(u16::try_from(signed.len())?).await?;
            x.write_all(&signed).await?;
            assert_eq!(
                b.bind(&mut y, channel(1), Side::Acceptor, &alice).await,
                Err(Error::Binding)
            );
        }
        // spec: LP-20-R3. A valid proof for this session on another network fails.
        let payload = channel(1).payload(Side::Dialer, alice.endpoint);
        let signed = body(
            &a,
            cose::sign_payload(&a.signing, &[0xee; 32], TYPE, &payload)?,
        );
        let (mut x, mut y) = duplex(8192);
        x.write_u16(u16::try_from(signed.len())?).await?;
        x.write_all(&signed).await?;
        assert_eq!(
            b.bind(&mut y, channel(1), Side::Acceptor, &alice).await,
            Err(Error::Binding)
        );
        // spec: LP-20-R4
        for len in [0, LIMIT + 1] {
            let (mut x, mut y) = duplex(2);
            x.write_u16(len).await?;
            assert_eq!(
                b.bind(&mut y, channel(1), Side::Acceptor, &alice).await,
                Err(Error::Binding)
            );
        }
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn websocket_upgrade_and_fragmented_tls() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    let (alice, bob) = (a.peer(), b.peer());
    let (client, server) = duplex(512);
    let (left, right) = tokio::join!(
        a.dial_websocket(client, "test.invalid", &bob),
        b.accept_websocket(server, &alice)
    );
    let (mut client, mut server) = (left?, right?);
    let data = vec![42; 65537];
    let mut received = vec![0; data.len()];
    let (sent, read) = tokio::join!(
        async {
            client.write_all(&data).await?;
            client.flush().await
        },
        server.read_exact(&mut received)
    );
    sent?;
    read?;
    assert_eq!(received, data);
    Ok(())
}

#[tokio::test]
async fn quic_loopback() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    let (alice, bob) = (a.peer(), b.peer());
    let client = a.listen(RelayMap::empty()).await?;
    let server = b.listen(RelayMap::empty()).await?;
    let (left, right) = tokio::time::timeout(TIMEOUT, async {
        tokio::join!(client.connect(server.addr(), &bob), server.accept(&alice))
    })
    .await?;
    let (client, server) = (left?, right?);
    let mut send = client.open_uni().await?;
    send.write_all(b"hello").await?;
    send.finish()?;
    let mut recv = server.accept_uni().await?;
    assert_eq!(recv.read_to_end(5).await?, b"hello");
    Ok(())
}

// Exercise the QUIC TLS state machine independently of the UDP socket test.
#[tokio::test]
async fn quic_tls_exporter_and_binding() -> Test {
    within(async move {
        use rustls::quic::{
            ClientConnection, Connection, KeyChange, ServerConnection, Space, Version,
        };
        fn transfer(from: &mut Connection, to: &mut Connection, space: &mut Space) -> Test {
            let mut bytes = Vec::new();
            let change = from.write_hs(&mut bytes);
            if !bytes.is_empty() {
                to.read_hs_in_space(&bytes, *space)?;
            }
            match change {
                Some(KeyChange::Handshake { .. }) => *space = Space::Handshake,
                Some(KeyChange::OneRtt { .. }) => *space = Space::ApplicationData,
                None => (),
            }
            Ok(())
        }
        let (a, b) = (node(1)?, node(2)?);
        let (alice, bob) = (a.peer(), b.peer());
        let mut client = Connection::Client(ClientConnection::new(
            Arc::new(a.client_config(&bob, provider())?),
            Version::V1,
            "test.invalid".try_into()?,
            vec![],
        )?);
        let mut server = Connection::Server(ServerConnection::new(
            Arc::new(b.server_config(&alice)?),
            Version::V1,
            vec![],
        )?);
        let (mut outgoing, mut incoming) = (Space::Initial, Space::Initial);
        for _ in 0..8 {
            transfer(&mut client, &mut server, &mut outgoing)?;
            transfer(&mut server, &mut client, &mut incoming)?;
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        let channel = |conn: &Connection| -> Result<Channel, rustls::Error> {
            assert!(!conn.is_handshaking());
            assert_eq!(
                conn.negotiated_key_exchange_group()
                    .map(rustls::crypto::SupportedKxGroup::name),
                Some(rustls::NamedGroup::secp384r1MLKEM1024)
            );
            Ok(Channel {
                exporter: conn.export_keying_material([0; 32], LABEL, Some(&[]))?,
                carrier: "quic",
            })
        };
        let (mut send, mut receive) = duplex(512);
        let (left, right) = tokio::join!(
            a.bind(&mut send, channel(&client)?, Side::Dialer, &bob),
            b.bind(&mut receive, channel(&server)?, Side::Acceptor, &alice)
        );
        left?;
        right?;
        Ok(())
    })
    .await?
}

#[test]
fn rejects_device_key_as_node_key() -> Test {
    let signing = CompositeSigningKey::new(
        CompositeAlg::MlDsa65P256,
        MlDsaSigningKey::from_seed(MlDsaLevel::MlDsa65, &[5; 32]),
        SoftwareEcdsa::from_scalar(Curve::P256, &[5; 32])?,
    )?;
    assert!(matches!(
        Node::new(
            SecretKey::from_bytes(&[5; 32]),
            signing,
            Network::Mainnet([0; 32])
        ),
        Err(Error::Binding)
    ));
    Ok(())
}

#[tokio::test]
async fn bad_proof_gets_no_reply() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    let channel = Channel {
        carrier: "tcp",
        exporter: [3; 32],
    };
    let payload = channel.payload(Side::Dialer, a.peer().endpoint);
    let mut proof = cose::sign_payload(&a.signing, &a.net, TYPE, &payload)?;
    let last = proof.last_mut().ok_or(Error::Binding)?;
    *last ^= 1;
    let signed = body(&a, proof);
    let len = u16::try_from(signed.len())?;
    let (mut client, mut server) = duplex(8192);
    client.write_u16(len).await?;
    client.write_all(&signed).await?;
    assert_eq!(
        b.bind(&mut server, channel, Side::Acceptor, &a.peer())
            .await,
        Err(Error::Binding)
    );
    drop(server);
    assert_eq!(client.read(&mut [0]).await?, 0);
    Ok(())
}

const UPGRADE: &str = "GET /love/1 HTTP/1.1\r\n\
    Host: test.invalid\r\n\
    Upgrade: websocket\r\n\
    Connection: keep-alive, Upgrade\r\n\
    Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
    Sec-WebSocket-Version: 13\r\n\r\n";
const SWITCHED: &str = "HTTP/1.1 101 Switching Protocols\r\n\
    Upgrade: websocket\r\n\
    Connection: Upgrade\r\n\
    Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";

/// Send `request` to the acceptor and return its reply and refusal.
async fn refused_upgrade(request: &str) -> Result<(String, Error), Box<dyn std::error::Error>> {
    let (a, b) = (node(1)?, node(2)?);
    let (mut client, server) = duplex(16 * 1024);
    client.write_all(request.as_bytes()).await?;
    let Err(error) = b.accept_websocket(server, &a.peer()).await else {
        return Err("upgrade accepted".into());
    };
    let mut reply = String::new();
    client.read_to_string(&mut reply).await?;
    Ok((reply, error))
}

#[tokio::test]
async fn websocket_acceptor_refuses_bad_upgrades() -> Test {
    // Without a refusal the upgrade reaches the inner TLS handshake, so each
    // case also checks the HTTP reply.
    for (from, to) in [
        ("GET", "POST"),
        ("HTTP/1.1", "HTTP/1.0"),
        ("HTTP/1.1", "HTTP/9.9"),
        ("Upgrade: websocket", "Upgrade: h2c"),
        ("Upgrade: websocket\r\n", ""),
        ("keep-alive, Upgrade", "keep-alive"),
        ("Version: 13", "Version: 8"),
        ("Sec-WebSocket-Version: 13\r\n", ""),
        ("dGhlIHNhbXBsZSBub25jZQ==", "dGhlIHNhbXBsZQ=="),
        ("dGhlIHNhbXBsZSBub25jZQ==", "!"),
        (
            "Sec-WebSocket-Version: 13",
            "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
        ),
    ] {
        let request = UPGRADE.replacen(from, to, 1);
        assert_ne!(request, UPGRADE);
        let (reply, error) = refused_upgrade(&request).await?;
        assert!(reply.starts_with("HTTP/1.1 400 "), "{to}: {reply}");
        assert_eq!(error, Error::Io, "{to}");
    }
    // `/<` made the dependency's own parser panic.
    for path in ["/love/2", "/<"] {
        let (reply, error) = refused_upgrade(&UPGRADE.replace("/love/1", path)).await?;
        assert!(reply.starts_with("HTTP/1.1 404 "), "{path}: {reply}");
        assert_eq!(error, Error::Carrier);
    }
    Ok(())
}

#[tokio::test]
async fn websocket_acceptor_sends_the_rfc_6455_reply() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    for request in [
        UPGRADE.to_owned(),
        UPGRADE.replace("/love/1", "/love/1?x=1"),
    ] {
        let (mut client, server) = duplex(4096);
        client.write_all(request.as_bytes()).await?;
        client.shutdown().await?;
        // The upgrade succeeds, then the inner TLS handshake meets EOF.
        let accepted = b.accept_websocket(server, &a.peer()).await;
        assert!(matches!(accepted, Err(Error::Tls)));
        let mut reply = vec![0; SWITCHED.len()];
        client.read_exact(&mut reply).await?;
        assert_eq!(reply, SWITCHED.as_bytes());
    }
    Ok(())
}

/// Write one header value without end and return how many bytes the peer took.
async fn endless_head(mut io: impl AsyncWrite + Unpin, start: &str) -> usize {
    let mut taken = 0;
    let mut chunk = start.as_bytes();
    while taken < 256 * 1024 && io.write_all(chunk).await.is_ok() {
        taken += chunk.len();
        chunk = &[b'a'; 64];
    }
    taken
}

#[tokio::test]
async fn websocket_handshakes_limit_the_head() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    let (alice, bob) = (a.peer(), b.peer());
    let (client, server) = duplex(1024);
    let (taken, accepted) = tokio::join!(
        endless_head(client, "GET /love/1 HTTP/1.1\r\nX: "),
        b.accept_websocket(server, &alice)
    );
    assert!(matches!(accepted, Err(Error::Io)));
    assert!(taken < 16 * 1024, "{taken}");

    let (client, server) = duplex(1024);
    let (taken, dialed) = tokio::join!(
        endless_head(server, "HTTP/1.1 101 Switching Protocols\r\nX: "),
        a.dial_websocket(client, "test.invalid", &bob)
    );
    assert!(matches!(dialed, Err(Error::Io)));
    assert!(taken < 16 * 1024, "{taken}");
    Ok(())
}

#[tokio::test]
async fn websocket_dialer_refuses_bad_replies() -> Test {
    let a = node(1)?;
    let bob = node(2)?.peer();
    let long = "A".repeat(64);
    for (from, to) in [
        // A well-formed reply to a different key.
        ("", ""),
        // This length made the dependency's own parser panic.
        ("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", long.as_str()),
        ("101 Switching Protocols", "200 OK"),
        ("HTTP/1.1", "HTTP/9.9"),
        ("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n", ""),
    ] {
        let (client, mut server) = duplex(4096);
        server
            .write_all(SWITCHED.replacen(from, to, 1).as_bytes())
            .await?;
        server.shutdown().await?;
        let dialed = a.dial_websocket(client, "test.invalid", &bob).await;
        assert!(matches!(dialed, Err(Error::Io)), "{to}");
    }
    Ok(())
}

/// An empty ping, masked with zeros as from a client.
const PING: [u8; 6] = [0x89, 0x80, 0, 0, 0, 0];

#[tokio::test]
async fn websocket_limits_unread_pongs() {
    assert!(
        within(async move {
            // The peer keeps sending pings and never reads the pongs.
            let (mut client, server) = duplex(64);
            let mut tunnel = websocket::Tunnel::acceptor(server);
            let mut byte = [0];
            let (sent, read) = tokio::join!(
                async {
                    let mut sent = 0;
                    while sent < 10_000 && client.write_all(&PING).await.is_ok() {
                        sent += 1;
                    }
                    sent
                },
                async {
                    let read = tunnel.read(&mut byte).await;
                    drop(tunnel);
                    read
                }
            );
            assert_eq!(
                read.map_err(|error| error.kind()),
                Err(std::io::ErrorKind::InvalidData)
            );
            assert!(sent < 200, "{sent}");
        })
        .await
        .is_ok()
    );
}

#[tokio::test]
async fn websocket_answers_pings_from_a_reading_peer() -> Test {
    within(async move {
        let (mut client, server) = duplex(64);
        let mut tunnel = websocket::Tunnel::acceptor(server);
        let mut byte = [0];
        let (peer, read) = tokio::join!(
            async {
                for _ in 0..500 {
                    client.write_all(&PING).await?;
                    let mut pong = [0; 2];
                    client.read_exact(&mut pong).await?;
                    assert_eq!(pong, [0x8a, 0]);
                }
                client.write_all(&[0x82, 0x81, 0, 0, 0, 0, 7]).await
            },
            tunnel.read(&mut byte)
        );
        peer?;
        assert_eq!((read?, byte), (1, [7]));
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn websocket_tunnel_ends_cleanly() -> Test {
    within(async move {
        let mut byte = [0];
        // A close frame ends the stream and a text frame is an error.
        let (mut client, server) = duplex(64);
        client.write_all(&[0x88, 0x80, 0, 0, 0, 0]).await?;
        let mut tunnel = websocket::Tunnel::acceptor(server);
        assert_eq!(tunnel.read(&mut byte).await?, 0);

        let (mut client, server) = duplex(64);
        client.write_all(&[0x81, 0x81, 0, 0, 0, 0, b'a']).await?;
        let mut tunnel = websocket::Tunnel::acceptor(server);
        assert_eq!(
            tunnel.read(&mut byte).await.map_err(|error| error.kind()),
            Err(std::io::ErrorKind::InvalidData)
        );

        // Shutting down sends a close frame, waits for the reply and then closes
        // the carrier.
        let (mut client, server) = duplex(64);
        let mut tunnel = websocket::Tunnel::acceptor(server);
        client.write_all(&[0x88, 0x80, 0, 0, 0, 0]).await?;
        tunnel.shutdown().await?;
        let mut sent = Vec::new();
        client.read_to_end(&mut sent).await?;
        assert_eq!(sent.first(), Some(&0x88));
        drop(tunnel);
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn websocket_handshakes_report_a_closed_carrier() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    let bob = b.peer();
    let (client, server) = duplex(4096);
    drop(server);
    let dialed = a.dial_websocket(client, "test.invalid", &bob).await;
    assert!(matches!(dialed, Err(Error::Io)));

    let (client, mut server) = duplex(4096);
    let dialed = a.dial_websocket(client, "bad host", &bob).await;
    assert!(matches!(dialed, Err(Error::Carrier)));
    assert_eq!(server.read(&mut [0]).await?, 0);

    for request in [UPGRADE.to_owned(), UPGRADE.replace("GET", "POST")] {
        let (mut client, server) = duplex(4096);
        client.write_all(request.as_bytes()).await?;
        drop(client);
        let accepted = b.accept_websocket(server, &a.peer()).await;
        assert!(matches!(accepted, Err(Error::Io)));
    }
    Ok(())
}

#[tokio::test]
async fn websocket_size_limits_are_exact() -> Test {
    within(async move {
        // A request head of 8 KiB is answered and one byte more is not.
        for (len, accepted) in [(8192, true), (8193, false)] {
            let padding = "a".repeat(len - UPGRADE.len() - "X: \r\n".len());
            let request = UPGRADE.replacen("Host", &format!("X: {padding}\r\nHost"), 1);
            assert_eq!(request.len(), len);
            let (a, b) = (node(1)?, node(2)?);
            let (mut client, server) = duplex(16 * 1024);
            client.write_all(request.as_bytes()).await?;
            client.shutdown().await?;
            assert!(b.accept_websocket(server, &a.peer()).await.is_err());
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await?;
            assert_eq!(reply.starts_with(b"HTTP/1.1 101 "), accepted);
        }

        // The same holds for a 32 KiB message.
        for (len, accepted) in [(32_768_u16, true), (32_769, false)] {
            let (mut client, server) = duplex(64 * 1024);
            client.write_all(&[0x82, 0xfe]).await?;
            client.write_u16(len).await?;
            client.write_all(&[0; 4]).await?;
            client.write_all(&vec![7; usize::from(len)]).await?;
            let mut data = vec![0; usize::from(len)];
            let read = websocket::Tunnel::acceptor(server)
                .read_exact(&mut data)
                .await;
            assert_eq!(read.is_ok(), accepted);
        }
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn websocket_pong_limit_is_exact() {
    assert!(
        within(async move {
            // One byte of room keeps the first pong, and so all later ones, queued.
            for (pings, accepted) in [(64, true), (65, false)] {
                let (mut client, server) = duplex(1);
                let mut tunnel = websocket::Tunnel::acceptor(server);
                let mut byte = [0];
                let (_, read) = tokio::join!(
                    async {
                        for _ in 0..pings {
                            client.write_all(&PING).await?;
                        }
                        client.write_all(&[0x82, 0x81, 0, 0, 0, 0, 7]).await
                    },
                    async {
                        let read = tunnel.read(&mut byte).await;
                        drop(tunnel);
                        read
                    }
                );
                assert_eq!(read.is_ok(), accepted, "{pings}");
            }
        })
        .await
        .is_ok()
    );
}

#[tokio::test]
async fn websocket_yields_only_binary_payloads() -> Test {
    let (mut client, server) = duplex(64);
    let mut tunnel = websocket::Tunnel::acceptor(server);
    // An empty read returns at once although no frame has arrived.
    let empty = tokio::time::timeout(Duration::from_secs(5), tunnel.read(&mut [])).await?;
    assert_eq!(empty?, 0);
    // A ping with a payload, an unsolicited pong and an empty message come
    // before the data.
    client.write_all(&[0x89, 0x81, 0, 0, 0, 0, 1]).await?;
    client.write_all(&[0x8a, 0x81, 0, 0, 0, 0, 2]).await?;
    client.write_all(&[0x82, 0x80, 0, 0, 0, 0]).await?;
    client.write_all(&[0x82, 0x81, 0, 0, 0, 0, 3]).await?;
    let mut byte = [0];
    assert_eq!((tunnel.read(&mut byte).await?, byte), (1, [3]));
    Ok(())
}

#[test]
fn errors_name_the_specification() {
    assert_eq!(Error::Timeout.to_string(), "LP-20 transport: Timeout");
}

#[tokio::test]
async fn binding_refuses_own_endpoint_and_other_node_profiles() -> Test {
    within(async move {
        let a = node(1)?;
        let channel = || Channel {
            exporter: [0; 32],
            carrier: "tcp",
        };
        let (mut x, _y) = duplex(64);
        let own = a.peer();
        assert_eq!(
            a.bind(&mut x, channel(), Side::Dialer, &own).await,
            Err(Error::Binding)
        );
        let device = CompositeSigningKey::new(
            CompositeAlg::MlDsa65P256,
            MlDsaSigningKey::from_seed(MlDsaLevel::MlDsa65, &[5; 32]),
            SoftwareEcdsa::from_scalar(Curve::P256, &[5; 32])?,
        )?;
        let other = Peer {
            endpoint: node(2)?.peer().endpoint,
            node: device.public_key(),
        };
        assert_eq!(
            a.bind(&mut x, channel(), Side::Acceptor, &other).await,
            Err(Error::Binding)
        );
        Ok(())
    })
    .await?
}

fn no_tls13() -> Arc<rustls::crypto::CryptoProvider> {
    let mut crypto = rustls::crypto::aws_lc_rs::default_provider();
    crypto.cipher_suites.clear();
    Arc::new(crypto)
}

#[test]
fn configurations_require_tls13() -> Test {
    let a = node(1)?;
    let bob = node(2)?.peer();
    assert!(matches!(a.client_config(&bob, no_tls13()), Err(Error::Tls)));
    assert!(matches!(
        a.server_config_with_provider(&bob, no_tls13()),
        Err(Error::Tls)
    ));
    assert!(matches!(
        websocket::https_config(no_tls13()),
        Err(Error::Tls)
    ));
    Ok(())
}

#[tokio::test]
async fn tls_refuses_other_key_exchange_groups() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    let (alice, bob) = (a.peer(), b.peer());
    let open = || Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let (x, y) = duplex(8192);
    let (left, right) = tokio::join!(
        a.handshake_with_provider(x, Carrier::Tcp, &bob, Side::Dialer, open()),
        b.handshake_with_provider(y, Carrier::Tcp, &alice, Side::Acceptor, open())
    );
    assert!(matches!(left, Err(Error::Tls)));
    assert!(matches!(right, Err(Error::Tls)));
    Ok(())
}

#[tokio::test]
async fn dialer_refuses_a_reply_without_alpn() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    let (alice, bob) = (a.peer(), b.peer());
    let mut config = b.server_config(&alice)?;
    config.alpn_protocols.clear();
    let (x, y) = duplex(8192);
    let (left, right) = tokio::join!(
        a.handshake(x, Carrier::Tcp, &bob, Side::Dialer),
        tokio_rustls::TlsAcceptor::from(Arc::new(config)).accept(y)
    );
    assert!(matches!(left, Err(Error::Tls)));
    drop(right);
    Ok(())
}

#[tokio::test]
async fn dialer_refuses_a_peer_that_is_not_tls() -> Test {
    let a = node(1)?;
    let bob = node(2)?.peer();
    let (x, mut y) = duplex(8192);
    y.write_all(b"not TLS at all").await?;
    y.shutdown().await?;
    let dialed = a.dial(x, Carrier::Tcp, &bob).await;
    assert!(matches!(dialed, Err(Error::Tls)), "{:?}", dialed.err());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn silent_peers_time_out() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    let (alice, bob) = (a.peer(), b.peer());
    let (x, _quiet) = duplex(8192);
    assert!(matches!(
        a.dial(x, Carrier::Tcp, &bob).await,
        Err(Error::Timeout)
    ));
    let (y, _quiet) = duplex(8192);
    assert!(matches!(
        b.accept_websocket(y, &alice).await,
        Err(Error::Timeout)
    ));
    Ok(())
}

#[tokio::test]
async fn port_443_dialer_refuses_browser_carriers() -> Test {
    let a = node(1)?;
    let bob = node(2)?.peer();
    for carrier in [Carrier::WebTransport, Carrier::WebRtc] {
        assert!(matches!(
            a.connect_443("localhost", carrier, &bob).await,
            Err(Error::Carrier)
        ));
    }
    // An invalid name fails before any connection is made.
    assert!(matches!(
        a.connect_443("bad host", Carrier::WebSocket, &bob).await,
        Err(Error::Tls)
    ));
    Ok(())
}

#[tokio::test]
async fn port_dialer_reaches_tcp_and_websocket_acceptors() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    let (alice, bob) = (a.peer(), b.peer());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let (left, right) = tokio::join!(
        a.connect_to("127.0.0.1", port, Carrier::Tcp, &bob, &|| {
            websocket::https_config(provider())
        }),
        async {
            let (socket, _) = listener.accept().await?;
            b.accept(socket, Carrier::Tcp, &alice).await
        }
    );
    let (mut client, mut server) = (left?, right?);
    client.write_all(b"tcp").await?;
    client.flush().await?;
    let mut got = [0; 3];
    server.read_exact(&mut got).await?;
    assert_eq!(&got, b"tcp");

    // The outer HTTPS layer here uses the peers' raw keys instead of a
    // publicly trusted certificate.
    let outer = a.client_config(&bob, provider())?;
    let outer_config = || Ok(outer.clone());
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(b.server_config(&alice)?));
    let (left, right) = tokio::join!(
        a.connect_to("127.0.0.1", port, Carrier::WebSocket, &bob, &outer_config),
        async {
            let (socket, _) = listener.accept().await?;
            let https = acceptor.accept(socket).await?;
            b.accept_websocket(https, &alice).await
        }
    );
    let (mut client, mut server) = (left?, right?);
    client.write_all(b"wss").await?;
    client.flush().await?;
    server.read_exact(&mut got).await?;
    assert_eq!(&got, b"wss");
    Ok(())
}

#[tokio::test]
async fn port_dialer_reports_failed_carriers() -> Test {
    let a = node(1)?;
    let bob = node(2)?.peer();
    assert!(matches!(
        a.connect_to("bad host", 1, Carrier::WebSocket, &bob, &|| {
            websocket::https_config(provider())
        })
        .await,
        Err(Error::Tls)
    ));
    let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = closed.local_addr()?.port();
    drop(closed);
    assert!(matches!(
        a.connect_to("127.0.0.1", port, Carrier::Tcp, &bob, &|| {
            websocket::https_config(provider())
        })
        .await,
        Err(Error::Io)
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let (dialed, _) = tokio::join!(
        a.connect_to("127.0.0.1", port, Carrier::WebSocket, &bob, &|| {
            websocket::https_config(provider())
        }),
        async {
            let (mut socket, _) = listener.accept().await?;
            socket.write_all(b"not TLS at all").await?;
            socket.shutdown().await
        }
    );
    assert!(matches!(dialed, Err(Error::Tls)));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn port_dialer_times_out() -> Test {
    // The outer HTTPS handshake has no deadline of its own, so only
    // connect_to's overall timeout can end it. Over TCP the inner TLS
    // deadline expires at the same instant and can win the race.
    let a = node(1)?;
    let bob = node(2)?.peer();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let dialed = a
        .connect_to("127.0.0.1", port, Carrier::WebSocket, &bob, &|| {
            websocket::https_config(provider())
        })
        .await;
    assert!(matches!(dialed, Err(Error::Timeout)));
    drop(listener);
    Ok(())
}

async fn raw_endpoint(alpn: &[u8]) -> Result<iroh::Endpoint, Box<dyn std::error::Error>> {
    Ok(iroh::Endpoint::builder(iroh::endpoint::presets::Empty)
        .crypto_provider(provider())
        .alpns(vec![alpn.to_vec()])
        .relay_mode(iroh::RelayMode::Disabled)
        .bind()
        .await?)
}

#[tokio::test]
async fn quic_dialer_refuses_wrong_and_unreachable_peers() -> Test {
    let (a, b, c) = (node(1)?, node(2)?, node(3)?);
    let client = a.listen(RelayMap::empty()).await?;
    let server = b.listen(RelayMap::empty()).await?;
    assert!(matches!(
        client.connect(server.addr(), &c.peer()).await,
        Err(Error::Tls)
    ));
    let nowhere = EndpointAddr::new(b.peer().endpoint);
    assert!(matches!(
        client.connect(nowhere, &b.peer()).await,
        Err(Error::Tls)
    ));
    Ok(())
}

#[tokio::test]
async fn quic_listens_with_custom_relays() -> Test {
    let relay: iroh::RelayUrl = "https://relay.invalid".parse()?;
    let a = node(1)?;
    // With a relay configured iroh asks the router for a port mapping, so
    // keep the test off the host's real router.
    let quiet = Options {
        port_mapping: false,
        ..Options::default()
    };
    let listener = a.listen_with_options(RelayMap::from(relay), &quiet).await?;
    assert_eq!(listener.addr().id, a.peer().endpoint);
    Ok(())
}

#[tokio::test]
async fn quic_acceptor_refuses_unpinned_peers_and_other_protocols() -> Test {
    within(Box::pin(async move {
        let (a, b, c) = (node(1)?, node(2)?, node(3)?);
        let alice = a.peer();
        let server = b.listen(RelayMap::empty()).await?;
        let stranger = c.listen(RelayMap::empty()).await?;
        let bob = b.peer();
        let (accepted, _) =
            tokio::join!(server.accept(&alice), stranger.connect(server.addr(), &bob));
        assert!(matches!(accepted, Err(Error::Tls)));

        let other = raw_endpoint(b"other").await?;
        let (accepted, _) = tokio::join!(
            server.accept(&alice),
            other.connect(server.addr(), b"other")
        );
        assert!(matches!(accepted, Err(Error::Tls)));
        Ok(())
    }))
    .await?
}

#[tokio::test]
async fn quic_acceptor_reports_a_closed_connection() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    let server = b.listen(RelayMap::empty()).await?;
    let raw = raw_endpoint(&b.alpn).await?;
    let pin = Peer {
        endpoint: raw.id(),
        node: a.peer().node,
    };
    let (accepted, _) = tokio::join!(server.accept(&pin), async {
        let conn = raw.connect(server.addr(), &b.alpn).await?;
        conn.close(0u32.into(), b"bye");
        Ok::<_, Box<dyn std::error::Error>>(())
    });
    assert!(matches!(accepted, Err(Error::Io)));
    Ok(())
}

/// A raw endpoint with this node's protocol, pinned as a peer with `a`'s node key.
async fn silent_peer(
    a: &Node<SoftwareEcdsa>,
    b: &Node<SoftwareEcdsa>,
) -> Result<(iroh::Endpoint, Peer), Box<dyn std::error::Error>> {
    let raw = raw_endpoint(&b.alpn).await?;
    let pin = Peer {
        endpoint: raw.id(),
        node: a.peer().node,
    };
    Ok((raw, pin))
}

// The clock pauses once the QUIC connection exists, so the 15-second deadline
// passes at once. The outer limit, in real time before the pause, stays below
// the mutation tester's timeout.
#[tokio::test]
async fn quic_acceptor_times_out_on_a_silent_peer() -> Test {
    tokio::time::timeout(TIMEOUT * 2, async move {
        let (a, b) = (node(1)?, node(2)?);
        let (raw, pin) = silent_peer(&a, &b).await?;
        let server = b.listen(RelayMap::empty()).await?;
        let (accepted, conn) = tokio::join!(server.accept(&pin), async {
            let conn = raw.connect(server.addr(), &b.alpn).await;
            tokio::time::pause();
            conn
        });
        assert!(matches!(accepted, Err(Error::Timeout)));
        drop(conn);
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn quic_dialer_times_out_on_a_silent_peer() -> Test {
    tokio::time::timeout(TIMEOUT * 2, async move {
        let (a, b) = (node(1)?, node(2)?);
        let (raw, pin) = silent_peer(&a, &b).await?;
        let client = b.listen(RelayMap::empty()).await?;
        let (dialed, conn) = tokio::join!(client.connect(raw.addr(), &pin), async {
            let conn = raw
                .accept()
                .await
                .ok_or(Error::Io)?
                .await
                .or(Err(Error::Tls));
            tokio::time::pause();
            conn
        });
        assert!(matches!(dialed, Err(Error::Timeout)));
        drop(conn);
        Ok(())
    })
    .await?
}

/// A P-384 signer that always refuses, like locked secure hardware.
struct Refusing(Vec<u8>);

impl ClassicalSigner for Refusing {
    fn curve(&self) -> Curve {
        Curve::P384
    }
    fn public_key(&self) -> Vec<u8> {
        self.0.clone()
    }
    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, love_crypto::Error> {
        Err(love_crypto::Error::Operation)
    }
}

fn channel() -> Channel {
    Channel {
        exporter: [0; 32],
        carrier: "tcp",
    }
}

#[tokio::test]
async fn binding_reports_refusing_signers_and_failed_carriers() -> Test {
    let p384 = SoftwareEcdsa::from_scalar(Curve::P384, &[7; 48])?;
    let signing = CompositeSigningKey::new(
        CompositeAlg::MlDsa65P384,
        MlDsaSigningKey::from_seed(MlDsaLevel::MlDsa65, &[7; 32]),
        Refusing(p384.public_key()),
    )?;
    let refusing = Node::new(
        SecretKey::from_bytes(&[7; 32]),
        signing,
        Network::Other([42; 32]),
    )?;
    let bob = node(2)?.peer();
    let (mut x, _y) = duplex(8192);
    assert_eq!(
        refusing.bind(&mut x, channel(), Side::Dialer, &bob).await,
        Err(Error::Binding)
    );

    let a = node(1)?;
    // The peer is gone before the proof is sent.
    let (mut x, y) = duplex(64);
    drop(y);
    assert_eq!(
        a.bind(&mut x, channel(), Side::Dialer, &bob).await,
        Err(Error::Io)
    );
    // The dialer is gone before it sends anything.
    let (mut x, y) = duplex(64);
    drop(y);
    assert_eq!(
        a.bind(&mut x, channel(), Side::Acceptor, &bob).await,
        Err(Error::Io)
    );
    // A length without the proof it announces.
    let (mut x, mut y) = duplex(64);
    y.write_all(&[0, 10]).await?;
    y.shutdown().await?;
    assert_eq!(
        a.bind(&mut x, channel(), Side::Acceptor, &bob).await,
        Err(Error::Io)
    );
    Ok(())
}

#[tokio::test]
async fn dialer_refuses_an_unpinned_server() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    let (alice, carol) = (a.peer(), node(3)?.peer());
    let (client, server) = duplex(8192);
    let (left, _) = tokio::join!(
        a.handshake(client, Carrier::Tcp, &carol, Side::Dialer),
        b.accept(server, Carrier::Tcp, &alice)
    );
    assert!(matches!(left, Err(Error::Tls)));
    Ok(())
}

#[tokio::test]
async fn handshakes_require_tls13_providers() -> Test {
    let a = node(1)?;
    let bob = node(2)?.peer();
    for side in [Side::Dialer, Side::Acceptor] {
        let (x, _y) = duplex(64);
        assert!(matches!(
            a.handshake_with_provider(x, Carrier::Tcp, &bob, side, no_tls13())
                .await,
            Err(Error::Tls)
        ));
    }
    Ok(())
}

#[test]
fn tls12_signatures_are_refused_in_both_directions() -> Test {
    use rustls::{
        DigitallySignedStruct, client::danger::ServerCertVerifier, internal::msgs::codec::Codec,
        server::danger::ClientCertVerifier,
    };
    let pin = tls::Pin(
        node(1)?.peer().endpoint,
        provider().signature_verification_algorithms,
    );
    let cert = rustls_pki_types::CertificateDer::from(vec![]);
    let sig = DigitallySignedStruct::read_bytes(&[8, 7, 0, 0]).map_err(|e| format!("{e:?}"))?;
    assert!(ServerCertVerifier::verify_tls12_signature(&pin, b"", &cert, &sig).is_err());
    assert!(ClientCertVerifier::verify_tls12_signature(&pin, b"", &cert, &sig).is_err());
    Ok(())
}

#[test]
fn pins_refuse_certificate_chains() -> Test {
    use rustls::client::danger::ServerCertVerifier;
    let endpoint = node(1)?.peer().endpoint;
    let pin = tls::Pin(endpoint, provider().signature_verification_algorithms);
    let own = rustls_pki_types::CertificateDer::from(
        rustls::sign::public_key_to_spki(&rustls_pki_types::alg_id::ED25519, endpoint.as_bytes())
            .to_vec(),
    );
    let name = rustls_pki_types::ServerName::try_from("test.invalid")?;
    let now = rustls_pki_types::UnixTime::now();
    assert!(pin.verify_server_cert(&own, &[], &name, &[], now).is_ok());
    assert!(
        pin.verify_server_cert(&own, std::slice::from_ref(&own), &name, &[], now)
            .is_err()
    );
    Ok(())
}

#[test]
fn upgrade_heads_must_be_complete_http_1_1_switches() {
    use websocket::{accept_value, check_request, check_response};
    assert!(check_request(b"GET /love/1 HTTP/1.1\r\nHost: x\r\n").is_none());
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    let reply = |status: &str| {
        format!(
            "{status}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Accept: {}\r\n\r\n",
            accept_value(key.as_bytes())
        )
    };
    assert!(check_response(
        reply("HTTP/1.1 101 Switching").as_bytes(),
        key
    ));
    assert!(!check_response(b"garbage\r\n\r\n", key));
    let plain = format!(
        "HTTP/1.1 101 Switching\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        accept_value(key.as_bytes())
    );
    assert!(!check_response(plain.as_bytes(), key));
    assert!(!check_response(
        reply("HTTP/1.0 101 Switching").as_bytes(),
        key
    ));
    assert!(!check_response(reply("HTTP/1.1 200 OK").as_bytes(), key));
    assert!(!check_response(
        reply("HTTP/1.1 101 Switching").as_bytes(),
        "other"
    ));
}

#[tokio::test]
async fn websocket_dialer_reports_broken_carriers() -> Test {
    let a = node(1)?;
    let bob = node(2)?.peer();
    // The reply ends before its head does.
    let (client, mut server) = duplex(4096);
    server.write_all(b"HTTP/1.1 101 Switching").await?;
    server.shutdown().await?;
    assert!(matches!(
        a.dial_websocket(client, "test.invalid", &bob).await,
        Err(Error::Io)
    ));
    // The server is gone before the request is sent.
    let (client, server) = duplex(4096);
    drop(server);
    assert!(matches!(
        a.dial_websocket(client, "test.invalid", &bob).await,
        Err(Error::Io)
    ));
    Ok(())
}

#[tokio::test]
async fn port_dialer_reports_failures_after_connecting() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    let (alice, bob) = (a.peer(), b.peer());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let https = || websocket::https_config(provider());
    // Inner TLS fails on plain TCP.
    let (dialed, _) = tokio::join!(
        a.connect_to("127.0.0.1", port, Carrier::Tcp, &bob, &https),
        async {
            let (mut socket, _) = listener.accept().await?;
            socket.write_all(b"not TLS at all").await?;
            socket.shutdown().await
        }
    );
    assert!(matches!(dialed, Err(Error::Tls)));
    // The HTTPS configuration is refused before any connection.
    assert!(matches!(
        a.connect_to("127.0.0.1", port, Carrier::WebSocket, &bob, &|| {
            websocket::https_config(no_tls13())
        })
        .await,
        Err(Error::Tls)
    ));
    // Nobody listens.
    let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let shut = closed.local_addr()?.port();
    drop(closed);
    let outer = a.client_config(&bob, provider())?;
    let outer_config = || Ok(outer.clone());
    assert!(matches!(
        a.connect_to("127.0.0.1", shut, Carrier::WebSocket, &bob, &outer_config)
            .await,
        Err(Error::Io)
    ));
    // HTTPS works, the upgrade does not.
    let outer = a.client_config(&bob, provider())?;
    let outer_config = || Ok(outer.clone());
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(b.server_config(&alice)?));
    let (dialed, _) = tokio::join!(
        a.connect_to("127.0.0.1", port, Carrier::WebSocket, &bob, &outer_config),
        async {
            let (socket, _) = listener.accept().await?;
            let mut https = acceptor.accept(socket).await?;
            https.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await?;
            https.shutdown().await
        }
    );
    assert!(matches!(dialed, Err(Error::Io)));
    Ok(())
}

#[tokio::test]
async fn quic_reports_bind_failures_and_closed_endpoints() -> Test {
    let a = node(1)?;
    let builder = iroh::Endpoint::builder(iroh::endpoint::presets::Empty)
        .clear_ip_transports()
        .bind_addr("192.0.2.1:0")?;
    assert!(matches!(
        a.listen_with(RelayMap::empty(), builder).await,
        Err(Error::Io)
    ));
    let listener = a.listen(RelayMap::empty()).await?;
    listener.endpoint.close().await;
    assert!(matches!(listener.accept(&a.peer()).await, Err(Error::Io)));
    Ok(())
}

#[tokio::test]
async fn inner_tls_never_offers_early_data_or_tickets() -> Test {
    // spec: LP-20-R1
    let (a, b) = (node(1)?, node(2)?);
    let (alice, bob) = (a.peer(), b.peer());
    let client = a.client_config(&bob, provider())?;
    let server = b.server_config(&alice)?;
    assert!(!client.enable_early_data);
    assert_eq!(server.send_tls13_tickets, 0);
    assert_eq!(server.max_early_data_size, 0);
    let (x, y) = duplex(8192);
    let (left, right) = tokio::join!(
        a.handshake(x, Carrier::Tcp, &bob, Side::Dialer),
        b.accept(y, Carrier::Tcp, &alice)
    );
    let (mut dialer, mut acceptor) = (left?, right?);
    acceptor.write_all(b"after").await?;
    acceptor.flush().await?;
    let mut got = [0; 5];
    dialer.read_exact(&mut got).await?;
    let tokio_rustls::TlsStream::Client(session) = &dialer else {
        return Err("the dialer is not a TLS client".into());
    };
    assert_eq!(session.get_ref().1.tls13_tickets_received(), 0);
    assert!(!session.get_ref().1.is_early_data_accepted());
    Ok(())
}

/// Run `b`'s side of the binding as acceptor against `frame` from `a`,
/// with `expect` as `b`'s pin.
async fn verify_frame(
    b: &Node<SoftwareEcdsa>,
    frame: &[u8],
    expect: Expect<'_>,
) -> Result<Peer, Error> {
    let (mut x, mut y) = duplex(16_384);
    x.write_u16(u16::try_from(frame.len()).unwrap_or(u16::MAX))
        .await?;
    x.write_all(frame).await?;
    b.bind_pin(&mut y, channel(), Side::Acceptor, expect).await
}

// spec: LP-20-R3, LP-20-R4
#[tokio::test]
async fn proofs_carry_the_node_key_that_the_pin_must_match() -> Test {
    let (a, b, c) = (node(1)?, node(2)?, node(3)?);
    let alice = a.peer();
    let payload = channel().payload(Side::Dialer, alice.endpoint);
    let proof = cose::sign_payload(&a.signing, &a.net, TYPE, &payload)?;
    let frame = body(&a, proof.clone());
    // The key and its signature take more than the old 4096-byte limit.
    assert!((4097..=usize::from(LIMIT)).contains(&frame.len()));
    let (id, other) = (a.id(), c.id());
    for expect in [
        Expect::Peer(&alice),
        Expect::Node(alice.endpoint, &id),
        Expect::Any(alice.endpoint),
    ] {
        let peer = verify_frame(&b, &frame, expect).await?;
        assert_eq!(
            (peer.endpoint, peer.node),
            (alice.endpoint, alice.node.clone())
        );
    }
    // Another node's ID or key as the pin.
    let carol = Peer {
        endpoint: alice.endpoint,
        node: c.peer().node,
    };
    for expect in [Expect::Node(alice.endpoint, &other), Expect::Peer(&carol)] {
        assert_eq!(
            verify_frame(&b, &frame, expect).await.err(),
            Some(Error::Binding)
        );
    }
    // Alice's proof under Carol's key.
    let swapped = body(&c, proof);
    assert_eq!(
        verify_frame(&b, &swapped, Expect::Any(alice.endpoint))
            .await
            .err(),
        Some(Error::Binding)
    );
    // No pin admits this node's own endpoint.
    assert_eq!(
        verify_frame(&b, &frame, Expect::Any(b.peer().endpoint))
            .await
            .err(),
        Some(Error::Binding)
    );
    Ok(())
}

// spec: LP-20-R4
#[test]
fn proof_bodies_are_canonical_pairs_of_a_node_key_and_a_proof() -> Test {
    let a = node(1)?;
    let key = composite_key(&a.signing.public_key());
    let good = proof_body(&key, vec![1, 2, 3]);
    assert!(parse_body(&good).is_some());
    let pair = |key: Value, proof: Value| love_proto::encode(&Value::Array(vec![key, proof]));
    let p256 = CompositeSigningKey::new(
        CompositeAlg::MlDsa65P256,
        MlDsaSigningKey::from_seed(MlDsaLevel::MlDsa65, &[5; 32]),
        SoftwareEcdsa::from_scalar(Curve::P256, &[5; 32])?,
    )?;
    let unknown = CompositeKey {
        alg: -1,
        ..key.clone()
    };
    let short = CompositeKey {
        pk: Bytes(vec![0; 10]),
        ..key.clone()
    };
    let mut long = good.clone();
    long[0] = 0x98; // an array length in one more byte than needed
    long.insert(1, 2);
    for bad in [
        love_proto::encode(&Value::Uint(1)),
        love_proto::encode(&Value::Array(vec![key.to_value()])),
        pair(key.to_value(), Value::Uint(3)),
        pair(Value::Uint(3), Value::Bytes(vec![1])),
        pair(
            composite_key(&p256.public_key()).to_value(),
            Value::Bytes(vec![1]),
        ),
        pair(unknown.to_value(), Value::Bytes(vec![1])),
        pair(short.to_value(), Value::Bytes(vec![1])),
        long,
    ] {
        assert!(parse_body(&bad).is_none());
    }
    Ok(())
}

// spec: LP-21-R1
#[test]
fn a_node_id_hashes_its_node_key() -> Test {
    let a = node(1)?;
    let key = composite_key(&a.signing.public_key());
    assert_eq!(a.id(), love_proto::dht::node_id(&key));
    assert_ne!(a.id(), node(2)?.id());
    assert_eq!(
        a.protocol("dht", 1),
        Network::Other([42; 32]).protocol("dht", 1)
    );
    Ok(())
}

// spec: LP-20-R4
#[tokio::test]
async fn a_proof_without_its_node_key_is_refused() -> Test {
    let (a, b) = (node(1)?, node(2)?);
    let alice = a.peer();
    let payload = channel().payload(Side::Dialer, alice.endpoint);
    // A bare COSE_Sign1, as proofs were before they carried the key.
    let bare = cose::sign_payload(&a.signing, &a.net, TYPE, &payload)?;
    assert_eq!(
        verify_frame(&b, &bare, Expect::Peer(&alice)).await.err(),
        Some(Error::Binding)
    );
    Ok(())
}

#[tokio::test]
async fn accepting_any_node_reports_a_closed_endpoint() -> Test {
    let b = node(2)?;
    let listener = b.listen(RelayMap::empty()).await?;
    listener.endpoint.close().await;
    assert!(matches!(listener.accept_any().await, Err(Error::Io)));
    Ok(())
}

// spec: LP-20-R10, LP-20-R11
#[tokio::test]
async fn stream_frames_have_exact_lengths_and_limits() -> Test {
    use stream::{frame, protocol_frame, read_frame, read_protocol};
    assert_eq!(protocol_frame(b"/love/dht/1")?[0], 11);
    assert_eq!(protocol_frame(&[]), Err(Error::Binding));
    assert_eq!(protocol_frame(&[b'a'; 256]), Err(Error::Binding));
    assert!(protocol_frame(&[b'a'; 255]).is_ok());
    assert_eq!(frame(b"abc", 3)?, [0, 0, 0, 3, b'a', b'b', b'c']);
    assert_eq!(frame(b"abc", 2), Err(Error::Binding));
    let read_id = async |bytes: &[u8]| read_protocol(&mut &bytes[..]).await;
    assert_eq!(read_id(&[2, b'a', b'b', 9]).await?, b"ab");
    assert_eq!(read_id(&[0]).await, Err(Error::Binding));
    assert_eq!(read_id(&[3, b'a']).await, Err(Error::Io));
    assert_eq!(read_id(&[]).await, Err(Error::Io));
    let read = async |bytes: &[u8], max| read_frame(&mut &bytes[..], max).await;
    assert_eq!(read(&[0, 0, 0, 2, 7, 8, 9], 2).await?, [7, 8]);
    assert_eq!(read(&[0, 0, 0, 3, 7, 8, 9], 2).await, Err(Error::Binding));
    assert_eq!(read(&[0, 0, 0, 3, 7], 3).await, Err(Error::Io));
    assert_eq!(read(&[0, 0], 3).await, Err(Error::Io));
    Ok(())
}

// spec: LP-10-R10
#[test]
fn a_node_signs_records_for_its_network() -> Test {
    #[derive(Default)]
    struct Binding;
    impl love_proto::schema::FromValue for Binding {
        fn from_value(_: &Value) -> Result<Self, love_proto::SchemaError> {
            Ok(Self)
        }
    }
    impl ToValue for Binding {
        fn to_value(&self) -> Value {
            Value::Map(Vec::new())
        }
    }
    impl Record for Binding {
        const NAME: &'static str = TYPE;
        fn sample() -> Self {
            Self
        }
    }
    let a = node(1)?;
    assert_eq!(a.net(), &Network::Other([42; 32]).id());
    assert_eq!(a.key(), composite_key(&a.signing.public_key()));
    let record = love_proto::records::ShardProvider {
        key: a.key(),
        ..love_proto::records::ShardProvider::sample()
    };
    let signed = a.sign(&record)?;
    let back: love_proto::records::ShardProvider =
        cose::verify(&a.signing.public_key(), a.net(), &signed)?;
    assert_eq!(back, record);

    // Nothing signed through `sign` can pass for a transport binding.
    assert_eq!(a.sign(&Binding), Err(cose::CoseError::WrongType));
    Ok(())
}
