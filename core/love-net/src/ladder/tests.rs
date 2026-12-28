//! Tests for the connectivity ladder (LP-20 §Connectivity).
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
    let got = report(&mut std::pin::pin!(snapshots), Duration::from_secs(5)).await;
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
    let got = report(&mut std::pin::pin!(snapshots), Duration::from_secs(5)).await;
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
        &mut stream::iter([Some(PathClass::Relay)]),
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert_eq!(got.last, Some(PathClass::Relay));
    assert_eq!(got.direct_after, None);
}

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
        bind: Vec::new(),
        local_relays: false,
        relay_only: false,
    };
    let relay: iroh::RelayUrl = "https://relay.invalid".parse()?;
    let bound = a.listen_with_options(RelayMap::from(relay), &bad).await;
    assert!(matches!(bound, Err(Error::Io)));
    Ok(())
}

#[tokio::test]
async fn an_endpoint_binds_the_sockets_it_is_given() -> Test {
    let a = node(15)?;
    let fixed = Options {
        bind: vec!["127.0.0.1:0".parse()?],
        ..quiet()
    };
    let listener = a.listen_with_options(RelayMap::empty(), &fixed).await?;
    let bound = listener.endpoint.bound_sockets();
    assert_eq!(bound.len(), 1);
    assert!(bound[0].ip().is_loopback());
    assert_eq!(
        listener.families(),
        Families {
            ipv4: true,
            ipv6: false
        }
    );
    // Two sockets of one family cannot both be the default.
    let twice = Options {
        bind: vec!["127.0.0.1:0".parse()?, "127.0.0.1:0".parse()?],
        ..quiet()
    };
    let bound = a.listen_with_options(RelayMap::empty(), &twice).await;
    assert!(matches!(bound, Err(Error::Io)));
    Ok(())
}

/// The addresses `listener`'s own resolver gives a relay at `relay.localhost`,
/// which every resolver answers with loopback without asking a server
/// (RFC 6761).
async fn relay_answers(listener: &Listener<'_, SoftwareEcdsa>) -> Vec<std::net::IpAddr> {
    let url = "https://relay.localhost/".parse().expect("url");
    let dns = listener.endpoint.dns_resolver().expect("resolver");
    dns.resolve_host_all(&url, Duration::from_secs(5))
        .filter_map(|r| async move { r.ok() })
        .collect()
        .await
}

// spec: LP-21-R46
#[tokio::test]
async fn endpoints_resolve_relay_names_only_to_global_addresses() -> Test {
    let a = node(15)?;
    let plain = a.listen(RelayMap::empty()).await?;
    assert!(relay_answers(&plain).await.is_empty());
    let laddered = a.listen_with_options(RelayMap::empty(), &quiet()).await?;
    assert!(relay_answers(&laddered).await.is_empty());
    let devnet = Options {
        local_relays: true,
        ..quiet()
    };
    let local = a.listen_with_options(RelayMap::empty(), &devnet).await?;
    assert!(
        relay_answers(&local)
            .await
            .contains(&std::net::Ipv4Addr::LOCALHOST.into())
    );
    Ok(())
}
