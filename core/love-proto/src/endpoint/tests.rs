use love_crypto::sig::{MlDsaSigningKey, SoftwareEcdsa};

use super::*;

type Signer = CompositeSigningKey<SoftwareEcdsa>;

const NET: NetworkId = [42; 32];
const NOW: u64 = 1_800_000_000;

fn signer_of(alg: CompositeAlg, seed: u8) -> Signer {
    let scalar = vec![seed; (alg.curve().point_len() - 1) / 2];
    CompositeSigningKey::new(
        alg,
        MlDsaSigningKey::from_seed(alg.level(), &[seed; 32]),
        SoftwareEcdsa::from_scalar(alg.curve(), &scalar).unwrap(),
    )
    .unwrap()
}

fn signer() -> Signer {
    signer_of(CompositeAlg::MlDsa65P384, 1)
}

fn node(s: &Signer) -> NodeId {
    dht::node_id(&composite_key(&s.public_key()))
}

fn v4(a: [u8; 4], port: u16) -> SocketAddr {
    SocketAddr::from((a, port))
}

fn reach() -> Reach {
    Reach {
        ep: [9; 32],
        relays: vec!["https://relay.example.org/".to_owned()],
        quic: vec![v4([203, 0, 113, 1], 4433)],
        wt: vec![v4([203, 0, 113, 1], 4434)],
    }
}

fn record(s: &Signer, reach: &Reach) -> EndpointRecord {
    EndpointRecord {
        hdr: Header {
            v: VERSION,
            net: NET,
            seq: 5,
            exp: Some(NOW + TTL),
        },
        key: composite_key(&s.public_key()),
        ep: reach.ep,
        relays: reach.relays.clone(),
        quic: reach
            .quic
            .iter()
            .map(|a| Bytes(dht::sock_addr(*a)))
            .collect(),
        wt: reach.wt.iter().map(|a| Bytes(dht::sock_addr(*a))).collect(),
    }
}

/// A record signed as is, without the checks of [`sign`].
fn raw(s: &Signer, r: &EndpointRecord) -> Vec<u8> {
    cose::sign(s, &NET, r).unwrap()
}

fn checked(envelope: &[u8]) -> Result<Resolved, EndpointError> {
    check(envelope, &NET, false, NOW)
}

// spec: LP-21-R30, LP-21-R34
#[test]
fn a_signed_record_checks_for_its_node() {
    let s = signer();
    let env = sign(&s, &NET, false, &reach(), 5, NOW + TTL).unwrap();
    let r = check_for(&env, &node(&s), &NET, false, NOW).unwrap();
    assert_eq!(
        (r.node, r.seq, r.exp, &r.reach, &r.key),
        (node(&s), 5, NOW + TTL, &reach(), &s.public_key())
    );
    assert_eq!(
        key(&NET, &node(&s)),
        dht::key(&NET, "endpoint-record", &node(&s))
    );
    assert_eq!(
        check_for(&env, &[0; 32], &NET, false, NOW),
        Err(EndpointError::WrongNode)
    );
}

// spec: LP-21-R30
#[test]
fn only_an_ml_dsa_65_p384_node_key_signs() {
    for alg in [CompositeAlg::MlDsa87P384, CompositeAlg::MlDsa65P256] {
        let other = signer_of(alg, 2);
        assert_eq!(
            sign(&other, &NET, false, &reach(), 1, NOW),
            Err(EndpointError::Key)
        );
        assert_eq!(
            checked(&raw(&other, &record(&other, &reach()))),
            Err(EndpointError::Key)
        );
    }
    let s = signer();
    let mut r = record(&s, &reach());
    r.key.pk = Bytes(vec![1, 2, 3]);
    assert_eq!(checked(&raw(&s, &r)), Err(EndpointError::Key));
    r.key.alg = -1;
    assert_eq!(checked(&raw(&s, &r)), Err(EndpointError::Key));
}

// spec: LP-21-R30, LP-21-R34
#[test]
fn the_signature_binds_type_network_and_key() {
    let s = signer();
    let r = record(&s, &reach());
    // Signed by another node key than the one carried.
    let forged = raw(&signer_of(CompositeAlg::MlDsa65P384, 3), &r);
    assert_eq!(checked(&forged), Err(EndpointError::Signature));
    // Signed for another network, the header naming this one.
    let elsewhere = cose::sign(&s, &[1; 32], &r).unwrap();
    assert_eq!(checked(&elsewhere), Err(EndpointError::Signature));
    // Signed as another record type.
    let typed = cose::sign_payload(&s, &NET, "card-stub", &r.encode()).unwrap();
    assert_eq!(checked(&typed), Err(EndpointError::Signature));
    // A changed byte in the signature.
    let mut tampered = raw(&s, &r);
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert_eq!(checked(&tampered), Err(EndpointError::Signature));
    assert!(checked(&raw(&s, &r)).is_ok());
}

#[test]
fn what_is_not_a_signed_record_is_malformed() {
    let s = signer();
    assert_eq!(checked(b"\x01"), Err(EndpointError::Malformed));
    let card = cose::sign_payload(&s, &NET, "endpoint-record", &[0xa0]).unwrap();
    assert_eq!(checked(&card), Err(EndpointError::Malformed));
}

// spec: LP-21-R31
#[test]
fn the_header_is_version_1_of_this_network_and_expires() {
    let s = signer();
    let mut r = record(&s, &reach());
    r.hdr.v = 2;
    assert_eq!(checked(&raw(&s, &r)), Err(EndpointError::Invalid));
    r.hdr.v = 1;
    r.hdr.net = [1; 32];
    assert_eq!(checked(&raw(&s, &r)), Err(EndpointError::Invalid));
    r.hdr.net = NET;
    r.hdr.exp = None;
    assert_eq!(
        checked(&raw(&s, &r)),
        Err(EndpointError::Lifetime(LifetimeError::MissingExpiry))
    );
}

// spec: LP-21-R34
#[test]
fn a_record_lives_at_most_an_hour_with_skew() {
    let s = signer();
    let at = |exp| {
        let mut r = record(&s, &reach());
        r.hdr.exp = Some(exp);
        checked(&raw(&s, &r)).map(|r| r.exp)
    };
    assert_eq!(at(NOW + 3900), Ok(NOW + 3900));
    assert_eq!(
        at(NOW + 3901),
        Err(EndpointError::Lifetime(LifetimeError::TooLong))
    );
    assert_eq!(at(NOW - 299), Ok(NOW - 299));
    assert_eq!(
        at(NOW - 300),
        Err(EndpointError::Lifetime(LifetimeError::Expired))
    );
}

fn with(f: impl FnOnce(&mut Reach)) -> Reach {
    let mut r = reach();
    f(&mut r);
    r
}

// spec: LP-21-R31
#[test]
fn lists_are_bounded_distinct_and_not_all_empty() {
    let quic = |n: u8| (0..n).map(|i| v4([203, 0, 113, i], 1)).collect::<Vec<_>>();
    let relays = |n: usize| {
        (0..n)
            .map(|i| format!("https://r{i}.example/"))
            .collect::<Vec<_>>()
    };
    let ok = [
        with(|r| r.relays = relays(4)),
        with(|r| r.quic = quic(8)),
        with(|r| r.wt = quic(4)),
        with(|r| {
            r.quic.clear();
            r.wt.clear();
        }),
        with(|r| {
            r.relays.clear();
            r.wt.clear();
        }),
        with(|r| {
            r.relays.clear();
            r.quic.clear();
        }),
    ];
    for r in &ok {
        assert_eq!(check_reach(r, false), Ok(()), "{r:?}");
    }
    let bad = [
        with(|r| r.relays = relays(5)),
        with(|r| r.quic = quic(9)),
        with(|r| r.wt = quic(5)),
        with(|r| r.relays.push(r.relays[0].clone())),
        with(|r| r.quic.push(r.quic[0])),
        with(|r| r.wt.push(r.wt[0])),
        with(|r| {
            r.relays.clear();
            r.quic.clear();
            r.wt.clear();
        }),
        with(|r| r.relays.push("http://relay.example/".to_owned())),
        with(|r| r.quic[0].set_port(0)),
        with(|r| r.wt[0] = "[::ffff:203.0.113.1]:1".parse().unwrap()),
    ];
    let s = signer();
    for r in &bad {
        assert_eq!(check_reach(r, true), Err(EndpointError::Invalid), "{r:?}");
        assert_eq!(
            sign(&s, &NET, true, r, 1, NOW),
            Err(EndpointError::Invalid),
            "{r:?}"
        );
    }
    // Address bytes that are not a sock-addr.
    for broken in [vec![1, 2, 3], vec![203, 0, 113, 1, 0, 0]] {
        let mut r = record(&s, &reach());
        r.quic = vec![Bytes(broken.clone())];
        assert_eq!(checked(&raw(&s, &r)), Err(EndpointError::Invalid));
        let mut r = record(&s, &reach());
        r.wt = vec![Bytes(broken)];
        assert_eq!(checked(&raw(&s, &r)), Err(EndpointError::Invalid));
    }
    let mut r = record(&s, &reach());
    r.relays = vec!["relay".to_owned()];
    assert_eq!(checked(&raw(&s, &r)), Err(EndpointError::Invalid));
}

// spec: LP-21-R32
#[test]
fn a_relay_has_one_written_form() {
    let name = |s: &str| Host::Name(s.to_owned());
    let ip = |s: &str| Host::Ip(s.parse().unwrap());
    let good = [
        ("https://relay.example.org/", name("relay.example.org"), 443),
        ("https://relay.example:8443/", name("relay.example"), 8443),
        ("https://a/", name("a"), 443),
        ("https://x-1.y2/", name("x-1.y2"), 443),
        ("https://1.example/", name("1.example"), 443),
        ("https://203.0.113.7/", ip("203.0.113.7"), 443),
        ("https://203.0.113.7:1/", ip("203.0.113.7"), 1),
        ("https://[2001:db8::1]/", ip("2001:db8::1"), 443),
        ("https://[2001:db8::1]:65535/", ip("2001:db8::1"), 65535),
    ];
    for (url, host, port) in good {
        assert_eq!(relay(url), Some((host, port)), "{url}");
    }
    let label = "a".repeat(63);
    assert!(relay(&format!("https://{label}.{label}/")).is_some());
    let bad = [
        "http://relay.example/",
        "https://relay.example",
        "https://relay.example/path",
        "https://Relay.example/",
        "https://relay_.example/",
        "https://-relay.example/",
        "https://relay-.example/",
        "https://relay..example/",
        "https://relay.example./",
        "https:///",
        "https://user@relay.example/",
        "https://relay.example:443/",
        "https://relay.example:0/",
        "https://relay.example:08443/",
        "https://relay.example:65536/",
        "https://relay.example:+1/",
        "https://relay.example:/",
        "https://relay.example:1:2/",
        "https://1.2.3/",
        "https://203.000.113.7/",
        "https://[2001:DB8::1]/",
        "https://[2001:db8:0:0:0:0:0:1]/",
        "https://[::ffff:203.0.113.7]/",
        "https://[2001:db8::1/",
        "https://[2001:db8::1]x/",
        "https://2001:db8::1/",
        "https://[203.0.113.7]/",
    ];
    for url in bad {
        assert_eq!(relay(url), None, "{url}");
    }
    let too_long = format!("https://{}/", ["a"; 124].join("."));
    assert_eq!(too_long.len(), 256);
    assert_eq!(relay(&too_long), None);
    let longest = format!("https://{}.bb/", ["a"; 122].join("."));
    assert_eq!(longest.len(), 255);
    assert!(relay(&longest).is_some());
    assert_eq!(relay(&format!("https://{}/", "a".repeat(64))), None);
}

// spec: LP-21-R33
#[test]
fn exempt_addresses_only_on_a_devnet() {
    let local = [
        with(|r| r.quic.push(v4([192, 168, 1, 2], 1))),
        with(|r| r.wt.push("[fe80::1]:1".parse().unwrap())),
        with(|r| r.relays.push("https://127.0.0.1:3340/".to_owned())),
        with(|r| r.relays.push("https://[::1]/".to_owned())),
        with(|r| r.quic.push(v4([224, 0, 0, 1], 1))),
        with(|r| r.quic.push(v4([255, 255, 255, 255], 1))),
        with(|r| r.wt.push(v4([240, 0, 0, 1], 1))),
        with(|r| r.wt.push("[ff02::1]:1".parse().unwrap())),
        with(|r| r.relays.push("https://localhost/".to_owned())),
        with(|r| r.relays.push("https://relay/".to_owned())),
        with(|r| r.relays.push("https://box.local/".to_owned())),
        with(|r| r.relays.push("https://a.b.lan/".to_owned())),
        with(|r| r.relays.push("https://relay.internal/".to_owned())),
        with(|r| r.relays.push("https://home.arpa/".to_owned())),
        with(|r| r.relays.push("https://nas.home.arpa/".to_owned())),
        with(|r| r.relays.push("https://224.0.0.9/".to_owned())),
    ];
    let s = signer();
    for r in &local {
        assert_eq!(check_reach(r, false), Err(EndpointError::NonGlobal));
        assert_eq!(check_reach(r, true), Ok(()));
        assert_eq!(
            sign(&s, &NET, false, r, 1, NOW),
            Err(EndpointError::NonGlobal)
        );
        let env = sign(&s, &NET, true, r, 1, NOW).unwrap();
        assert_eq!(checked(&env), Err(EndpointError::NonGlobal));
        assert!(check(&env, &NET, true, NOW).is_ok());
    }
    // Names that only end in the same letters, and the last global block.
    for global in [
        with(|r| r.relays.push("https://mylocal.example/".to_owned())),
        with(|r| r.relays.push("https://local.example/".to_owned())),
        with(|r| r.relays.push("https://xhome.arpa/".to_owned())),
        with(|r| r.relays.push("https://relay.planlan/".to_owned())),
        with(|r| r.quic.push(v4([223, 255, 255, 255], 1))),
        with(|r| r.quic.push("[fe00::1]:1".parse().unwrap())),
    ] {
        assert_eq!(check_reach(&global, false), Ok(()), "{global:?}");
    }
}

// spec: LP-21-R35
#[test]
fn seq_always_increases() {
    assert_eq!(next_seq(None, NOW), NOW);
    assert_eq!(next_seq(Some(NOW - 1), NOW), NOW);
    assert_eq!(next_seq(Some(NOW - 5), NOW), NOW);
    assert_eq!(next_seq(Some(NOW), NOW), NOW + 1);
    assert_eq!(next_seq(Some(NOW + 9), NOW), NOW + 10);
    assert_eq!(next_seq(Some(u64::MAX), NOW), u64::MAX);
    let mut last = None;
    for now in [NOW, NOW, NOW - 5, NOW + 1] {
        let seq = next_seq(last, now);
        assert!(last.is_none_or(|l| seq > l));
        last = Some(seq);
    }
}

#[test]
fn a_node_republishes_twice_per_lifetime() {
    assert_eq!((REPUBLISH, TTL), (1800, 3600));
}

#[test]
fn a_client_lists_no_direct_address() {
    assert!(reach().direct());
    assert!(with(|r| r.quic.clear()).direct());
    assert!(with(|r| r.wt.clear()).direct());
    assert!(
        !with(|r| {
            r.quic.clear();
            r.wt.clear();
        })
        .direct()
    );
}

// spec: LP-21-R38
#[test]
fn a_resolver_takes_the_valid_record_with_the_highest_seq() {
    let s = signer();
    let other = signer_of(CompositeAlg::MlDsa65P384, 7);
    let at = |s: &Signer, seq| sign(s, &NET, false, &reach(), seq, NOW + TTL).unwrap();
    let expired = sign(&s, &NET, false, &reach(), 9, NOW - 400).unwrap();
    let values = vec![
        at(&s, 3),
        at(&s, 4),
        at(&other, 8),
        expired,
        b"junk".to_vec(),
    ];
    let best = best(&values, &node(&s), &NET, false, NOW).unwrap();
    assert_eq!(best.seq, 4);
    assert_eq!(super::best(&values[2..], &node(&s), &NET, false, NOW), None);
}

#[test]
fn errors_have_vector_codes() {
    let codes = [
        (EndpointError::Malformed, "malformed"),
        (EndpointError::Signature, "signature"),
        (EndpointError::Key, "key"),
        (EndpointError::WrongNode, "wrong-node"),
        (EndpointError::Invalid, "invalid"),
        (EndpointError::NonGlobal, "non-global"),
        (EndpointError::Lifetime(LifetimeError::TooLong), "too-long"),
    ];
    for (e, code) in codes {
        assert_eq!(e.code(), code);
        assert_eq!(e.to_string(), code);
    }
    assert_eq!(
        EndpointError::from(CoseError::WrongAlg),
        EndpointError::Signature
    );
}
