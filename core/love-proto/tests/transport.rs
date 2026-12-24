//! Known answers for the LP-20 identifiers, from spec/vectors/LP-20.
use love_proto::transport::{Network, binding};

const ENDPOINT: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

fn counting(start: u8) -> [u8; 32] {
    core::array::from_fn(|i| start + u8::try_from(i).unwrap_or(0))
}

// spec: LP-20-R2
#[test]
fn alpn_names_the_network() {
    assert_eq!(Network::Mainnet([0; 32]).alpn(), b"/love/transport/1");
    let other = format!("/love-{}/transport/1", "ab".repeat(32));
    assert_eq!(Network::Other([0xab; 32]).alpn(), other.as_bytes());
}

// spec: LP-20-R3
#[test]
fn binding_payloads_match_the_vectors() {
    let mut quic = vec![0x84, 0x64];
    quic.extend_from_slice(b"quic");
    quic.extend_from_slice(&[0x00, 0x58, 0x20]);
    quic.extend_from_slice(&ENDPOINT);
    quic.extend_from_slice(&[0x58, 0x20]);
    quic.extend_from_slice(&counting(0));
    assert_eq!(binding("quic", false, &ENDPOINT, &counting(0)), quic);

    let mut tcp = vec![0x84, 0x63];
    tcp.extend_from_slice(b"tcp");
    tcp.extend_from_slice(&[0x01, 0x58, 0x20]);
    tcp.extend_from_slice(&ENDPOINT);
    tcp.extend_from_slice(&[0x58, 0x20]);
    tcp.extend_from_slice(&counting(1));
    assert_eq!(binding("tcp", true, &ENDPOINT, &counting(1)), tcp);
}

// spec: LP-20-R9
#[test]
fn path_classes_name_the_network_not_the_address() {
    use love_proto::transport::PathClass;
    let class = |ip: &str| PathClass::of_ip(ip.parse().unwrap());
    for ip in [
        "10.1.2.3",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.2",
        "127.0.0.1",
        "169.254.1.1",
        "100.64.0.1",
        "100.127.255.255",
        "::1",
        "fe80::1",
        "fd00::1",
        "fc00::1",
        "::ffff:192.168.1.2",
    ] {
        assert_eq!(class(ip), PathClass::Local, "{ip}");
    }
    for ip in [
        "198.51.100.1",
        "100.63.255.255",
        "100.128.0.0",
        "172.32.0.1",
        "8.8.8.8",
        "101.64.0.1",
        "::ffff:198.51.100.1",
    ] {
        assert_eq!(class(ip), PathClass::Ipv4, "{ip}");
    }
    for ip in [
        "2001:db8::1",
        "2001:db8:64::c633:640a",
        "fec0::1",
        "fe00::1",
    ] {
        assert_eq!(class(ip), PathClass::Ipv6, "{ip}");
    }
    let names = [
        PathClass::Relay,
        PathClass::Local,
        PathClass::Ipv4,
        PathClass::Ipv6,
    ]
    .map(|c| (c.name(), c.is_direct()));
    assert_eq!(
        names,
        [
            ("relay", false),
            ("local", true),
            ("ipv4", true),
            ("ipv6", true)
        ]
    );
}

// spec: LP-20-R10
#[test]
fn stream_headers_hold_the_protocol_id_and_its_length() {
    assert_eq!(Network::Mainnet([0; 32]).protocol("dht", 1), b"/love/dht/1");
    let mut header = vec![11];
    header.extend_from_slice(b"/love/dht/1");
    assert_eq!(
        Network::Mainnet([0; 32]).stream_header("dht", 1),
        Some(header)
    );
    let other = format!("/love-{}/dht/2", "ab".repeat(32));
    let header = Network::Other([0xab; 32]).stream_header("dht", 2);
    assert_eq!(header.as_deref().map(|h| &h[1..]), Some(other.as_bytes()));
    assert_eq!(header.map(|h| h[0]), Some(76));
    assert!(
        Network::Mainnet([0; 32])
            .stream_header(&"n".repeat(248), 1)
            .is_none()
    );
}

// spec: LP-20-R4
#[test]
fn proof_frames_round_trip() {
    use love_proto::{
        records::CompositeKey,
        schema::Bytes,
        transport::{parse_proof, proof},
    };
    let key = CompositeKey {
        alg: -65_537,
        pk: Bytes(vec![1, 2, 3]),
    };
    let body = proof(&key, &[9, 9]);
    assert_eq!(body[0], 0x82);
    assert_eq!(parse_proof(&body), Some((key, vec![9, 9])));
    assert_eq!(parse_proof(&[0x80]), None);
}
