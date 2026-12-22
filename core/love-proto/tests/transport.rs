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
