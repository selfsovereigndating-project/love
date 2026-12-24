//! Transport wire vectors independent of TLS or an operating system socket.
//!
//! - `transport.binding`: input `{"network", "carrier", "acceptor",
//!   "endpoint_hex", "exporter_hex"}`; output `{"alpn_hex", "payload_hex"}`.
//! - `transport.path-class`: input `{"path"}`; output `{"class", "direct"}`.
//! - `transport.webtransport-certificate`: input `{"endpoint_hex", "time"}`;
//!   output `{"window", "key_hex", "certificate_hex", "hash_hex", "offer"}`.
//! - `transport.stream_header`: input `{"network", "name", "major"}`; output
//!   `{"header_hex"}`, or `too-long` for a protocol ID over 255 bytes.
//! - `transport.proof`: input `{"proof_hex"}`, the body of a proof frame;
//!   output `{"alg", "pk_hex", "sign1_hex"}`, or `malformed`.
//!
//! `network` is `mainnet` or a genesis hash in hex. Other bad inputs return
//! `invalid-input`.
use love_proto::{
    transport::{Network, PathClass, binding, parse_proof},
    webtransport,
};
use serde_json::{Value, json};

/// Register the LP-20 operations.
pub fn register(registry: &mut crate::Registry) {
    registry.register("transport.binding", transport_binding);
    registry.register("transport.path-class", transport_path_class);
    registry.register(
        "transport.webtransport-certificate",
        webtransport_certificate,
    );
    registry.register("transport.stream_header", stream_header);
    registry.register("transport.proof", transport_proof);
}

fn invalid() -> String {
    "invalid-input".to_owned()
}

fn bytes32(input: &Value, name: &str) -> Result<[u8; 32], String> {
    let mut out = [0; 32];
    hex::decode_to_slice(input[name].as_str().ok_or_else(invalid)?, &mut out)
        .map_err(|_| invalid())?;
    Ok(out)
}

fn network(input: &Value) -> Result<Network, String> {
    if input["network"] == "mainnet" {
        Ok(Network::Mainnet([0; 32]))
    } else {
        bytes32(input, "network").map(Network::Other)
    }
}

/// LP-20-R9: `path` is `relay` or an IP address literal.
fn transport_path_class(input: &Value) -> Result<Value, String> {
    let class = match input["path"].as_str() {
        Some("relay") => PathClass::Relay,
        Some(ip) => PathClass::of_ip(ip.parse().map_err(|_| invalid())?),
        None => return Err(invalid()),
    };
    Ok(json!({"class": class.name(), "direct": class.is_direct()}))
}

fn webtransport_certificate(input: &Value) -> Result<Value, String> {
    let mut endpoint = [0; 32];
    hex::decode_to_slice(
        input["endpoint_hex"].as_str().ok_or_else(invalid)?,
        &mut endpoint,
    )
    .map_err(|_| invalid())?;
    let time = input["time"].as_u64().ok_or_else(invalid)?;
    let window = webtransport::window(time);
    let cert = webtransport::certificate(&endpoint, window).ok_or("no-certificate")?;
    let offer = webtransport::hashes(&endpoint, time);
    Ok(json!({
        "window": window,
        "key_hex": hex::encode(cert.key),
        "certificate_hex": hex::encode(&cert.der),
        "hash_hex": hex::encode(cert.hash()),
        "offer": offer.iter().map(hex::encode).collect::<Vec<_>>(),
    }))
}

fn transport_binding(input: &Value) -> Result<Value, String> {
    let network = network(input)?;
    let Some(carrier @ ("quic" | "tcp" | "websocket" | "webtransport" | "webrtc")) =
        input["carrier"].as_str()
    else {
        return Err(invalid());
    };
    let acceptor = input["acceptor"].as_bool().ok_or_else(invalid)?;
    let payload = binding(
        carrier,
        acceptor,
        &bytes32(input, "endpoint_hex")?,
        &bytes32(input, "exporter_hex")?,
    );
    Ok(json!({"alpn_hex":hex::encode(network.alpn()),"payload_hex":hex::encode(payload)}))
}

fn stream_header(input: &Value) -> Result<Value, String> {
    let network = network(input)?;
    let name = input["name"].as_str().ok_or_else(invalid)?;
    let major = input["major"]
        .as_u64()
        .and_then(|m| u32::try_from(m).ok())
        .ok_or_else(invalid)?;
    let header = network
        .stream_header(name, major)
        .ok_or_else(|| "too-long".to_owned())?;
    Ok(json!({"header_hex": hex::encode(header)}))
}

fn transport_proof(input: &Value) -> Result<Value, String> {
    let body =
        hex::decode(input["proof_hex"].as_str().ok_or_else(invalid)?).map_err(|_| invalid())?;
    let (key, sign1) = parse_proof(&body).ok_or_else(|| "malformed".to_owned())?;
    Ok(json!({"alg": key.alg, "pk_hex": hex::encode(key.pk.0), "sign1_hex": hex::encode(sign1)}))
}
