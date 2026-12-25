//! Transport wire vectors independent of TLS or an operating system socket.
use love_proto::{
    transport::{Network, PathClass, binding},
    webtransport,
};
use serde_json::{Value, json};

/// Register the LP-20 payload, ALPN and path class operations, the
/// WebTransport certificate derivation and the session request check.
pub fn register(registry: &mut crate::Registry) {
    registry.register("transport.binding", transport_binding);
    registry.register("transport.path-class", transport_path_class);
    registry.register(
        "transport.webtransport-certificate",
        webtransport_certificate,
    );
    registry.register("transport.webtransport-request", webtransport_request);
}

/// LP-20-R24 and R25: whether a QPACK field section is the session's
/// extended CONNECT.
fn webtransport_request(input: &Value) -> Result<Value, String> {
    let section = input["section_hex"]
        .as_str()
        .and_then(|text| hex::decode(text).ok())
        .ok_or("invalid-input")?;
    Ok(json!({"session": webtransport::request::is_session(&section)}))
}

/// LP-20-R9: `path` is `relay` or an IP address literal.
fn transport_path_class(input: &Value) -> Result<Value, String> {
    let class = match input["path"].as_str() {
        Some("relay") => PathClass::Relay,
        Some(ip) => PathClass::of_ip(ip.parse().map_err(|_| "invalid-input".to_owned())?),
        None => return Err("invalid-input".to_owned()),
    };
    Ok(json!({"class": class.name(), "direct": class.is_direct()}))
}

fn webtransport_certificate(input: &Value) -> Result<Value, String> {
    let invalid = || "invalid-input".to_owned();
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
    let invalid = || "invalid-input".to_owned();
    let bytes = |name: &str| {
        let mut out = [0; 32];
        hex::decode_to_slice(input[name].as_str().ok_or_else(invalid)?, &mut out)
            .map_err(|_| invalid())?;
        Ok::<_, String>(out)
    };
    let network = if input["network"] == "mainnet" {
        Network::Mainnet([0; 32])
    } else {
        Network::Other(bytes("network")?)
    };
    let Some(carrier @ ("quic" | "tcp" | "websocket" | "webtransport" | "webrtc")) =
        input["carrier"].as_str()
    else {
        return Err(invalid());
    };
    let acceptor = input["acceptor"].as_bool().ok_or_else(invalid)?;
    let payload = binding(
        carrier,
        acceptor,
        &bytes("endpoint_hex")?,
        &bytes("exporter_hex")?,
    );
    Ok(json!({"alpn_hex":hex::encode(network.alpn()),"payload_hex":hex::encode(payload)}))
}
