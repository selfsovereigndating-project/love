//! Transport wire vectors independent of TLS or an operating system socket.
use love_proto::transport::{Network, binding};
use serde_json::{Value, json};

/// Register the LP-20 payload and ALPN operation.
pub fn register(registry: &mut crate::Registry) {
    registry.register("transport.binding", transport_binding);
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
