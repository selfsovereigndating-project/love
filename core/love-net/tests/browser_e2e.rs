//! Browser end-to-end check (P1.NET.9): a real browser opens the
//! WebTransport carrier to a native anchor, `examples/webtransport_anchor.rs`,
//! at the address in `LOVE_E2E_ANCHOR` when this test was built. It runs in
//! the `Target (wasm32)` CI job under Chromium and Firefox; the node.js run
//! skips it.
//!
//! No browser TLS provider is approved yet (`Node::dial_browser`), so the
//! browser sends a `ClientHello` the anchor's inner TLS acceptor must refuse.
//! The job then checks that the anchor reported `session: Tls`: the bytes
//! crossed the carrier and reached the inner handshake.
#![cfg(target_arch = "wasm32")]

use love_net::{BrowserByteStream, SecretKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wasm_bindgen::JsValue;
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_browser);

fn fail(error: impl std::fmt::Debug) -> JsValue {
    JsValue::from_str(&format!("{error:?}"))
}

// spec: LP-20-R21, LP-20-R22, LP-20-R24
#[wasm_bindgen_test]
async fn a_browser_opens_the_carrier_to_a_native_anchor() -> Result<(), JsValue> {
    let addr = option_env!("LOVE_E2E_ANCHOR")
        .ok_or("build with LOVE_E2E_ANCHOR=<ip:port> of the example anchor")?
        .parse()
        .map_err(fail)?;
    let anchor = SecretKey::from_bytes(&[2; 32]).public();
    let mut carrier = BrowserByteStream::connect_webtransport(addr, anchor)
        .await
        .map_err(fail)?;
    // A whole TLS record holding a ClientHello cut off after its version.
    carrier
        .write_all(&[
            0x16, 0x03, 0x01, 0x00, 0x08, 0x01, 0x00, 0x00, 0x04, 0x03, 0x03, 0x00, 0x00,
        ])
        .await
        .map_err(fail)?;
    carrier.flush().await.map_err(fail)?;
    // The anchor refuses it and ends the session, so the read ends.
    let mut rest = Vec::new();
    let _ = carrier.read_to_end(&mut rest).await;
    Ok(())
}
