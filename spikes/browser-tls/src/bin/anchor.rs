#[cfg(not(target_arch = "wasm32"))]
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use love_browser_provider_probe::node;
    use love_net::{Carrier, Network};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let n = Network::Other([42; 32]);
    let acceptor = node(2, n)?;
    let peer = node(1, n)?.peer();
    let io = tokio::io::join(tokio::io::stdin(), tokio::io::stdout());
    let mut stream = acceptor.accept(io, Carrier::WebTransport, &peer).await?;
    let mut request = [0; 5];
    stream.read_exact(&mut request).await?;
    if &request != b"hello" {
        return Err("request mismatch".into());
    }
    stream.write_all(b"world").await?;
    stream.flush().await?;
    stream.shutdown().await?;
    eprintln!("anchor authenticated and exchanged payload");
    Ok(())
}
#[cfg(target_arch = "wasm32")]
fn main() {}
