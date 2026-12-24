//! LP-20 application streams. Every stream after the binding stream starts
//! with a protocol-ID frame in the direction of the side that opened it;
//! the messages that follow are frames of a four-byte big-endian length
//! and that many bytes, at most a limit each protocol sets.

use tokio::io::{AsyncRead, AsyncReadExt};

use super::Error;

/// The protocol-ID frame that opens a stream: one length byte, then the
/// ID, 1 to 255 bytes.
///
/// # Errors
/// [`Error::Binding`] for an ID of another length.
pub fn protocol_frame(id: &[u8]) -> Result<Vec<u8>, Error> {
    u8::try_from(id.len())
        .ok()
        .filter(|&len| len > 0)
        .map(|len| [&[len], id].concat())
        .ok_or(Error::Binding)
}

/// Read the protocol-ID frame that opens a stream.
///
/// # Errors
/// [`Error::Binding`] for an empty ID, [`Error::Io`] if the stream ends
/// first or fails.
pub async fn read_protocol<R: AsyncRead + Unpin>(io: &mut R) -> Result<Vec<u8>, Error> {
    let len = io.read_u8().await?;
    if len == 0 {
        return Err(Error::Binding);
    }
    let mut id = vec![0; usize::from(len)];
    io.read_exact(&mut id).await?;
    Ok(id)
}

/// The frame of one message of at most `max` bytes, `max` below 4 GiB.
///
/// # Errors
/// [`Error::Binding`] for a longer message.
pub fn frame(message: &[u8], max: u32) -> Result<Vec<u8>, Error> {
    u32::try_from(message.len())
        .ok()
        .filter(|&len| len <= max)
        .map(|len| [&len.to_be_bytes(), message].concat())
        .ok_or(Error::Binding)
}

/// Read one message frame of at most `max` bytes.
///
/// # Errors
/// [`Error::Binding`] for a longer frame, read no further; [`Error::Io`]
/// if the stream ends first or fails.
pub async fn read_frame<R: AsyncRead + Unpin>(io: &mut R, max: u32) -> Result<Vec<u8>, Error> {
    let len = io.read_u32().await?;
    if len > max {
        return Err(Error::Binding);
    }
    let mut message = vec![0; usize::try_from(len).unwrap_or(usize::MAX)];
    io.read_exact(&mut message).await?;
    Ok(message)
}
