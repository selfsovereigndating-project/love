//! The HTTP/3 stream reading of an anchor's WebTransport session
//! (LP-20-R24): frames, the request's HEADERS and the stream header. What
//! the frames mean is in [`love_proto::webtransport::request`].
use super::Error;
use tokio::io::{AsyncRead, AsyncReadExt};

/// The largest HEADERS frame read, and the most frames skipped before it.
const MAX_SECTION: usize = 4096;
const MAX_FRAMES: usize = 8;

const HEADERS: u64 = 0x01;
/// Frame types below this are defined by HTTP/3 or reserved from HTTP/2;
/// the extension types a browser may send first, GREASE included, are not.
const FIRST_EXTENSION: u64 = 0x21;
/// The signal that opens a WebTransport bidirectional stream.
const WEBTRANSPORT_STREAM: u64 = 0x41;

/// What the stream readers read from: one type, so that each is compiled
/// once.
pub(super) type Reader<'a> = dyn AsyncRead + Unpin + Send + 'a;

/// A QUIC variable-length integer (RFC 9000, section 16).
pub(super) async fn varint(io: &mut Reader<'_>) -> Result<u64, Error> {
    let first = io.read_u8().await?;
    let mut value = u64::from(first & 0x3f);
    for _ in 1..1 << (first >> 6) {
        value = value << 8 | u64::from(io.read_u8().await?);
    }
    Ok(value)
}

/// The field section of the first HEADERS frame on a request stream.
/// Extension frames before it are skipped; any other frame refuses it.
pub(super) async fn headers(io: &mut Reader<'_>) -> Result<Vec<u8>, Error> {
    for _ in 0..MAX_FRAMES {
        let kind = varint(io).await?;
        let len = usize::try_from(varint(io).await?)
            .ok()
            .filter(|&len| len <= MAX_SECTION)
            .ok_or(Error::Io)?;
        let mut payload = vec![0; len];
        io.read_exact(&mut payload).await?;
        if kind == HEADERS {
            return Ok(payload);
        }
        if kind < FIRST_EXTENSION {
            return Err(Error::Io);
        }
    }
    Err(Error::Io)
}

/// Check the start of a WebTransport bidirectional stream: the signal, then
/// the session it belongs to, the stream ID of its CONNECT request.
pub(super) async fn stream_header(io: &mut Reader<'_>, session: u64) -> Result<(), Error> {
    if varint(io).await? == WEBTRANSPORT_STREAM && varint(io).await? == session {
        Ok(())
    } else {
        Err(Error::Io)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// A browser's extended CONNECT to `path`, without Huffman coding:
    /// static entries 15 (CONNECT) and 23 (https), `:protocol` as a
    /// literal, the authority and path by name reference.
    fn section(path: &[u8]) -> Vec<u8> {
        let len = u8::try_from(path.len()).unwrap();
        [
            &[0x00, 0x00, 0xc0 | 0x0f][..],
            &[0x27, 0x02],
            b":protocol",
            &[12],
            b"webtransport",
            &[0xc0 | 0x17],
            &[0x50, 9],
            b"127.0.0.1",
            &[0x51, len],
            path,
        ]
        .concat()
    }

    /// The HEADERS frame of a browser's extended CONNECT to `path`.
    pub(in super::super) fn request(path: &[u8]) -> Vec<u8> {
        frame(0x01, &section(path))
    }

    pub(in super::super) fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
        let len = u16::try_from(payload.len()).unwrap();
        let [high, low] = len.to_be_bytes();
        [&[kind, 0x40 | high, low][..], payload].concat()
    }

    #[tokio::test]
    async fn varints_follow_rfc_9000() {
        // Appendix A.1.
        for (bytes, value) in [
            (&hex("c2197c5eff14e88c")[..], 151_288_809_941_952_652),
            (&hex("9d7f3e7d"), 494_878_333),
            (&hex("7bbd"), 15_293),
            (&hex("25"), 37),
            (&hex("4025"), 37),
        ] {
            assert_eq!(varint(&mut &bytes[..]).await, Ok(value));
        }
        assert_eq!(varint(&mut &hex("7b")[..]).await, Err(Error::Io));
    }

    // spec: LP-20-R24
    #[tokio::test]
    async fn headers_skip_extension_frames_only() {
        let section = section(b"/love/1");
        let headers_frame = frame(0x01, &section);
        assert_eq!(headers(&mut &headers_frame[..]).await, Ok(section.clone()));
        // GREASE and unknown extension frames first.
        let mut stream = frame(0x21, b"grease");
        stream.extend(frame(0x3f, b""));
        stream.extend(&headers_frame);
        assert_eq!(headers(&mut &stream[..]).await, Ok(section.clone()));
        // DATA, SETTINGS or an HTTP/2 type first.
        for kind in [0x00, 0x04, 0x20] {
            let stream = [frame(kind, b""), headers_frame.clone()].concat();
            assert_eq!(headers(&mut &stream[..]).await, Err(Error::Io), "{kind}");
        }
        // Too many frames, too long a frame, a truncated one.
        let stream = [vec![frame(0x21, b""); 8].concat(), headers_frame.clone()].concat();
        assert_eq!(headers(&mut &stream[..]).await, Err(Error::Io));
        let stream = [vec![frame(0x21, b""); 7].concat(), headers_frame.clone()].concat();
        assert_eq!(headers(&mut &stream[..]).await, Ok(section));
        let long = frame(0x01, &[0; MAX_SECTION + 1]);
        assert_eq!(headers(&mut &long[..]).await, Err(Error::Io));
        let longest = frame(0x01, &[0; MAX_SECTION]);
        assert_eq!(headers(&mut &longest[..]).await, Ok(vec![0; MAX_SECTION]));
        assert_eq!(headers(&mut &[][..]).await, Err(Error::Io));
        assert_eq!(headers(&mut &[0x01][..]).await, Err(Error::Io));
        let huge = hex("01ffffffffffffffff");
        assert_eq!(headers(&mut &huge[..]).await, Err(Error::Io));
        assert_eq!(
            headers(&mut &headers_frame[..headers_frame.len() - 1]).await,
            Err(Error::Io)
        );
    }

    // spec: LP-20-R24
    #[tokio::test]
    async fn stream_headers_name_the_session() {
        assert_eq!(stream_header(&mut &[0x40, 0x41, 0x00][..], 0).await, Ok(()));
        assert_eq!(stream_header(&mut &[0x40, 0x41, 0x04][..], 4).await, Ok(()));
        assert_eq!(
            stream_header(&mut &[0x40, 0x41, 0x04][..], 0).await,
            Err(Error::Io)
        );
        assert_eq!(
            stream_header(&mut &[0x54, 0x00][..], 0).await,
            Err(Error::Io)
        );
        assert_eq!(
            stream_header(&mut &[0x40, 0x41][..], 0).await,
            Err(Error::Io)
        );
        assert_eq!(stream_header(&mut &[][..], 0).await, Err(Error::Io));
    }
}
