//! The HTTP/3 (RFC 9114), QPACK (RFC 9204) and WebTransport over HTTP/3
//! pieces of an anchor's WebTransport session (LP-20-R24, LP-20-R25): the
//! frames it sends and the decision on the browser's request. QPACK runs
//! without a dynamic table, so a request holds only static table references
//! and literals, Huffman-coded or not.

/// The only ALPN of the outer TLS session.
pub const ALPN: &[u8] = b"h3";

/// The anchor's control stream: its type (0x00), then one SETTINGS frame
/// (0x04) with `SETTINGS_MAX_FIELD_SECTION_SIZE` (0x06) = 4096,
/// `SETTINGS_ENABLE_CONNECT_PROTOCOL` (0x08) = 1, `SETTINGS_H3_DATAGRAM`
/// (0x33) = 1 and `SETTINGS_ENABLE_WEBTRANSPORT` (0x2b603742) = 1. The
/// QPACK table capacity keeps its default, 0.
pub const CONTROL: [u8; 15] = [
    0x00, 0x04, 0x0c, 0x06, 0x50, 0x00, 0x08, 0x01, 0x33, 0x01, 0xab, 0x60, 0x37, 0x42, 0x01,
];

/// The answer to the session's request: a HEADERS frame (0x01) whose field
/// section is `:status: 200`, static table entry 25, with Required Insert
/// Count and Base 0.
pub const ACCEPTED: [u8; 5] = [0x01, 0x03, 0x00, 0x00, 0xd9];

/// The path of the session, LP-20-R22.
const PATH: &[u8] = b"/love/1";
const PSEUDO: [&[u8]; 5] = [
    b":method",
    b":protocol",
    b":scheme",
    b":authority",
    b":path",
];

/// Whether a request field section is the session's extended CONNECT:
/// `:method` CONNECT, `:protocol` webtransport, `:scheme` https, any
/// `:authority` and `:path` /love/1, each once and before regular fields.
#[must_use]
pub fn is_session(section: &[u8]) -> bool {
    fields(section).is_some_and(|slots| {
        matches!(
            slots,
            [Some(method), Some(protocol), Some(scheme), Some(_), Some(path)]
                if method == b"CONNECT"
                    && protocol == b"webtransport"
                    && scheme == b"https"
                    && path == PATH
        )
    })
}

/// The pseudo-header values of a field section, in [`PSEUDO`] order, or
/// `None` if it is malformed or refers to a dynamic table.
fn fields(section: &[u8]) -> Option<[Option<Vec<u8>>; 5]> {
    let mut io = Cursor(section);
    // Required Insert Count must be 0: there is no dynamic table. Base is
    // then unused.
    let count = io.byte()?;
    io.int(count, 8).filter(|&count| count == 0)?;
    let base = io.byte()?;
    io.int(base, 7)?;
    let mut slots = [const { None }; 5];
    let mut regular = false;
    while let Some(first) = io.byte() {
        let (name, value) = io.line(first)?;
        match PSEUDO.iter().position(|pseudo| *pseudo == name.as_slice()) {
            Some(slot) if !regular && slots[slot].is_none() => slots[slot] = Some(value),
            Some(_) => return None,
            None if name.first() == Some(&b':') => return None,
            None => regular = true,
        }
    }
    Some(slots)
}

/// The static table entries a request may name. Pseudo-header entries
/// give their name, for a literal with a name reference, and their value,
/// which only CONNECT and https make acceptable. Every other entry below
/// 99 that is not a pseudo-header is a regular field, whose name and value
/// do not matter here. `:status` entries are refused as an unknown
/// pseudo-header would be, and indices above 98 do not exist.
fn entry(index: usize) -> Option<(&'static [u8], &'static [u8])> {
    match index {
        0 => Some((b":authority", b"")),
        1 => Some((b":path", b"/")),
        15 => Some((b":method", b"CONNECT")),
        16..=21 => Some((b":method", b"")),
        22 => Some((b":scheme", b"http")),
        23 => Some((b":scheme", b"https")),
        2..=14 | 29..=62 | 72..=98 => Some((b"", b"")),
        _ => None,
    }
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn byte(&mut self) -> Option<u8> {
        let (&first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(first)
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(taken)
    }

    /// A prefixed integer (RFC 7541, section 5.1) whose first byte is
    /// `first`, with its low `prefix` bits; at most 2^28 - 1 + 2^prefix.
    fn int(&mut self, first: u8, prefix: u32) -> Option<usize> {
        let max = (1 << prefix) - 1;
        let mut value = usize::from(first) & max;
        if value < max {
            return Some(value);
        }
        for shift in (0..28).step_by(7) {
            let next = self.byte()?;
            value += usize::from(next & 0x7f) << shift;
            if next & 0x80 == 0 {
                return Some(value);
            }
        }
        None
    }

    /// A string literal whose length prefix starts at `prefix` bits of
    /// `first`, with the Huffman flag just above it.
    fn string(&mut self, first: u8, prefix: u32) -> Option<Vec<u8>> {
        let len = self.int(first, prefix)?;
        let bytes = self.take(len)?;
        if first >> prefix & 1 == 1 {
            huffman(bytes)
        } else {
            Some(bytes.to_vec())
        }
    }

    /// One field line (RFC 9204, section 4.5) without dynamic references.
    fn line(&mut self, first: u8) -> Option<(Vec<u8>, Vec<u8>)> {
        if first & 0x80 != 0 {
            // Indexed field line; T (0x40) selects the static table.
            (first & 0x40 != 0).then_some(())?;
            let (name, value) = entry(self.int(first, 6)?)?;
            Some((name.to_vec(), value.to_vec()))
        } else if first & 0x40 != 0 {
            // Literal with name reference; T (0x10) selects the static table.
            (first & 0x10 != 0).then_some(())?;
            let (name, _) = entry(self.int(first, 4)?)?;
            let value = self.byte()?;
            Some((name.to_vec(), self.string(value, 7)?))
        } else if first & 0x20 != 0 {
            // Literal with literal name.
            let name = self.string(first, 3)?;
            let value = self.byte()?;
            Some((name, self.string(value, 7)?))
        } else {
            // Post-base forms refer to the dynamic table.
            None
        }
    }
}

/// Decode the canonical Huffman code of RFC 7541, Appendix B: codes of each
/// length are consecutive, in [`SYMBOLS`] order. Refuses EOS and padding
/// that is longer than 7 bits or not all ones.
fn huffman(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(bytes.len() * 8 / 5);
    // The bits of the code read so far, its length, the first code of that
    // length and the index of its symbol.
    let (mut code, mut len, mut first, mut index) = (0u32, 0, 0u32, 0usize);
    for byte in bytes {
        for shift in (0..8).rev() {
            code = code << 1 | u32::from(byte >> shift & 1);
            len += 1;
            let count = u32::from(COUNTS[len]);
            if code - first < count {
                // EOS, the last code, has no entry.
                out.push(*SYMBOLS.get(index + (code - first) as usize)?);
                (code, len, first, index) = (0, 0, 0, 0);
            } else {
                index += count as usize;
                first = (first + count) << 1;
            }
        }
    }
    (len < 8 && code == (1 << len) - 1).then_some(out)
}

/// Symbols ordered by code length, then code.
#[rustfmt::skip]
const SYMBOLS: [u8; 256] = [
    48, 49, 50, 97, 99, 101, 105, 111, 115, 116, 32, 37, 45, 46, 47, 51,
    52, 53, 54, 55, 56, 57, 61, 65, 95, 98, 100, 102, 103, 104, 108, 109,
    110, 112, 114, 117, 58, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76,
    77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 89, 106, 107, 113, 118,
    119, 120, 121, 122, 38, 42, 44, 59, 88, 90, 33, 34, 40, 41, 63, 39,
    43, 124, 35, 62, 0, 36, 64, 91, 93, 126, 94, 125, 60, 96, 123, 92,
    195, 208, 128, 130, 131, 162, 184, 194, 224, 226, 153, 161, 167, 172, 176, 177,
    179, 209, 216, 217, 227, 229, 230, 129, 132, 133, 134, 136, 146, 154, 156, 160,
    163, 164, 169, 170, 173, 178, 181, 185, 186, 187, 189, 190, 196, 198, 228, 232,
    233, 1, 135, 137, 138, 139, 140, 141, 143, 147, 149, 150, 151, 152, 155, 157,
    158, 165, 166, 168, 174, 175, 180, 182, 183, 188, 191, 197, 231, 239, 9, 142,
    144, 145, 148, 159, 171, 206, 215, 225, 236, 237, 199, 207, 234, 235, 192, 193,
    200, 201, 202, 205, 210, 213, 218, 219, 238, 240, 242, 243, 255, 203, 204, 211,
    212, 214, 221, 222, 223, 241, 244, 245, 246, 247, 248, 250, 251, 252, 253, 254,
    2, 3, 4, 5, 6, 7, 8, 11, 12, 14, 15, 16, 17, 18, 19, 20,
    21, 23, 24, 25, 26, 27, 28, 29, 30, 31, 127, 220, 249, 10, 13, 22,
];
/// How many codes have each length in bits.
#[rustfmt::skip]
const COUNTS: [u16; 31] = [
    0, 0, 0, 0, 0, 10, 26, 32, 6, 0, 5, 3, 2, 6, 2, 3,
    0, 0, 0, 3, 8, 13, 26, 29, 12, 4, 15, 19, 29, 0, 4,
];

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7541, Appendix B: each symbol's code and length, EOS last.
    #[rustfmt::skip]
    const CODES: [(u32, u8); 257] = [
        (0x0000_1ff8, 13), (0x007f_ffd8, 23), (0x0fff_ffe2, 28), (0x0fff_ffe3, 28), (0x0fff_ffe4, 28), (0x0fff_ffe5, 28),
        (0x0fff_ffe6, 28), (0x0fff_ffe7, 28), (0x0fff_ffe8, 28), (0x00ff_ffea, 24), (0x3fff_fffc, 30), (0x0fff_ffe9, 28),
        (0x0fff_ffea, 28), (0x3fff_fffd, 30), (0x0fff_ffeb, 28), (0x0fff_ffec, 28), (0x0fff_ffed, 28), (0x0fff_ffee, 28),
        (0x0fff_ffef, 28), (0x0fff_fff0, 28), (0x0fff_fff1, 28), (0x0fff_fff2, 28), (0x3fff_fffe, 30), (0x0fff_fff3, 28),
        (0x0fff_fff4, 28), (0x0fff_fff5, 28), (0x0fff_fff6, 28), (0x0fff_fff7, 28), (0x0fff_fff8, 28), (0x0fff_fff9, 28),
        (0x0fff_fffa, 28), (0x0fff_fffb, 28), (0x0000_0014, 6), (0x0000_03f8, 10), (0x0000_03f9, 10), (0x0000_0ffa, 12),
        (0x0000_1ff9, 13), (0x0000_0015, 6), (0x0000_00f8, 8), (0x0000_07fa, 11), (0x0000_03fa, 10), (0x0000_03fb, 10),
        (0x0000_00f9, 8), (0x0000_07fb, 11), (0x0000_00fa, 8), (0x0000_0016, 6), (0x0000_0017, 6), (0x0000_0018, 6),
        (0x0000_0000, 5), (0x0000_0001, 5), (0x0000_0002, 5), (0x0000_0019, 6), (0x0000_001a, 6), (0x0000_001b, 6),
        (0x0000_001c, 6), (0x0000_001d, 6), (0x0000_001e, 6), (0x0000_001f, 6), (0x0000_005c, 7), (0x0000_00fb, 8),
        (0x0000_7ffc, 15), (0x0000_0020, 6), (0x0000_0ffb, 12), (0x0000_03fc, 10), (0x0000_1ffa, 13), (0x0000_0021, 6),
        (0x0000_005d, 7), (0x0000_005e, 7), (0x0000_005f, 7), (0x0000_0060, 7), (0x0000_0061, 7), (0x0000_0062, 7),
        (0x0000_0063, 7), (0x0000_0064, 7), (0x0000_0065, 7), (0x0000_0066, 7), (0x0000_0067, 7), (0x0000_0068, 7),
        (0x0000_0069, 7), (0x0000_006a, 7), (0x0000_006b, 7), (0x0000_006c, 7), (0x0000_006d, 7), (0x0000_006e, 7),
        (0x0000_006f, 7), (0x0000_0070, 7), (0x0000_0071, 7), (0x0000_0072, 7), (0x0000_00fc, 8), (0x0000_0073, 7),
        (0x0000_00fd, 8), (0x0000_1ffb, 13), (0x0007_fff0, 19), (0x0000_1ffc, 13), (0x0000_3ffc, 14), (0x0000_0022, 6),
        (0x0000_7ffd, 15), (0x0000_0003, 5), (0x0000_0023, 6), (0x0000_0004, 5), (0x0000_0024, 6), (0x0000_0005, 5),
        (0x0000_0025, 6), (0x0000_0026, 6), (0x0000_0027, 6), (0x0000_0006, 5), (0x0000_0074, 7), (0x0000_0075, 7),
        (0x0000_0028, 6), (0x0000_0029, 6), (0x0000_002a, 6), (0x0000_0007, 5), (0x0000_002b, 6), (0x0000_0076, 7),
        (0x0000_002c, 6), (0x0000_0008, 5), (0x0000_0009, 5), (0x0000_002d, 6), (0x0000_0077, 7), (0x0000_0078, 7),
        (0x0000_0079, 7), (0x0000_007a, 7), (0x0000_007b, 7), (0x0000_7ffe, 15), (0x0000_07fc, 11), (0x0000_3ffd, 14),
        (0x0000_1ffd, 13), (0x0fff_fffc, 28), (0x000f_ffe6, 20), (0x003f_ffd2, 22), (0x000f_ffe7, 20), (0x000f_ffe8, 20),
        (0x003f_ffd3, 22), (0x003f_ffd4, 22), (0x003f_ffd5, 22), (0x007f_ffd9, 23), (0x003f_ffd6, 22), (0x007f_ffda, 23),
        (0x007f_ffdb, 23), (0x007f_ffdc, 23), (0x007f_ffdd, 23), (0x007f_ffde, 23), (0x00ff_ffeb, 24), (0x007f_ffdf, 23),
        (0x00ff_ffec, 24), (0x00ff_ffed, 24), (0x003f_ffd7, 22), (0x007f_ffe0, 23), (0x00ff_ffee, 24), (0x007f_ffe1, 23),
        (0x007f_ffe2, 23), (0x007f_ffe3, 23), (0x007f_ffe4, 23), (0x001f_ffdc, 21), (0x003f_ffd8, 22), (0x007f_ffe5, 23),
        (0x003f_ffd9, 22), (0x007f_ffe6, 23), (0x007f_ffe7, 23), (0x00ff_ffef, 24), (0x003f_ffda, 22), (0x001f_ffdd, 21),
        (0x000f_ffe9, 20), (0x003f_ffdb, 22), (0x003f_ffdc, 22), (0x007f_ffe8, 23), (0x007f_ffe9, 23), (0x001f_ffde, 21),
        (0x007f_ffea, 23), (0x003f_ffdd, 22), (0x003f_ffde, 22), (0x00ff_fff0, 24), (0x001f_ffdf, 21), (0x003f_ffdf, 22),
        (0x007f_ffeb, 23), (0x007f_ffec, 23), (0x001f_ffe0, 21), (0x001f_ffe1, 21), (0x003f_ffe0, 22), (0x001f_ffe2, 21),
        (0x007f_ffed, 23), (0x003f_ffe1, 22), (0x007f_ffee, 23), (0x007f_ffef, 23), (0x000f_ffea, 20), (0x003f_ffe2, 22),
        (0x003f_ffe3, 22), (0x003f_ffe4, 22), (0x007f_fff0, 23), (0x003f_ffe5, 22), (0x003f_ffe6, 22), (0x007f_fff1, 23),
        (0x03ff_ffe0, 26), (0x03ff_ffe1, 26), (0x000f_ffeb, 20), (0x0007_fff1, 19), (0x003f_ffe7, 22), (0x007f_fff2, 23),
        (0x003f_ffe8, 22), (0x01ff_ffec, 25), (0x03ff_ffe2, 26), (0x03ff_ffe3, 26), (0x03ff_ffe4, 26), (0x07ff_ffde, 27),
        (0x07ff_ffdf, 27), (0x03ff_ffe5, 26), (0x00ff_fff1, 24), (0x01ff_ffed, 25), (0x0007_fff2, 19), (0x001f_ffe3, 21),
        (0x03ff_ffe6, 26), (0x07ff_ffe0, 27), (0x07ff_ffe1, 27), (0x03ff_ffe7, 26), (0x07ff_ffe2, 27), (0x00ff_fff2, 24),
        (0x001f_ffe4, 21), (0x001f_ffe5, 21), (0x03ff_ffe8, 26), (0x03ff_ffe9, 26), (0x0fff_fffd, 28), (0x07ff_ffe3, 27),
        (0x07ff_ffe4, 27), (0x07ff_ffe5, 27), (0x000f_ffec, 20), (0x00ff_fff3, 24), (0x000f_ffed, 20), (0x001f_ffe6, 21),
        (0x003f_ffe9, 22), (0x001f_ffe7, 21), (0x001f_ffe8, 21), (0x007f_fff3, 23), (0x003f_ffea, 22), (0x003f_ffeb, 22),
        (0x01ff_ffee, 25), (0x01ff_ffef, 25), (0x00ff_fff4, 24), (0x00ff_fff5, 24), (0x03ff_ffea, 26), (0x007f_fff4, 23),
        (0x03ff_ffeb, 26), (0x07ff_ffe6, 27), (0x03ff_ffec, 26), (0x03ff_ffed, 26), (0x07ff_ffe7, 27), (0x07ff_ffe8, 27),
        (0x07ff_ffe9, 27), (0x07ff_ffea, 27), (0x07ff_ffeb, 27), (0x0fff_fffe, 28), (0x07ff_ffec, 27), (0x07ff_ffed, 27),
        (0x07ff_ffee, 27), (0x07ff_ffef, 27), (0x07ff_fff0, 27), (0x03ff_ffee, 26), (0x3fff_ffff, 30),
    ];

    fn encode(text: &[u8]) -> Vec<u8> {
        let (mut bits, mut len) = (0u64, 0);
        let mut out = Vec::new();
        for &byte in text {
            let (code, n) = CODES[usize::from(byte)];
            bits = bits << n | u64::from(code);
            len += n;
            while len >= 8 {
                len -= 8;
                out.push(u8::try_from((bits >> len) & 0xff).unwrap());
            }
        }
        if len > 0 {
            out.push(u8::try_from((bits << (8 - len) | 0xff >> len) & 0xff).unwrap());
        }
        out
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    // spec: LP-20-R25
    #[test]
    fn huffman_decodes_every_symbol() {
        for byte in 0..=255u8 {
            let text = [byte, b'a', byte, byte];
            assert_eq!(huffman(&encode(&text)), Some(text.to_vec()), "{byte}");
        }
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(huffman(&encode(&all)), Some(all));
        assert_eq!(huffman(b""), Some(Vec::new()));
    }

    // spec: LP-20-R25
    #[test]
    fn huffman_matches_rfc_7541_examples() {
        // Appendix C.4.1 and C.6.1.
        assert_eq!(
            huffman(&hex("f1e3c2e5f23a6ba0ab90f4ff")),
            Some(b"www.example.com".to_vec())
        );
        assert_eq!(
            huffman(&hex("d07abe941054d444a8200595040b8166e082a62d1bff")),
            Some(b"Mon, 21 Oct 2013 20:13:21 GMT".to_vec())
        );
    }

    // spec: LP-20-R25
    #[test]
    fn huffman_refuses_bad_padding_and_eos() {
        // "0" is 00000 (5 bits): three padding bits of ones are fine, zeros
        // or a whole byte of padding are not.
        assert_eq!(huffman(&[0b0000_0111]), Some(b"0".to_vec()));
        assert_eq!(huffman(&[0b0000_0000]), None);
        assert_eq!(huffman(&[0b0000_0110]), None);
        assert_eq!(huffman(&[0b0000_0111, 0xff]), None);
        assert_eq!(huffman(&[0xff]), None);
        // EOS: 30 ones, then two bits of padding.
        assert_eq!(huffman(&[0xff, 0xff, 0xff, 0xff]), None);
        // Seven bits of padding after five codes of five bits, nine after three.
        assert_eq!(huffman(&[0, 0, 0, 0x7f]), Some(b"00000".to_vec()));
        assert_eq!(huffman(&[0, 0x01, 0xff]), None);
    }

    fn section(lines: &[&[u8]]) -> Vec<u8> {
        [&[0x00, 0x00][..], &lines.concat()].concat()
    }

    /// The length of a string short enough for a one-byte prefix.
    fn short(text: &[u8]) -> u8 {
        u8::try_from(text.len()).unwrap()
    }

    /// A literal with a static name reference, not Huffman-coded.
    fn named(index: u8, value: &[u8]) -> Vec<u8> {
        [&[0x50 | index, short(value)][..], value].concat()
    }

    /// A literal with a literal name, both not Huffman-coded.
    fn literal(name: &[u8], value: &[u8]) -> Vec<u8> {
        let head: Vec<u8> = if name.len() < 7 {
            vec![0x20 | short(name)]
        } else {
            vec![0x27, short(&name[7..])]
        };
        [&head[..], name, &[short(value)], value].concat()
    }

    /// What a browser sends: static entries 15 (CONNECT) and 23 (https),
    /// the authority and path by name reference, `:protocol` as a literal,
    /// then regular fields.
    fn connect(path: &[u8]) -> Vec<Vec<u8>> {
        vec![
            vec![0xc0 | 0x0f],
            literal(b":protocol", b"webtransport"),
            vec![0xc0 | 0x17],
            named(0, b"127.0.0.1:4433"),
            named(1, path),
            literal(b"origin", b"https://example.test"),
            vec![0xc0 | 0x3f, 31], // static entry 94: user-agent
        ]
    }

    fn lines(lines: &[Vec<u8>]) -> Vec<u8> {
        section(&lines.iter().map(Vec::as_slice).collect::<Vec<_>>())
    }

    // spec: LP-20-R24
    #[test]
    fn accepts_the_session_connect() {
        assert!(is_session(&lines(&connect(b"/love/1"))));
        // Huffman-coded values and names, as browsers send them.
        let mut huffed = connect(b"/love/1");
        let value = encode(b"webtransport");
        huffed[1] = [
            &[0x28 | 7, 0][..],
            &encode(b":protocol"),
            &[0x80 | short(&value)],
            &value,
        ]
        .concat();
        assert_eq!(encode(b":protocol").len(), 7);
        let path = encode(b"/love/1");
        huffed[4] = [&[0x51, 0x80 | short(&path)][..], &path].concat();
        assert!(is_session(&lines(&huffed)));
        // A literal may take its name from any `:method` or `:scheme`
        // entry: 17 (GET) and 22 (http) here.
        let mut renamed = connect(b"/love/1");
        renamed[0] = [&[0x5f, 17 - 15, 7][..], b"CONNECT"].concat();
        renamed[2] = [&[0x5f, 22 - 15, 5][..], b"https"].concat();
        assert!(is_session(&lines(&renamed)));
        // The N bit (never index) changes nothing.
        let mut never = connect(b"/love/1");
        never[3][0] |= 0x20;
        never[1][0] |= 0x10;
        assert!(is_session(&lines(&never)));
    }

    // spec: LP-20-R24
    #[test]
    fn refuses_other_requests() {
        let other = |index: usize, line: Vec<u8>| {
            let mut fields = connect(b"/love/1");
            fields[index] = line;
            is_session(&lines(&fields))
        };
        assert!(!is_session(&lines(&connect(b"/love/2"))));
        assert!(!is_session(&lines(&connect(b"/"))));
        assert!(!other(4, vec![0xc0 | 0x01])); // :path /
        assert!(!other(0, vec![0xc0 | 0x11])); // :method GET
        assert!(!other(0, named(2, b"CONNECT"))); // static entry 2 is age
        assert!(!other(1, literal(b":protocol", b"websocket")));
        assert!(!other(2, vec![0xc0 | 0x16])); // :scheme http
        assert!(!other(0, [&[0x5f, 17 - 15, 3][..], b"GET"].concat())); // :method GET by name
        assert!(!other(5, vec![0xc0 | 0x19])); // :status 200
        assert!(!other(5, vec![0xc0 | 0x3f, 63 - 63])); // :status 100
        // Each pseudo-header is needed once.
        for index in 0..5 {
            let mut fields = connect(b"/love/1");
            fields.remove(index);
            assert!(!is_session(&lines(&fields)), "{index}");
            let mut fields = connect(b"/love/1");
            fields.insert(index, fields[index].clone());
            assert!(!is_session(&lines(&fields)), "{index}");
        }
        // Pseudo-headers come first; unknown or response ones are refused.
        let mut late = connect(b"/love/1");
        late.swap(4, 5);
        assert!(!is_session(&lines(&late)));
        assert!(!other(6, literal(b":other", b"")));
        assert!(!other(6, vec![0xc0 | 0x19])); // :status 200
        assert!(!other(6, vec![0xc0 | 0x3f, 0])); // :status 100
    }

    // spec: LP-20-R25
    #[test]
    fn refuses_dynamic_references_and_malformed_sections() {
        let fields = connect(b"/love/1");
        let valid = lines(&fields);
        // Required Insert Count must be 0; Base may be anything.
        let mut count = valid.clone();
        count[0] = 1;
        assert!(!is_session(&count));
        let mut base = valid.clone();
        base[1] = 0x85;
        assert!(is_session(&base));
        let mut base = valid.clone();
        base[1] = 0x7f;
        base.insert(2, 0x01);
        assert!(is_session(&base));
        let other = |index: usize, line: Vec<u8>| {
            let mut fields = connect(b"/love/1");
            fields[index] = line;
            is_session(&lines(&fields))
        };
        assert!(!other(0, vec![0x80 | 0x0f])); // dynamic indexed
        assert!(!other(3, [&[0x40][..], &named(0, b"a")[1..]].concat())); // dynamic name
        assert!(!other(0, vec![0x10])); // post-base indexed
        assert!(!other(0, vec![0x00, 0x00])); // post-base name reference
        // Post-base forms are refused even where their bytes would read as a
        // literal field `x: y`, which is accepted with the literal-name
        // pattern (0x20).
        let trailing = |first: u8| is_session(&[&valid[..], &[first, b'x', 0x01, b'y']].concat());
        assert!(trailing(0x21));
        assert!(!trailing(0x01)); // post-base name reference
        assert!(!trailing(0x11)); // post-base indexed
        assert!(!other(6, vec![0xc0 | 0x3f, 36])); // static entry 99 does not exist
        assert!(!other(6, [&[0x5f, 84][..], &[0]].concat())); // nor by name
        assert!(!other(6, vec![0x5f])); // a truncated name index
        // Truncated anywhere before the last pseudo-header ends, or inside
        // a regular field.
        for len in 0..lines(&fields[..5]).len() {
            assert!(!is_session(&valid[..len]), "{len}");
        }
        assert!(!is_session(&valid[..valid.len() - 1]));
        assert!(!is_session(&[0xff]));
        assert!(!is_session(&[0x00, 0x7f]));
        // A bad Huffman string.
        assert!(!other(1, [&[0x29, 0xff][..], &[0x00]].concat()));
    }

    #[test]
    fn integers_follow_rfc_7541() {
        // Appendix C.1: 10 in a 5-bit prefix, 1337 in a 5-bit prefix, 42 in 8.
        assert_eq!(Cursor(&[]).int(0x0a, 5), Some(10));
        assert_eq!(Cursor(&[0x9a, 0x0a]).int(0x1f, 5), Some(1337));
        assert_eq!(Cursor(&[]).int(42, 8), Some(42));
        assert_eq!(Cursor(&[0x00]).int(0x1f, 5), Some(31));
        // Four continuation bytes at most.
        let max = Cursor(&[0xff, 0xff, 0xff, 0x7f]).int(0x1f, 5);
        assert_eq!(max, Some(31 + (1 << 28) - 1));
        assert_eq!(Cursor(&[0xff, 0xff, 0xff, 0xff, 0x00]).int(0x1f, 5), None);
        assert_eq!(Cursor(&[0x80]).int(0x1f, 5), None);
    }

    fn varint(bytes: &mut &[u8]) -> u64 {
        let len = 1 << (bytes[0] >> 6);
        let mut value = u64::from(bytes[0] & 0x3f);
        for &byte in &bytes[1..len] {
            value = value << 8 | u64::from(byte);
        }
        *bytes = &bytes[len..];
        value
    }

    // spec: LP-20-R24
    #[test]
    fn control_and_response_frames() {
        let mut control = &CONTROL[..];
        assert_eq!(varint(&mut control), 0x00); // control stream
        assert_eq!(varint(&mut control), 0x04); // SETTINGS
        assert_eq!(varint(&mut control), 12);
        let mut settings = Vec::new();
        while !control.is_empty() {
            settings.push((varint(&mut control), varint(&mut control)));
        }
        assert_eq!(
            settings,
            [(0x06, 4096), (0x08, 1), (0x33, 1), (0x2b60_3742, 1)]
        );
        let mut response = &ACCEPTED[..];
        assert_eq!(varint(&mut response), 0x01); // HEADERS
        assert_eq!(varint(&mut response), 3);
        // No dynamic table, then static entry 25, `:status: 200`.
        assert_eq!(response, [0x00, 0x00, 0xc0 | 0x19]);
    }
}
