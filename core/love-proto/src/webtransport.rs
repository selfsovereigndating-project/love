//! LP-20 browser carriers: the outer WebTransport certificate, which every
//! party derives from an anchor's endpoint key and a seven-day window
//! (LP-20-R20, LP-20-R21). Its private key is public by construction: the
//! outer session is a carrier, and the inner TLS session authenticates.
pub mod request;

use love_crypto::{
    hash::{blake3_derive_key, sha256},
    sig::{ClassicalSigner, Curve, SoftwareEcdsa},
};

/// Length of a certificate window in seconds (seven days).
pub const PERIOD: u64 = 604_800;
/// Validity added before and after a window, for clock skew (one day).
pub const MARGIN: u64 = 86_400;
/// The last window whose certificate expires by 9999-12-31T23:59:59Z.
pub const LAST_WINDOW: u64 = 418_984;

const CONTEXT: &str = "love 2026-12-24 webtransport certificate key";
const ECDSA_SHA256: [u8; 12] = [
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
];
const NAME: [u8; 17] = [
    0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, b'l', b'o', b'v',
    b'e',
];
const SPKI: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
const VERSION_3: [u8; 5] = [0xa0, 0x03, 0x02, 0x01, 0x02];
// One non-critical subjectAltName, dNSName "love". Browsers ignore its value
// with certificate hashes, but Chromium refuses a certificate without one.
const EXTENSIONS: [u8; 21] = [
    0xa3, 0x13, 0x30, 0x11, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x08, 0x30, 0x06, 0x82,
    0x04, b'l', b'o', b'v', b'e',
];

/// A derived outer certificate and its P-256 private key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    /// The window it belongs to; also its serial number.
    pub window: u64,
    /// DER-encoded X.509 v3 certificate.
    pub der: Vec<u8>,
    /// Big-endian P-256 scalar. Public by design: anyone can derive it.
    pub key: [u8; 32],
}

impl Certificate {
    /// SHA-256 of the DER bytes, as a browser's `serverCertificateHashes`
    /// entry carries it.
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        sha256(&self.der)
    }
}

/// The window that contains Unix time `unix` (seconds).
#[must_use]
pub const fn window(unix: u64) -> u64 {
    unix / PERIOD
}

/// LP-20-R20. The certificate of `window` for the anchor whose Ed25519
/// endpoint key is `endpoint`; `None` for window 0 and after [`LAST_WINDOW`].
#[must_use]
pub fn certificate(endpoint: &[u8; 32], window: u64) -> Option<Certificate> {
    if window == 0 || window > LAST_WINDOW {
        return None;
    }
    // At most 256 candidates; each fails with probability about 2^-32.
    (0..=u8::MAX)
        .find_map(|counter| {
            let mut material = [0; 41];
            material[..32].copy_from_slice(endpoint);
            material[32..40].copy_from_slice(&window.to_be_bytes());
            material[40] = counter;
            let key = blake3_derive_key(CONTEXT, &material);
            SoftwareEcdsa::from_scalar(Curve::P256, &key)
                .ok()
                .map(|signer| (key, signer))
        })
        .and_then(|(key, signer)| {
            let tbs = tbs(window, &signer.public_key());
            // Deterministic (RFC 6979) and normalized to low S.
            signer.sign(&tbs).ok().map(|signature| {
                let mut bits = vec![0];
                bits.extend_from_slice(&signature);
                let der = tlv(
                    0x30,
                    &[tbs, ECDSA_SHA256.to_vec(), tlv(0x03, &bits)].concat(),
                );
                Certificate { window, der, key }
            })
        })
}

/// LP-20-R21. The hashes a browser offers at Unix time `unix`: windows
/// before, at and after its own, in that order, skipping undefined ones.
#[must_use]
pub fn hashes(endpoint: &[u8; 32], unix: u64) -> Vec<[u8; 32]> {
    let now = window(unix);
    (now.saturating_sub(1)..=now.saturating_add(1))
        .filter_map(|w| certificate(endpoint, w))
        .map(|cert| cert.hash())
        .collect()
}

fn tbs(window: u64, point: &[u8]) -> Vec<u8> {
    let not_before = window * PERIOD - MARGIN;
    let not_after = (window + 1) * PERIOD + MARGIN;
    let validity = tlv(0x30, &[time(not_before), time(not_after)].concat());
    tlv(
        0x30,
        &[
            &VERSION_3[..],
            &integer(window),
            &ECDSA_SHA256,
            &NAME,
            &validity,
            &NAME,
            &SPKI,
            point,
            &EXTENSIONS,
        ]
        .concat(),
    )
}

/// DER tag, definite length and contents; contents stay below 64 KiB.
fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len().to_be_bytes();
    let mut out = vec![tag];
    match body.len() {
        0..=127 => out.push(len[len.len() - 1]),
        128..=255 => out.extend_from_slice(&[0x81, len[len.len() - 1]]),
        _ => out.extend_from_slice(&[0x82, len[len.len() - 2], len[len.len() - 1]]),
    }
    out.extend_from_slice(body);
    out
}

/// Minimal DER INTEGER of a positive value.
fn integer(value: u64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let skip = bytes.iter().take_while(|&&b| b == 0).count().min(7);
    let mut body = Vec::with_capacity(9);
    if bytes[skip] >= 0x80 {
        body.push(0);
    }
    body.extend_from_slice(&bytes[skip..]);
    tlv(0x02, &body)
}

/// `UTCTime` through 2049, `GeneralizedTime` from 2050 (RFC 5280 §4.1.2.5).
fn time(unix: u64) -> Vec<u8> {
    let secs = unix % 86_400;
    // Civil date from days since 1970-01-01 in the proleptic Gregorian
    // calendar, counted in 400-year eras that start on 1 March.
    let z = unix / 86_400 + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = era * 400 + yoe + u64::from(month <= 2);
    let rest = format!(
        "{month:02}{day:02}{:02}{:02}{:02}Z",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    );
    if year < 2050 {
        tlv(0x17, format!("{:02}{rest}", year % 100).as_bytes())
    } else {
        tlv(0x18, format!("{year:04}{rest}").as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use love_crypto::sig::ecdsa_verify;
    use x509_cert::{Certificate as X509, der::Decode};

    const ENDPOINT: [u8; 32] = [7; 32];

    #[test]
    fn der_lengths_and_integers() {
        assert_eq!(tlv(4, &[0; 127])[..2], [4, 127]);
        assert_eq!(tlv(4, &[0; 128])[..3], [4, 0x81, 128]);
        assert_eq!(tlv(4, &[0; 255])[..3], [4, 0x81, 255]);
        assert_eq!(tlv(4, &[0; 256])[..4], [4, 0x82, 1, 0]);
        assert_eq!(tlv(4, &vec![0; 65_535])[..4], [4, 0x82, 0xff, 0xff]);
        assert_eq!(integer(1), [2, 1, 1]);
        assert_eq!(integer(0x7f), [2, 1, 0x7f]);
        assert_eq!(integer(0x80), [2, 2, 0, 0x80]);
        assert_eq!(integer(0x100), [2, 2, 1, 0]);
        assert_eq!(integer(0), [2, 1, 0]);
        assert_eq!(
            integer(u64::MAX),
            [2, 9, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
        );
    }

    #[test]
    fn times_switch_encoding_in_2050() {
        assert_eq!(time(0), b"\x17\x0d700101000000Z");
        // 2000-02-29T23:59:59Z and 2000-03-01T00:00:00Z: a leap year by the 400 rule.
        assert_eq!(time(951_868_799), b"\x17\x0d000229235959Z");
        assert_eq!(time(951_868_800), b"\x17\x0d000301000000Z");
        assert_eq!(time(2_524_607_999), b"\x17\x0d491231235959Z");
        assert_eq!(time(2_524_608_000), b"\x18\x0f20500101000000Z");
        // 2100 is not a leap year: 28 February is followed by 1 March.
        assert_eq!(time(4_107_542_399), b"\x18\x0f21000228235959Z");
        assert_eq!(time(4_107_542_400), b"\x18\x0f21000301000000Z");
        assert_eq!(time(253_402_300_799), b"\x18\x0f99991231235959Z");
        // The last day of a leap year and of a common year, and mid-month.
        assert_eq!(time(978_264_000), b"\x17\x0d001231120000Z");
        assert_eq!(time(1_009_843_199), b"\x17\x0d011231235959Z");
        assert_eq!(time(1_798_113_600), b"\x17\x0d261224120000Z");
        assert_eq!(time(1_784_116_800), b"\x17\x0d260715120000Z");
    }

    // spec: LP-20-R20
    #[test]
    fn certificate_parses_and_is_self_signed() {
        let cert = certificate(&ENDPOINT, 2939).unwrap();
        assert_eq!(certificate(&ENDPOINT, 2939), Some(cert.clone()));
        let parsed = X509::from_der(&cert.der).unwrap();
        let tbs = parsed.tbs_certificate();
        assert_eq!(tbs.version(), x509_cert::Version::V3);
        assert_eq!(tbs.serial_number().as_bytes(), [0x0b, 0x7b]);
        let extensions = tbs.extensions().unwrap();
        assert_eq!(extensions.len(), 1);
        assert_eq!(extensions[0].extn_id.to_string(), "2.5.29.17");
        assert!(!extensions[0].critical);
        assert_eq!(extensions[0].extn_value.as_bytes(), b"\x30\x06\x82\x04love");
        let validity = tbs.validity();
        let start = validity.not_before.to_unix_duration().as_secs();
        let end = validity.not_after.to_unix_duration().as_secs();
        assert_eq!(start, 2939 * PERIOD - MARGIN);
        assert_eq!(end - start, PERIOD + 2 * MARGIN);
        assert!(end - start <= 14 * 86_400);
        let point = tbs.subject_public_key_info().subject_public_key.raw_bytes();
        let signer = SoftwareEcdsa::from_scalar(Curve::P256, &cert.key).unwrap();
        assert_eq!(point, signer.public_key());
        let tbs_der = cert.der[4..4 + 3 + usize::from(cert.der[6])].to_vec();
        let signature = parsed.signature().raw_bytes();
        assert_eq!(
            ecdsa_verify(Curve::P256, point, &tbs_der, signature),
            Ok(())
        );
        assert_ne!(certificate(&[8; 32], 2939).unwrap().key, cert.key);
        assert_ne!(certificate(&ENDPOINT, 2940).unwrap().key, cert.key);
    }

    // spec: LP-20-R20
    #[test]
    fn windows_outside_the_range_have_no_certificate() {
        // LAST_WINDOW is the last window whose notAfter fits in 9999.
        let end = 253_402_300_799;
        assert!((LAST_WINDOW + 1) * PERIOD + MARGIN <= end);
        assert!((LAST_WINDOW + 2) * PERIOD + MARGIN > end);
        assert_eq!(certificate(&ENDPOINT, 0), None);
        assert_eq!(certificate(&ENDPOINT, LAST_WINDOW + 1), None);
        let last = certificate(&ENDPOINT, LAST_WINDOW).unwrap();
        let parsed = X509::from_der(&last.der).unwrap();
        let end = parsed.tbs_certificate().validity().not_after;
        assert!(end.to_unix_duration().as_secs() <= 253_402_300_799);
        assert!(certificate(&ENDPOINT, 1).is_some());
    }

    // spec: LP-20-R21
    #[test]
    fn browsers_offer_three_adjacent_windows() {
        let at = |w: u64| certificate(&ENDPOINT, w).unwrap().hash();
        let now = 2939 * PERIOD + 5;
        assert_eq!(window(now), 2939);
        assert_eq!(hashes(&ENDPOINT, now), [at(2938), at(2939), at(2940)]);
        assert_eq!(hashes(&ENDPOINT, 3), [at(1)]);
        assert_eq!(hashes(&ENDPOINT, PERIOD), [at(1), at(2)]);
        assert_eq!(hashes(&ENDPOINT, u64::MAX), Vec::<[u8; 32]>::new());
        let last = LAST_WINDOW * PERIOD;
        assert_eq!(
            hashes(&ENDPOINT, last),
            [at(LAST_WINDOW - 1), at(LAST_WINDOW)]
        );
        assert_eq!(at(2939), sha256(&certificate(&ENDPOINT, 2939).unwrap().der));
    }
}
