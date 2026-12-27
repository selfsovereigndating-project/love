//! Synthetic documents and mock registration on test networks (LP-31 §6,
//! LP-33-R23, PLAN §8.5).
//!
//! A test network's genesis lists a **test CSCA** whose private key is
//! public: its P-256 scalar is BLAKE3 of [`TEST_CSCA_SEED`], so anyone can
//! issue test documents, which is the point. [`issue`] makes a document the
//! way a state would, in the formats of ICAO Doc 9303: a document signer
//! (DSC) certificate from the CSCA, a DG1 holding a TD3 machine-readable
//! zone with the tester's birth date and generated name, and an SOD (a CMS
//! `SignedData` over the `LDSSecurityObject`) signed by the DSC.
//!
//! Until the real registration proof lands (P1.ZK.3), a mock network
//! (`registration: 1`) carries the chain itself in the clear as the proof
//! ([`MOCK_SYS`]), and [`verify`] checks what `π_reg` will prove: the chain
//! to a test CSCA of the genesis, the SOD signature, the DG1 hash, age at
//! least 18, expiry and the document nullifier. That is not zero knowledge,
//! which is acceptable only because the document is synthetic. Mainnet
//! refuses mock registration (LP-33-R20), and [`request`] refuses to make
//! one for it.

use der::{
    AnyRef, Decode, Encode, Sequence, Tag, TagNumber, Tagged,
    asn1::{Any, ObjectIdentifier, OctetString, SetOfVec},
};
use love_crypto::{
    hash::{blake3, sha256},
    sig::{ClassicalSigner, Curve, SoftwareEcdsa, ecdsa_verify},
};
use love_proto::{
    Record,
    records::{Digest, Header, MockReg, NetworkId, Proof, Registration, Timestamp},
    schema::Bytes,
};
use x509_cert::Certificate;

use crate::{
    network::{Kind, Network},
    registry::Entry,
};

/// The public seed of the test CSCA's key (LP-33-R23).
pub const TEST_CSCA_SEED: &[u8] = b"love/testnet/csca/v1";

/// The proof-system identifier of a mock `π_reg`: the chain in the clear.
pub const MOCK_SYS: u64 = 0;

/// The issuing state and nationality of every synthetic document: ICAO's
/// specimen code.
pub const ISSUER: &str = "UTO";

/// The name field of every synthetic document's MRZ (LP-31-R17).
pub const NAME: &str = "TESTER<<SYNTHETIC";

/// How long a synthetic document is valid, in years.
pub const VALID_YEARS: u16 = 5;

/// The characters of a document number.
const ALPHABET: &[u8; 36] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";

/// The characters an MRZ may hold.
const MRZ_CHARS: &[u8; 37] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ<";

/// The tags in front of the MRZ in `EF.DG1`.
const DG1_PREFIX: [u8; 5] = [0x61, 0x5b, 0x5f, 0x1f, 0x58];

/// The common name of the test CSCA.
const CSCA_CN: &str = "Love test CSCA";

/// 2026-01-01 and 2049-12-31, the test CSCA's validity.
const CSCA_FROM: u64 = 1_767_225_600;
const CSCA_TO: u64 = 2_524_521_600;

/// A calendar date.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Date {
    /// The year.
    pub year: u16,
    /// The month, 1 to 12.
    pub month: u8,
    /// The day of the month, from 1.
    pub day: u8,
}

impl Date {
    /// The date of a timestamp, in UTC.
    #[must_use]
    pub fn of(t: Timestamp) -> Self {
        Self::from_days(i64::try_from(t / 86_400).unwrap_or_default())
    }

    /// Midnight UTC at the start of this date; 0 for dates before 1970.
    #[must_use]
    pub fn timestamp(self) -> Timestamp {
        u64::try_from(self.days()).map_or(0, |d| d * 86_400)
    }

    /// Whether this is a real date from 1900 on.
    #[must_use]
    pub fn is_valid(self) -> bool {
        (1..=12).contains(&self.month)
            && self.day >= 1
            && self.year >= 1900
            && Self::from_days(self.days()) == self
    }

    /// Days since 1970-01-01 (Howard Hinnant's `days_from_civil`).
    fn days(self) -> i64 {
        let y = i64::from(self.year) - i64::from(self.month <= 2);
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let m = i64::from(self.month);
        let mp = if m > 2 { m - 3 } else { m + 9 };
        let doy = (153 * mp + 2) / 5 + i64::from(self.day) - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    /// The date `days` after 1970-01-01 (Howard Hinnant's `civil_from_days`).
    fn from_days(days: i64) -> Self {
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + i64::from(month <= 2);
        Self {
            year: u16::try_from(year).unwrap_or(u16::MAX),
            month: u8::try_from(month).unwrap_or(0),
            day: u8::try_from(day).unwrap_or(0),
        }
    }

    /// The same day `years` later; 29 February becomes 1 March.
    fn plus_years(self, years: u16) -> Self {
        let d = Self {
            year: self.year + years,
            ..self
        };
        if d.is_valid() {
            d
        } else {
            Self {
                year: d.year,
                month: 3,
                day: 1,
            }
        }
    }

    /// Whether someone born on `self` is at least 18 on `today`.
    fn adult_on(self, today: Self) -> bool {
        self.plus_years(18) <= today
    }

    fn yymmdd(self) -> String {
        format!("{:02}{:02}{:02}", self.year % 100, self.month, self.day)
    }
}

/// Why a synthetic document cannot be issued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueError {
    /// The birth date is not a real date, or is in the future.
    BirthDate,
    /// The holder is under 18.
    Underage,
    /// The holder's birth year is 100 or more years before the expiry year:
    /// the MRZ's two-digit years could not tell them apart from a child
    /// before the document expires.
    TooOld,
    /// A key is not a P-256 key.
    KeyType,
    /// Signing failed.
    Crypto,
}

impl From<love_crypto::Error> for IssueError {
    fn from(_: love_crypto::Error) -> Self {
        Self::Crypto
    }
}

/// Why a mock registration is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockError {
    /// The network is mainnet: it refuses mock registration (LP-33-R20).
    Mainnet,
    /// The network's genesis does not select mock registration.
    NotMock,
    /// The record is for another network.
    WrongNetwork,
    /// The proof is not a mock `π_reg`, or the record reveals an issuer.
    Proof,
    /// The mock proof or the DSC is malformed.
    Encoding,
    /// The DSC does not chain to a test CSCA of the genesis.
    Chain,
    /// The DSC's signature does not bind the proof to this network,
    /// commitment, document nullifier and epoch.
    Binding,
    /// The SOD is malformed, or its signature or digests do not check out.
    Sod,
    /// The DG1 is not the one the SOD covers, or its MRZ is malformed.
    Dg1,
    /// The holder is under 18.
    Underage,
    /// The document has expired.
    Expired,
    /// The document nullifier is not the document's.
    NDoc,
    /// Signing the binding failed (when requesting).
    Signing,
}

/// A synthetic document: what the app keeps after [`issue`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Synthetic {
    /// The document signer certificate (DER).
    pub dsc: Vec<u8>,
    /// The document security object, `EF.SOD` (tag `77`).
    pub sod: Vec<u8>,
    /// Data group 1, `EF.DG1` (tag `61`).
    pub dg1: Vec<u8>,
    /// The holder's data, as the MRZ carries it.
    pub doc: Document,
}

/// The data a registration proves about a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    /// The document number, 9 characters.
    pub number: String,
    /// The holder's birth date.
    pub birth: Date,
    /// The expiry date.
    pub expiry: Date,
    /// The name field of the MRZ, `SURNAME<<GIVEN`, without trailing filler.
    pub name: String,
}

const ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const PRIME256V1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const LDS_SECURITY_OBJECT: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.23.136.1.1.1");
const CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const COUNTRY: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.6");
const ORGANIZATION: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.10");
const COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");

// DER encoding. Everything issued here is built from these helpers, which
// cannot fail: the only fallible step of issuing is signing.

/// A DER element: tag, definite length, contents.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let n = content.len().to_be_bytes();
    let [.., b1, b0] = n;
    let mut out = vec![tag];
    match content.len() {
        0..=0x7f => out.push(b0),
        0x80..=0xff => out.extend([0x81, b0]),
        _ => out.extend([0x82, b1, b0]),
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// A SET OF: DER sorts the elements by their encoding.
fn set_content(parts: &[&[u8]]) -> Vec<u8> {
    let mut v = parts.to_vec();
    v.sort_unstable();
    v.concat()
}

fn set(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x31, &set_content(parts))
}

fn oid(o: &ObjectIdentifier) -> Vec<u8> {
    tlv(0x06, o.as_bytes())
}

/// A non-negative INTEGER from big-endian bytes without leading zeros.
fn int(be: &[u8]) -> Vec<u8> {
    let pad = be.first().is_some_and(|b| b & 0x80 != 0);
    tlv(0x02, &[&[0][..usize::from(pad)], be].concat())
}

fn octets(b: &[u8]) -> Vec<u8> {
    tlv(0x04, b)
}

fn bits(b: &[u8]) -> Vec<u8> {
    tlv(0x03, &[&[0], b].concat())
}

/// An `AlgorithmIdentifier` without parameters.
fn alg(o: &ObjectIdentifier) -> Vec<u8> {
    seq(&[&oid(o)])
}

/// A `UTCTime` at midnight UTC.
fn utc(t: Timestamp) -> Vec<u8> {
    let d = Date::of(t);
    tlv(0x17, format!("{}000000Z", d.yymmdd()).as_bytes())
}

/// `C=ZZ, O=Love, CN=<cn>`.
fn name(cn: &str) -> Vec<u8> {
    let rdn =
        |o: &ObjectIdentifier, tag: u8, v: &str| set(&[&seq(&[&oid(o), &tlv(tag, v.as_bytes())])]);
    seq(&[
        &rdn(&COUNTRY, 0x13, "ZZ"),
        &rdn(&ORGANIZATION, 0x0c, "Love"),
        &rdn(&COMMON_NAME, 0x0c, cn),
    ])
}

/// An uncompressed P-256 point as a `SubjectPublicKeyInfo`.
fn spki(point: &[u8]) -> Vec<u8> {
    seq(&[
        &seq(&[&oid(&EC_PUBLIC_KEY), &oid(&PRIME256V1)]),
        &bits(point),
    ])
}

/// The fields of a certificate that vary.
struct CertSpec<'a> {
    serial: &'a [u8],
    subject: &'a str,
    from: Timestamp,
    to: Timestamp,
    point: &'a [u8],
    ca: bool,
}

/// A signed X.509 v3 certificate issued by the test CSCA's name.
fn certificate(c: &CertSpec<'_>, signer: &dyn ClassicalSigner) -> Result<Vec<u8>, IssueError> {
    // basicConstraints, critical: cA true, path length 0.
    let ext = seq(&[
        &oid(&BASIC_CONSTRAINTS),
        &tlv(0x01, &[0xff]),
        &octets(&seq(&[&tlv(0x01, &[0xff]), &int(&[0])])),
    ]);
    let exts = if c.ca {
        tlv(0xa3, &seq(&[&ext]))
    } else {
        Vec::new()
    };
    let tbs = seq(&[
        &tlv(0xa0, &int(&[2])),
        &int(c.serial),
        &alg(&ECDSA_SHA256),
        &name(CSCA_CN),
        &seq(&[&utc(c.from), &utc(c.to)]),
        &name(c.subject),
        &spki(c.point),
        &exts,
    ]);
    let sig = signer.sign(&tbs)?;
    Ok(seq(&[&tbs, &alg(&ECDSA_SHA256), &bits(&sig)]))
}

/// The test CSCA's signing key (LP-33-R23).
///
/// # Errors
/// Never in practice: the seed's hash is a valid P-256 scalar.
pub fn test_csca_key() -> Result<SoftwareEcdsa, love_crypto::Error> {
    SoftwareEcdsa::from_scalar(Curve::P256, &blake3(TEST_CSCA_SEED))
}

/// A self-signed CSCA certificate as LP-33-R23 describes, for `key`: with
/// [`test_csca_key`] it is the test CSCA, the same in every implementation
/// (ECDSA nonces are deterministic, RFC 6979).
///
/// # Errors
/// [`IssueError::KeyType`] for a key that is not P-256, or
/// [`IssueError::Crypto`] if signing fails.
pub fn csca_certificate(key: &dyn ClassicalSigner) -> Result<Vec<u8>, IssueError> {
    p256(key)?;
    certificate(
        &CertSpec {
            serial: &[1],
            subject: CSCA_CN,
            from: CSCA_FROM,
            to: CSCA_TO,
            point: &key.public_key(),
            ca: true,
        },
        key,
    )
}

/// The test CSCA's certificate (DER), as LP-33-R23 publishes it.
///
/// # Errors
/// Never in practice; as [`csca_certificate`].
pub fn test_csca() -> Result<Vec<u8>, IssueError> {
    test_csca_key()
        .map_err(IssueError::from)
        .and_then(|k| csca_certificate(&k))
}

fn p256(key: &dyn ClassicalSigner) -> Result<(), IssueError> {
    if key.curve() == Curve::P256 {
        Ok(())
    } else {
        Err(IssueError::KeyType)
    }
}

/// The ICAO Doc 9303 check digit of an MRZ field.
#[must_use]
pub fn check_digit(field: &str) -> char {
    let sum: u32 = field
        .bytes()
        .zip([7u32, 3, 1].iter().cycle())
        .map(|(b, w)| {
            // 0 to 9 for digits, 10 to 35 for letters, 0 for filler.
            let v = ALPHABET.iter().position(|c| *c == b).unwrap_or(0);
            u32::try_from(v).unwrap_or(0) * w
        })
        .sum();
    char::from(b'0' + u8::try_from(sum % 10).unwrap_or(0))
}

fn pad(s: &str, n: usize) -> String {
    let mut s: String = s.chars().take(n).collect();
    while s.len() < n {
        s.push('<');
    }
    s
}

/// The 88 characters of a TD3 machine-readable zone.
fn mrz(doc: &Document) -> String {
    let opt = pad("", 14);
    let with_digit = |f: &str| format!("{f}{}", check_digit(f));
    let num = with_digit(&doc.number);
    let birth = with_digit(&doc.birth.yymmdd());
    let expiry = with_digit(&doc.expiry.yymmdd());
    let optd = with_digit(&opt);
    let composite = check_digit(&format!("{num}{birth}{expiry}{optd}"));
    format!(
        "P<{ISSUER}{}{num}{ISSUER}{birth}<{expiry}{optd}{composite}",
        pad(&doc.name, 39)
    )
}

/// Reads the MRZ back out of a DG1, checking its form and check digits. A
/// two-digit birth year after `today`'s is in the last century.
fn read_dg1(dg1: &[u8], today: Date) -> Option<Document> {
    let ok =
        |m: &str, f: core::ops::Range<usize>, c: usize| check_digit(&m[f]).to_string() == m[c..=c];
    let num = |s: &str| s.parse::<u8>().ok();
    let date = |s: &str, century: u16| {
        num(&s[0..2])
            .zip(num(&s[2..4]))
            .zip(num(&s[4..6]))
            .map(|((y, month), day)| Date {
                year: century + u16::from(y),
                month,
                day,
            })
            .filter(|d| d.is_valid())
    };
    dg1.strip_prefix(&DG1_PREFIX)
        .and_then(|m| core::str::from_utf8(m).ok())
        .filter(|m| m.len() == 88)
        .filter(|m| m.bytes().all(|b| MRZ_CHARS.contains(&b)))
        .filter(|m| m.starts_with("P<UTO"))
        .filter(|m| &m[54..57] == ISSUER)
        .filter(|m| {
            [(44..53, 53), (57..63, 63), (65..71, 71), (72..86, 86)]
                .into_iter()
                .all(|(f, c)| ok(m, f, c))
        })
        .filter(|m| {
            let composite = format!("{}{}{}", &m[44..54], &m[57..64], &m[65..87]);
            check_digit(&composite).to_string() == m[87..88]
        })
        .and_then(|m| {
            // Digits are checked by `date`; anything else reads as 19xx and
            // fails there.
            let yy = m[57..59].parse::<u16>().unwrap_or(u16::MAX);
            let century = 1900 + 100 * u16::from(yy <= today.year % 100);
            date(&m[57..63], century)
                .zip(date(&m[65..71], 2000))
                .map(|(birth, expiry)| Document {
                    number: m[44..53].to_owned(),
                    birth,
                    expiry,
                    name: m[5..44].trim_end_matches('<').to_owned(),
                })
        })
}

/// Issues a synthetic document (PLAN §8.5) under `csca`, the test CSCA's
/// key for a real test document: a certificate for the document signer
/// `dsc`, which must be a fresh P-256 key that the app keeps for
/// [`request`], a DG1 with `birth`, the placeholder [`NAME`] and an expiry
/// [`VALID_YEARS`] after `now`, and an SOD over the DG1 signed by `dsc`.
/// The document number and certificate serial come from the DSC's fresh
/// key.
///
/// The DG1 never holds the name generated for the identity: a mock
/// registration publishes the DG1, and the generated name is never
/// transmitted (LP-33 §4, LP-31-R17).
///
/// # Errors
/// As [`IssueError`].
pub fn issue(
    csca: &dyn ClassicalSigner,
    dsc: &dyn ClassicalSigner,
    birth: Date,
    now: Timestamp,
) -> Result<Synthetic, IssueError> {
    let today = Date::of(now);
    if !birth.is_valid() || birth > today {
        return Err(IssueError::BirthDate);
    }
    if !birth.adult_on(today) {
        return Err(IssueError::Underage);
    }
    if birth.year + 100 <= today.year + VALID_YEARS {
        return Err(IssueError::TooOld);
    }
    p256(csca)?;
    p256(dsc)?;
    let point = dsc.public_key();
    let r = blake3(&point);
    // A leading 0x40 keeps the INTEGER positive and minimal.
    let serial = [&[0x40], &r[..8]].concat();
    let number: String = r[8..17]
        .iter()
        .map(|b| char::from(ALPHABET[usize::from(*b) % 36]))
        .collect();
    let doc = Document {
        number,
        birth,
        expiry: today.plus_years(VALID_YEARS),
        name: NAME.to_owned(),
    };
    let dsc_cert = certificate(
        &CertSpec {
            serial: &serial,
            subject: &format!("Love test DSC {}", doc.number),
            from: today.timestamp(),
            to: doc.expiry.timestamp(),
            point: &point,
            ca: false,
        },
        csca,
    )?;
    let dg1 = [&DG1_PREFIX[..], mrz(&doc).as_bytes()].concat();
    let sod = sod(&dsc_cert, &serial, dsc, &dg1)?;
    Ok(Synthetic {
        dsc: dsc_cert,
        sod,
        dg1,
        doc,
    })
}

/// `EF.SOD`: a CMS `SignedData` over an `LDSSecurityObject` holding the
/// SHA-256 of the DG1, signed by `key` with the signed attributes
/// `contentType` and `messageDigest`, under application tag 23.
fn sod(
    dsc: &[u8],
    serial: &[u8],
    key: &dyn ClassicalSigner,
    dg1: &[u8],
) -> Result<Vec<u8>, IssueError> {
    let lds = seq(&[
        &int(&[0]),
        &alg(&SHA256),
        &seq(&[&seq(&[&int(&[1]), &octets(&sha256(dg1))])]),
    ]);
    let attr = |o: &ObjectIdentifier, v: &[u8]| seq(&[&oid(o), &set(&[v])]);
    let attrs = set_content(&[
        &attr(&CONTENT_TYPE, &oid(&LDS_SECURITY_OBJECT)),
        &attr(&MESSAGE_DIGEST, &octets(&sha256(&lds))),
    ]);
    // The signature covers the attributes with their SET tag.
    let sig = key.sign(&tlv(0x31, &attrs))?;
    let signer = seq(&[
        &int(&[1]),
        &seq(&[&name(CSCA_CN), &int(serial)]),
        &alg(&SHA256),
        &tlv(0xa0, &attrs),
        &alg(&ECDSA_SHA256),
        &octets(&sig),
    ]);
    let signed_data = seq(&[
        &int(&[3]),
        &set(&[&alg(&SHA256)]),
        &seq(&[&oid(&LDS_SECURITY_OBJECT), &tlv(0xa0, &octets(&lds))]),
        &tlv(0xa0, dsc),
        &set(&[&signer]),
    ]);
    let content_info = seq(&[&oid(&SIGNED_DATA), &tlv(0xa0, &signed_data)]);
    Ok(tlv(0x77, &content_info))
}

/// The mock document nullifier: BLAKE3 over a domain tag, the issuing
/// state, the document number and the birth date as in the MRZ, and the
/// BLAKE3 of the document signer's key (LP-31-R15). The key matters because
/// anyone can issue under the test CSCA: without it, a document copied
/// from a published registration would replace the original. The real
/// `N_doc` of P1.ZK.3 replaces it.
#[must_use]
pub fn mock_n_doc(doc: &Document, dsc_point: &[u8]) -> Digest {
    let mut m = b"love/v1/n-doc/mock".to_vec();
    m.extend_from_slice(ISSUER.as_bytes());
    m.extend_from_slice(doc.number.as_bytes());
    m.extend_from_slice(doc.birth.yymmdd().as_bytes());
    m.extend_from_slice(&blake3(dsc_point));
    blake3(&m)
}

fn allows_mock(net: &Network) -> Result<(), MockError> {
    if net.kind == Kind::Mainnet {
        return Err(MockError::Mainnet);
    }
    if net.genesis.registration != 1 {
        return Err(MockError::NotMock);
    }
    Ok(())
}

/// What a mock registration's `bind` signs (LP-31-R13): the network, the
/// commitment, the document nullifier and the registry epoch, so that a
/// published proof cannot be reused for another commitment.
#[must_use]
pub fn binding(net: &NetworkId, c: &Digest, n_doc: &Digest, epoch: u64) -> Vec<u8> {
    [
        &b"love/v1/mock-bind"[..],
        net,
        c,
        n_doc,
        &epoch.to_be_bytes(),
    ]
    .concat()
}

/// A mock registration request for `doc` on `net` (LP-31-R13): the
/// registration record for registry `epoch`, with commitment `c`, carrying
/// the chain in the clear as its proof and bound to `c` by a signature of
/// the document signer `dsc` that issued `doc`.
///
/// # Errors
/// [`MockError::Mainnet`] on mainnet, [`MockError::NotMock`] on a network
/// whose genesis does not select mock registration, and
/// [`MockError::Signing`] if signing fails.
pub fn request(
    net: &Network,
    doc: &Synthetic,
    dsc: &dyn ClassicalSigner,
    epoch: u64,
    c: Digest,
) -> Result<Registration, MockError> {
    allows_mock(net)?;
    let n_doc = mock_n_doc(&doc.doc, &dsc.public_key());
    let bind = dsc
        .sign(&binding(&net.id, &c, &n_doc, epoch))
        .map_err(|_| MockError::Signing)?;
    let pi = MockReg {
        dsc: Bytes(doc.dsc.clone()),
        sod: Bytes(doc.sod.clone()),
        dg1: Bytes(doc.dg1.clone()),
        bind: Bytes(bind),
    };
    Ok(Registration {
        hdr: Header {
            v: 1,
            net: net.id,
            seq: 0,
            exp: Some(doc.doc.expiry.timestamp()),
        },
        epoch,
        n_doc,
        c,
        issuer: None,
        reg: Proof {
            sys: MOCK_SYS,
            pi: Bytes(pi.encode()),
        },
    })
}

// DER decoding, for verification only.

#[derive(Sequence)]
struct ContentInfo {
    content_type: ObjectIdentifier,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    content: Any,
}

#[derive(Sequence)]
struct EncapContentInfo {
    content_type: ObjectIdentifier,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    content: OctetString,
}

#[derive(Sequence)]
struct SignedData {
    version: u8,
    digest_algorithms: SetOfVec<Any>,
    encap: EncapContentInfo,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    certificates: Option<SetOfVec<Any>>,
    signer_infos: SetOfVec<Any>,
}

#[derive(Sequence)]
struct SignerInfo {
    version: u8,
    sid: Any,
    digest_algorithm: Any,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT")]
    signed_attrs: SetOfVec<Any>,
    signature_algorithm: Any,
    signature: OctetString,
}

#[derive(Sequence)]
struct Attribute {
    oid: ObjectIdentifier,
    values: SetOfVec<Any>,
}

#[derive(Sequence)]
struct DgHash {
    number: u8,
    hash: OctetString,
}

#[derive(Sequence)]
struct LdsSecurityObject {
    version: u8,
    hash_algorithm: Any,
    hashes: Vec<DgHash>,
}

/// The P-256 point of a certificate's key, if it has one. A DSC's must be
/// uncompressed, which [`dsc_key_hash`] checks.
fn p256_point(cert: &Certificate) -> Option<Vec<u8>> {
    let spki = cert.tbs_certificate().subject_public_key_info();
    spki.algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.decode_as::<ObjectIdentifier>().ok())
        .filter(|p| *p == PRIME256V1)
        .filter(|_| spki.algorithm.oid == EC_PUBLIC_KEY)
        .map(|_| spki.subject_public_key.raw_bytes().to_vec())
}

/// Whether `cert`'s ECDSA P-256 SHA-256 signature verifies under `point`.
fn signed_by(cert: &Certificate, point: &[u8]) -> bool {
    cert.tbs_certificate()
        .to_der()
        .ok()
        .zip(cert.signature().as_bytes())
        .is_some_and(|(tbs, sig)| ecdsa_verify(Curve::P256, point, &tbs, sig).is_ok())
}

/// Whether the DSC is signed by a test CSCA of the genesis that is not
/// suspended and whose subject is the DSC's issuer.
fn chains(net: &Network, dsc: &Certificate) -> bool {
    net.genesis
        .trust_list
        .iter()
        .filter(|a| a.test)
        .filter(|a| !a.suspended)
        .filter_map(|a| Certificate::from_der(&a.cert.0).ok())
        .filter(|ca| ca.tbs_certificate().subject() == dsc.tbs_certificate().issuer())
        .filter_map(|ca| p256_point(&ca))
        .any(|ca| signed_by(dsc, &ca))
}

/// The value of the `messageDigest` attribute.
fn message_digest(attrs: &SetOfVec<Any>) -> Option<OctetString> {
    attrs
        .iter()
        .filter_map(|a| a.decode_as::<Attribute>().ok())
        .find(|a| a.oid == MESSAGE_DIGEST)
        .and_then(|a| a.values.iter().next().and_then(|v| v.decode_as().ok()))
}

/// Checks an SOD's signature under the DSC's key `point` and its
/// `messageDigest`, and returns the DG1 hash its `LDSSecurityObject` holds.
fn check_sod(sod: &[u8], point: &[u8]) -> Option<Vec<u8>> {
    AnyRef::from_der(sod)
        .ok()
        .filter(|a| {
            a.tag()
                == Tag::Application {
                    constructed: true,
                    number: TagNumber(23),
                }
        })
        .and_then(|a| ContentInfo::from_der(a.value()).ok())
        .filter(|ci| ci.content_type == SIGNED_DATA)
        .and_then(|ci| ci.content.decode_as::<SignedData>().ok())
        .and_then(|sd| {
            sd.signer_infos
                .iter()
                .next()
                .and_then(|s| s.decode_as::<SignerInfo>().ok())
                .map(|si| (sd.encap.content, si))
        })
        .filter(|(_, si)| {
            si.signed_attrs.to_der().is_ok_and(|attrs| {
                ecdsa_verify(Curve::P256, point, &attrs, si.signature.as_bytes()).is_ok()
            })
        })
        .filter(|(lds, si)| {
            message_digest(&si.signed_attrs)
                .is_some_and(|md| md.as_bytes() == sha256(lds.as_bytes()).as_slice())
        })
        .and_then(|(lds, _)| LdsSecurityObject::from_der(lds.as_bytes()).ok())
        .and_then(|lds| lds.hashes.into_iter().find(|h| h.number == 1))
        .map(|h| h.hash.as_bytes().to_vec())
}

/// The content octets of the DER encoding of P-256's OID, 1.2.840.10045.3.1.7.
const P256_OID: [u8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/// The key hash of a P-256 document signer key, given as its uncompressed
/// point (LP-31-R12, R23; LP-33-R3): BLAKE3 of `love/v1/dsc-key` and the
/// canonical key encoding, type 1, then the curve's OID, x and y, each
/// prefixed by its length as a 4-byte big-endian integer. `None` if `point`
/// is not a 65-byte uncompressed point.
///
/// The point is hashed as given: the caller must have checked that it is a
/// valid P-256 point (coordinates below the field prime, on the curve), as
/// [`entry`] does by verifying signatures under it before hashing. A
/// revocation set built from untrusted keys must validate them first.
#[must_use]
pub fn dsc_key_hash(point: &[u8]) -> Option<Digest> {
    let (x, y) = point
        .strip_prefix(&[4])
        .filter(|xy| xy.len() == 64)?
        .split_at(32);
    let mut enc = b"love/v1/dsc-key".to_vec();
    enc.push(1);
    for (len, part) in [(8u32, &P256_OID[..]), (32, x), (32, y)] {
        enc.extend_from_slice(&len.to_be_bytes());
        enc.extend_from_slice(part);
    }
    Some(blake3(&enc))
}

/// Verifies a mock registration on `net` at time `now` (LP-31-R13 to R16)
/// and returns the document it proves.
///
/// # Errors
/// As [`MockError`], in the order listed there.
pub fn verify(net: &Network, reg: &Registration, now: Timestamp) -> Result<Document, MockError> {
    check(net, reg, now).map(|(doc, _)| doc)
}

/// Verifies a mock registration as [`verify`] does and returns the registry
/// entry it makes: its document's expiry and its DSC's key hash as issuer
/// (LP-31-R19, R23).
///
/// # Errors
/// As [`verify`].
pub fn entry(net: &Network, reg: &Registration, now: Timestamp) -> Result<Entry, MockError> {
    let (doc, issuer) = check(net, reg, now)?;
    Ok(Entry {
        n_doc: reg.n_doc,
        c: reg.c,
        epoch: reg.epoch,
        exp: doc.expiry.timestamp(),
        issuer: Some(issuer),
    })
}

/// [`verify`], also returning the DSC's key hash.
fn check(
    net: &Network,
    reg: &Registration,
    now: Timestamp,
) -> Result<(Document, Digest), MockError> {
    allows_mock(net)?;
    if reg.hdr.net != net.id {
        return Err(MockError::WrongNetwork);
    }
    if reg.reg.sys != MOCK_SYS || reg.issuer.is_some() {
        return Err(MockError::Proof);
    }
    let pi = MockReg::decode(&reg.reg.pi.0).map_err(|_| MockError::Encoding)?;
    let dsc = Certificate::from_der(&pi.dsc.0).map_err(|_| MockError::Encoding)?;
    // Fails closed: a key without a hash could not be revoked.
    let (point, issuer) = p256_point(&dsc)
        .filter(|_| chains(net, &dsc))
        .and_then(|p| dsc_key_hash(&p).map(|h| (p, h)))
        .ok_or(MockError::Chain)?;
    let bound = ecdsa_verify(
        Curve::P256,
        &point,
        &binding(&net.id, &reg.c, &reg.n_doc, reg.epoch),
        &pi.bind.0,
    );
    if bound.is_err() {
        return Err(MockError::Binding);
    }
    let dg1_hash = check_sod(&pi.sod.0, &point).ok_or(MockError::Sod)?;
    let today = Date::of(now);
    let doc = Some(&pi.dg1.0)
        .filter(|dg1| dg1_hash == sha256(dg1).as_slice())
        .and_then(|dg1| read_dg1(dg1, today))
        .ok_or(MockError::Dg1)?;
    if !doc.birth.adult_on(today) {
        return Err(MockError::Underage);
    }
    if doc.expiry <= today {
        return Err(MockError::Expired);
    }
    if reg.n_doc != mock_n_doc(&doc, &point) {
        return Err(MockError::NDoc);
    }
    Ok((doc, issuer))
}
