//! CSCA certificates and ICAO master lists (LP-31-R1, LP-33 §7).
//!
//! A CSCA (country signing CA) certificate is the root that a state's
//! document signers chain to. For each CSCA Love records its **issuer**, the
//! ISO 3166-1 alpha-3 code of the state, and its key **class**: the curve's
//! OID for EC keys, the modulus length for RSA keys, so that one suspension
//! covers a whole state, a weak curve or a weak RSA size. Keys given with
//! explicit curve parameters are mapped to the named curve whose
//! parameters match exactly (LP-31-R12).
//!
//! [`master_list`] reads the certificates out of an ICAO master list (a CMS
//! `SignedData` whose content is a `CscaMasterList`). It does not check the
//! master-list signer: what Love trusts is the threshold-signed trust-list
//! update built from it ([`crate::trust`]).

use der::{
    Decode, Reader, Sequence, SliceReader,
    asn1::{AnyRef, BitString, ContextSpecific, ObjectIdentifier, OctetString, Uint},
};
use x509_cert::{Certificate, ext::pkix::BasicConstraints, spki::SubjectPublicKeyInfoOwned};

/// Why a certificate or master list was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CscaError {
    /// Not DER, or not the expected structure.
    Encoding,
    /// Not a CA certificate.
    NotCa,
    /// The subject has no country, or an unknown one.
    Country,
    /// A key type other than EC or RSA, or EC parameters that match no
    /// supported named curve.
    KeyType,
}

impl CscaError {
    /// The error code used in test vectors (LP-2-R5).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Encoding => "bad-encoding",
            Self::NotCa => "not-ca",
            Self::Country => "bad-country",
            Self::KeyType => "bad-key-type",
        }
    }
}

impl core::fmt::Display for CscaError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for CscaError {}

/// A key class (LP-31-R1).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyClass {
    /// An EC key on the curve with this OID.
    Ec(ObjectIdentifier),
    /// An RSA key with a modulus of this many bits.
    Rsa(u32),
}

impl core::fmt::Display for KeyClass {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Ec(oid) => write!(f, "ec:{oid}"),
            Self::Rsa(bits) => write!(f, "rsa:{bits}"),
        }
    }
}

impl KeyClass {
    /// The class of a public key given as a DER `SubjectPublicKeyInfo`, as
    /// in a document signer certificate (LP-31-R1, R12).
    ///
    /// # Errors
    /// [`CscaError::Encoding`] or [`CscaError::KeyType`].
    pub fn of_spki(der: &[u8]) -> Result<Self, CscaError> {
        let spki = SubjectPublicKeyInfoOwned::from_der(der).or(Err(CscaError::Encoding))?;
        Self::of(&spki)
    }

    fn of(spki: &SubjectPublicKeyInfoOwned) -> Result<Self, CscaError> {
        key_class(
            &spki.algorithm.oid,
            spki.algorithm.parameters.as_ref(),
            spki.subject_public_key.raw_bytes(),
        )
    }
}

/// A parsed CSCA certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Csca {
    der: Vec<u8>,
    issuer: &'static str,
    class: KeyClass,
}

impl Csca {
    /// Parses a CSCA certificate (DER).
    ///
    /// # Errors
    /// [`CscaError::Encoding`] if it is not a DER certificate,
    /// [`CscaError::NotCa`] if it lacks `cA` in its basic constraints,
    /// [`CscaError::Country`] for a missing or unknown country, and
    /// [`CscaError::KeyType`] for an unsupported key.
    pub fn from_der(der: &[u8]) -> Result<Self, CscaError> {
        let cert = Certificate::from_der(der).or(Err(CscaError::Encoding))?;
        let tbs = cert.tbs_certificate();
        let is_ca = tbs
            .get_extension::<BasicConstraints>()
            .ok()
            .flatten()
            .is_some_and(|(_, bc)| bc.ca);
        if !is_ca {
            return Err(CscaError::NotCa);
        }
        let issuer = country(tbs.subject()).ok_or(CscaError::Country)?;
        let class = KeyClass::of(tbs.subject_public_key_info())?;
        Ok(Self {
            der: der.to_vec(),
            issuer,
            class,
        })
    }

    /// The certificate (DER).
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// The issuing state's ISO 3166-1 alpha-3 code.
    #[must_use]
    pub fn issuer(&self) -> &'static str {
        self.issuer
    }

    /// The key class.
    #[must_use]
    pub fn class(&self) -> &KeyClass {
        &self.class
    }
}

const COUNTRY_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.6");
const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const CSCA_MASTER_LIST: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.23.136.1.1.2");

fn country(name: &x509_cert::name::Name) -> Option<&'static str> {
    let found: Vec<_> = name
        .iter_rdn()
        .flat_map(x509_cert::name::RelativeDistinguishedName::iter)
        .filter(|atv| atv.oid == COUNTRY_NAME)
        .collect();
    // Exactly one countryName, a PrintableString (RFC 5280 appendix A);
    // the table holds upper-case codes only.
    let code = match found.as_slice() {
        [atv] if der::Tagged::tag(&atv.value) == der::Tag::PrintableString => atv.value.value(),
        _ => return None,
    };
    COUNTRIES
        .binary_search_by(|(a2, _)| a2.as_bytes().cmp(code))
        .ok()
        .map(|i| COUNTRIES[i].1)
}

fn key_class(
    alg: &ObjectIdentifier,
    params: Option<&der::asn1::Any>,
    key: &[u8],
) -> Result<KeyClass, CscaError> {
    if *alg == RSA_ENCRYPTION {
        let k = RsaPublicKey::from_der(key).or(Err(CscaError::Encoding))?;
        return Ok(KeyClass::Rsa(bit_len(k.modulus.as_bytes())));
    }
    if *alg != EC_PUBLIC_KEY {
        return Err(CscaError::KeyType);
    }
    let params = params.ok_or(CscaError::Encoding)?;
    if let Ok(oid) = params.decode_as::<ObjectIdentifier>() {
        return CURVES
            .iter()
            .find(|(c, _)| *c == oid)
            .map(|(c, _)| KeyClass::Ec(*c))
            .ok_or(CscaError::KeyType);
    }
    let explicit: EcParameters = params.decode_as().or(Err(CscaError::Encoding))?;
    named_curve(&explicit)
        .map(KeyClass::Ec)
        .ok_or(CscaError::KeyType)
}

fn bit_len(be: &[u8]) -> u32 {
    let first = be.iter().position(|b| *b != 0).unwrap_or(be.len());
    let rest = &be[first..];
    rest.first().map_or(0, |b| {
        u32::try_from(rest.len() * 8).unwrap_or(u32::MAX) - b.leading_zeros()
    })
}

#[derive(Sequence)]
struct RsaPublicKey {
    modulus: Uint,
    exponent: Uint,
}

#[derive(Sequence, PartialEq, Eq)]
struct FieldId {
    field_type: ObjectIdentifier,
    prime: Uint,
}

#[derive(Sequence)]
struct CurveCoefficients {
    a: OctetString,
    b: OctetString,
    #[asn1(optional = "true")]
    seed: Option<BitString>,
}

#[derive(Sequence)]
struct EcParameters {
    version: u8,
    field_id: FieldId,
    curve: CurveCoefficients,
    base: OctetString,
    order: Uint,
    #[asn1(optional = "true")]
    cofactor: Option<Uint>,
}

fn strip(b: &[u8]) -> &[u8] {
    let first = b.iter().position(|x| *x != 0).unwrap_or(b.len());
    &b[first..]
}

/// The parameters that identify a curve: prime, a, b, order and cofactor
/// as minimal big-endian integers, and the uncompressed base point x ‖ y
/// with each coordinate exactly as wide as the prime. A compressed base
/// point is not supported.
fn canonical(p: &EcParameters) -> Option<[Vec<u8>; 6]> {
    let field_len = strip(p.field_id.prime.as_bytes()).len();
    let base = p.base.as_bytes();
    let (tag, xy) = base.split_first()?;
    if *tag != 4 || xy.len() != 2 * field_len || p.version != 1 {
        return None;
    }
    let cofactor = p.cofactor.as_ref().map_or(&[1u8][..], Uint::as_bytes);
    let [prime, a, b, order, cofactor] = [
        p.field_id.prime.as_bytes(),
        p.curve.a.as_bytes(),
        p.curve.b.as_bytes(),
        p.order.as_bytes(),
        cofactor,
    ]
    .map(|v| strip(v).to_vec());
    Some([prime, a, b, xy.to_vec(), order, cofactor])
}

const PRIME_FIELD: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.1.1");

/// The named curves Love supports, with their reference explicit
/// parameters (from `openssl ecparam -param_enc explicit`). Keys on any
/// other curve are refused (LP-33-R14).
const CURVES: [(ObjectIdentifier, &[u8]); 6] = [
    (
        ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.7"),
        include_bytes!("curves/brainpoolP256r1.der"),
    ),
    (
        ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.11"),
        include_bytes!("curves/brainpoolP384r1.der"),
    ),
    (
        ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.13"),
        include_bytes!("curves/brainpoolP512r1.der"),
    ),
    (
        ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7"),
        include_bytes!("curves/prime256v1.der"),
    ),
    (
        ObjectIdentifier::new_unwrap("1.3.132.0.34"),
        include_bytes!("curves/secp384r1.der"),
    ),
    (
        ObjectIdentifier::new_unwrap("1.3.132.0.35"),
        include_bytes!("curves/secp521r1.der"),
    ),
];

fn named_curve(p: &EcParameters) -> Option<ObjectIdentifier> {
    if p.field_id.field_type != PRIME_FIELD {
        return None;
    }
    let want = canonical(p)?;
    CURVES
        .iter()
        .find(|(_, der)| {
            EcParameters::from_der(der)
                .ok()
                .and_then(|r| canonical(&r))
                .as_ref()
                == Some(&want)
        })
        .map(|(oid, _)| *oid)
}

#[derive(Sequence)]
struct ContentInfo<'a> {
    content_type: ObjectIdentifier,
    content: ContextSpecific<AnyRef<'a>>,
}

#[derive(Sequence)]
struct EncapContentInfo {
    content_type: ObjectIdentifier,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    content: OctetString,
}

/// The encapsulated content of a CMS `SignedData` (RFC 5652 §5.1): its
/// version and digest algorithms are skipped, and the fields after it are
/// not needed.
fn encap_content(signed_data: AnyRef<'_>) -> Option<EncapContentInfo> {
    SliceReader::new(signed_data.value())
        .ok()
        .and_then(|mut r| skip_to_encap(&mut r))
}

fn skip_to_encap(r: &mut SliceReader<'_>) -> Option<EncapContentInfo> {
    u8::decode(r).ok()?;
    AnyRef::decode(r).ok()?;
    EncapContentInfo::decode(r).ok()
}

/// The DER of each certificate in the contents of a SET OF Certificate.
fn split_certs(set: &[u8]) -> Option<Vec<Vec<u8>>> {
    SliceReader::new(set).ok().and_then(|mut r| {
        let mut out = Vec::new();
        while !r.is_finished() {
            let start = u32::from(r.position()) as usize;
            Certificate::decode(&mut r).ok()?;
            let end = u32::from(r.position()) as usize;
            out.push(set[start..end].to_vec());
        }
        Some(out)
    })
}

#[derive(Sequence)]
struct CscaMasterList<'a> {
    version: u8,
    certs: AnyRef<'a>,
}

/// The CSCA certificates (DER) in an ICAO master list, in order.
///
/// # Errors
/// [`CscaError::Encoding`] if it is not a CMS `SignedData` holding a
/// `CscaMasterList`.
pub fn master_list(der: &[u8]) -> Result<Vec<Vec<u8>>, CscaError> {
    let ci = ContentInfo::from_der(der).or(Err(CscaError::Encoding))?;
    let encap = encap_content(ci.content.value).ok_or(CscaError::Encoding)?;
    if ci.content_type != SIGNED_DATA
        || ci.content.tag_number.value() != 0
        || encap.content_type != CSCA_MASTER_LIST
    {
        return Err(CscaError::Encoding);
    }
    let ml = CscaMasterList::from_der(encap.content.as_bytes()).or(Err(CscaError::Encoding))?;
    split_certs(ml.certs.value()).ok_or(CscaError::Encoding)
}

/// ISO 3166-1 alpha-2 to alpha-3, sorted by alpha-2.
const COUNTRIES: [(&str, &str); 249] = [
    ("AD", "AND"),
    ("AE", "ARE"),
    ("AF", "AFG"),
    ("AG", "ATG"),
    ("AI", "AIA"),
    ("AL", "ALB"),
    ("AM", "ARM"),
    ("AO", "AGO"),
    ("AQ", "ATA"),
    ("AR", "ARG"),
    ("AS", "ASM"),
    ("AT", "AUT"),
    ("AU", "AUS"),
    ("AW", "ABW"),
    ("AX", "ALA"),
    ("AZ", "AZE"),
    ("BA", "BIH"),
    ("BB", "BRB"),
    ("BD", "BGD"),
    ("BE", "BEL"),
    ("BF", "BFA"),
    ("BG", "BGR"),
    ("BH", "BHR"),
    ("BI", "BDI"),
    ("BJ", "BEN"),
    ("BL", "BLM"),
    ("BM", "BMU"),
    ("BN", "BRN"),
    ("BO", "BOL"),
    ("BQ", "BES"),
    ("BR", "BRA"),
    ("BS", "BHS"),
    ("BT", "BTN"),
    ("BV", "BVT"),
    ("BW", "BWA"),
    ("BY", "BLR"),
    ("BZ", "BLZ"),
    ("CA", "CAN"),
    ("CC", "CCK"),
    ("CD", "COD"),
    ("CF", "CAF"),
    ("CG", "COG"),
    ("CH", "CHE"),
    ("CI", "CIV"),
    ("CK", "COK"),
    ("CL", "CHL"),
    ("CM", "CMR"),
    ("CN", "CHN"),
    ("CO", "COL"),
    ("CR", "CRI"),
    ("CU", "CUB"),
    ("CV", "CPV"),
    ("CW", "CUW"),
    ("CX", "CXR"),
    ("CY", "CYP"),
    ("CZ", "CZE"),
    ("DE", "DEU"),
    ("DJ", "DJI"),
    ("DK", "DNK"),
    ("DM", "DMA"),
    ("DO", "DOM"),
    ("DZ", "DZA"),
    ("EC", "ECU"),
    ("EE", "EST"),
    ("EG", "EGY"),
    ("EH", "ESH"),
    ("ER", "ERI"),
    ("ES", "ESP"),
    ("ET", "ETH"),
    ("FI", "FIN"),
    ("FJ", "FJI"),
    ("FK", "FLK"),
    ("FM", "FSM"),
    ("FO", "FRO"),
    ("FR", "FRA"),
    ("GA", "GAB"),
    ("GB", "GBR"),
    ("GD", "GRD"),
    ("GE", "GEO"),
    ("GF", "GUF"),
    ("GG", "GGY"),
    ("GH", "GHA"),
    ("GI", "GIB"),
    ("GL", "GRL"),
    ("GM", "GMB"),
    ("GN", "GIN"),
    ("GP", "GLP"),
    ("GQ", "GNQ"),
    ("GR", "GRC"),
    ("GS", "SGS"),
    ("GT", "GTM"),
    ("GU", "GUM"),
    ("GW", "GNB"),
    ("GY", "GUY"),
    ("HK", "HKG"),
    ("HM", "HMD"),
    ("HN", "HND"),
    ("HR", "HRV"),
    ("HT", "HTI"),
    ("HU", "HUN"),
    ("ID", "IDN"),
    ("IE", "IRL"),
    ("IL", "ISR"),
    ("IM", "IMN"),
    ("IN", "IND"),
    ("IO", "IOT"),
    ("IQ", "IRQ"),
    ("IR", "IRN"),
    ("IS", "ISL"),
    ("IT", "ITA"),
    ("JE", "JEY"),
    ("JM", "JAM"),
    ("JO", "JOR"),
    ("JP", "JPN"),
    ("KE", "KEN"),
    ("KG", "KGZ"),
    ("KH", "KHM"),
    ("KI", "KIR"),
    ("KM", "COM"),
    ("KN", "KNA"),
    ("KP", "PRK"),
    ("KR", "KOR"),
    ("KW", "KWT"),
    ("KY", "CYM"),
    ("KZ", "KAZ"),
    ("LA", "LAO"),
    ("LB", "LBN"),
    ("LC", "LCA"),
    ("LI", "LIE"),
    ("LK", "LKA"),
    ("LR", "LBR"),
    ("LS", "LSO"),
    ("LT", "LTU"),
    ("LU", "LUX"),
    ("LV", "LVA"),
    ("LY", "LBY"),
    ("MA", "MAR"),
    ("MC", "MCO"),
    ("MD", "MDA"),
    ("ME", "MNE"),
    ("MF", "MAF"),
    ("MG", "MDG"),
    ("MH", "MHL"),
    ("MK", "MKD"),
    ("ML", "MLI"),
    ("MM", "MMR"),
    ("MN", "MNG"),
    ("MO", "MAC"),
    ("MP", "MNP"),
    ("MQ", "MTQ"),
    ("MR", "MRT"),
    ("MS", "MSR"),
    ("MT", "MLT"),
    ("MU", "MUS"),
    ("MV", "MDV"),
    ("MW", "MWI"),
    ("MX", "MEX"),
    ("MY", "MYS"),
    ("MZ", "MOZ"),
    ("NA", "NAM"),
    ("NC", "NCL"),
    ("NE", "NER"),
    ("NF", "NFK"),
    ("NG", "NGA"),
    ("NI", "NIC"),
    ("NL", "NLD"),
    ("NO", "NOR"),
    ("NP", "NPL"),
    ("NR", "NRU"),
    ("NU", "NIU"),
    ("NZ", "NZL"),
    ("OM", "OMN"),
    ("PA", "PAN"),
    ("PE", "PER"),
    ("PF", "PYF"),
    ("PG", "PNG"),
    ("PH", "PHL"),
    ("PK", "PAK"),
    ("PL", "POL"),
    ("PM", "SPM"),
    ("PN", "PCN"),
    ("PR", "PRI"),
    ("PS", "PSE"),
    ("PT", "PRT"),
    ("PW", "PLW"),
    ("PY", "PRY"),
    ("QA", "QAT"),
    ("RE", "REU"),
    ("RO", "ROU"),
    ("RS", "SRB"),
    ("RU", "RUS"),
    ("RW", "RWA"),
    ("SA", "SAU"),
    ("SB", "SLB"),
    ("SC", "SYC"),
    ("SD", "SDN"),
    ("SE", "SWE"),
    ("SG", "SGP"),
    ("SH", "SHN"),
    ("SI", "SVN"),
    ("SJ", "SJM"),
    ("SK", "SVK"),
    ("SL", "SLE"),
    ("SM", "SMR"),
    ("SN", "SEN"),
    ("SO", "SOM"),
    ("SR", "SUR"),
    ("SS", "SSD"),
    ("ST", "STP"),
    ("SV", "SLV"),
    ("SX", "SXM"),
    ("SY", "SYR"),
    ("SZ", "SWZ"),
    ("TC", "TCA"),
    ("TD", "TCD"),
    ("TF", "ATF"),
    ("TG", "TGO"),
    ("TH", "THA"),
    ("TJ", "TJK"),
    ("TK", "TKL"),
    ("TL", "TLS"),
    ("TM", "TKM"),
    ("TN", "TUN"),
    ("TO", "TON"),
    ("TR", "TUR"),
    ("TT", "TTO"),
    ("TV", "TUV"),
    ("TW", "TWN"),
    ("TZ", "TZA"),
    ("UA", "UKR"),
    ("UG", "UGA"),
    ("UM", "UMI"),
    ("US", "USA"),
    ("UY", "URY"),
    ("UZ", "UZB"),
    ("VA", "VAT"),
    ("VC", "VCT"),
    ("VE", "VEN"),
    ("VG", "VGB"),
    ("VI", "VIR"),
    ("VN", "VNM"),
    ("VU", "VUT"),
    ("WF", "WLF"),
    ("WS", "WSM"),
    ("YE", "YEM"),
    ("YT", "MYT"),
    ("ZA", "ZAF"),
    ("ZM", "ZMB"),
    ("ZW", "ZWE"),
];
