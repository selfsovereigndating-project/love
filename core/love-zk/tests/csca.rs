//! CSCA certificates and master lists (LP-31-R1, LP-31-R12).

use love_zk::csca::{self, Csca, CscaError, KeyClass};

#[cfg(test)]
fn data(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data")
            .join(name),
    )
    .unwrap()
}

#[test]
fn classes_and_issuers() {
    // spec: LP-33-R14
    for (file, issuer, class) in [
        ("bp256x.der", "DEU", "ec:1.3.36.3.3.2.8.1.1.7"),
        ("p384.der", "NLD", "ec:1.3.132.0.34"),
        ("rsa3072.der", "FRA", "rsa:3072"),
        ("bp384.der", "ITA", "ec:1.3.36.3.3.2.8.1.1.11"),
    ] {
        let c = Csca::from_der(&data(file)).unwrap();
        assert_eq!(
            (c.issuer(), c.class().to_string().as_str()),
            (issuer, class),
            "{file}"
        );
        assert_eq!(c.der(), data(file).as_slice());
    }
    assert_eq!(KeyClass::Rsa(2048).to_string(), "rsa:2048");
}

#[test]
fn master_lists() {
    let certs = csca::master_list(&data("masterlist.der")).unwrap();
    assert_eq!(certs.len(), 4);
    let mut issuers: Vec<_> = certs
        .iter()
        .map(|c| Csca::from_der(c).unwrap().issuer())
        .collect();
    issuers.sort_unstable();
    assert_eq!(issuers, ["DEU", "FRA", "ITA", "NLD"]);
    assert_eq!(
        csca::master_list(&data("p384.der")),
        Err(CscaError::Encoding)
    );
}

#[test]
fn refusals() {
    // spec: LP-33-R14
    for (file, want) in [
        ("not-ca.der", CscaError::NotCa),
        ("bad-country.der", CscaError::Country),
        ("no-country.der", CscaError::Country),
        ("ed25519.der", CscaError::KeyType),
        ("k1-explicit.der", CscaError::KeyType),
        ("k1-named.der", CscaError::KeyType),
        ("two-countries.der", CscaError::Country),
        ("lowercase-country.der", CscaError::Country),
        ("utf8-country.der", CscaError::Country),
        ("masterlist.der", CscaError::Encoding),
    ] {
        assert_eq!(Csca::from_der(&data(file)), Err(want), "{file}");
    }
    assert_eq!(
        csca::master_list(&data("wrong-content.der")),
        Err(CscaError::Encoding)
    );
    assert_eq!(csca::master_list(&[0x30, 0x00]), Err(CscaError::Encoding));
    for (e, c) in [
        (CscaError::Encoding, "bad-encoding"),
        (CscaError::NotCa, "not-ca"),
        (CscaError::Country, "bad-country"),
        (CscaError::KeyType, "bad-key-type"),
    ] {
        assert_eq!(e.to_string(), c);
    }
}

#[cfg(test)]
mod build {
    use der::{
        Decode, Encode, Tag, TagMode, TagNumber,
        asn1::{Any, BitString, ContextSpecific, Null, ObjectIdentifier as Oid, OctetString, Uint},
    };
    use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

    pub const EC: &str = "1.2.840.10045.2.1";
    pub const RSA: &str = "1.2.840.113549.1.1.1";
    pub const BP256: &str = "1.3.36.3.3.2.8.1.1.7";

    pub fn any<T: der::EncodeValue + der::Tagged>(v: &T) -> Any {
        Any::encode_from(v).unwrap()
    }

    pub fn seq(items: &[Any]) -> Any {
        Any::from_der(&items.to_vec().to_der().unwrap()).unwrap()
    }

    pub fn spki(oid: &str, params: Option<Any>, key: &[u8]) -> Vec<u8> {
        SubjectPublicKeyInfoOwned {
            algorithm: AlgorithmIdentifierOwned {
                oid: Oid::new_unwrap(oid),
                parameters: params,
            },
            subject_public_key: BitString::from_bytes(key).unwrap(),
        }
        .to_der()
        .unwrap()
    }

    /// The reference explicit parameters of brainpoolP256r1, as items:
    /// version, fieldID, curve, base, order, cofactor.
    pub fn reference() -> Vec<Any> {
        let der = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/curves/brainpoolP256r1.der"
        ));
        Vec::<Any>::from_der(der).unwrap()
    }

    pub fn octets(v: &[u8]) -> Any {
        any(&OctetString::new(v.to_vec()).unwrap())
    }

    pub fn base(items: &[Any]) -> Vec<u8> {
        items[3]
            .decode_as::<OctetString>()
            .unwrap()
            .as_bytes()
            .to_vec()
    }

    pub fn uint(v: &[u8]) -> Any {
        any(&Uint::new(v).unwrap())
    }

    pub fn null() -> Any {
        any(&Null)
    }

    pub fn oid(s: &str) -> Any {
        any(&Oid::new_unwrap(s))
    }

    pub fn explicit(n: u8, v: Any) -> Any {
        any(&ContextSpecific {
            tag_number: TagNumber(n.into()),
            tag_mode: TagMode::Explicit,
            value: v,
        })
    }

    pub fn set(items: &[Any]) -> Any {
        let mut body = Vec::new();
        for i in items {
            body.extend(i.to_der().unwrap());
        }
        Any::new(Tag::Set, body).unwrap()
    }

    pub fn content_info(ct: &str, tag: u8, signed_data: Any) -> Vec<u8> {
        seq(&[oid(ct), explicit(tag, signed_data)])
            .to_der()
            .unwrap()
    }

    pub fn signed_data(econtent_type: &str, econtent: &[u8]) -> Any {
        let encap = seq(&[oid(econtent_type), explicit(0, octets(econtent))]);
        seq(&[any(&1u8), set(&[]), encap, set(&[])])
    }
}

#[test]
fn key_classes_from_spki() {
    // spec: LP-31-R12, LP-33-R14
    use build::*;
    use der::{Encode, asn1::Any};
    assert_eq!(KeyClass::of_spki(&[0x30, 0x00]), Err(CscaError::Encoding));
    // RSA: a 2048-bit modulus with its sign byte, and a malformed key.
    let mut n = vec![0x00, 0x80];
    n.extend([0x11; 255]);
    let rsa_key = seq(&[uint(&n), uint(&[1, 0, 1])]).to_der().unwrap();
    assert_eq!(
        KeyClass::of_spki(&spki(RSA, Some(null()), &rsa_key)),
        Ok(KeyClass::Rsa(2048))
    );
    assert_eq!(
        KeyClass::of_spki(&spki(RSA, Some(null()), &[5, 0])),
        Err(CscaError::Encoding)
    );
    let mut n = vec![0x40];
    n.extend([0x11; 255]);
    let rsa_key = seq(&[uint(&n), uint(&[1, 0, 1])]).to_der().unwrap();
    assert_eq!(
        KeyClass::of_spki(&spki(RSA, Some(null()), &rsa_key)),
        Ok(KeyClass::Rsa(2047))
    );
    // EC: named, missing or malformed parameters, another algorithm.
    let named = KeyClass::of_spki(&spki(EC, Some(oid(BP256)), &[4, 1, 2])).unwrap();
    assert_eq!(named.to_string(), format!("ec:{BP256}"));
    assert_eq!(
        KeyClass::of_spki(&spki(EC, None, &[4])),
        Err(CscaError::Encoding)
    );
    assert_eq!(
        KeyClass::of_spki(&spki(EC, Some(null()), &[4])),
        Err(CscaError::Encoding)
    );
    assert_eq!(
        KeyClass::of_spki(&spki("1.3.101.112", None, &[0; 32])),
        Err(CscaError::KeyType)
    );

    // Explicit parameters map to the named curve they match exactly.
    let ec = |items: Vec<Any>| KeyClass::of_spki(&spki(EC, Some(seq(&items)), &[4]));
    assert_eq!(ec(reference()), Ok(named.clone()));
    let mut no_cofactor = reference();
    no_cofactor.pop();
    assert_eq!(ec(no_cofactor), Ok(named));

    let mut v2 = reference();
    v2[0] = any(&2u8);
    let mut compressed = reference();
    let mut b = base(&compressed);
    b[0] = 2;
    compressed[3] = octets(&b);
    let mut empty = reference();
    empty[3] = octets(&[]);
    let mut odd = reference();
    let mut b = base(&odd);
    b.pop();
    odd[3] = octets(&b);
    // The same bytes with two zero bytes in front: a different split into
    // x and y, so a different base point.
    let mut padded = reference();
    let b = base(&padded);
    let mut p = vec![4, 0, 0];
    p.extend(&b[1..]);
    padded[3] = octets(&p);
    let mut char_two = reference();
    char_two[1] = seq(&[oid("1.2.840.10045.1.2"), uint(&[7])]);
    let mut other_order = reference();
    other_order[4] = uint(&[1, 2, 3]);
    for (name, items) in [
        ("version 2", v2),
        ("compressed base", compressed),
        ("empty base", empty),
        ("odd base", odd),
        ("padded base", padded),
        ("characteristic two", char_two),
        ("other order", other_order),
    ] {
        assert_eq!(ec(items), Err(CscaError::KeyType), "{name}");
    }
    let mut short = reference();
    short.truncate(2);
    assert_eq!(ec(short), Err(CscaError::Encoding));
}

#[test]
fn malformed_master_lists() {
    // spec: LP-33-R14
    use build::*;
    use der::Encode;
    const SD: &str = "1.2.840.113549.1.7.2";
    const ML: &str = "2.23.136.1.1.2";
    let good_ml = seq(&[any(&0u8), set(&[])]).to_der().unwrap();
    assert_eq!(
        csca::master_list(&content_info(SD, 0, signed_data(ML, &good_ml))),
        Ok(vec![])
    );
    let bad_cert = seq(&[any(&0u8), set(&[null()])]).to_der().unwrap();
    for (name, der) in [
        (
            "not signed data",
            content_info("1.2.840.113549.1.7.1", 0, signed_data(ML, &good_ml)),
        ),
        ("tag 1", content_info(SD, 1, signed_data(ML, &good_ml))),
        ("empty signed data", content_info(SD, 0, seq(&[]))),
        ("version only", content_info(SD, 0, seq(&[any(&1u8)]))),
        ("no encap", content_info(SD, 0, seq(&[any(&1u8), set(&[])]))),
        (
            "not a master list",
            content_info(SD, 0, signed_data(ML, &[5, 0])),
        ),
        (
            "not a certificate",
            content_info(SD, 0, signed_data(ML, &bad_cert)),
        ),
    ] {
        assert_eq!(csca::master_list(&der), Err(CscaError::Encoding), "{name}");
    }
}
