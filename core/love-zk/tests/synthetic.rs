//! Synthetic documents and mock registration (LP-31 §7, LP-33-R23).

use std::time::Instant;

use der::Decode as _;

use love_crypto::{
    hash::blake3,
    sig::{ClassicalSigner, Curve, SoftwareEcdsa},
};
use love_proto::{
    Record,
    records::{
        AlgPolicy, AnchorRules, BootstrapEntry, Genesis, MockReg, ProvingKey, Registration,
        TrustAnchor, TrustSigners,
    },
    schema::Bytes,
};
use love_zk::{
    network::{Kind, Network, network_id},
    synthetic::{
        self, Date, ISSUER, IssueError, MOCK_SYS, MockError, Synthetic, check_digit, mrz_name,
    },
};

/// 2026-12-21T12:00:00Z.
const NOW: u64 = 1_797_854_400;
const DAY: u64 = 86_400;

fn date(year: u16, month: u8, day: u8) -> Date {
    Date { year, month, day }
}

fn net_with(kind: Kind, registration: u64, trust_list: Vec<TrustAnchor>) -> Network {
    let genesis = Genesis {
        v: 1,
        name: "synthetic".into(),
        kind: match kind {
            Kind::Mainnet => 0,
            Kind::Testnet => 1,
            Kind::Devnet => 2,
        },
        created: NOW,
        trust_list,
        proving_keys: vec![ProvingKey {
            sys: 1,
            circuit: "register".into(),
            vk: Bytes(vec![1]),
            dev: true,
        }],
        budgets: Vec::new(),
        anchors: AnchorRules {
            any: kind == Kind::Devnet,
            min_uptime: 950,
        },
        reset: None,
        bootstrap: vec![BootstrapEntry {
            node: [1; 32],
            addrs: vec![Bytes(b"/dns/anchor.invalid/udp/443/quic-v1".to_vec())],
        }],
        algs: vec![AlgPolicy {
            alg: -50,
            sunset: None,
        }],
        epoch_offset: 0,
        epoch: 15,
        registration,
        signers: TrustSigners {
            th: 1,
            keys: Vec::new(),
        },
    };
    Network {
        id: network_id(&genesis.encode()),
        genesis,
        kind,
    }
}

#[cfg(test)]
fn csca_anchor(test: bool, suspended: bool) -> TrustAnchor {
    TrustAnchor {
        cert: Bytes(synthetic::test_csca().unwrap()),
        suspended,
        test,
    }
}

fn testnet() -> Network {
    net_with(Kind::Testnet, 1, vec![csca_anchor(true, false)])
}

#[cfg(test)]
fn csca() -> SoftwareEcdsa {
    synthetic::test_csca_key().unwrap()
}

#[cfg(test)]
fn issue_by(
    ca: &SoftwareEcdsa,
    surname: &str,
    given: &str,
    birth: Date,
    now: u64,
) -> Result<Synthetic, IssueError> {
    let dsc = SoftwareEcdsa::generate(Curve::P256).unwrap();
    synthetic::issue(ca, &dsc, surname, given, birth, now)
}

/// A signer that always fails.
struct Broken;

impl ClassicalSigner for Broken {
    fn curve(&self) -> Curve {
        Curve::P256
    }
    fn public_key(&self) -> Vec<u8> {
        vec![4; 65]
    }
    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, love_crypto::Error> {
        Err(love_crypto::Error::Operation)
    }
}

#[cfg(test)]
fn doc() -> Synthetic {
    issue_by(&csca(), "Ødegård-Smith", "Zoë Anne", date(1990, 6, 15), NOW).unwrap()
}

#[cfg(test)]
fn mock(net: &Network, doc: &Synthetic) -> Registration {
    synthetic::request(net, doc, 7, [9; 32]).unwrap()
}

#[test]
fn the_test_csca_is_fixed_and_public() {
    // spec: LP-33-R23
    let key = csca();
    assert_eq!(key.public_key().len(), 65);
    let cert = synthetic::test_csca().unwrap();
    assert_eq!(
        cert,
        synthetic::csca_certificate(&key).unwrap(),
        "deterministic"
    );
    assert_eq!(
        synthetic::csca_certificate(&Broken),
        Err(IssueError::Crypto)
    );
    let p384 = SoftwareEcdsa::generate(Curve::P384).unwrap();
    assert_eq!(synthetic::csca_certificate(&p384), Err(IssueError::KeyType));
    let parsed = x509_cert::Certificate::from_der(&cert).unwrap();
    assert_eq!(
        parsed
            .tbs_certificate()
            .subject_public_key_info()
            .subject_public_key
            .raw_bytes(),
        key.public_key()
    );
    // The fingerprint LP-33-R23 publishes.
    let hex = blake3(&cert).iter().fold(String::new(), |mut h, b| {
        use std::fmt::Write as _;
        let _ = write!(h, "{b:02x}");
        h
    });
    assert_eq!(
        hex,
        "b69b4525cf44e63de5ecd443d1ddf997024c5e9159cc003c93481fd18b23362d"
    );
}

#[test]
fn a_synthetic_document_registers_on_a_mock_network_in_two_seconds() {
    // spec: LP-31-R13, LP-31-R14, LP-31-R15, LP-31-R16
    for kind in [Kind::Testnet, Kind::Devnet] {
        let net = net_with(kind, 1, vec![csca_anchor(true, false)]);
        let t = Instant::now();
        let d = doc();
        let reg = mock(&net, &d);
        let bytes = reg.encode();
        let back = Registration::decode(&bytes).unwrap();
        let proven = synthetic::verify(&net, &back, NOW).unwrap();
        assert!(t.elapsed().as_secs_f64() < 2.0, "{:?}", t.elapsed());
        assert_eq!(proven, d.doc);
        assert_eq!(reg.reg.sys, MOCK_SYS);
        assert_eq!(reg.epoch, 7);
        assert_eq!(reg.c, [9; 32]);
        assert_eq!(reg.n_doc, synthetic::mock_n_doc(&d.doc));
        assert_eq!(reg.hdr.exp, Some(d.doc.expiry.timestamp()));
    }
    let d = doc();
    assert_eq!(d.doc.name, "OEDEGAARD<SMITH<<ZOE<ANNE");
    assert_eq!(d.doc.birth, date(1990, 6, 15));
    assert_eq!(d.doc.expiry, date(2031, 12, 21));
    assert_eq!(d.doc.number.len(), 9);
    // Every document is fresh.
    assert_ne!(doc().doc.number, d.doc.number);
    assert_eq!(&d.dg1[..5], &[0x61, 0x5b, 0x5f, 0x1f, 0x58]);
    let mrz = core::str::from_utf8(&d.dg1[5..]).unwrap();
    assert!(mrz.starts_with(&format!("P<{ISSUER}OEDEGAARD<SMITH<<ZOE<ANNE<")));
    assert_eq!(&mrz[44 + 13..44 + 19], "900615");
    assert_eq!(&mrz[44 + 21..44 + 27], "311221");
    assert_eq!(d.sod[0], 0x77);
}

#[test]
fn a_document_is_fixed_by_its_signer_key() {
    // spec: LP-31-R14
    let dsc = SoftwareEcdsa::from_scalar(Curve::P256, &[7; 32]).unwrap();
    let a = synthetic::issue(&csca(), &dsc, "Doe", "Jo", date(1990, 1, 2), NOW).unwrap();
    let b = synthetic::issue(&csca(), &dsc, "Doe", "Jo", date(1990, 1, 2), NOW).unwrap();
    assert_eq!(a.doc.number, "48E2OWGYO");
    assert_eq!(a.dsc, b.dsc, "the DSC certificate is deterministic");
    let cert = x509_cert::Certificate::from_der(&a.dsc).unwrap();
    let serial = cert.tbs_certificate().serial_number().as_bytes().to_vec();
    assert_eq!(serial[0], 0x40);
    assert_eq!(serial.len(), 9);
}

#[test]
fn issuing_refuses_bad_dates_minors_and_empty_names() {
    // spec: LP-31-R14
    let issue = |b| issue_by(&csca(), "Doe", "Jo", b, NOW).map(|_| ());
    assert_eq!(issue(date(2001, 2, 30)), Err(IssueError::BirthDate));
    assert_eq!(issue(date(2001, 13, 1)), Err(IssueError::BirthDate));
    assert_eq!(issue(date(2001, 1, 0)), Err(IssueError::BirthDate));
    assert_eq!(issue(date(1899, 1, 1)), Err(IssueError::BirthDate));
    assert_eq!(issue(date(2027, 1, 1)), Err(IssueError::BirthDate));
    assert_eq!(issue(date(2026, 12, 21)), Err(IssueError::Underage));
    assert_eq!(issue(date(2026, 12, 20)), Err(IssueError::Underage));
    // 18 today is enough; a day short is not.
    assert_eq!(issue(date(2008, 12, 21)), Ok(()));
    assert_eq!(issue(date(2008, 12, 22)), Err(IssueError::Underage));
    assert_eq!(issue(date(2020, 1, 1)), Err(IssueError::Underage));
    assert_eq!(issue(date(1926, 12, 22)), Ok(()));
    assert_eq!(issue(date(1926, 12, 21)), Err(IssueError::TooOld));
    assert_eq!(
        issue_by(&csca(), "Δ", "", date(1990, 1, 1), NOW).map(|_| ()),
        Err(IssueError::Name)
    );
    // Keys must be P-256, and a failing signer surfaces.
    let ok = SoftwareEcdsa::generate(Curve::P256).unwrap();
    let p384 = SoftwareEcdsa::generate(Curve::P384).unwrap();
    let born = date(1990, 1, 1);
    let try_issue = |ca: &dyn Fn() -> Result<Synthetic, IssueError>| ca().map(|_| ());
    assert_eq!(
        try_issue(&|| synthetic::issue(&p384, &ok, "Doe", "Jo", born, NOW)),
        Err(IssueError::KeyType)
    );
    assert_eq!(
        try_issue(&|| synthetic::issue(&csca(), &p384, "Doe", "Jo", born, NOW)),
        Err(IssueError::KeyType)
    );
    assert_eq!(
        try_issue(&|| synthetic::issue(&Broken, &ok, "Doe", "Jo", born, NOW)),
        Err(IssueError::Crypto)
    );
    assert_eq!(
        try_issue(&|| synthetic::issue(&csca(), &Broken, "Doe", "Jo", born, NOW)),
        Err(IssueError::Crypto)
    );
    // Born 29 February: adult on 1 March of the 18th year.
    let leap = date(2004, 2, 29);
    let mar1 = date(2022, 3, 1).timestamp();
    assert!(issue_by(&csca(), "Doe", "Jo", leap, mar1).is_ok());
    assert_eq!(
        issue_by(&csca(), "Doe", "Jo", leap, mar1 - DAY).map(|_| ()),
        Err(IssueError::Underage)
    );
}

#[test]
fn mainnet_and_real_registration_networks_refuse_mock_requests() {
    // spec: LP-31-R13, LP-33-R20
    let d = doc();
    let main = net_with(Kind::Mainnet, 0, vec![csca_anchor(true, false)]);
    assert_eq!(
        synthetic::request(&main, &d, 1, [0; 32]),
        Err(MockError::Mainnet)
    );
    let real = net_with(Kind::Testnet, 0, vec![csca_anchor(true, false)]);
    assert_eq!(
        synthetic::request(&real, &d, 1, [0; 32]),
        Err(MockError::NotMock)
    );
    let reg = mock(&testnet(), &d);
    assert_eq!(synthetic::verify(&main, &reg, NOW), Err(MockError::Mainnet));
    assert_eq!(synthetic::verify(&real, &reg, NOW), Err(MockError::NotMock));
}

#[cfg(test)]
fn with_pi(reg: &Registration, f: impl FnOnce(&mut MockReg)) -> Registration {
    let mut pi = MockReg::decode(&reg.reg.pi.0).unwrap();
    f(&mut pi);
    let mut r = reg.clone();
    r.reg.pi = Bytes(pi.encode());
    r
}

#[test]
fn verification_refuses_anything_off_the_chain() {
    // spec: LP-31-R14, LP-31-R15, LP-31-R16
    let net = testnet();
    let d = doc();
    let reg = mock(&net, &d);
    let v = |r: &Registration| synthetic::verify(&net, r, NOW);

    let other = net_with(Kind::Devnet, 1, vec![csca_anchor(true, false)]);
    assert_eq!(
        synthetic::verify(&other, &reg, NOW),
        Err(MockError::WrongNetwork)
    );
    let mut r = reg.clone();
    r.reg.sys = 1;
    assert_eq!(v(&r), Err(MockError::Proof));
    let mut r = reg.clone();
    r.issuer = Some([1; 32]);
    assert_eq!(v(&r), Err(MockError::Proof));
    let mut r = reg.clone();
    r.reg.pi = Bytes(vec![0xa0]);
    assert_eq!(v(&r), Err(MockError::Encoding));
    assert_eq!(
        v(&with_pi(&reg, |p| p.dsc = Bytes(vec![0x30, 0]))),
        Err(MockError::Encoding)
    );
    // A CA certificate is not a P-256 DSC chaining to itself... but it is
    // well formed: the test CSCA itself does not chain to a test anchor
    // of a network that lists nothing.
    for list in [
        vec![],
        vec![csca_anchor(false, false)],
        vec![csca_anchor(true, true)],
        vec![TrustAnchor {
            cert: Bytes(vec![1, 2, 3]),
            suspended: false,
            test: true,
        }],
        vec![TrustAnchor {
            cert: Bytes(d.dsc.clone()),
            suspended: false,
            test: true,
        }],
    ] {
        let n = net_with(Kind::Testnet, 1, list);
        let r = synthetic::request(&n, &d, 7, [9; 32]).unwrap();
        assert_eq!(synthetic::verify(&n, &r, NOW), Err(MockError::Chain));
    }
    // A document from a CSCA whose key is not the test CSCA's.
    let rogue = SoftwareEcdsa::generate(Curve::P256).unwrap();
    let forged = issue_by(&rogue, "Doe", "Jo", date(1990, 1, 1), NOW).unwrap();
    assert_eq!(v(&mock(&net, &forged)), Err(MockError::Chain));
    // The test CSCA's own certificate chains, to itself, but did not sign
    // this SOD.
    assert_eq!(
        v(&with_pi(&reg, |p| p.dsc = Bytes(synthetic::test_csca().unwrap()))),
        Err(MockError::Sod)
    );
    // Another document's SOD, or a damaged one.
    let e = doc();
    assert_eq!(
        v(&with_pi(&reg, |p| p.sod = Bytes(e.sod.clone()))),
        Err(MockError::Sod)
    );
    let mut bad = d.sod.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert_eq!(
        v(&with_pi(&reg, |p| p.sod = Bytes(bad))),
        Err(MockError::Sod)
    );
    assert_eq!(
        v(&with_pi(&reg, |p| p.sod = Bytes(vec![0x77, 0]))),
        Err(MockError::Sod)
    );
    // Another document's DG1.
    assert_eq!(
        v(&with_pi(&reg, |p| p.dg1 = Bytes(e.dg1.clone()))),
        Err(MockError::Dg1)
    );
    // Too young on a date before the 18th birthday; expired after expiry.
    let born = date(1990, 6, 15);
    assert_eq!(
        synthetic::verify(&net, &reg, date(2008, 6, 14).timestamp()),
        Err(MockError::Underage)
    );
    assert!(synthetic::verify(&net, &reg, date(2008, 6, 15).timestamp()).is_ok());
    assert_eq!(born, d.doc.birth);
    assert!(synthetic::verify(&net, &reg, d.doc.expiry.timestamp() - 1).is_ok());
    assert_eq!(
        synthetic::verify(&net, &reg, d.doc.expiry.timestamp()),
        Err(MockError::Expired)
    );
    let mut r = reg.clone();
    r.n_doc = [0; 32];
    assert_eq!(v(&r), Err(MockError::NDoc));
}

#[test]
fn birth_years_read_in_the_right_century() {
    // spec: LP-31-R16
    let net = testnet();
    let v = |r: &Registration| synthetic::verify(&net, r, NOW);
    // Two-digit birth years after this year's are in the last century.
    let old = synthetic::issue(
        &csca(),
        &SoftwareEcdsa::generate(Curve::P256).unwrap(),
        "Doe",
        "Jo",
        date(1918, 5, 5),
        date(2013, 1, 1).timestamp(),
    )
    .unwrap();
    let r = mock(&net, &old);
    assert_eq!(
        synthetic::verify(&net, &r, date(2014, 1, 1).timestamp())
            .unwrap()
            .birth,
        date(1918, 5, 5)
    );
    // A birth year in this century reads as such.
    let young = issue_by(&csca(), "Doe", "Jo", date(2005, 3, 4), NOW).unwrap();
    assert_eq!(v(&mock(&net, &young)).unwrap().birth, date(2005, 3, 4));
}

#[test]
fn mrz_fields_follow_doc_9303() {
    // ICAO Doc 9303 Part 3, the specimen passport.
    assert_eq!(check_digit("L898902C3"), '6');
    assert_eq!(check_digit("740812"), '2');
    assert_eq!(check_digit("120415"), '9');
    assert_eq!(check_digit("ZE184226B<<<<<"), '1');
    assert_eq!(mrz_name("Ødegård"), "OEDEGAARD");
    assert_eq!(mrz_name("Müller-Lüdenscheidt"), "MUELLER<LUEDENSCHEIDT");
    assert_eq!(mrz_name("Straße"), "STRASSE");
    assert_eq!(mrz_name("O'Brien Þór"), "O<BRIEN<THOR");
    assert_eq!(mrz_name("Δ1"), "");
    assert_eq!(
        mrz_name("ÀÁÂÃĀĂĄǍÇĆČĎĐÐÈÉÊËĒĖĘĚĞĠĢÌÍÎÏĪİĹĻĽŁÑŃŅŇÒÓÔÕŌƠŘŚŞŠȘŤȚÙÚÛŪŬŮƯÝŹŻŽÆŐŰ"),
        "AAAAAAAACCCDDDEEEEEEEEGGGIIIIIILLLLNNNNOOOOOORSSSSTTUUUUUUUYZZZAEOEUE"
    );
}

#[test]
fn dates_round_trip() {
    for t in [
        0,
        NOW,
        date(2000, 2, 29).timestamp(),
        date(2100, 3, 1).timestamp(),
    ] {
        assert_eq!(Date::of(t).timestamp(), t - t % DAY);
    }
    assert_eq!(Date::of(NOW), date(2026, 12, 21));
    assert!(date(2000, 2, 29).is_valid());
    assert!(!date(1900, 2, 29).is_valid());
}
