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
    registry::Registry,
    synthetic::{self, Date, ISSUER, IssueError, MOCK_SYS, MockError, Synthetic, check_digit},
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
            keys: vec![anchor(1)],
        },
        reset: None,
        bootstrap: vec![BootstrapEntry {
            node: [1; 32],
            ep: [2; 32],
            // 203.0.113.1:443, a documentation address.
            quic: vec![Bytes(vec![203, 0, 113, 1, 1, 187])],
            wt: Vec::new(),
        }],
        seeds: Vec::new(),
        rendezvous: None,
        algs: vec![AlgPolicy {
            alg: -50,
            sunset: None,
        }],
        epoch_offset: 0,
        epoch: 15,
        registration,
        browser_signup: false,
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
fn issue_by(ca: &SoftwareEcdsa, birth: Date, now: u64) -> Result<Doc, IssueError> {
    let key = SoftwareEcdsa::generate(Curve::P256).unwrap();
    synthetic::issue(ca, &key, birth, now).map(|s| Doc { s, key })
}

/// A synthetic document and the DSC key the app keeps for it.
struct Doc {
    s: Synthetic,
    key: SoftwareEcdsa,
}

impl std::ops::Deref for Doc {
    type Target = Synthetic;
    fn deref(&self) -> &Synthetic {
        &self.s
    }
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
fn doc() -> Doc {
    issue_by(&csca(), date(1990, 6, 15), NOW).unwrap()
}

#[cfg(test)]
fn mock(net: &Network, doc: &Doc) -> Registration {
    synthetic::request(net, doc, &doc.key, 7, [9; 32]).unwrap()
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
        assert_eq!(proven, d.s.doc);
        assert_eq!(reg.reg.sys, MOCK_SYS);
        assert_eq!(reg.epoch, 7);
        assert_eq!(reg.c, [9; 32]);
        assert_eq!(
            reg.n_doc,
            synthetic::mock_n_doc(&d.doc, &d.key.public_key())
        );
        assert_eq!(reg.hdr.exp, Some(d.doc.expiry.timestamp()));
    }
    let d = doc();
    assert_eq!(d.doc.name, synthetic::NAME);
    assert_eq!(d.doc.birth, date(1990, 6, 15));
    assert_eq!(d.doc.expiry, date(2031, 12, 21));
    assert_eq!(d.doc.number.len(), 9);
    // Every document is fresh.
    assert_ne!(doc().doc.number, d.doc.number);
    assert_eq!(&d.dg1[..5], &[0x61, 0x5b, 0x5f, 0x1f, 0x58]);
    let mrz = core::str::from_utf8(&d.dg1[5..]).unwrap();
    assert!(mrz.starts_with(&format!("P<{ISSUER}TESTER<<SYNTHETIC<")));
    assert_eq!(&mrz[44 + 13..44 + 19], "900615");
    assert_eq!(&mrz[44 + 21..44 + 27], "311221");
    assert_eq!(d.sod[0], 0x77);
}

#[test]
fn a_document_is_fixed_by_its_signer_key() {
    // spec: LP-31-R14
    let dsc = SoftwareEcdsa::from_scalar(Curve::P256, &[7; 32]).unwrap();
    let a = synthetic::issue(&csca(), &dsc, date(1990, 1, 2), NOW).unwrap();
    let b = synthetic::issue(&csca(), &dsc, date(1990, 1, 2), NOW).unwrap();
    assert_eq!(a.doc.number, "48E2OWGYO");
    assert_eq!(a.dsc, b.dsc, "the DSC certificate is deterministic");
    let cert = x509_cert::Certificate::from_der(&a.dsc).unwrap();
    let serial = cert.tbs_certificate().serial_number().as_bytes().to_vec();
    assert_eq!(serial[0], 0x40);
    assert_eq!(serial.len(), 9);
}

#[test]
fn issuing_refuses_bad_dates_and_minors() {
    // spec: LP-31-R14
    let issue = |b| issue_by(&csca(), b, NOW).map(|_| ());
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
    // Documents expire in 2031: a 1931 birth year would read as 2031.
    assert_eq!(issue(date(1932, 1, 1)), Ok(()));
    assert_eq!(issue(date(1931, 12, 31)), Err(IssueError::TooOld));
    // Keys must be P-256, and a failing signer surfaces.
    let ok = SoftwareEcdsa::generate(Curve::P256).unwrap();
    let p384 = SoftwareEcdsa::generate(Curve::P384).unwrap();
    let born = date(1990, 1, 1);
    let try_issue = |ca: &dyn Fn() -> Result<Synthetic, IssueError>| ca().map(|_| ());
    assert_eq!(
        try_issue(&|| synthetic::issue(&p384, &ok, born, NOW)),
        Err(IssueError::KeyType)
    );
    assert_eq!(
        try_issue(&|| synthetic::issue(&csca(), &p384, born, NOW)),
        Err(IssueError::KeyType)
    );
    assert_eq!(
        try_issue(&|| synthetic::issue(&Broken, &ok, born, NOW)),
        Err(IssueError::Crypto)
    );
    assert_eq!(
        try_issue(&|| synthetic::issue(&csca(), &Broken, born, NOW)),
        Err(IssueError::Crypto)
    );
    // Born 29 February: adult on 1 March of the 18th year.
    let leap = date(2004, 2, 29);
    let mar1 = date(2022, 3, 1).timestamp();
    assert!(issue_by(&csca(), leap, mar1).is_ok());
    assert_eq!(
        issue_by(&csca(), leap, mar1 - DAY).map(|_| ()),
        Err(IssueError::Underage)
    );
}

#[test]
fn mainnet_and_real_registration_networks_refuse_mock_requests() {
    // spec: LP-31-R13, LP-33-R20
    let d = doc();
    let main = net_with(Kind::Mainnet, 0, vec![csca_anchor(true, false)]);
    assert_eq!(
        synthetic::request(&main, &d, &d.key, 1, [0; 32]),
        Err(MockError::Mainnet)
    );
    let real = net_with(Kind::Testnet, 0, vec![csca_anchor(true, false)]);
    assert_eq!(
        synthetic::request(&real, &d, &d.key, 1, [0; 32]),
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
        let r = synthetic::request(&n, &d, &d.key, 7, [9; 32]).unwrap();
        assert_eq!(synthetic::verify(&n, &r, NOW), Err(MockError::Chain));
    }
    // A document from a CSCA whose key is not the test CSCA's.
    let rogue = SoftwareEcdsa::generate(Curve::P256).unwrap();
    let forged = issue_by(&rogue, date(1990, 1, 1), NOW).unwrap();
    assert_eq!(v(&mock(&net, &forged)), Err(MockError::Chain));
    // The test CSCA's own certificate chains, to itself, but did not sign
    // this SOD.
    assert_eq!(
        v(&with_pi(
            &synthetic::request(&net, &d, &csca(), 7, [9; 32]).unwrap(),
            |p| p.dsc = Bytes(synthetic::test_csca().unwrap())
        )),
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
    // The nullifier is bound too: changing it breaks the binding.
    let mut r = reg.clone();
    r.n_doc = [0; 32];
    assert_eq!(v(&r), Err(MockError::Binding));
    // A nullifier that is not the document's, bound by its DSC.
    let r = synthetic::request(&net, &d, &d.key, 7, [9; 32]).unwrap();
    let mut wrong = r.clone();
    wrong.n_doc = [0; 32];
    let sig = d
        .key
        .sign(&synthetic::binding(&net.id, &wrong.c, &wrong.n_doc, 7))
        .unwrap();
    let wrong = with_pi(&wrong, |p| p.bind = Bytes(sig));
    assert_eq!(v(&wrong), Err(MockError::NDoc));
}

#[test]
fn a_published_proof_cannot_be_replayed() {
    // spec: LP-31-R13
    let net = testnet();
    let d = doc();
    let reg = mock(&net, &d);
    // Someone copies the proof with their own commitment or epoch.
    let mut copy = reg.clone();
    copy.c = [1; 32];
    assert_eq!(synthetic::verify(&net, &copy, NOW), Err(MockError::Binding));
    let mut copy = reg.clone();
    copy.epoch = 8;
    assert_eq!(synthetic::verify(&net, &copy, NOW), Err(MockError::Binding));
    // A binding by another key.
    let other = SoftwareEcdsa::generate(Curve::P256).unwrap();
    let r = synthetic::request(&net, &d, &other, 7, [9; 32]).unwrap();
    assert_eq!(synthetic::verify(&net, &r, NOW), Err(MockError::Binding));
    // A failing signer surfaces.
    assert_eq!(
        synthetic::request(&net, &d, &Broken, 7, [9; 32]),
        Err(MockError::Signing)
    );
    // The binding names the network: the same proof on another mock
    // network is refused even with the header rewritten.
    let other_net = net_with(Kind::Devnet, 1, vec![csca_anchor(true, false)]);
    let mut moved = reg.clone();
    moved.hdr.net = other_net.id;
    assert_eq!(
        synthetic::verify(&other_net, &moved, NOW),
        Err(MockError::Binding)
    );
}

#[test]
fn a_copied_document_cannot_take_over_a_registration() {
    // spec: LP-31-R15
    // Anyone can issue under the test CSCA; a copy of a published document
    // under another DSC key gets another nullifier.
    let net = testnet();
    let d = doc();
    let copy = issue_by(&csca(), d.doc.birth, NOW).unwrap();
    assert_ne!(
        synthetic::mock_n_doc(&d.doc, &d.key.public_key()),
        synthetic::mock_n_doc(&d.doc, &copy.key.public_key())
    );
    // Claiming the victim's nullifier with the attacker's DSC fails.
    let mut r = mock(&net, &copy);
    r.n_doc = mock(&net, &d).n_doc;
    let sig = copy
        .key
        .sign(&synthetic::binding(&net.id, &r.c, &r.n_doc, r.epoch))
        .unwrap();
    let r = with_pi(&r, |p| p.bind = Bytes(sig));
    assert_eq!(synthetic::verify(&net, &r, NOW), Err(MockError::NDoc));
}

/// A DSC key that signs with a real P-256 key but publishes another point.
struct Odd<'a> {
    key: &'a SoftwareEcdsa,
    point: Vec<u8>,
}

impl ClassicalSigner for Odd<'_> {
    fn curve(&self) -> Curve {
        Curve::P256
    }
    fn public_key(&self) -> Vec<u8> {
        self.point.clone()
    }
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, love_crypto::Error> {
        self.key.sign(msg)
    }
}

#[test]
fn a_dsc_key_must_be_an_uncompressed_point() {
    // spec: LP-31-R14, LP-31-R23
    let net = testnet();
    let key = SoftwareEcdsa::generate(Curve::P256).unwrap();
    let real = key.public_key();
    let mut wrong_prefix = real.clone();
    wrong_prefix[0] = 5;
    let mut compressed = vec![2 + (real[64] & 1)];
    compressed.extend_from_slice(&real[1..33]);
    for point in [wrong_prefix, compressed] {
        let odd = Odd { key: &key, point };
        let s = synthetic::issue(&csca(), &odd, date(1990, 6, 15), NOW).unwrap();
        let r = synthetic::request(&net, &s, &odd, 7, [9; 32]).unwrap();
        assert_eq!(synthetic::verify(&net, &r, NOW), Err(MockError::Chain));
        assert_eq!(synthetic::entry(&net, &r, NOW), Err(MockError::Chain));
    }
}

#[test]
fn dsc_key_hashes_encode_the_key_canonically() {
    // spec: LP-31-R12, LP-31-R23
    let point = synthetic::test_csca_key().unwrap().public_key();
    let mut enc = b"love/v1/dsc-key".to_vec();
    enc.push(1);
    enc.extend_from_slice(&[0, 0, 0, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
    enc.extend_from_slice(&[0, 0, 0, 32]);
    enc.extend_from_slice(&point[1..33]);
    enc.extend_from_slice(&[0, 0, 0, 32]);
    enc.extend_from_slice(&point[33..]);
    assert_eq!(synthetic::dsc_key_hash(&point), Some(blake3(&enc)));
    let mut bad = point.clone();
    bad[0] = 3;
    assert_eq!(synthetic::dsc_key_hash(&bad), None);
    assert_eq!(synthetic::dsc_key_hash(&point[..64]), None);
    assert_eq!(
        synthetic::dsc_key_hash(&[point.clone(), vec![0]].concat()),
        None
    );
}

#[test]
fn revoking_an_issuer_expires_exactly_its_entries() {
    // spec: LP-31-R23, LP-31-R24
    let net = testnet();
    let (a, b) = (doc(), doc());
    // Two documents under DSC a, one under DSC b.
    let a2 = synthetic::issue(&csca(), &a.key, date(1985, 2, 3), NOW).unwrap();
    let mut reg = Registry::new(15).unwrap();
    let mut entries = Vec::new();
    for (s, key, c) in [(&a.s, &a.key, 1u8), (&a2, &a.key, 2), (&b.s, &b.key, 3)] {
        let r = synthetic::request(&net, s, key, 7, [c; 32]).unwrap();
        let e = synthetic::entry(&net, &r, NOW).unwrap();
        assert_eq!(e.issuer, synthetic::dsc_key_hash(&key.public_key()));
        assert_eq!(e.exp, s.doc.expiry.timestamp());
        assert_eq!((e.n_doc, e.c, e.epoch), (r.n_doc, r.c, 7));
        assert_eq!(synthetic::verify(&net, &r, NOW).unwrap(), s.doc);
        reg.insert(e).unwrap();
        entries.push(e);
    }
    let all = reg.tree(9).unwrap();
    assert_eq!(all.len(), 3);
    let issuer_a = entries[0].issuer.unwrap();
    reg.revoke(issuer_a, 9).unwrap();
    assert_eq!(reg.tree(8).unwrap(), all);
    let after = reg.tree(9).unwrap();
    assert_eq!(
        after.iter().collect::<Vec<_>>(),
        vec![(&entries[2].n_doc, &entries[2].c)]
    );
    assert_eq!(reg.tree(100).unwrap(), after);
}

#[test]
fn birth_years_read_in_the_right_century() {
    // spec: LP-31-R16
    let net = testnet();
    let v = |r: &Registration| synthetic::verify(&net, r, NOW);
    // Two-digit birth years after this year's are in the last century.
    let old = issue_by(&csca(), date(1919, 5, 5), date(2013, 1, 1).timestamp()).unwrap();
    let r = mock(&net, &old);
    assert_eq!(
        synthetic::verify(&net, &r, date(2014, 1, 1).timestamp())
            .unwrap()
            .birth,
        date(1919, 5, 5)
    );
    // The oldest holder issued a document still verifies on its last day.
    let oldest = issue_by(&csca(), date(1932, 1, 1), NOW).unwrap();
    let last = oldest.doc.expiry.timestamp() - 1;
    assert_eq!(
        synthetic::verify(&net, &mock(&net, &oldest), last)
            .unwrap()
            .birth,
        date(1932, 1, 1)
    );
    // A birth year in this century reads as such.
    let young = issue_by(&csca(), date(2005, 3, 4), NOW).unwrap();
    assert_eq!(v(&mock(&net, &young)).unwrap().birth, date(2005, 3, 4));
}

#[test]
fn mrz_fields_follow_doc_9303() {
    // ICAO Doc 9303 Part 3, the specimen passport.
    assert_eq!(check_digit("L898902C3"), '6');
    assert_eq!(check_digit("740812"), '2');
    assert_eq!(check_digit("120415"), '9');
    assert_eq!(check_digit("ZE184226B<<<<<"), '1');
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

/// The node key of a test anchor (ML-DSA-65 + P-384, LP-33-R26).
#[cfg(test)]
fn anchor(seed: u8) -> love_proto::records::CompositeKey {
    use love_crypto::sig::{CompositeAlg, CompositeSigningKey, MlDsaSigningKey, SoftwareEcdsa};
    let alg = CompositeAlg::MlDsa65P384;
    let mut scalar = [seed; 48];
    scalar[0] = 1;
    let k = CompositeSigningKey::new(
        alg,
        MlDsaSigningKey::from_seed(alg.level(), &[seed; 32]),
        SoftwareEcdsa::from_scalar(alg.curve(), &scalar).unwrap(),
    )
    .unwrap();
    love_proto::records::CompositeKey {
        alg: love_proto::cose::sig_alg_id(alg),
        pk: love_proto::schema::Bytes(k.public_key().as_bytes().to_vec()),
    }
}
