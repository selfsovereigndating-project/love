//! Networks: signed genesis bundles, policy by kind, the compiled mainnet
//! genesis, and records that fail on any network but their own (P1.NET.10
//! done criteria).

use love_crypto::sig::{CompositeAlg, CompositeSigningKey, MlDsaSigningKey, SoftwareEcdsa};
use love_proto::{
    Record, cose,
    records::{
        AlgPolicy, AnchorRules, BootstrapEntry, CardStub, CompositeKey, Genesis, ProvingKey,
        TrustAnchor, TrustSigners,
    },
    schema::Bytes,
};
use love_zk::{
    mainnet,
    network::{self, Kind, MIN_MAINNET_EPOCH, NetworkError, PolicyError},
};

type Signer = CompositeSigningKey<SoftwareEcdsa>;
/// A change that breaks one mainnet rule.
type Change = fn(&mut Genesis);

#[cfg(test)]
fn signer(seed: u8) -> Signer {
    let alg = CompositeAlg::MlDsa87P384;
    let mut scalar = [seed; 48];
    scalar[0] = 1;
    CompositeSigningKey::new(
        alg,
        MlDsaSigningKey::from_seed(alg.level(), &[seed; 32]),
        SoftwareEcdsa::from_scalar(alg.curve(), &scalar).unwrap(),
    )
    .unwrap()
}

#[cfg(test)]
fn key(s: &Signer) -> CompositeKey {
    CompositeKey {
        alg: cose::sig_alg_id(s.alg()),
        pk: Bytes(s.public_key().as_bytes().to_vec()),
    }
}

/// A genesis that meets the policy of `kind`, signed for by `keys` with
/// threshold `th`.
#[cfg(test)]
fn genesis(kind: Kind, keys: &[&Signer], th: u64) -> Genesis {
    let test = kind.is_test();
    Genesis {
        v: 1,
        name: format!("{kind:?}").to_lowercase(),
        kind: match kind {
            Kind::Mainnet => 0,
            Kind::Testnet => 1,
            Kind::Devnet => 2,
        },
        created: 1_797_811_200,
        trust_list: vec![TrustAnchor {
            cert: Bytes(b"csca".to_vec()),
            suspended: false,
            test,
        }],
        proving_keys: vec![ProvingKey {
            sys: 1,
            circuit: "register".into(),
            vk: Bytes(vec![1, 2, 3]),
            dev: test,
        }],
        budgets: Vec::new(),
        anchors: AnchorRules {
            any: kind == Kind::Devnet,
            min_uptime: 950,
            keys: vec![anchor(1)],
        },
        reset: (kind == Kind::Testnet).then_some(1_805_587_200),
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
            alg: cose::sig_alg_id(CompositeAlg::MlDsa87P384),
            sunset: None,
        }],
        epoch_offset: 0,
        epoch: if test { 15 } else { MIN_MAINNET_EPOCH },
        registration: u64::from(test),
        browser_signup: false,
        signers: TrustSigners {
            th,
            keys: keys.iter().map(|s| key(s)).collect(),
        },
    }
}

#[cfg(test)]
fn signed(g: &Genesis, by: &[&Signer]) -> Vec<u8> {
    let bytes = g.encode();
    let approvals = by
        .iter()
        .map(|s| network::approve(*s, &bytes).unwrap())
        .collect();
    network::bundle(&bytes, approvals)
}

#[test]
fn a_genesis_needs_its_threshold_of_distinct_signers() {
    // spec: LP-33-R17, LP-33-R18
    let (sa, sb, sc) = (signer(1), signer(2), signer(3));
    let g = genesis(Kind::Testnet, &[&sa, &sb, &sc], 2);
    let id = network::network_id(&g.encode());

    let n = network::open(&signed(&g, &[&sa, &sb])).unwrap();
    assert_eq!((n.id, n.kind, &n.genesis), (id, Kind::Testnet, &g));

    // One approval, or the same signer twice, is not enough.
    assert_eq!(
        network::open(&signed(&g, &[&sa])),
        Err(NetworkError::Threshold)
    );
    assert_eq!(
        network::open(&signed(&g, &[&sa, &sa])),
        Err(NetworkError::Threshold)
    );
    // An outsider's approval does not count.
    assert_eq!(
        network::open(&signed(&g, &[&sa, &signer(9)])),
        Err(NetworkError::Threshold)
    );
    // More approvals than signer keys.
    assert_eq!(
        network::open(&signed(&g, &[&sa, &sb, &sc, &sa])),
        Err(NetworkError::TooManyApprovals)
    );

    // An approval of another genesis, or of these bytes for another network,
    // does not count.
    let mut other = g.clone();
    other.name = "other".into();
    let bytes = g.encode();
    let foreign = network::approve(&sb, &other.encode()).unwrap();
    let wrong_net = cose::sign_payload(&sb, &[0; 32], Genesis::NAME, &bytes).unwrap();
    for stray in [foreign, wrong_net] {
        let bundle = network::bundle(&bytes, vec![network::approve(&sa, &bytes).unwrap(), stray]);
        assert_eq!(network::open(&bundle), Err(NetworkError::Threshold));
    }
}

#[test]
fn malformed_bundles_and_signer_sets_are_refused() {
    // spec: LP-33-R18
    let a = signer(1);
    assert_eq!(network::open(&[0xa0]), Err(NetworkError::Encoding));
    assert_eq!(
        network::open(&network::bundle(&[0xa0], vec![vec![0xa0]])),
        Err(NetworkError::Encoding)
    );
    assert_eq!(network::approve(&a, &[0xa0]), Err(NetworkError::Encoding));

    for th in [0, 2] {
        let g = genesis(Kind::Devnet, &[&a], th);
        assert_eq!(
            network::open(&signed(&g, &[&a])),
            Err(NetworkError::Signers),
            "th {th}"
        );
    }
    // More than MAX_SIGNERS keys.
    let many: Vec<Signer> = (1..=17).map(signer).collect();
    let refs: Vec<&Signer> = many.iter().collect();
    let g = genesis(Kind::Devnet, &refs, 1);
    assert_eq!(
        network::open(&signed(&g, &[&a])),
        Err(NetworkError::Signers)
    );
    // Exactly MAX_SIGNERS keys is fine.
    let g = genesis(Kind::Devnet, &refs[..network::MAX_SIGNERS], 1);
    assert!(network::open(&signed(&g, &[&a])).is_ok());
    let g = genesis(Kind::Devnet, &[&a, &a], 1);
    assert_eq!(
        network::open(&signed(&g, &[&a])),
        Err(NetworkError::Signers)
    );
    assert_eq!(NetworkError::Threshold.to_string(), "Threshold");
    // A kind outside 0 to 2 (decoding already refuses one on the wire).
    let mut g = genesis(Kind::Devnet, &[&a], 1);
    g.kind = 3;
    assert_eq!(Kind::of(&g), None);
}

#[test]
fn mainnet_refuses_test_material_and_fast_epochs() {
    // spec: LP-33-R19, LP-33-R20
    let a = signer(1);
    let ok = genesis(Kind::Mainnet, &[&a], 1);
    assert_eq!(network::check_policy(&ok, Kind::Mainnet), Ok(()));
    let cases: [(Change, PolicyError); 8] = [
        (|g| g.epoch = 0, PolicyError::ZeroEpoch),
        (|g| g.epoch = MIN_MAINNET_EPOCH - 1, PolicyError::FastEpochs),
        (|g| g.registration = 1, PolicyError::MockRegistration),
        (
            |g| g.trust_list[0].test = true,
            PolicyError::TestTrustAnchor,
        ),
        (|g| g.proving_keys[0].dev = true, PolicyError::DevProvingKey),
        (|g| g.reset = Some(1), PolicyError::Reset),
        (|g| g.anchors.any = true, PolicyError::AnyAnchors),
        (|g| g.browser_signup = true, PolicyError::BrowserSignup),
    ];
    for (change, want) in cases {
        let mut g = ok.clone();
        change(&mut g);
        assert_eq!(network::check_policy(&g, Kind::Mainnet), Err(want));
    }
    // A mainnet genesis that breaks the policy is refused even when signed.
    let mut g = ok;
    g.registration = 1;
    assert_eq!(
        network::open(&signed(&g, &[&a])),
        Err(NetworkError::Policy(PolicyError::MockRegistration))
    );
}

#[test]
fn test_networks_refuse_real_trust_anchors() {
    // spec: LP-33-R21
    let a = signer(1);
    for kind in [Kind::Testnet, Kind::Devnet] {
        let ok = genesis(kind, &[&a], 1);
        assert_eq!(network::check_policy(&ok, kind), Ok(()));
        let mut g = ok.clone();
        g.trust_list[0].test = false;
        assert_eq!(
            network::check_policy(&g, kind),
            Err(PolicyError::RealTrustAnchor)
        );
        let mut g = ok;
        g.epoch = 0;
        assert_eq!(network::check_policy(&g, kind), Err(PolicyError::ZeroEpoch));
    }
    let mut g = genesis(Kind::Testnet, &[&a], 1);
    g.reset = None;
    assert_eq!(
        network::check_policy(&g, Kind::Testnet),
        Err(PolicyError::NoReset)
    );
    let mut g = genesis(Kind::Testnet, &[&a], 1);
    g.anchors.any = true;
    assert_eq!(
        network::check_policy(&g, Kind::Testnet),
        Err(PolicyError::AnyAnchors)
    );
    // A devnet may omit the reset date.
    let mut g = genesis(Kind::Devnet, &[&a], 1);
    g.reset = None;
    assert_eq!(network::check_policy(&g, Kind::Devnet), Ok(()));
}

#[test]
fn browser_signup_only_on_mock_test_networks() {
    // spec: LP-33-R20, LP-33-R24, LP-33-R25
    let a = signer(1);
    for kind in [Kind::Testnet, Kind::Devnet] {
        let mut g = genesis(kind, &[&a], 1);
        g.browser_signup = true;
        assert_eq!(network::check_policy(&g, kind), Ok(()));
        let n = network::open(&signed(&g, &[&a])).unwrap();
        assert!(n.browser_signup());
        // Without mock registration a browser could not register at all.
        g.registration = 0;
        assert_eq!(
            network::check_policy(&g, kind),
            Err(PolicyError::SignupWithoutMock)
        );
        // Without the flag a browser only joins as a linked device.
        let n = network::open(&signed(&genesis(kind, &[&a], 1), &[&a])).unwrap();
        assert!(!n.browser_signup());
    }
    // Mainnet refuses browser sign-up even when the genesis is signed.
    let mut g = genesis(Kind::Mainnet, &[&a], 1);
    g.browser_signup = true;
    assert_eq!(
        network::open(&signed(&g, &[&a])),
        Err(NetworkError::Policy(PolicyError::BrowserSignup))
    );
}

#[test]
fn policy_errors_have_distinct_codes() {
    use PolicyError::*;
    let all = [
        ZeroEpoch,
        FastEpochs,
        MockRegistration,
        TestTrustAnchor,
        DevProvingKey,
        Reset,
        AnyAnchors,
        NoReset,
        RealTrustAnchor,
        BrowserSignup,
        SignupWithoutMock,
        Anchors,
    ];
    let codes: std::collections::BTreeSet<_> = all.iter().map(|e| e.code()).collect();
    assert_eq!(codes.len(), all.len());
    assert_eq!(BrowserSignup.code(), "browser-signup");
    assert_eq!(SignupWithoutMock.code(), "signup-without-mock");
    assert_eq!(Anchors.code(), "bad-anchors");
}

#[test]
fn every_genesis_lists_its_initial_anchor_set() {
    // spec: LP-33-R26
    let s = signer(1);
    for kind in [Kind::Mainnet, Kind::Testnet, Kind::Devnet] {
        let ok = genesis(kind, &[&s], 1);
        assert_eq!(network::check_policy(&ok, kind), Ok(()));
        let many = (0..=128u8).map(anchor).collect::<Vec<_>>();
        let mut g = ok.clone();
        g.anchors.keys = many[..128].to_vec();
        assert_eq!(network::check_policy(&g, kind), Ok(()));
        assert_eq!(network::MAX_ANCHORS, 128);
        for keys in [
            vec![],
            many,
            vec![anchor(2), anchor(3), anchor(2)],
            vec![anchor(2), key(&s)],
            vec![love_proto::records::CompositeKey {
                alg: anchor(2).alg,
                pk: Bytes(vec![1, 2, 3]),
            }],
        ] {
            let mut g = ok.clone();
            g.anchors.keys = keys;
            assert_eq!(
                network::check_policy(&g, kind),
                Err(PolicyError::Anchors),
                "{kind:?}"
            );
        }
    }
    assert!(network::anchor_key(&anchor(1)).is_some());
    assert!(network::anchor_key(&key(&s)).is_none());
}

#[test]
fn only_the_compiled_mainnet_genesis_is_mainnet() {
    // spec: LP-33-R22
    const { assert!(mainnet::IS_PLACEHOLDER) };
    // Nobody joins mainnet on the placeholder.
    assert_eq!(mainnet::network(), Err(NetworkError::Placeholder));
    assert_eq!(
        network::open(mainnet::BUNDLE),
        Err(NetworkError::Placeholder)
    );
    let g = mainnet::genesis().unwrap();
    assert_eq!(Kind::of(&g), Some(Kind::Mainnet));
    assert!(g.name.contains("placeholder"));
    let id = mainnet::id().unwrap();
    // The compiled genesis is the pinned one.
    let hex = id.iter().fold(String::new(), |mut h, b| {
        use std::fmt::Write as _;
        let _ = write!(h, "{b:02x}");
        h
    });
    assert_eq!(hex, mainnet::ID_HEX, "update mainnet::ID_HEX");

    // Any other mainnet genesis, however well signed, is refused.
    let a = signer(1);
    let g = genesis(Kind::Mainnet, &[&a], 1);
    assert_eq!(
        network::open(&signed(&g, &[&a])),
        Err(NetworkError::ForeignMainnet)
    );
}

#[test]
fn the_mainnet_placeholder_anchor_is_no_test_key() {
    // spec: LP-33-R26
    let g = mainnet::genesis().unwrap();
    assert_eq!(g.anchors.keys.len(), 1);
    assert!((0..=u8::MAX).all(|seed| g.anchors.keys[0] != anchor(seed)));
}

/// Regenerates the compiled placeholder, only when `LOVE_WRITE_MAINNET` is
/// set; `only_the_compiled_mainnet_genesis_is_mainnet` then fails until
/// `mainnet::ID_HEX` is updated, so a stray run cannot go unnoticed.
#[test]
fn write_mainnet_placeholder() {
    if std::env::var_os("LOVE_WRITE_MAINNET").is_some() {
        write_placeholder();
    }
}

#[test]
fn a_record_from_one_network_fails_on_another() {
    // spec: LP-33-R17
    let a = signer(1);
    let testnet = network::network_id(&genesis(Kind::Testnet, &[&a], 1).encode());
    let env = cose::sign(&a, &testnet, &CardStub::sample()).unwrap();
    assert_eq!(
        cose::verify::<CardStub>(&a.public_key(), &mainnet::id().unwrap(), &env),
        Err(cose::CoseError::WrongNetwork)
    );
    assert_eq!(
        cose::verify::<CardStub>(&a.public_key(), &testnet, &env),
        Ok(CardStub::sample())
    );
}

/// Writes a fresh placeholder mainnet genesis, signed by a throwaway key that
/// is dropped at the end of this function, and listing as its only anchor
/// another throwaway key, so that no known key can finalise roots for it.
#[cfg(test)]
fn write_placeholder() {
    let alg = CompositeAlg::MlDsa87P384;
    let throwaway = CompositeSigningKey::new(
        alg,
        MlDsaSigningKey::generate(alg.level()).unwrap(),
        SoftwareEcdsa::generate(alg.curve()).unwrap(),
    )
    .unwrap();
    let mut g = genesis(Kind::Mainnet, &[&throwaway], 1);
    g.name = "love-mainnet-placeholder".into();
    g.trust_list[0].cert = Bytes(b"placeholder: no CSCA".to_vec());
    g.proving_keys.clear();
    let anchor_alg = CompositeAlg::MlDsa65P384;
    let anchor = CompositeSigningKey::new(
        anchor_alg,
        MlDsaSigningKey::generate(anchor_alg.level()).unwrap(),
        SoftwareEcdsa::generate(anchor_alg.curve()).unwrap(),
    )
    .unwrap();
    g.anchors.keys = vec![key(&anchor)];
    let bundle = signed(&g, &[&throwaway]);
    std::fs::write(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/mainnet-genesis.cbor"),
        bundle,
    )
    .unwrap();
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
