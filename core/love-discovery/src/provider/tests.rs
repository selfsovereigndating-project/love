//! Shard provider records: checks, storage rules, publishing and finding
//! providers over an in-memory DHT.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use love_crypto::sig::{
    CompositeAlg, CompositeSigningKey, Curve, MlDsaLevel, MlDsaSigningKey, SoftwareEcdsa,
};
use love_net::{
    Error, Network, SecretKey,
    dht::{Answer, Contact, Dht, NoAsn, NoRules, Store},
    endpoint::{EndpointRules, Reach},
};
use love_proto::{records::EndpointRecord, schema::Bytes};

use super::*;

type Test = Result<(), Box<dyn std::error::Error>>;

const NET: NetworkId = [42; 32];
const NOW: u64 = 1_800_000_000;
/// A cell at resolution 6, its shard, the shard's parent at resolution 3
/// and a pentagon at resolution 4.
const CELL: u64 = 0x0861_fb46_67ff_ffff;
const SHARD: u64 = 0x0841_fb47_ffff_ffff;
const COARSE: u64 = 0x0831_fb4f_ffff_ffff;
const PENTAGON: u64 = 0x0840_8001_ffff_ffff;

#[test]
fn the_test_cells_are_what_they_say() {
    let cell = CellIndex::try_from(CELL).unwrap();
    let res = |r: u8| h3o::Resolution::try_from(r).unwrap();
    assert_eq!(cell.parent(res(4)).map(u64::from), Some(SHARD));
    assert_eq!(cell.parent(res(3)).map(u64::from), Some(COARSE));
    let pentagon = CellIndex::try_from(PENTAGON).unwrap();
    assert!(pentagon.is_pentagon());
    assert_eq!(u8::from(pentagon.resolution()), 4);
}

fn signing(
    n: u8,
    alg: CompositeAlg,
) -> Result<CompositeSigningKey<SoftwareEcdsa>, Box<dyn std::error::Error>> {
    let mut scalar = vec![n; (alg.curve().point_len() - 1) / 2];
    scalar[0] = 1;
    Ok(CompositeSigningKey::new(
        alg,
        MlDsaSigningKey::from_seed(alg.level(), &[n; 32]),
        SoftwareEcdsa::from_scalar(alg.curve(), &scalar)?,
    )?)
}

fn node(n: u8) -> Result<Node<SoftwareEcdsa>, Box<dyn std::error::Error>> {
    Ok(Node::new(
        SecretKey::from_bytes(&[n; 32]),
        signing(n, CompositeAlg::MlDsa65P384)?,
        Network::Other(NET),
    )?)
}

/// A record of `node` for `shard`, signed for `net` with `key`.
fn record(node: &Node<SoftwareEcdsa>, shard: u64, seq: u64, exp: Option<u64>) -> ShardProvider {
    ShardProvider {
        hdr: Header {
            v: VERSION,
            net: NET,
            seq,
            exp,
        },
        shard,
        key: node.key(),
    }
}

fn clock() -> u64 {
    NOW * 1000
}

#[test]
fn keys_and_shards() {
    // spec: LP-40-R6
    assert_eq!(
        key(&NET, SHARD),
        dht::key(&NET, "shard-provider", &SHARD.to_be_bytes())
    );
    assert_ne!(key(&NET, SHARD), key(&[1; 32], SHARD));
    assert_ne!(key(&NET, SHARD), key(&NET, SHARD + 1));
    // spec: LP-40-R7
    assert!(is_shard(SHARD));
    assert!(is_shard(PENTAGON));
    assert!(!is_shard(CELL));
    assert!(!is_shard(COARSE));
    assert!(!is_shard(0));
}

#[test]
fn an_anchor_serves_the_shards_around_its_own() {
    // spec: LP-40-R10
    let shards = near(CELL).unwrap();
    assert_eq!(shards.len(), MAX_SHARDS);
    assert!(shards.contains(&SHARD));
    assert!(shards.windows(2).all(|w| w[0] < w[1]));
    assert!(shards.iter().all(|s| is_shard(*s)));
    assert_eq!(near(SHARD).unwrap(), shards);
    assert_eq!(near(PENTAGON).unwrap().len(), 6);
    assert_eq!(near(COARSE), Err(CellError::Invalid));
    assert_eq!(near(0), Err(CellError::Invalid));
}

#[test]
fn a_signed_record_checks() -> Test {
    // spec: LP-40-R8
    let a = node(1)?;
    let mut publisher = Publisher::with_sequence(Mode::Server, Sequence::with_clock(clock));
    let signed = publisher.sign(&a, SHARD, NOW)?;
    let p = check(&signed, &NET, NOW)?;
    assert_eq!(p.node, a.id());
    assert_eq!(p.key, a.peer().node);
    assert_eq!((p.shard, p.exp), (SHARD, NOW + TTL));
    assert_eq!(p.seq, NOW * 1000 * love_net::endpoint::SEQ_PER_MS);
    assert_eq!(check_for(&signed, SHARD, &NET, NOW)?, p);
    assert_eq!(
        check_for(&signed, SHARD + 1, &NET, NOW),
        Err(ProviderError::WrongShard)
    );
    // Its lifetime is an hour, with five minutes of skew either way.
    assert!(check(&signed, &NET, NOW + TTL + 299).is_ok());
    assert_eq!(
        check(&signed, &NET, NOW + TTL + 300),
        Err(ProviderError::Lifetime(LifetimeError::Expired))
    );
    assert!(check(&signed, &NET, NOW - 300).is_ok());
    assert_eq!(
        check(&signed, &NET, NOW - 301),
        Err(ProviderError::Lifetime(LifetimeError::TooLong))
    );
    Ok(())
}

#[test]
fn invalid_records_are_refused() -> Test {
    // spec: LP-40-R6, LP-40-R7, LP-40-R8
    let a = node(1)?;
    let ok = record(&a, SHARD, 1, Some(NOW + TTL));
    let err = |r: &ShardProvider| check(&a.sign(r).unwrap(), &NET, NOW).unwrap_err();
    assert_eq!(
        err(&ShardProvider {
            hdr: Header { v: 2, ..ok.hdr },
            ..ok.clone()
        }),
        ProviderError::Invalid
    );
    assert_eq!(
        err(&ShardProvider {
            hdr: Header {
                net: [1; 32],
                ..ok.hdr
            },
            ..ok.clone()
        }),
        ProviderError::Invalid
    );
    for shard in [CELL, COARSE, 0] {
        assert_eq!(
            err(&ShardProvider {
                shard,
                ..ok.clone()
            }),
            ProviderError::Invalid
        );
    }
    assert_eq!(
        err(&ShardProvider {
            hdr: Header {
                exp: None,
                ..ok.hdr
            },
            ..ok.clone()
        }),
        ProviderError::Lifetime(LifetimeError::MissingExpiry)
    );
    assert_eq!(
        err(&ShardProvider {
            hdr: Header {
                exp: Some(NOW + TTL + 301),
                ..ok.hdr
            },
            ..ok.clone()
        }),
        ProviderError::Lifetime(LifetimeError::TooLong)
    );

    // Signed by a key outside the node key profile.
    let small = signing(2, CompositeAlg::MlDsa65P256)?;
    let pk = small.public_key();
    let other = ShardProvider {
        key: CompositeKey {
            alg: cose::sig_alg_id(pk.alg()),
            pk: Bytes(pk.as_bytes().to_vec()),
        },
        ..ok.clone()
    };
    let env = cose::sign(&small, &NET, &other)?;
    assert_eq!(check(&env, &NET, NOW), Err(ProviderError::Key));
    // A key that is not a key.
    let junk = ShardProvider {
        key: CompositeKey {
            alg: ok.key.alg,
            pk: Bytes(vec![1, 2, 3]),
        },
        ..ok.clone()
    };
    assert_eq!(check(&a.sign(&junk)?, &NET, NOW), Err(ProviderError::Key));

    // Signed by another node than the key it carries.
    let b = node(2)?;
    assert_eq!(
        check(&b.sign(&ok)?, &NET, NOW),
        Err(ProviderError::Signature)
    );
    // Signed for another network.
    let elsewhere = Node::new(
        SecretKey::from_bytes(&[1; 32]),
        signing(1, CompositeAlg::MlDsa65P384)?,
        Network::Other([1; 32]),
    )?;
    let env = elsewhere.sign(&ok)?;
    assert_eq!(check(&env, &NET, NOW), Err(ProviderError::Signature));
    // Another record type, or not an envelope at all.
    let endpoint = cose::sign(
        &signing(1, CompositeAlg::MlDsa65P384)?,
        &NET,
        &EndpointRecord::sample(),
    )?;
    assert_eq!(check(&endpoint, &NET, NOW), Err(ProviderError::Malformed));
    let typed = cose::sign_payload(
        &signing(1, CompositeAlg::MlDsa65P384)?,
        &NET,
        "endpoint-record",
        &ok.encode(),
    )?;
    assert_eq!(check(&typed, &NET, NOW), Err(ProviderError::Signature));
    assert_eq!(check(b"junk", &NET, NOW), Err(ProviderError::Malformed));
    assert!(check(&a.sign(&ok)?, &NET, NOW).is_ok());
    Ok(())
}

#[test]
fn error_codes() {
    for (e, code) in [
        (ProviderError::Malformed, "malformed"),
        (ProviderError::Signature, "signature"),
        (ProviderError::Key, "key"),
        (ProviderError::WrongShard, "wrong-shard"),
        (ProviderError::Invalid, "invalid"),
        (ProviderError::Lifetime(LifetimeError::Expired), "expired"),
    ] {
        assert_eq!(e.code(), code);
        assert_eq!(e.to_string(), code);
    }
}

#[test]
fn a_lookup_keeps_each_nodes_newest_record() -> Test {
    // spec: LP-40-R12
    let (a, b) = (node(1)?, node(2)?);
    let signed =
        |n: &Node<SoftwareEcdsa>, shard, seq, exp| n.sign(&record(n, shard, seq, Some(exp)));
    let values = vec![
        signed(&a, SHARD, 5, NOW + 100)?,
        signed(&b, SHARD, 1, NOW + 100)?,
        signed(&a, SHARD, 7, NOW + 200)?,
        // The same seq again: the first one stays.
        signed(&a, SHARD, 7, NOW + 300)?,
        signed(&a, SHARD, 6, NOW + 400)?,
        // Another shard's, an expired one and junk are dropped.
        signed(&b, near(CELL)?[0], 9, NOW + 100)?,
        signed(&b, SHARD, 9, NOW - 400)?,
        b"junk".to_vec(),
    ];
    let found = select(&values, SHARD, &NET, NOW);
    let mut expect = vec![(a.id(), 7, NOW + 200), (b.id(), 1, NOW + 100)];
    expect.sort_unstable();
    assert_eq!(
        found
            .iter()
            .map(|p| (p.node, p.seq, p.exp))
            .collect::<Vec<_>>(),
        expect
    );
    assert!(select(&[], SHARD, &NET, NOW).is_empty());
    Ok(())
}

#[test]
fn the_rules_store_a_record_only_under_its_shards_key() -> Test {
    // spec: LP-40-R11
    let a = node(1)?;
    let b = node(2)?;
    let rules = ProviderRules::new(NET);
    let first = a.sign(&record(&a, SHARD, 1, Some(NOW + TTL)))?;
    let second = a.sign(&record(&a, SHARD, 2, Some(NOW + TTL)))?;
    let k = key(&NET, SHARD);
    assert_eq!(
        rules.check(&k, &first, NOW),
        Some(Accepted {
            slot: a.id(),
            seq: 1,
            expires: NOW + TTL,
        })
    );
    assert_eq!(rules.check(&key(&NET, near(CELL)?[0]), &first, NOW), None);
    // A record of another shard is refused before its signature counts: a
    // forged one fails the same way under another key, and is refused only
    // for its signature under its own.
    let forged = b.sign(&record(&a, SHARD, 3, Some(NOW + TTL)))?;
    assert_eq!(
        check_for(&forged, near(CELL)?[0], &NET, NOW),
        Err(ProviderError::WrongShard)
    );
    assert_eq!(rules.check(&key(&NET, near(CELL)?[0]), &forged, NOW), None);
    assert_eq!(rules.check(&k, &forged, NOW), None);
    assert_eq!(rules.check(&k, b"junk", NOW), None);
    assert_eq!(rules.check(&k, &first, NOW + TTL + 300), None);
    assert_eq!(
        ProviderRules::new([1; 32]).check(&key(&[1; 32], SHARD), &first, NOW),
        None
    );
    // One slot per node, the higher seq wins; other nodes get slots of
    // their own.
    let other = b.sign(&record(&b, SHARD, 1, Some(NOW + TTL)))?;
    let mut store = Store::default();
    assert!(store.put(&rules, k, second.clone(), NOW));
    assert!(!store.put(&rules, k, first, NOW));
    assert!(store.put(&rules, k, other.clone(), NOW));
    assert_eq!(store.get(&k, NOW), vec![second, other]);
    Ok(())
}

#[test]
fn only_a_server_publishes_and_seq_increases() -> Test {
    // spec: LP-40-R9
    let a = node(1)?;
    let mut client = Publisher::with_sequence(Mode::Client, Sequence::with_clock(clock));
    assert_eq!(client.sign(&a, SHARD, NOW), Err(ProviderError::Invalid));
    assert_eq!(client.last(), None);
    let mut server = Publisher::with_sequence(Mode::Server, Sequence::with_clock(clock));
    // A refused record does not use up a seq.
    assert_eq!(server.sign(&a, CELL, NOW), Err(ProviderError::Invalid));
    assert_eq!(server.last(), None);
    let seqs = [
        check(&server.sign(&a, SHARD, NOW)?, &NET, NOW)?.seq,
        check(&server.sign(&a, SHARD, NOW)?, &NET, NOW)?.seq,
    ];
    assert!(seqs[0] < seqs[1]);
    assert_eq!(server.last(), Some(seqs[1]));
    // Started again with the last seq kept, it stays above it.
    let mut again =
        Publisher::with_sequence(Mode::Server, Sequence::with_clock(clock).resume(seqs[1]));
    assert_eq!(
        check(&again.sign(&a, SHARD, NOW)?, &NET, NOW)?.seq,
        seqs[1] + 1
    );
    assert!(Publisher::new(Mode::Server).last().is_none());
    Ok(())
}

/// Servers on an in-memory wire, all at the same address family and in
/// distinct /24s, sharing one clock.
struct Mesh {
    servers: HashMap<NodeId, Mutex<Dht>>,
    now: Arc<AtomicU64>,
}

impl Wire for Mesh {
    async fn send(&self, to: &Contact, request: &[u8]) -> Result<Answer, Error> {
        let server = self.servers.get(&to.node).ok_or(Error::Tls)?;
        let rules = (EndpointRules::new(NET, false), ProviderRules::new(NET));
        let now = self.now.load(Ordering::Relaxed);
        let response = server
            .lock()
            .map_err(|_| Error::Io)?
            .handle(request, &rules, now)
            .ok_or(Error::Io)?;
        Ok(Answer {
            response,
            from: Some(to.addrs[0]),
        })
    }
}

fn contact(n: u8) -> Contact {
    Contact {
        node: [n; 32],
        ep: [n; 32],
        addrs: vec![SocketAddr::from(([60, n, 1, 1], 7000))],
    }
}

fn mesh(servers: u8, now: &Arc<AtomicU64>) -> (Mesh, Vec<Contact>) {
    let contacts: Vec<Contact> = (1..=servers).map(contact).collect();
    let mut map = HashMap::new();
    for c in &contacts {
        let mut dht = Dht::new(c.node, Mode::Server);
        for other in contacts.iter().filter(|o| o.node != c.node) {
            dht.table_mut()
                .admit(other.node, other.ep, other.addrs[0], &NoAsn);
        }
        map.insert(c.node, Mutex::new(dht));
    }
    (
        Mesh {
            servers: map,
            now: Arc::clone(now),
        },
        contacts,
    )
}

fn driver<'a>(mesh: &'a Mesh, own: NodeId, now: &Arc<AtomicU64>) -> Driver<&'a Mesh> {
    let now = Arc::clone(now);
    Driver::new(
        mesh,
        own,
        Mode::Client,
        Box::new(NoAsn),
        Box::new(NoRules),
        Box::new(move || now.load(Ordering::Relaxed)),
    )
}

#[tokio::test]
async fn anchors_are_discoverable_per_shard() -> Test {
    // spec: LP-40-R9, LP-40-R11, LP-40-R12
    let now = Arc::new(AtomicU64::new(NOW));
    let (mesh, seeds) = mesh(8, &now);
    let shards = near(CELL)?;
    let mut anchors = Vec::new();
    for n in 1..=3 {
        let anchor = node(n)?;
        let dht = driver(&mesh, anchor.id(), &now);
        assert_eq!(dht.bootstrap(&seeds).await, seeds.len());
        let mut publisher = Publisher::with_sequence(Mode::Server, Sequence::with_clock(clock));
        // Anchor 3 serves only its own shard.
        let serves = if n == 3 { &[SHARD][..] } else { &shards[..] };
        let stored = publisher.publish(&anchor, &dht, serves).await?;
        assert_eq!(stored.len(), serves.len());
        assert!(stored.iter().all(|&s| s > 0));
        anchors.push(anchor);
    }
    // A leaf finds the anchors of each shard, and only those.
    let leaf = node(9)?;
    let dht = driver(&mesh, leaf.id(), &now);
    dht.bootstrap(&seeds).await;
    let mut all: Vec<NodeId> = anchors.iter().map(Node::id).collect();
    all.sort_unstable();
    let found = find(&dht, &NET, SHARD).await;
    assert_eq!(found.iter().map(|p| p.node).collect::<Vec<_>>(), all);
    assert!(found.iter().all(|p| p.shard == SHARD));
    let other = *shards.iter().find(|s| **s != SHARD).ok_or("one shard")?;
    let mut two = all.clone();
    two.retain(|id| *id != anchors[2].id());
    let found = find(&dht, &NET, other).await;
    assert_eq!(found.iter().map(|p| p.node).collect::<Vec<_>>(), two);
    // A shard nobody serves has no providers.
    let far = near(PENTAGON)?[0];
    assert!(find(&dht, &NET, far).await.is_empty());
    // Anchors that stop republishing vanish within the hour.
    now.store(NOW + TTL + 300, Ordering::Relaxed);
    assert!(find(&dht, &NET, SHARD).await.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_node_provides_for_at_most_seven_distinct_shards() -> Test {
    // spec: LP-40-R10
    let now = Arc::new(AtomicU64::new(NOW));
    let (mesh, seeds) = mesh(4, &now);
    let a = node(1)?;
    let dht = driver(&mesh, a.id(), &now);
    dht.bootstrap(&seeds).await;
    let mut publisher = Publisher::with_sequence(Mode::Server, Sequence::with_clock(clock));
    let mut eight = near(CELL)?;
    eight.push(PENTAGON);
    assert_eq!(
        publisher.publish(&a, &dht, &eight).await,
        Err(ProviderError::Invalid)
    );
    assert_eq!(
        publisher.publish(&a, &dht, &[SHARD, SHARD]).await,
        Err(ProviderError::Invalid)
    );
    // Nothing was signed or put.
    assert_eq!(publisher.last(), None);
    assert!(find(&dht, &NET, SHARD).await.is_empty());
    // A bad shard in the list stops the whole publication before any put.
    assert_eq!(
        publisher.publish(&a, &dht, &[SHARD, CELL]).await,
        Err(ProviderError::Invalid)
    );
    assert!(find(&dht, &NET, SHARD).await.is_empty());
    assert_eq!(
        publisher.publish(&a, &dht, &near(CELL)?).await?.len(),
        MAX_SHARDS
    );
    assert_eq!(publisher.publish(&a, &dht, &[]).await?, Vec::<usize>::new());
    Ok(())
}

#[tokio::test]
async fn one_server_carries_endpoint_and_provider_records() -> Test {
    // spec: LP-21-R18
    let now = Arc::new(AtomicU64::new(NOW));
    let (mesh, seeds) = mesh(3, &now);
    let a = node(1)?;
    let dht = driver(&mesh, a.id(), &now);
    dht.bootstrap(&seeds).await;
    let reach = Reach {
        ep: *a.peer().endpoint.as_bytes(),
        relays: vec!["https://relay.example/".to_owned()],
        ..Reach::default()
    };
    love_net::endpoint::Publisher::new(Mode::Server, false)
        .publish(&a, &dht, &reach)
        .await?;
    Publisher::new(Mode::Server)
        .publish(&a, &dht, &[SHARD])
        .await?;
    let provider = find(&dht, &NET, SHARD).await;
    assert_eq!(provider.len(), 1);
    let resolved = dht
        .resolve(&NET, false, &provider[0].node)
        .await
        .ok_or("resolved")?;
    assert_eq!(resolved.reach, reach);
    Ok(())
}

/// A P-384 signer that always refuses, like locked secure hardware.
struct Refusing(Vec<u8>);

impl ClassicalSigner for Refusing {
    fn curve(&self) -> Curve {
        Curve::P384
    }
    fn public_key(&self) -> Vec<u8> {
        self.0.clone()
    }
    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, love_crypto::Error> {
        Err(love_crypto::Error::Operation)
    }
}

#[test]
fn a_refused_signature_signs_nothing() -> Test {
    let p384 = SoftwareEcdsa::from_scalar(Curve::P384, &[7; 48])?;
    let signing = CompositeSigningKey::new(
        CompositeAlg::MlDsa65P384,
        MlDsaSigningKey::from_seed(MlDsaLevel::MlDsa65, &[7; 32]),
        Refusing(ClassicalSigner::public_key(&p384)),
    )?;
    let refusing = Node::new(
        SecretKey::from_bytes(&[7; 32]),
        signing,
        Network::Other(NET),
    )?;
    let mut publisher = Publisher::with_sequence(Mode::Server, Sequence::with_clock(clock));
    assert_eq!(
        publisher.sign(&refusing, CELL, NOW),
        Err(ProviderError::Invalid)
    );
    assert_eq!(
        publisher.sign(&refusing, SHARD, NOW),
        Err(ProviderError::Signature)
    );
    assert_eq!(publisher.last(), None);
    Ok(())
}
