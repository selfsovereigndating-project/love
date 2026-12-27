//! The DNS resolver and Mainline client as bootstrap sources.

use std::net::SocketAddr;

use love_crypto::ed25519::SigningKey;
use love_proto::bootstrap::{Entry, best_list, seed, sign_list, target};

use super::*;

const NET: NetworkId = [9; 32];
const NOW: u64 = 1_800_000_000;

fn server(n: u8) -> Entry {
    Entry {
        node: [n; 32],
        ep: [n; 32],
        quic: vec![SocketAddr::from(([60, n, 1, 1], 7000))],
        wt: Vec::new(),
    }
}

fn key() -> SigningKey {
    SigningKey::from_seed(&[0x44; 32])
}

#[tokio::test]
async fn browsers_have_no_dns_or_mainline() {
    assert!(NoDns.txt("seed.example.org").await.is_empty());
    assert!(NoMainline.items(&[0; 20]).await.is_empty());
}

/// A resolver whose TXT records hold one entry split over two strings.
#[derive(Clone, Debug)]
struct Split(String);

type BoxFuture<T> = std::pin::Pin<Box<dyn Future<Output = T> + Send + 'static>>;

impl iroh::dns::Resolver for Split {
    fn lookup_ipv4(
        &self,
        _: String,
    ) -> BoxFuture<Result<iroh::dns::BoxIter<std::net::Ipv4Addr>, iroh::dns::DnsError>> {
        Box::pin(std::future::ready(Err(n0_error::e!(
            iroh::dns::DnsError::NoResponse
        ))))
    }

    fn lookup_ipv6(
        &self,
        _: String,
    ) -> BoxFuture<Result<iroh::dns::BoxIter<std::net::Ipv6Addr>, iroh::dns::DnsError>> {
        Box::pin(std::future::ready(Err(n0_error::e!(
            iroh::dns::DnsError::NoResponse
        ))))
    }

    fn lookup_txt(
        &self,
        host: String,
    ) -> BoxFuture<Result<iroh::dns::BoxIter<iroh::dns::TxtRecordData>, iroh::dns::DnsError>> {
        let result = if host == "seed.example.org" {
            let (a, b) = self.0.split_at(10);
            let record = iroh::dns::TxtRecordData::from(vec![a.to_owned(), b.to_owned()]);
            let records: iroh::dns::BoxIter<_> = Box::new(vec![record].into_iter());
            Ok(records)
        } else {
            Err(n0_error::e!(iroh::dns::DnsError::NoResponse))
        };
        Box::pin(std::future::ready(result))
    }

    fn clear_cache(&self) {}

    fn reset(&self) -> Box<dyn iroh::dns::Resolver> {
        Box::new(self.clone())
    }
}

// spec: LP-21-R53
#[tokio::test]
async fn the_system_resolver_joins_character_strings() {
    let text = seed(&server(1));
    let resolver = iroh::dns::DnsResolver::custom(Split(text.clone()));
    let records = resolver.txt("seed.example.org").await;
    assert_eq!(records, vec![text.into_bytes()]);
    assert!(resolver.txt("gone.example.org").await.is_empty());
}

// spec: LP-21-R54
// spec: LP-21-R55
#[tokio::test]
async fn the_rendezvous_item_is_put_and_found_on_mainline() {
    let testnet = crate::mainline::tests::Testnet::new(8).await;
    let boot = testnet.bootstrap();
    let mut client = crate::mainline::Mainline::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &[boot.as_str()],
        true,
    )
    .await
    .unwrap();
    let item = sign_list(&key(), &NET, &[server(1)], 7, NOW + 3600).unwrap();
    let stored = client
        .put_salted(&love_proto::bootstrap::salt(&NET), &item)
        .await;
    assert!(stored > 0);
    // A salt longer than BEP 44 allows is not put, one at the limit is.
    assert_eq!(crate::mainline::MAX_SALT, 64);
    assert_eq!(client.put_salted(&[1; 65], &item).await, 0);
    let mut at_limit = item.clone();
    at_limit.sig = key().sign(&love_proto::endpoint::mainline::signable(
        &[1; 64],
        item.seq,
        &love_proto::endpoint::mainline::bencode(&item.v),
    ));
    assert!(client.put_salted(&[1; 64], &at_limit).await > 0);
    let k = key().public_key();
    let items = client.items(&target(&k, &NET)).await;
    let (list, found) = best_list(&items, &k, &NET, false, NOW).unwrap();
    assert_eq!(found, item);
    assert_eq!(list.anchors, vec![server(1)]);
}
