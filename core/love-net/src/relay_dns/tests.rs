use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use futures_util::StreamExt;
use iroh::dns::{BoxIter, DnsError, DnsResolver, Resolver, TxtRecordData};

use super::{BoxFuture, resolver, v4, v6};

/// Answers every name with fixed addresses, and `fail.invalid` with an
/// error; counts the cache clears and resets it is asked for.
#[derive(Clone, Debug, Default)]
struct Fixed {
    v4: Vec<Ipv4Addr>,
    v6: Vec<Ipv6Addr>,
    clears: Arc<AtomicUsize>,
    resets: Arc<AtomicUsize>,
}

fn answer<T: Send + 'static>(host: &str, items: Vec<T>) -> BoxFuture<Result<BoxIter<T>, DnsError>> {
    let result = if host == "fail.invalid" {
        Err(n0_error::e!(DnsError::NoResponse))
    } else {
        let items: BoxIter<T> = Box::new(items.into_iter());
        Ok(items)
    };
    Box::pin(std::future::ready(result))
}

impl Resolver for Fixed {
    fn lookup_ipv4(&self, host: String) -> BoxFuture<Result<BoxIter<Ipv4Addr>, DnsError>> {
        answer(&host, self.v4.clone())
    }

    fn lookup_ipv6(&self, host: String) -> BoxFuture<Result<BoxIter<Ipv6Addr>, DnsError>> {
        answer(&host, self.v6.clone())
    }

    fn lookup_txt(&self, host: String) -> BoxFuture<Result<BoxIter<TxtRecordData>, DnsError>> {
        answer(&host, vec![TxtRecordData::from(vec!["love".to_owned()])])
    }

    fn clear_cache(&self) {
        self.clears.fetch_add(1, Ordering::SeqCst);
    }

    fn reset(&self) -> Box<dyn Resolver> {
        self.resets.fetch_add(1, Ordering::SeqCst);
        Box::new(self.clone())
    }
}

fn fixed() -> Fixed {
    Fixed {
        v4: [
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "224.0.0.251",
            "203.0.113.7",
        ]
        .map(|a| a.parse().unwrap())
        .to_vec(),
        v6: [
            "::1",
            "fd00::1",
            "fe80::1",
            "64:ff9b::a00:1",
            "2001:db8::5efe:a00:1",
            "2001:db8::7",
        ]
        .map(|a| a.parse().unwrap())
        .to_vec(),
        ..Fixed::default()
    }
}

const T: Duration = Duration::from_secs(5);

async fn all(dns: &DnsResolver, url: &str) -> Vec<IpAddr> {
    let url = url.parse().unwrap();
    let mut got: Vec<IpAddr> = dns
        .resolve_host_all(&url, T)
        .filter_map(|r| async move { r.ok() })
        .collect()
        .await;
    got.sort();
    got
}

// spec: LP-21-R46
#[tokio::test]
async fn relay_names_resolve_only_to_global_addresses_outside_a_devnet() {
    let dns = resolver(DnsResolver::custom(fixed()), false);
    // A relay named to loopback, a LAN, multicast or an IPv6 form leading
    // to them is not dialed: only the global answers remain.
    assert_eq!(
        all(&dns, "https://relay.example/").await,
        vec![
            IpAddr::from([203, 0, 113, 7]),
            "2001:db8::7".parse::<IpAddr>().unwrap(),
        ]
    );
    let lan_only = Fixed {
        v4: vec![Ipv4Addr::LOCALHOST],
        v6: vec![Ipv6Addr::LOCALHOST],
        ..Fixed::default()
    };
    let dns = resolver(DnsResolver::custom(lan_only), false);
    assert!(all(&dns, "https://relay.example/").await.is_empty());
}

// spec: LP-21-R46
#[tokio::test]
async fn a_devnet_keeps_every_answer() {
    let dns = resolver(DnsResolver::custom(fixed()), true);
    assert_eq!(all(&dns, "https://relay.example/").await.len(), 11);
}

#[tokio::test]
async fn errors_txt_records_and_upkeep_pass_through() {
    let inner = fixed();
    let (clears, resets) = (inner.clears.clone(), inner.resets.clone());
    let dns = resolver(DnsResolver::custom(inner), false);
    assert!(dns.lookup_ipv4("fail.invalid", T).await.is_err());
    assert!(dns.lookup_ipv6("fail.invalid", T).await.is_err());
    assert!(dns.lookup_txt("fail.invalid", T).await.is_err());
    let txt: Vec<String> = dns
        .lookup_txt("relay.example", T)
        .await
        .unwrap()
        .map(|r| r.to_string())
        .collect();
    assert_eq!(txt, vec!["love".to_owned()]);
    dns.clear_cache();
    dns.reset();
    // The reset resolver still filters.
    assert_eq!(all(&dns, "https://relay.example/").await.len(), 2);
    assert!(clears.load(Ordering::SeqCst) >= 1);
    assert!(resets.load(Ordering::SeqCst) >= 1);
}

#[test]
fn each_family_keeps_its_own_addresses() {
    let (a, b) = (
        IpAddr::from([203, 0, 113, 7]),
        "2001:db8::7".parse().unwrap(),
    );
    assert_eq!(v4(a), Some(Ipv4Addr::new(203, 0, 113, 7)));
    assert_eq!(v4(b), None);
    assert_eq!(v6(b), Some("2001:db8::7".parse().unwrap()));
    assert_eq!(v6(a), None);
}
