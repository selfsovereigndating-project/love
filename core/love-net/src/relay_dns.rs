//! Relay names resolve only to addresses an endpoint record could list
//! outside a devnet (LP-21-R46).
//!
//! iroh resolves a relay's DNS name itself, each time it connects. The
//! filter therefore sits in iroh's resolver, so that a name answering with
//! a global address once and a local one later cannot get past it.
use std::{
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    pin::Pin,
    time::Duration,
};

use iroh::dns::{BoxIter, DnsError, DnsResolver, Resolver, TxtRecordData};
use love_proto::endpoint::non_global;

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

/// The inner resolver's deadline; the one iroh wraps around it is its own.
const TIMEOUT: Duration = Duration::from_secs(10);

/// The resolver for an endpoint: `inner` as it is when `local_relays`
/// (a devnet), otherwise `inner` without the answers LP-21-R46 drops.
pub(crate) fn resolver(inner: DnsResolver, local_relays: bool) -> DnsResolver {
    if local_relays {
        inner
    } else {
        DnsResolver::custom(Global(inner))
    }
}

/// A resolver that drops every address a record may list only on a
/// devnet (LP-21-R33): exempt, multicast, broadcast or reserved, or an
/// IPv6 address that leads to one (LP-21-R45).
#[derive(Clone, Debug)]
struct Global(DnsResolver);

fn v4(ip: IpAddr) -> Option<Ipv4Addr> {
    match ip {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(_) => None,
    }
}

fn v6(ip: IpAddr) -> Option<Ipv6Addr> {
    match ip {
        IpAddr::V6(v6) => Some(v6),
        IpAddr::V4(_) => None,
    }
}

fn global(ip: &IpAddr) -> bool {
    !non_global(*ip)
}

impl Resolver for Global {
    fn lookup_ipv4(&self, host: String) -> BoxFuture<Result<BoxIter<Ipv4Addr>, DnsError>> {
        let inner = self.0.clone();
        Box::pin(async move {
            let addrs = inner.lookup_ipv4(host, TIMEOUT).await?;
            let kept: BoxIter<_> = Box::new(addrs.filter(global).filter_map(v4));
            Ok(kept)
        })
    }

    fn lookup_ipv6(&self, host: String) -> BoxFuture<Result<BoxIter<Ipv6Addr>, DnsError>> {
        let inner = self.0.clone();
        Box::pin(async move {
            let addrs = inner.lookup_ipv6(host, TIMEOUT).await?;
            let kept: BoxIter<_> = Box::new(addrs.filter(global).filter_map(v6));
            Ok(kept)
        })
    }

    fn lookup_txt(&self, host: String) -> BoxFuture<Result<BoxIter<TxtRecordData>, DnsError>> {
        let inner = self.0.clone();
        Box::pin(async move {
            let records: Vec<_> = inner.lookup_txt(host, TIMEOUT).await?.collect();
            let records: BoxIter<_> = Box::new(records.into_iter());
            Ok(records)
        })
    }

    fn clear_cache(&self) {
        self.0.clear_cache();
    }

    fn reset(&self) -> Box<dyn Resolver> {
        self.0.reset();
        Box::new(self.clone())
    }
}

#[cfg(test)]
mod tests;
