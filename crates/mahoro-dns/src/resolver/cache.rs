//! Cache invalidation, connection pool reset, FakeIP leases, reverse mapping, and hosts overlays.

use std::io;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::ops::Range;
use std::sync::Arc;

use hickory_proto::rr::RecordType;
use rand::seq::IteratorRandom;

use super::types::dns_hosts;
use super::{DnsResolver, SYSTEM_RESPONSE_CACHE};
use crate::fakeip::FakeIpPool;
use crate::hosts::HostValue;
use crate::wire_cache::WireCache;

impl DnsResolver {
    /// Releases pooled upstream connections after a network change. Cached answers remain valid,
    /// while in-flight singleflight queries are forgotten before and after resetting pools so new
    /// requests do not join lookups stuck on the old network.
    pub fn reset_connections(&self) {
        self.forget_inflight();
        self.bootstrap.doq.reset();
        self.bootstrap.dot.reset();
        self.bootstrap.doh3.reset();
        self.bootstrap.doh_tcp.reset();
        self.bootstrap.doh_plain.reset();
        self.forget_inflight();
    }

    fn forget_inflight(&self) {
        self.primary().cache.reset_pending();
        self.bootstrap.cache.reset_pending();
        for resolver in self.outbound_resolvers() {
            resolver.forget_inflight();
        }
    }

    /// Android's separate network-change notification flushes the default
    /// resolver and process system cache, then drops pooled DNS connections.
    #[cfg(all(target_os = "android", feature = "android-cmfa"))]
    pub fn flush_cache_with_default_resolver(current: Option<&Self>) {
        if let Some(resolver) = current {
            resolver.flush_cache();
            resolver.reset_connections();
        } else if let Some(cache) = SYSTEM_RESPONSE_CACHE.get() {
            cache.clear();
        }
    }

    pub(super) async fn fakeip_address(pool: &Arc<FakeIpPool>, domain: &str) -> io::Result<IpAddr> {
        if pool.is_persistent() {
            let pool = pool.clone();
            let domain = domain.to_owned();
            return tokio::task::spawn_blocking(move || pool.lookup(&domain))
                .await
                .map_err(io::Error::other)?;
        }
        pool.lookup(domain)
    }

    /// Reverse-looks up a FakeIP address in either the IPv4 or IPv6 pool.
    #[must_use]
    pub fn lookup_fakeip_host(&self, ip: IpAddr) -> Option<String> {
        self.fakeip_pool(ip)?.look_back(ip)
    }

    /// Classifies FakeIP destinations, excluding the gateway and last address of each prefix.
    #[must_use]
    pub fn is_fakeip(&self, ip: IpAddr) -> bool {
        self.matching_fakeip_pool(ip).is_some()
    }

    #[must_use]
    pub fn is_unleased_fakeip(&self, ip: IpAddr) -> bool {
        self.matching_fakeip_pool(ip)
            .is_some_and(|pool| !pool.exist(ip))
    }

    fn matching_fakeip_pool(&self, ip: IpAddr) -> Option<&FakeIpPool> {
        self.fakeip_pool(ip)
            .filter(|pool| pool.contains(ip) && ip != pool.gateway() && ip != pool.broadcast())
    }

    fn fakeip_pool(&self, ip: IpAddr) -> Option<&FakeIpPool> {
        match ip {
            IpAddr::V4(_) => self.config.fakeip_v4.as_deref(),
            IpAddr::V6(_) => self.fakeip_v6.get().map(Arc::as_ref),
        }
    }

    fn local_response_caches(&self) -> impl Iterator<Item = Arc<WireCache>> + '_ {
        std::iter::once(self.bootstrap.cache.clone()).chain(
            std::iter::once(self)
                .chain(self.outbound_resolvers())
                .filter(|resolver| !resolver.implicit_system)
                .map(|resolver| resolver.primary().cache.clone()),
        )
    }

    /// Aggregate entry limit of the per-resolver caches.
    pub fn response_cache_budget(&self) -> usize {
        self.local_response_caches()
            .fold(0, |total, cache| total.saturating_add(cache.budget()))
    }

    /// Rebudget only this resolver's wire caches, never shared system DNS,
    /// in-flight requests, reverse mappings, Hosts or live FakeIP leases.
    /// Returns the total effective entry budget and number of slots released.
    pub fn trim_response_caches(
        &self,
        divisor: NonZeroUsize,
        pause_background: bool,
    ) -> (usize, usize) {
        self.local_response_caches()
            .fold((0usize, 0usize), |(budget, removed), cache| {
                let (capacity, evicted) = cache.trim(divisor, pause_background);
                (
                    budget.saturating_add(capacity),
                    removed.saturating_add(evicted),
                )
            })
    }

    /// Invalidates all answers, including the addresses used to dial upstreams.
    pub fn flush_cache(&self) {
        self.flush_answer_caches();
        self.bootstrap.cache.clear();
    }

    /// Mirrors Mihomo's controller flush: keep the independent bootstrap
    /// resolver warm while clearing client, proxy, direct and system answers.
    pub fn flush_answer_caches(&self) {
        let primary = self.primary();
        primary.cache.clear();
        for resolver in self.outbound_resolvers() {
            resolver.primary().cache.clear();
        }
        if let Some(cache) = SYSTEM_RESPONSE_CACHE.get()
            && !Arc::ptr_eq(cache, &primary.cache)
        {
            cache.clear();
        }
    }

    /// Clears all FakeIP leases (`POST /cache/fakeip/flush`).
    pub fn flush_fakeip(&self) -> io::Result<()> {
        let v4 = self
            .config
            .fakeip_v4
            .as_ref()
            .map_or(Ok(()), |pool| pool.flush());
        let v6 = self.fakeip_v6.get().map_or(Ok(()), |pool| pool.flush());
        v4.and(v6)
    }

    /// Retains learned addresses and FakeIP leases when the DNS configuration is replaced.
    pub fn inherit_address_mappings(&self, previous: &Self) {
        for (current, old) in [
            (
                self.config.fakeip_v4.as_ref(),
                previous.config.fakeip_v4.as_ref(),
            ),
            (self.fakeip_v6.get(), previous.fakeip_v6.get()),
        ] {
            if let (Some(current), Some(old)) = (current, old) {
                current.inherit_leases(old);
            }
        }
        if let (Some(mapping), Some(previous)) = (&self.reverse_mapping, &previous.reverse_mapping)
        {
            let snapshot = previous.lock().clone();
            *mapping.lock() = snapshot;
        }
    }

    pub(super) fn remember_host(&self, domain: &str, ips: impl Iterator<Item = IpAddr>) {
        if let Some(mapping) = &self.reverse_mapping {
            let mut mapping = mapping.lock();
            for ip in ips {
                let name = mapping.get_or_insert_mut(ip.to_canonical(), String::new);
                if name != domain {
                    *name = domain.to_owned();
                }
            }
        }
    }

    /// Finds the last domain learned for an IP, preferring FakeIP leases over raw answers.
    #[must_use]
    pub fn mapped_host(&self, ip: IpAddr) -> Option<String> {
        let ip = ip.to_canonical();
        self.lookup_fakeip_host(ip)
            .or_else(|| self.reverse_mapping.as_ref()?.lock().get(&ip).cloned())
    }

    /// Chooses one literal Hosts address, or returns the alias when no literal is registered.
    #[must_use]
    pub fn host_override(&self, host: &str) -> Option<HostValue> {
        if self.config.hosts.is_empty_fast() {
            return None;
        }
        let normalized = host.trim_end_matches('.');
        // Fast zero-alloc path when a direct configured entry is non-alias.
        if let Some(fast) = self.config.hosts.with_configured(normalized, |hosts| {
            if matches!(hosts, [HostValue::Domain(_)]) {
                None
            } else if hosts.len() == 1 {
                Some(hosts[0].clone())
            } else {
                hosts.iter().choose(&mut rand::rng()).cloned()
            }
        }) && let Some(chosen) = fast
        {
            return Some(chosen);
        }
        dns_hosts(&self.config.hosts, normalized, RecordType::A)
            .ok()
            .flatten()?
            .into_iter()
            .choose(&mut rand::rng())
    }

    /// Looks up the configured alias before the destination is matched against domain rules.
    #[must_use]
    pub fn host_alias(&self, host: &str) -> Option<String> {
        self.config.hosts.configured_alias_owned(host)
    }

    /// Atomically replaces the dynamic host override overlay (e.g. from imported MITM modules).
    pub fn set_module_hosts(&self, entries: impl IntoIterator<Item = (String, Vec<HostValue>)>) {
        self.config.hosts.set_overlay(entries);
    }

    /// Returns the active persistent allocation range for IPv4 and IPv6, respectively.
    #[must_use]
    pub fn persistent_fakeip_ranges(&self) -> [Option<Range<IpAddr>>; 2] {
        [self.config.fakeip_v4.as_ref(), self.fakeip_v6.get()].map(|pool| {
            pool.filter(|pool| pool.is_persistent())
                .map(|pool| pool.allocation_range())
        })
    }
}

#[test]
fn fakeip_classification_excludes_only_the_gateway_and_last_address_in_each_prefix() {
    use super::ResolverConfig;
    use mahoro_common::constant::DnsMode;

    let v4 = Arc::new(FakeIpPool::new("198.18.0.3/29", 8).unwrap());
    let v6 = Arc::new(FakeIpPool::new("fd00:198:18::3/125", 8).unwrap());
    let resolver = DnsResolver::new(ResolverConfig {
        mode: DnsMode::FakeIp,
        ipv6: true,
        fakeip_v4: Some(v4.clone()),
        fakeip_v6: Some(v6.clone()),
        ..Default::default()
    });

    for (pool, prefix) in [(v4, "198.18.0."), (v6, "fd00:198:18::")] {
        let address = |offset| format!("{prefix}{offset}").parse::<IpAddr>().unwrap();
        assert_eq!(pool.lookup("leased.test").unwrap(), address(4));
        for offset in 0..=8 {
            let ip = address(offset);
            let fake = matches!(offset, 0 | 2..=6);
            assert_eq!(pool.contains(ip), offset <= 7, "{ip}");
            assert_eq!(resolver.is_fakeip(ip), fake, "{ip}");
            assert_eq!(resolver.is_unleased_fakeip(ip), fake && offset != 4, "{ip}");
            assert_eq!(
                resolver.lookup_fakeip_host(ip).as_deref(),
                (offset == 4).then_some("leased.test"),
                "{ip}"
            );
        }
    }
}
