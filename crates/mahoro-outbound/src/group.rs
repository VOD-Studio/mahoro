//! Proxy groups (`Selector`, `URLTest`, `Fallback`, `LoadBalance`) and `proxy-groups:` builder.
//!
//! Ported from `reference/mihomo/adapter/outboundgroup/`.

use std::collections::HashMap;
use std::io;
use std::ops::RangeInclusive;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use indexmap::IndexMap;
use mahoro_common::metadata::Metadata;
use mahoro_common::structure::{DynValue, StructureDecoder};
use tokio::task::JoinSet;

use crate::adapter::{
    BoxFuture, BoxedStream, DelayHistory, DelayStore, DialContext, ProxyAdapter, ProxyInfo,
    ProxyType, TrackedDatagram, TrackedStream, url_test_delay, url_test_delay_expected,
};

use crate::provider::{
    NameFilters, ProviderActivity, ProxySnapshot, ProxySource, parse_expected_status,
};

mod balance;
mod failure;
use balance::Balance;
pub use balance::BalanceStrategy;
use failure::DialFailures;

#[derive(Default)]
struct GroupSnapshot {
    inputs: Vec<ProxySnapshot>,
    members: ProxySnapshot,
}

struct GroupMembers {
    configured: ProxySnapshot,
    sources: Vec<Arc<dyn ProxySource>>,
    static_activity: Option<Arc<ProviderActivity>>,
    include: Arc<NameFilters>,
    exclude: NameFilters,
    exclude_types: Vec<String>,
    disable_udp: bool,
    fallback: ProxySnapshot,
    test_url: String,
    failures: Option<Arc<DialFailures>>,
    cache: RwLock<Option<GroupSnapshot>>,
}

impl GroupMembers {
    fn fixed(proxies: Vec<Arc<dyn ProxyAdapter>>) -> Self {
        Self {
            configured: proxies.into(),
            sources: Vec::new(),
            static_activity: None,
            include: Arc::default(),
            exclude: NameFilters::default(),
            exclude_types: Vec::new(),
            disable_udp: false,
            fallback: ProxySnapshot::default(),
            test_url: String::new(),
            failures: None,
            cache: RwLock::new(None),
        }
    }

    fn touch(&self) {
        if let Some(activity) = &self.static_activity {
            activity.touch();
        }
        for source in &self.sources {
            source.touch();
        }
    }

    async fn dial_datagram(
        &self,
        group: &dyn ProxyAdapter,
        select: impl FnOnce() -> Arc<dyn ProxyAdapter>,
        metadata: &Metadata,
        ctx: &DialContext,
    ) -> io::Result<TrackedDatagram> {
        self.touch();
        let proxy = select();
        let mut dial = proxy
            .dial_datagram(metadata, ctx)
            .await
            .inspect_err(|error| {
                if group.proxy_type() == ProxyType::UrlTest
                    && let Some(failures) = &self.failures
                {
                    failures.failed(proxy.proxy_type(), error, ctx);
                }
            })?;
        dial.chain.push(group.name().to_owned());
        dial.provider_chain.push(group.provider_name().to_owned());
        Ok(dial)
    }

    async fn dial_tcp(
        &self,
        select: impl FnOnce() -> Arc<dyn ProxyAdapter>,
        metadata: &Metadata,
        ctx: &DialContext,
    ) -> io::Result<BoxedStream> {
        self.touch();
        let proxy = select();
        let stream = proxy.dial_tcp(metadata, ctx).await.inspect_err(|error| {
            if let Some(failures) = &self.failures {
                failures.failed(proxy.proxy_type(), error, ctx);
            }
        })?;
        Ok(self.observe_handshake(stream, proxy.proxy_type(), ctx))
    }

    async fn dial_tracked(
        &self,
        group: &dyn ProxyAdapter,
        select: impl FnOnce() -> Arc<dyn ProxyAdapter>,
        metadata: &Metadata,
        ctx: &DialContext,
    ) -> io::Result<TrackedStream> {
        self.touch();
        let proxy = select();
        let mut dial = proxy
            .dial_tracked(metadata, ctx)
            .await
            .inspect_err(|error| {
                if let Some(failures) = &self.failures {
                    failures.failed(proxy.proxy_type(), error, ctx);
                }
            })?;
        dial.stream = self.observe_handshake(dial.stream, proxy.proxy_type(), ctx);
        dial.append(group);
        Ok(dial)
    }

    fn observe_handshake(
        &self,
        stream: BoxedStream,
        proxy: ProxyType,
        ctx: &DialContext,
    ) -> BoxedStream {
        if let Some(failures) = &self.failures
            && stream.as_ref().needs_handshake()
        {
            let failures = failures.clone();
            let ctx = ctx.clone();
            return crate::adapter::on_first_write(stream, move |error| match error {
                Some(error) => failures.failed(proxy, error, &ctx),
                None => failures.handshake_succeeded(),
            });
        }
        stream
    }

    fn members(&self) -> ProxySnapshot {
        if self.sources.is_empty() && self.exclude.is_empty() && self.exclude_types.is_empty() {
            return if self.configured.is_empty() {
                self.fallback.clone()
            } else {
                self.configured.clone()
            };
        }
        let mut cache = self
            .cache
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let inputs: Vec<_> = self.sources.iter().map(|source| source.proxies()).collect();
        if let Some(snapshot) = cache.as_ref()
            && snapshot
                .inputs
                .iter()
                .zip(&inputs)
                .all(|(old, new)| Arc::ptr_eq(old, new))
        {
            return snapshot.members.clone();
        }
        let mut members = self.configured.to_vec();
        for source in &inputs {
            if self.include.is_empty() {
                members.extend(source.iter().cloned());
            } else {
                let names: Vec<_> = source.iter().map(|proxy| proxy.name()).collect();
                members.extend(
                    self.include
                        .ordered_indices(&names)
                        .into_iter()
                        .map(|idx| source[idx].clone()),
                );
            }
        }
        if self.include.len() > 1 && inputs.len() + usize::from(!self.configured.is_empty()) > 1 {
            let names: Vec<_> = members.iter().map(|proxy| proxy.name()).collect();
            let mut ordered = self.include.ordered_indices(&names);
            let mut seen: std::collections::HashSet<_> =
                ordered.iter().map(|&idx| names[idx]).collect();
            ordered.extend(
                names
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, name)| seen.insert(*name).then_some(idx)),
            );
            members = ordered
                .into_iter()
                .map(|idx| members[idx].clone())
                .collect();
        }
        members.retain(|proxy| {
            !self.exclude.matches(proxy.name())
                && !self
                    .exclude_types
                    .iter()
                    .any(|kind| kind.eq_ignore_ascii_case(proxy.proxy_type().as_str()))
        });
        let members: ProxySnapshot = if members.is_empty() {
            self.fallback.clone()
        } else {
            members.into()
        };
        *cache = Some(GroupSnapshot {
            inputs,
            members: members.clone(),
        });
        members
    }
}

/// Default health-check URL matching mihomo (`https://www.gstatic.com/generate_204`).
pub const DEFAULT_TEST_URL: &str = "https://www.gstatic.com/generate_204";
/// Default health-check timeout (5s).
pub const DEFAULT_TEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Default URLTest tolerance.
pub const DEFAULT_TOLERANCE_MS: u16 = 0;
const URL_TEST_CACHE_TTL: Duration = Duration::from_secs(10);

/// Common presentation metadata for a proxy group (`hidden`, `icon`).
#[derive(Debug, Clone, Default)]
pub struct GroupMeta {
    pub hidden: bool,
    pub icon: String,
}

// =============================================================================
// Selector (`type: select`)
// =============================================================================

/// Manual selection proxy group (`select`), supporting `PUT /proxies/:name` and `GLOBAL`.
pub struct SelectorGroup {
    name: String,
    proxies: GroupMembers,
    selected: RwLock<String>,
    delays: DelayStore,
    meta: GroupMeta,
}

impl SelectorGroup {
    /// Creates a new [`SelectorGroup`]; defaults to index `0` unless `initial` matches a member.
    pub fn new(
        name: String,
        proxies: Vec<Arc<dyn ProxyAdapter>>,
        initial: Option<&str>,
        meta: GroupMeta,
    ) -> Result<Self, String> {
        if proxies.is_empty() {
            return Err(format!("selector group `{name}` has no proxies"));
        }
        Ok(Self::with_members(
            name,
            GroupMembers::fixed(proxies),
            initial,
            meta,
        ))
    }

    fn with_members(
        name: String,
        proxies: GroupMembers,
        initial: Option<&str>,
        meta: GroupMeta,
    ) -> Self {
        Self {
            name,
            proxies,
            selected: RwLock::new(initial.unwrap_or_default().to_owned()),
            delays: DelayStore::new(),
            meta,
        }
    }

    fn current(&self) -> Arc<dyn ProxyAdapter> {
        let members = self.proxies.members();
        let selected = self
            .selected
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        members
            .iter()
            .find(|proxy| proxy.name() == *selected)
            .unwrap_or(&members[0])
            .clone()
    }
}

impl ProxyAdapter for SelectorGroup {
    fn name(&self) -> &str {
        &self.name
    }
    fn proxy_type(&self) -> ProxyType {
        ProxyType::Selector
    }
    fn support_udp(&self) -> bool {
        !self.proxies.disable_udp && self.current().support_udp()
    }
    fn is_l3_protocol(&self, metadata: &Metadata) -> bool {
        self.current().is_l3_protocol(metadata)
    }
    fn unwrap_member(&self, _metadata: &Metadata) -> Option<Arc<dyn ProxyAdapter>> {
        Some(self.current())
    }
    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(
            self.proxies
                .dial_datagram(self, || self.current(), metadata, ctx),
        )
    }
    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(self.proxies.dial_tcp(|| self.current(), metadata, ctx))
    }
    fn dial_tracked<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedStream>> {
        Box::pin(
            self.proxies
                .dial_tracked(self, || self.current(), metadata, ctx),
        )
    }
    fn members(&self) -> Option<ProxySnapshot> {
        Some(self.proxies.members())
    }
    fn test_url(&self) -> Option<&str> {
        Some(&self.proxies.test_url)
    }
    fn chain(&self, metadata: &Metadata) -> Vec<String> {
        let mut c = self.current().chain(metadata);
        c.push(self.name.clone());
        c
    }
    fn record_delay(&self, delay_ms: u16) {
        self.delays.push(delay_ms);
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        self.delays.history()
    }
    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }
    fn alive(&self) -> bool {
        self.current().alive()
    }
    fn now(&self) -> Option<String> {
        Some(self.current().name().to_string())
    }
    fn all(&self) -> Option<Vec<String>> {
        Some(
            self.proxies
                .members()
                .iter()
                .map(|p| p.name().to_string())
                .collect(),
        )
    }
    fn select(&self, target: &str) -> Result<(), String> {
        if !self
            .proxies
            .members()
            .iter()
            .any(|proxy| proxy.name() == target)
        {
            return Err(format!(
                "proxy `{target}` not found in selector group `{}`",
                self.name
            ));
        }
        *self
            .selected
            .write()
            .map_err(|_| "selection lock poisoned")? = target.to_owned();
        Ok(())
    }
    fn info(&self) -> ProxyInfo {
        let mut info = ProxyInfo {
            name: self.name.clone(),
            proxy_type: ProxyType::Selector,
            udp: self.support_udp(),
            tfo: false,
            mptcp: false,
            xudp: false,
            smux: false,
            uot: false,
            alive: self.alive(),
            history: self.delay_history(),
            now: self.now(),
            all: self.all(),
            hidden: self.meta.hidden,
            icon: self.meta.icon.clone(),
        };
        if info.history.is_empty() {
            info.history = self.current().delay_history();
        }
        info
    }
}

// =============================================================================
// URLTest (`type: url-test`)
// =============================================================================

/// Latency-based auto-selecting group (`url-test`) with tolerance hysteresis.
pub struct UrlTestGroup {
    name: String,
    proxies: GroupMembers,
    test_url: String,
    tolerance: u16,
    timeout: Duration,
    selection: Mutex<UrlTestSelection>,
    delays: DelayStore,
    meta: GroupMeta,
}

#[derive(Default)]
struct UrlTestSelection {
    fixed: Option<String>,
    fastest: Option<Arc<dyn ProxyAdapter>>,
    cached_at: Option<(Instant, u64)>,
}

impl UrlTestGroup {
    pub fn new(
        name: String,
        proxies: Vec<Arc<dyn ProxyAdapter>>,
        test_url: String,
        tolerance: u16,
        timeout: Duration,
        meta: GroupMeta,
    ) -> Result<Self, String> {
        if proxies.is_empty() {
            return Err(format!("url-test group `{name}` has no proxies"));
        }
        Ok(Self::with_members(
            name,
            GroupMembers::fixed(proxies),
            test_url,
            tolerance,
            timeout,
            None,
            meta,
        ))
    }

    fn with_members(
        name: String,
        proxies: GroupMembers,
        test_url: String,
        tolerance: u16,
        timeout: Duration,
        fixed: Option<&str>,
        meta: GroupMeta,
    ) -> Self {
        Self {
            name,
            proxies,
            test_url: if test_url.is_empty() {
                DEFAULT_TEST_URL.to_string()
            } else {
                test_url
            },
            tolerance,
            timeout,
            selection: Mutex::new(UrlTestSelection {
                fixed: fixed.map(str::to_owned),
                ..UrlTestSelection::default()
            }),
            delays: DelayStore::new(),
            meta,
        }
    }

    /// Concurrently tests all members and updates the fastest member respecting `tolerance`.
    pub async fn refresh(&self, ctx: &DialContext) -> Vec<(String, Option<u16>)> {
        let members = self.proxies.members();
        let mut set = JoinSet::new();
        for (idx, proxy) in members.iter().enumerate() {
            let p = Arc::clone(proxy);
            let c = ctx.clone();
            let url = self.test_url.clone();
            let timeout = self.timeout;
            set.spawn(async move {
                let res = url_test_delay(p.as_ref(), &c, &url, timeout).await.ok();
                (idx, res)
            });
        }

        let mut results = vec![None; members.len()];
        while let Some(Ok((idx, delay))) = set.join_next().await {
            results[idx] = delay;
        }

        self.selection
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .cached_at = None;
        self.current();
        members
            .iter()
            .zip(results)
            .map(|(proxy, delay)| (proxy.name().to_owned(), delay))
            .collect()
    }

    fn current(&self) -> Arc<dyn ProxyAdapter> {
        let mut selection = self
            .selection
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let health_generation = self
            .proxies
            .failures
            .as_ref()
            .map_or(0, |failures| failures.health_generation());
        if let (Some(previous), Some((cached_at, generation))) =
            (&selection.fastest, selection.cached_at)
            && generation == health_generation
            && cached_at.elapsed() < URL_TEST_CACHE_TTL
        {
            return previous.clone();
        }

        let members = self.proxies.members();
        let alive = |proxy: &dyn ProxyAdapter| proxy.alive_for_url(&self.test_url);
        let delay = |proxy: &dyn ProxyAdapter| {
            proxy
                .delay_store()
                .and_then(|store| store.last_delay_for_url(&self.test_url))
                .filter(|&delay| delay > 0)
                .unwrap_or(u16::MAX)
        };
        let winner = selection
            .fixed
            .as_deref()
            .and_then(|name| {
                members
                    .iter()
                    .find(|proxy| proxy.name() == name && alive(&***proxy))
            })
            .unwrap_or_else(|| {
                let mut fastest = &members[0];
                let mut min_delay = delay(&**fastest);
                let mut previous_in_tail = false;
                for proxy in &members[1..] {
                    previous_in_tail |= selection
                        .fastest
                        .as_ref()
                        .is_some_and(|previous| previous.name() == proxy.name());
                    if alive(&**proxy)
                        && let current_delay = delay(&**proxy)
                        && current_delay < min_delay
                    {
                        fastest = proxy;
                        min_delay = current_delay;
                    }
                }
                // mihomo checks membership in the tail and adds tolerance as a uint16.
                if let Some(previous) = &selection.fastest
                    && previous_in_tail
                    && alive(&**previous)
                    && delay(&**previous) <= delay(&**fastest).wrapping_add(self.tolerance)
                {
                    return previous;
                }
                fastest
            })
            .clone();
        selection.fastest = Some(winner.clone());
        selection.cached_at = Some((Instant::now(), health_generation));
        winner
    }
}

impl ProxyAdapter for UrlTestGroup {
    fn name(&self) -> &str {
        &self.name
    }
    fn proxy_type(&self) -> ProxyType {
        ProxyType::UrlTest
    }
    fn support_udp(&self) -> bool {
        !self.proxies.disable_udp && self.current().support_udp()
    }
    fn is_l3_protocol(&self, metadata: &Metadata) -> bool {
        self.current().is_l3_protocol(metadata)
    }
    fn unwrap_member(&self, _metadata: &Metadata) -> Option<Arc<dyn ProxyAdapter>> {
        Some(self.current())
    }
    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(
            self.proxies
                .dial_datagram(self, || self.current(), metadata, ctx),
        )
    }
    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(self.proxies.dial_tcp(|| self.current(), metadata, ctx))
    }
    fn dial_tracked<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedStream>> {
        Box::pin(
            self.proxies
                .dial_tracked(self, || self.current(), metadata, ctx),
        )
    }
    fn members(&self) -> Option<ProxySnapshot> {
        Some(self.proxies.members())
    }
    fn test_url(&self) -> Option<&str> {
        Some(&self.test_url)
    }
    fn chain(&self, metadata: &Metadata) -> Vec<String> {
        let mut c = self.current().chain(metadata);
        c.push(self.name.clone());
        c
    }
    fn record_delay(&self, delay_ms: u16) {
        self.delays.push(delay_ms);
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        self.delays.history()
    }
    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }
    fn alive(&self) -> bool {
        self.proxies.members().iter().any(|p| p.alive())
    }
    fn now(&self) -> Option<String> {
        Some(self.current().name().to_string())
    }
    fn all(&self) -> Option<Vec<String>> {
        Some(
            self.proxies
                .members()
                .iter()
                .map(|p| p.name().to_string())
                .collect(),
        )
    }
    fn select(&self, target: &str) -> Result<(), String> {
        if !target.is_empty()
            && !self
                .proxies
                .members()
                .iter()
                .any(|proxy| proxy.name() == target)
        {
            return Err("proxy not exist".to_owned());
        }
        let mut selection = self
            .selection
            .lock()
            .map_err(|_| "selection lock poisoned")?;
        selection.fixed = (!target.is_empty()).then(|| target.to_owned());
        selection.cached_at = None;
        Ok(())
    }

    fn fixed(&self) -> Option<String> {
        Some(
            self.selection
                .lock()
                .ok()
                .and_then(|selection| selection.fixed.clone())
                .unwrap_or_default(),
        )
    }

    fn info(&self) -> ProxyInfo {
        ProxyInfo {
            name: self.name.clone(),
            proxy_type: ProxyType::UrlTest,
            udp: self.support_udp(),
            tfo: false,
            mptcp: false,
            xudp: false,
            smux: false,
            uot: false,
            alive: self.alive(),
            history: self.delay_history(),
            now: self.now(),
            all: self.all(),
            hidden: self.meta.hidden,
            icon: self.meta.icon.clone(),
        }
    }
}

// =============================================================================
// Fallback (`type: fallback`)
// =============================================================================

/// Priority-ordered failover group (`fallback`): selects the first alive member in order.
pub struct FallbackGroup {
    name: String,
    proxies: GroupMembers,
    delays: DelayStore,
    meta: GroupMeta,
    fixed: RwLock<Option<String>>,
    expected_status: Vec<RangeInclusive<u16>>,
}

impl FallbackGroup {
    pub fn new(
        name: String,
        proxies: Vec<Arc<dyn ProxyAdapter>>,
        meta: GroupMeta,
    ) -> Result<Self, String> {
        if proxies.is_empty() {
            return Err(format!("fallback group `{name}` has no proxies"));
        }
        Ok(Self::with_members(
            name,
            GroupMembers::fixed(proxies),
            Vec::new(),
            None,
            meta,
        ))
    }

    fn with_members(
        name: String,
        proxies: GroupMembers,
        expected_status: Vec<RangeInclusive<u16>>,
        selected: Option<&str>,
        meta: GroupMeta,
    ) -> Self {
        Self {
            name,
            proxies,
            delays: DelayStore::new(),
            fixed: RwLock::new(selected.map(str::to_owned)),
            expected_status,
            meta,
        }
    }

    fn current(&self) -> Arc<dyn ProxyAdapter> {
        let members = self.proxies.members();
        let mut fixed = self
            .fixed
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for proxy in members.iter() {
            if fixed.as_deref().is_some_and(|name| proxy.name() != name) {
                continue;
            }
            if proxy.alive_for_url(&self.proxies.test_url) {
                return proxy.clone();
            }
            // A dead fixed node clears the selection, and this pass continues
            // from its position. The next lookup starts from the first member.
            *fixed = None;
        }
        members[0].clone()
    }

    fn set_selection(&self, target: &str) -> Result<Option<Arc<dyn ProxyAdapter>>, String> {
        let selected = if target.is_empty() {
            None
        } else {
            Some(
                self.proxies
                    .members()
                    .iter()
                    .find(|proxy| proxy.name() == target)
                    .cloned()
                    .ok_or_else(|| "proxy not exist".to_owned())?,
            )
        };
        *self.fixed.write().map_err(|_| "selection lock poisoned")? =
            selected.as_ref().map(|proxy| proxy.name().to_owned());
        Ok(selected)
    }
}

impl ProxyAdapter for FallbackGroup {
    fn name(&self) -> &str {
        &self.name
    }
    fn proxy_type(&self) -> ProxyType {
        ProxyType::Fallback
    }
    fn support_udp(&self) -> bool {
        !self.proxies.disable_udp && self.current().support_udp()
    }
    fn is_l3_protocol(&self, metadata: &Metadata) -> bool {
        self.current().is_l3_protocol(metadata)
    }
    fn unwrap_member(&self, _metadata: &Metadata) -> Option<Arc<dyn ProxyAdapter>> {
        Some(self.current())
    }
    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(
            self.proxies
                .dial_datagram(self, || self.current(), metadata, ctx),
        )
    }
    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(self.proxies.dial_tcp(|| self.current(), metadata, ctx))
    }
    fn dial_tracked<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedStream>> {
        Box::pin(
            self.proxies
                .dial_tracked(self, || self.current(), metadata, ctx),
        )
    }
    fn members(&self) -> Option<ProxySnapshot> {
        Some(self.proxies.members())
    }
    fn test_url(&self) -> Option<&str> {
        Some(&self.proxies.test_url)
    }
    fn chain(&self, metadata: &Metadata) -> Vec<String> {
        let mut c = self.current().chain(metadata);
        c.push(self.name.clone());
        c
    }
    fn record_delay(&self, delay_ms: u16) {
        self.delays.push(delay_ms);
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        self.delays.history()
    }
    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }
    fn alive(&self) -> bool {
        self.proxies.members().iter().any(|p| p.alive())
    }
    fn now(&self) -> Option<String> {
        Some(self.current().name().to_string())
    }
    fn all(&self) -> Option<Vec<String>> {
        Some(
            self.proxies
                .members()
                .iter()
                .map(|p| p.name().to_string())
                .collect(),
        )
    }
    fn select(&self, target: &str) -> Result<(), String> {
        self.set_selection(target).map(|_| ())
    }

    fn select_with_probe(
        &self,
        name: &str,
        ctx: &DialContext,
    ) -> Result<Option<BoxFuture<'static, ()>>, String> {
        let Some(proxy) = self
            .set_selection(name)?
            .filter(|proxy| !proxy.alive_for_url(&self.proxies.test_url))
        else {
            return Ok(None);
        };
        let context = ctx.clone();
        let url = self.proxies.test_url.clone();
        let expected = self.expected_status.clone();
        Ok(Some(Box::pin(async move {
            let _ = url_test_delay_expected(
                proxy.as_ref(),
                &context,
                &url,
                DEFAULT_TEST_TIMEOUT,
                &expected,
            )
            .await;
        })))
    }

    fn fixed(&self) -> Option<String> {
        Some(
            self.fixed
                .read()
                .ok()
                .and_then(|name| name.clone())
                .unwrap_or_default(),
        )
    }

    fn info(&self) -> ProxyInfo {
        let now = self.now();
        ProxyInfo {
            name: self.name.clone(),
            proxy_type: ProxyType::Fallback,
            udp: self.support_udp(),
            tfo: false,
            mptcp: false,
            xudp: false,
            smux: false,
            uot: false,
            alive: self.alive(),
            history: self.delay_history(),
            now,
            all: self.all(),
            hidden: self.meta.hidden,
            icon: self.meta.icon.clone(),
        }
    }
}

// =============================================================================
// LoadBalance (`type: load-balance`)
// =============================================================================

/// Multi-node load-balancing proxy group (`load-balance`).
pub struct LoadBalanceGroup {
    name: String,
    proxies: GroupMembers,
    balance: Balance,
    delays: DelayStore,
    meta: GroupMeta,
}

impl LoadBalanceGroup {
    pub fn new(
        name: String,
        proxies: Vec<Arc<dyn ProxyAdapter>>,
        strategy: BalanceStrategy,
        meta: GroupMeta,
    ) -> Result<Self, String> {
        if proxies.is_empty() {
            return Err(format!("load-balance group `{name}` has no proxies"));
        }
        Ok(Self::with_members(
            name,
            GroupMembers::fixed(proxies),
            Balance::new(strategy, false),
            meta,
        ))
    }

    fn with_members(
        name: String,
        proxies: GroupMembers,
        balance: Balance,
        meta: GroupMeta,
    ) -> Self {
        Self {
            name,
            proxies,
            balance,
            delays: DelayStore::new(),
            meta,
        }
    }

    fn pick(&self, metadata: &Metadata, touch: bool) -> Arc<dyn ProxyAdapter> {
        let members = self.proxies.members();
        let index = self
            .balance
            .pick(&members, metadata, &self.proxies.test_url, touch);
        members[index].clone()
    }
}

impl ProxyAdapter for LoadBalanceGroup {
    fn name(&self) -> &str {
        &self.name
    }
    fn proxy_type(&self) -> ProxyType {
        ProxyType::LoadBalance
    }
    fn support_udp(&self) -> bool {
        !self.proxies.disable_udp
    }
    fn is_l3_protocol(&self, metadata: &Metadata) -> bool {
        self.pick(metadata, false).is_l3_protocol(metadata)
    }
    fn unwrap_member(&self, metadata: &Metadata) -> Option<Arc<dyn ProxyAdapter>> {
        Some(self.pick(metadata, false))
    }
    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(
            self.proxies
                .dial_datagram(self, || self.pick(metadata, true), metadata, ctx),
        )
    }
    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(
            self.proxies
                .dial_tcp(|| self.pick(metadata, true), metadata, ctx),
        )
    }
    fn dial_tracked<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedStream>> {
        Box::pin(
            self.proxies
                .dial_tracked(self, || self.pick(metadata, true), metadata, ctx),
        )
    }
    fn members(&self) -> Option<ProxySnapshot> {
        Some(self.proxies.members())
    }
    fn test_url(&self) -> Option<&str> {
        Some(&self.proxies.test_url)
    }
    fn chain(&self, metadata: &Metadata) -> Vec<String> {
        let mut c = self.pick(metadata, false).chain(metadata);
        c.push(self.name.clone());
        c
    }
    fn record_delay(&self, delay_ms: u16) {
        self.delays.push(delay_ms);
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        self.delays.history()
    }
    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }
    fn alive(&self) -> bool {
        self.proxies.members().iter().any(|p| p.alive())
    }
    fn all(&self) -> Option<Vec<String>> {
        Some(
            self.proxies
                .members()
                .iter()
                .map(|p| p.name().to_string())
                .collect(),
        )
    }
    fn info(&self) -> ProxyInfo {
        ProxyInfo {
            name: self.name.clone(),
            proxy_type: ProxyType::LoadBalance,
            udp: self.support_udp(),
            tfo: false,
            mptcp: false,
            xudp: false,
            smux: false,
            uot: false,
            alive: self.alive(),
            history: self.delay_history(),
            now: None,
            all: self.all(),
            hidden: self.meta.hidden,
            icon: self.meta.icon.clone(),
        }
    }
}

// =============================================================================
// YAML `proxy-groups:` Builder (multi-pass for nested groups + `GLOBAL`)
// =============================================================================

fn get_str(map: &IndexMap<String, DynValue>, key: &str) -> Option<String> {
    match map.get(key)? {
        DynValue::String(s) => Some(s.clone()),
        _ => None,
    }
}

/// Static members exposed by mihomo's generated Compatible providers.
pub struct CompatibleGroup {
    pub proxies: ProxySnapshot,
    pub test_url: String,
    pub expected_status: Vec<RangeInclusive<u16>>,
    pub interval: Option<Duration>,
    pub timeout: Duration,
    pub lazy: bool,
    pub activity: Arc<ProviderActivity>,
}

pub fn build_proxy_groups(
    group_defs: &[IndexMap<String, DynValue>],
    registry: &mut IndexMap<String, Arc<dyn ProxyAdapter>>,
    saved_selected: &HashMap<String, String>,
) -> Result<(), String> {
    build_proxy_groups_with_providers(group_defs, registry, saved_selected, &IndexMap::new())
        .map(|_| ())
}

/// Builds configured groups and returns their Compatible provider views.
pub fn build_proxy_groups_with_providers(
    group_defs: &[IndexMap<String, DynValue>],
    registry: &mut IndexMap<String, Arc<dyn ProxyAdapter>>,
    saved_selected: &HashMap<String, String>,
    providers: &IndexMap<String, Arc<dyn ProxySource>>,
) -> Result<IndexMap<String, CompatibleGroup>, String> {
    let mut compatible = IndexMap::new();
    let default_nodes: Vec<_> = registry
        .keys()
        .filter(|name| {
            !matches!(
                name.as_str(),
                "REJECT-DROP" | "PASS" | "PASS-RULE" | "COMPATIBLE"
            )
        })
        .cloned()
        .collect();
    let mut all_nodes: Vec<_> = default_nodes
        .iter()
        .filter(|name| !matches!(name.as_str(), "DIRECT" | "REJECT"))
        .cloned()
        .collect();
    all_nodes.sort();
    let mut all_providers: Vec<_> = providers.keys().cloned().collect();
    all_providers.sort();

    let mut pending: Vec<_> = group_defs.iter().collect();
    while !pending.is_empty() {
        let mut next_pending = Vec::new();
        let mut progressed = false;
        for def in pending {
            let name = get_str(def, "name")
                .filter(|name| !name.is_empty())
                .ok_or("proxy-group missing `name`")?;
            if registry.contains_key(&name) {
                return Err(format!("proxy group {name}: the duplicate name"));
            }
            let decoder = StructureDecoder::new_weak(def);
            let string = |key| {
                decoder
                    .get_string_opt(key)
                    .map_err(|error| error.to_string())
            };
            let flag = |key| {
                decoder
                    .get_bool_opt(key)
                    .map(|value| value.unwrap_or(false))
                    .map_err(|error| error.to_string())
            };
            let list = |key| {
                if !matches!(
                    decoder.get(key),
                    None | Some(DynValue::Null | DynValue::Seq(_))
                ) {
                    return Err(format!("proxy group {name}: '{key}' is not a slice"));
                }
                decoder
                    .get_string_slice_opt(key)
                    .map(Option::unwrap_or_default)
                    .map_err(|error| error.to_string())
            };
            let kind = string("type")?
                .filter(|kind| !kind.is_empty())
                .ok_or_else(|| format!("proxy-group `{name}` missing `type`"))?;
            let include_all = flag("include-all")?;
            let include_all_proxies = flag("include-all-proxies")? || include_all;
            let include_all_providers = flag("include-all-providers")? || include_all;
            let mut static_names = list("proxies")?;
            let mut source_names = list("use")?;
            let include = Arc::new(NameFilters::parse(&string("filter")?.unwrap_or_default())?);
            if include_all_providers {
                source_names.clone_from(&all_providers);
            }
            let fallback = string("empty-fallback")?
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| "COMPATIBLE".to_owned());
            if include_all_proxies {
                for name in &all_nodes {
                    let count = if include.is_empty() {
                        1
                    } else {
                        include.match_count(name)
                    };
                    static_names.extend(std::iter::repeat_n(name, count).cloned());
                }
                if static_names.is_empty() && source_names.is_empty() {
                    static_names.push(fallback.clone());
                }
            }
            if !static_names
                .iter()
                .all(|member| registry.contains_key(member))
            {
                next_pending.push(def);
                continue;
            }
            if static_names.is_empty() && source_names.is_empty() {
                return Err(format!("{name}: missing proxies or use"));
            }
            let fallback_proxy = registry
                .get(&fallback)
                .or_else(|| {
                    // Standalone adapter registries used by library consumers may have only DIRECT.
                    (fallback == "COMPATIBLE")
                        .then(|| registry.get("DIRECT"))
                        .flatten()
                })
                .filter(|proxy| proxy.members().is_none())
                .ok_or_else(|| format!("{name}: empty fallback proxy '{fallback}' not found"))?;
            let sources = source_names
                .iter()
                .map(|source| {
                    providers
                        .get(source)
                        .cloned()
                        .ok_or_else(|| format!("{name}: proxy provider {source} not found"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let configured: ProxySnapshot = static_names
                .iter()
                .filter_map(|member| registry.get(member).cloned())
                .collect();
            let expected_status = string("expected-status")?
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| "*".to_owned());
            let expected = parse_expected_status(&expected_status)
                .map_err(|error| format!("{name}: {error}"))?;
            let interval = decoder
                .get_u64_opt("interval")
                .map_err(|error| error.to_string())?
                .filter(|&seconds| seconds != 0)
                .map(Duration::from_secs);
            let timeout = decoder
                .get_u64_opt("timeout")
                .map_err(|error| error.to_string())?
                .filter(|&milliseconds| milliseconds != 0)
                .map_or(DEFAULT_TEST_TIMEOUT, Duration::from_millis);
            let max_failures = decoder
                .get_i64_opt("max-failed-times")
                .map_err(|error| error.to_string())?
                .filter(|&value| value != 0)
                .unwrap_or(5);
            let lazy = decoder
                .get_bool_opt("lazy")
                .map_err(|error| error.to_string())?
                .unwrap_or(true);
            let url = match string("url")?.filter(|url| !url.is_empty()) {
                Some(url) => {
                    for source in &sources {
                        source.register_health_check(&url, &expected, &include, interval);
                    }
                    url
                }
                None => sources
                    .iter()
                    .map(|source| source.health_url())
                    .find(|url| !url.is_empty())
                    .unwrap_or(DEFAULT_TEST_URL)
                    .to_owned(),
            };
            let mut static_activity = None;
            if !configured.is_empty() {
                if providers.contains_key(&name) {
                    return Err(format!("{name}: duplicate provider"));
                }
                let activity = Arc::new(ProviderActivity::default());
                let interval = interval.or_else(|| {
                    (!matches!(kind.as_str(), "select" | "relay")).then(|| Duration::from_secs(300))
                });
                if lazy && interval.is_some() {
                    static_activity = Some(activity.clone());
                }
                compatible.insert(
                    name.clone(),
                    CompatibleGroup {
                        proxies: configured.clone(),
                        test_url: url.clone(),
                        expected_status: expected.clone(),
                        interval,
                        timeout,
                        lazy,
                        activity,
                    },
                );
            }
            let members = GroupMembers {
                configured,
                sources,
                static_activity,
                include,
                exclude: NameFilters::parse(&string("exclude-filter")?.unwrap_or_default())?,
                exclude_types: string("exclude-type")?
                    .into_iter()
                    .flat_map(|types| types.split('|').map(str::to_owned).collect::<Vec<_>>())
                    .collect(),
                disable_udp: flag("disable-udp")?,
                fallback: Arc::from([fallback_proxy.clone()]),
                test_url: url.clone(),
                failures: matches!(kind.as_str(), "url-test" | "fallback" | "load-balance").then(
                    || {
                        if !static_names.is_empty() {
                            source_names.push(name.clone());
                        }
                        Arc::new(DialFailures::new(source_names, timeout, max_failures))
                    },
                ),
                cache: RwLock::new(None),
            };
            let meta = GroupMeta {
                hidden: flag("hidden")?,
                icon: string("icon")?.unwrap_or_default(),
            };
            let selected = saved_selected.get(&name).map(String::as_str);
            let group: Arc<dyn ProxyAdapter> = match kind.as_str() {
                "select" => {
                    let default_selected = string("default-selected")?;
                    Arc::new(SelectorGroup::with_members(
                        name.clone(),
                        members,
                        selected.or(default_selected.as_deref()),
                        meta,
                    ))
                }
                "url-test" => {
                    let tolerance = decoder
                        .get_u64_opt("tolerance")
                        .map_err(|error| error.to_string())?
                        .unwrap_or(u64::from(DEFAULT_TOLERANCE_MS));
                    if matches!(decoder.get("tolerance"), Some(DynValue::String(_)))
                        && u16::try_from(tolerance).is_err()
                    {
                        return Err(format!("{name}: tolerance is out of range"));
                    }
                    Arc::new(UrlTestGroup::with_members(
                        name.clone(),
                        members,
                        url,
                        tolerance as u16,
                        timeout,
                        selected,
                        meta,
                    ))
                }
                "fallback" => Arc::new(FallbackGroup::with_members(
                    name.clone(),
                    members,
                    expected,
                    selected,
                    meta,
                )),
                "load-balance" => {
                    let balance = Balance::from_config(
                        &string("strategy")?.unwrap_or_default(),
                        &string("hash-key")?.unwrap_or_default(),
                    )?;
                    Arc::new(LoadBalanceGroup::with_members(
                        name.clone(),
                        members,
                        balance,
                        meta,
                    ))
                }
                "relay" => {
                    return Err(format!(
                        "unsupported type: The group [{name}] with relay type was removed, please using dialer-proxy instead"
                    ));
                }
                other => return Err(format!("unsupported type: {other}")),
            };
            registry.insert(name, group);
            progressed = true;
        }
        if !progressed && !next_pending.is_empty() {
            let unresolved: Vec<_> = next_pending
                .iter()
                .filter_map(|def| get_str(def, "name"))
                .collect();
            return Err(format!(
                "unresolved or cyclic proxy-group references: {}",
                unresolved.join(", ")
            ));
        }
        pending = next_pending;
    }

    let default_proxies: Vec<_> = default_nodes
        .iter()
        .cloned()
        .chain(group_defs.iter().filter_map(|def| get_str(def, "name")))
        .filter_map(|name| registry.get(&name).cloned())
        .collect();
    if !default_proxies.is_empty() {
        compatible.insert(
            "default".to_owned(),
            CompatibleGroup {
                proxies: Arc::from(default_proxies.clone()),
                test_url: String::new(),
                expected_status: Vec::new(),
                interval: None,
                timeout: DEFAULT_TEST_TIMEOUT,
                lazy: true,
                activity: Arc::default(),
            },
        );
        if !registry.contains_key("GLOBAL") {
            let global = SelectorGroup::new(
                "GLOBAL".to_owned(),
                default_proxies,
                saved_selected.get("GLOBAL").map(String::as_str),
                GroupMeta::default(),
            )?;
            registry.insert("GLOBAL".to_owned(), Arc::new(global));
        }
    }
    Ok(compatible)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use indexmap::IndexMap;
    use mahoro_common::metadata::Metadata;
    use mahoro_common::structure::DynValue;

    use crate::adapter::{ProxyAdapter, ProxyType};
    use crate::group::{
        BalanceStrategy, FallbackGroup, GroupMeta, LoadBalanceGroup, SelectorGroup,
        build_proxy_groups,
    };
    use crate::outbound::{DirectAdapter, RejectAdapter};

    #[test]
    fn selector_fallback_load_balance_and_nested_builder() {
        let direct: Arc<dyn ProxyAdapter> = Arc::new(DirectAdapter::new());
        let reject: Arc<dyn ProxyAdapter> = Arc::new(RejectAdapter::reject());

        // Selector manual switch + chain
        let sel = SelectorGroup::new(
            "PROXY".to_string(),
            vec![Arc::clone(&direct), Arc::clone(&reject)],
            Some("REJECT"),
            GroupMeta::default(),
        )
        .unwrap();
        assert_eq!(sel.now().as_deref(), Some("REJECT"));
        sel.select("DIRECT").unwrap();
        assert_eq!(sel.now().as_deref(), Some("DIRECT"));
        assert!(sel.select("MISSING").is_err());
        assert_eq!(sel.chain(&Metadata::default()), vec!["DIRECT", "PROXY"]);

        // Fallback picks first alive
        let fb = FallbackGroup::new(
            "FB".to_string(),
            vec![Arc::clone(&reject), Arc::clone(&direct)],
            GroupMeta::default(),
        )
        .unwrap();
        assert_eq!(fb.now().as_deref(), Some("REJECT"));

        // LoadBalance round-robin alternates across members
        let lb = LoadBalanceGroup::new(
            "LB".to_string(),
            vec![Arc::clone(&direct), Arc::clone(&reject)],
            BalanceStrategy::RoundRobin,
            GroupMeta::default(),
        )
        .unwrap();
        let metadata = Metadata::default();
        assert_eq!(lb.chain(&metadata), ["DIRECT", "LB"]);
        assert_eq!(lb.pick(&metadata, true).name(), "DIRECT");
        assert_eq!(lb.chain(&metadata), ["REJECT", "LB"]);
        assert_eq!(lb.chain(&metadata), ["REJECT", "LB"]);
        assert_eq!(lb.pick(&metadata, true).name(), "REJECT");

        // Nested group builder + synthetic GLOBAL
        let mut reg: IndexMap<String, Arc<dyn ProxyAdapter>> = IndexMap::new();
        reg.insert("DIRECT".into(), direct);
        reg.insert("REJECT".into(), reject);

        let mut outer = IndexMap::new();
        outer.insert("name".into(), DynValue::String("OUTER".into()));
        outer.insert("type".into(), DynValue::String("select".into()));
        outer.insert(
            "proxies".into(),
            DynValue::Seq(vec![DynValue::String("INNER".into())]),
        );

        let mut inner = IndexMap::new();
        inner.insert("name".into(), DynValue::String("INNER".into()));
        inner.insert("type".into(), DynValue::String("fallback".into()));
        inner.insert(
            "proxies".into(),
            DynValue::Seq(vec![
                DynValue::String("DIRECT".into()),
                DynValue::String("REJECT".into()),
            ]),
        );

        // Pass OUTER before INNER to test multi-pass dependency resolution
        build_proxy_groups(&[outer, inner], &mut reg, &HashMap::new()).unwrap();
        assert_eq!(reg["OUTER"].proxy_type(), ProxyType::Selector);
        assert_eq!(reg["INNER"].proxy_type(), ProxyType::Fallback);
        assert_eq!(reg["GLOBAL"].proxy_type(), ProxyType::Selector);
        assert_eq!(
            reg["OUTER"].chain(&Metadata::default()),
            vec!["DIRECT", "INNER", "OUTER"]
        );
    }
}
