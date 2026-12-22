//! Proxy groups (`Selector`, `URLTest`, `Fallback`, `LoadBalance`) and `proxy-groups:` builder.
//!
//! Ported from `reference/mihomo/adapter/outboundgroup/`.

use std::collections::HashMap;
use std::io;
use std::ops::RangeInclusive;
#[cfg(feature = "embed")]
use std::sync::LazyLock;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use indexmap::IndexMap;
use mahoro_common::metadata::Metadata;
use mahoro_common::structure::DynValue;
use tokio::time::Instant;

use crate::adapter::{
    BoxFuture, BoxedStream, DelayHistory, DelayStore, DialContext, ProxyAdapter, ProxyInfo,
    ProxyType, TrackedDatagram, TrackedStream, url_test_delay, url_test_delay_expected,
};

use crate::provider::{NameFilters, ProviderActivity, ProxySnapshot, ProxySource};

mod balance;
mod chain;
mod failure;
mod feedback;
mod order;
mod plan;
#[cfg(feature = "embed")]
mod routes;
mod smart;

use balance::Balance;
pub use balance::BalanceStrategy;
pub(crate) use chain::probe;
pub use chain::{Health, Scheduler};
use failure::DialFailures;
pub use plan::GroupPlan;
use plan::{Kind, PlannedGroup};
#[cfg(feature = "embed")]
pub(crate) use routes::RouteSignal;
#[cfg(feature = "embed")]
use routes::RouteWatch;

tokio::task_local! {
    static PREVIEW: ();
}

/// Route inspection must not create affinity or publish a new group selection.
pub async fn preview<T>(operation: impl Future<Output = T>) -> T {
    PREVIEW.scope((), operation).await
}

fn is_preview() -> bool {
    PREVIEW.try_with(|()| ()).is_ok()
}

fn record_member(group: &dyn ProxyAdapter, member: &dyn ProxyAdapter) {
    mahoro_common::notes::proxy("member", member.name());
    mahoro_common::conn_trace::record_with(|| mahoro_common::conn_trace::TraceStage::GroupSelect {
        group: group.name().to_owned(),
        group_type: group.proxy_type().as_str(),
        member: member.name().to_owned(),
        member_type: member.proxy_type().as_str(),
        provider: (!member.provider_name().is_empty()).then(|| member.provider_name().to_owned()),
    });
}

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
    exclude: Arc<NameFilters>,
    exclude_types: Vec<String>,
    disable_udp: bool,
    fallback: ProxySnapshot,
    test_url: String,
    failures: Option<Arc<DialFailures>>,
    chain: Option<Box<chain::Chain>>,
    cache: RwLock<Option<GroupSnapshot>>,
}

impl GroupMembers {
    fn fixed(proxies: Vec<Arc<dyn ProxyAdapter>>) -> Self {
        Self {
            configured: proxies.into(),
            sources: Vec::new(),
            static_activity: None,
            include: Arc::default(),
            exclude: Arc::default(),
            exclude_types: Vec::new(),
            disable_udp: false,
            fallback: ProxySnapshot::default(),
            test_url: String::new(),
            failures: None,
            chain: None,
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

    fn scheduler(&self) -> Option<Scheduler<'_>> {
        Some(Scheduler {
            members: self,
            chain: self.chain.as_deref()?,
            reason: None,
        })
    }

    fn dial_failures(&self) -> Option<&Arc<DialFailures>> {
        // 测速经过嵌套组时，不能把探测失败当成业务拨号失败，再触发一轮自动检查。
        #[cfg(feature = "embed")]
        if crate::adapter::URL_TEST.try_with(|_| ()).is_ok() {
            return None;
        }
        self.failures.as_ref()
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
        record_member(group, proxy.as_ref());
        let mut dial = proxy
            .dial_datagram(metadata, ctx)
            .await
            .inspect_err(|error| {
                if group.proxy_type() == ProxyType::UrlTest
                    && let Some(failures) = self.dial_failures()
                {
                    failures.failed(proxy.proxy_type(), error, ctx);
                }
            })?;
        if crate::adapter::tracking_details() {
            dial.chain.push(group.name().to_owned());
            dial.provider_chain.push(group.provider_name().to_owned());
        } else if !group.provider_name().is_empty() {
            dial.provider_chain.push(group.provider_name().to_owned());
        }
        Ok(dial)
    }

    async fn dial_tcp(
        &self,
        group: &dyn ProxyAdapter,
        select: impl FnOnce() -> Arc<dyn ProxyAdapter>,
        metadata: &Metadata,
        ctx: &DialContext,
    ) -> io::Result<BoxedStream> {
        self.touch();
        let proxy = select();
        record_member(group, proxy.as_ref());
        let stream = proxy.dial_tcp(metadata, ctx).await.inspect_err(|error| {
            if let Some(failures) = self.dial_failures() {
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
        record_member(group, proxy.as_ref());
        let mut dial = proxy
            .dial_tracked(metadata, ctx)
            .await
            .inspect_err(|error| {
                if let Some(failures) = self.dial_failures() {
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
        if let Some(failures) = self.dial_failures()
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

    fn set_name(&self, target: &str) -> Result<(), String> {
        *self
            .selected
            .write()
            .map_err(|_| "selection lock poisoned")? = target.to_owned();
        Ok(())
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
        Box::pin(
            self.proxies
                .dial_tcp(self, || self.current(), metadata, ctx),
        )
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
        self.set_name(target)
    }
    #[cfg(feature = "embed")]
    fn restore_selection(&self, target: &str) -> Result<(), String> {
        self.set_name(target)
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
    #[cfg(feature = "embed")]
    routes: LazyLock<RouteWatch>,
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
            #[cfg(feature = "embed")]
            routes: LazyLock::new(RouteWatch::default),
            delays: DelayStore::new(),
            meta,
        }
    }

    /// 嵌入模式下整组测速也沿用实际选路的缓存期限。
    pub async fn refresh(&self, ctx: &DialContext) -> Vec<(String, Option<u16>)> {
        let members = self.proxies.members();
        let results = futures_util::future::join_all(members.iter().map(|proxy| async move {
            let delay = url_test_delay(proxy.as_ref(), ctx, &self.test_url, self.timeout)
                .await
                .ok();
            (proxy.name().to_owned(), delay)
        }))
        .await;

        #[cfg(not(feature = "embed"))]
        {
            self.selection
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .cached_at = None;
        }
        self.current();
        results
    }

    fn set_name(&self, target: &str) -> Result<(), String> {
        let mut selection = self
            .selection
            .lock()
            .map_err(|_| "selection lock poisoned")?;
        selection.fixed = (!target.is_empty()).then(|| target.to_owned());
        selection.cached_at = None;
        Ok(())
    }

    fn current(&self) -> Arc<dyn ProxyAdapter> {
        self.current_route().0
    }

    fn current_route(&self) -> (Arc<dyn ProxyAdapter>, Option<Instant>) {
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
            return (previous.clone(), Some(cached_at + URL_TEST_CACHE_TTL));
        }

        #[cfg(feature = "embed")]
        if !is_preview()
            && let Some(routes) = LazyLock::get(&self.routes)
        {
            routes.begin_selection();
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
                        .is_some_and(|previous| Arc::ptr_eq(previous, proxy));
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
        if is_preview() {
            return (winner, None);
        }
        #[cfg(feature = "embed")]
        if let Some(routes) = LazyLock::get(&self.routes)
            && let Some(previous) = &selection.fastest
            && !Arc::ptr_eq(previous, &winner)
        {
            routes.changed();
        }
        selection.fastest = Some(winner.clone());
        selection.cached_at = Some((Instant::now(), health_generation));
        (winner, None)
    }
}

impl ProxyAdapter for UrlTestGroup {
    #[cfg(feature = "embed")]
    fn route_updates(&self) -> Option<tokio::sync::watch::Receiver<()>> {
        self.routes.bind(&self.proxies);
        let updates = self.routes.subscribe();
        self.current();
        Some(updates)
    }

    #[cfg(feature = "embed")]
    fn watch_route_health(&self) -> Option<BoxFuture<'_, ()>> {
        self.routes.bind(&self.proxies);
        Some(Box::pin(self.routes.drive(|| self.current_route().1)))
    }

    #[cfg(feature = "embed")]
    fn refresh_route_members(&self) {
        if let Some(routes) = LazyLock::get(&self.routes) {
            routes.bind(&self.proxies);
        }
    }

    fn name(&self) -> &str {
        &self.name
    }
    fn proxy_type(&self) -> ProxyType {
        ProxyType::UrlTest
    }
    fn scheduler(&self) -> Option<Scheduler<'_>> {
        self.proxies.scheduler()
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
        Box::pin(
            self.proxies
                .dial_tcp(self, || self.current(), metadata, ctx),
        )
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
        self.set_name(target)
    }

    #[cfg(feature = "embed")]
    fn restore_selection(&self, target: &str) -> Result<(), String> {
        self.set_name(target)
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
    selection: RwLock<FallbackSelection>,
    #[cfg(feature = "embed")]
    routes: LazyLock<RouteWatch>,
    expected_status: Vec<RangeInclusive<u16>>,
}

struct FallbackSelection {
    fixed: Option<String>,
    #[cfg(feature = "embed")]
    previous: Option<Arc<dyn ProxyAdapter>>,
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
            selection: RwLock::new(FallbackSelection {
                fixed: selected.map(str::to_owned),
                #[cfg(feature = "embed")]
                previous: None,
            }),
            #[cfg(feature = "embed")]
            routes: LazyLock::new(RouteWatch::default),
            expected_status,
            meta,
        }
    }

    fn current(&self) -> Arc<dyn ProxyAdapter> {
        let mut selection = self
            .selection
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if is_preview() {
            return self.pick(&mut selection.fixed.clone());
        }
        #[cfg(feature = "embed")]
        if let Some(routes) = LazyLock::get(&self.routes) {
            routes.begin_selection();
        }
        let winner = self.pick(&mut selection.fixed);
        #[cfg(feature = "embed")]
        if let Some(routes) = LazyLock::get(&self.routes)
            && selection
                .previous
                .as_ref()
                .is_none_or(|previous| !Arc::ptr_eq(previous, &winner))
        {
            if selection.previous.is_some() {
                routes.changed();
            }
            selection.previous = Some(winner.clone());
        }
        winner
    }

    fn pick(&self, fixed: &mut Option<String>) -> Arc<dyn ProxyAdapter> {
        let members = self.proxies.members();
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

    fn set_name(&self, target: &str) -> Result<(), String> {
        self.selection
            .write()
            .map_err(|_| "selection lock poisoned")?
            .fixed = (!target.is_empty()).then(|| target.to_owned());
        Ok(())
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
        self.set_name(target)?;
        Ok(selected)
    }
}

impl ProxyAdapter for FallbackGroup {
    #[cfg(feature = "embed")]
    fn route_updates(&self) -> Option<tokio::sync::watch::Receiver<()>> {
        self.routes.bind(&self.proxies);
        let updates = self.routes.subscribe();
        self.current();
        Some(updates)
    }

    #[cfg(feature = "embed")]
    fn watch_route_health(&self) -> Option<BoxFuture<'_, ()>> {
        self.routes.bind(&self.proxies);
        Some(Box::pin(self.routes.drive(|| {
            self.current();
            None
        })))
    }

    #[cfg(feature = "embed")]
    fn refresh_route_members(&self) {
        if let Some(routes) = LazyLock::get(&self.routes) {
            routes.bind(&self.proxies);
        }
    }

    fn name(&self) -> &str {
        &self.name
    }
    fn proxy_type(&self) -> ProxyType {
        ProxyType::Fallback
    }
    fn scheduler(&self) -> Option<Scheduler<'_>> {
        self.proxies.scheduler()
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
        Box::pin(
            self.proxies
                .dial_tcp(self, || self.current(), metadata, ctx),
        )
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

    #[cfg(feature = "embed")]
    fn restore_selection(&self, target: &str) -> Result<(), String> {
        self.set_name(target)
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
            self.selection
                .read()
                .ok()
                .and_then(|selection| selection.fixed.clone())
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
                .dial_tcp(self, || self.pick(metadata, true), metadata, ctx),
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
// Proxy group construction
// =============================================================================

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
    let plan = GroupPlan::parse(
        group_defs,
        registry.keys().map(String::as_str),
        providers.keys().map(String::as_str),
    )?;
    plan.build(registry, saved_selected, providers)
}

impl GroupPlan {
    /// Attach a prevalidated plan to a fresh registry. Membership references
    /// are resolved against this generation's live adapters and providers.
    pub fn build(
        &self,
        registry: &mut IndexMap<String, Arc<dyn ProxyAdapter>>,
        saved_selected: &HashMap<String, String>,
        providers: &IndexMap<String, Arc<dyn ProxySource>>,
    ) -> Result<IndexMap<String, CompatibleGroup>, String> {
        let mut compatible = IndexMap::new();
        let mut default_proxies: Vec<_> = registry
            .iter()
            .filter(|(name, _)| {
                !matches!(
                    name.as_str(),
                    "REJECT-DROP" | "PASS" | "PASS-RULE" | "COMPATIBLE"
                )
            })
            .map(|(_, proxy)| proxy.clone())
            .collect();
        for group in &self.groups {
            if registry.contains_key(&group.name) {
                return Err(format!("proxy group {}: the duplicate name", group.name));
            }
            let selected = saved_selected.get(&group.name).map(String::as_str);
            let adapter = group.build(registry, providers, &mut compatible, selected)?;
            registry.insert(group.name.clone(), adapter);
        }
        default_proxies.extend(self.names().map(|name| registry[name].clone()));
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
}

impl PlannedGroup {
    fn build(
        &self,
        registry: &IndexMap<String, Arc<dyn ProxyAdapter>>,
        providers: &IndexMap<String, Arc<dyn ProxySource>>,
        compatible: &mut IndexMap<String, CompatibleGroup>,
        selected: Option<&str>,
    ) -> Result<Arc<dyn ProxyAdapter>, String> {
        let name = &self.name;
        let lookup = |member: &str| {
            registry
                .get(member)
                .cloned()
                .ok_or_else(|| format!("{name}: '{member}' not found"))
        };
        let fallback = registry
            .get(&self.fallback)
            // Some library callers provide just DIRECT as the built-in adapter.
            .or_else(|| {
                (self.fallback == "COMPATIBLE")
                    .then(|| registry.get("DIRECT"))
                    .flatten()
            })
            .filter(|proxy| proxy.members().is_none())
            .ok_or_else(|| format!("{name}: empty fallback proxy '{}' not found", self.fallback))?;
        let configured: ProxySnapshot = self
            .proxies
            .iter()
            .map(|member| lookup(member))
            .collect::<Result<_, _>>()?;
        let sources = self
            .sources
            .iter()
            .map(|source| {
                providers
                    .get(source)
                    .cloned()
                    .ok_or_else(|| format!("{name}: '{source}' not found"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let url = if self.url.is_empty() {
            sources
                .iter()
                .map(|source| source.health_url())
                .find(|url| !url.is_empty())
                .unwrap_or(DEFAULT_TEST_URL)
                .to_owned()
        } else {
            for source in &sources {
                source.register_health_check(
                    &self.url,
                    &self.expected,
                    &self.include,
                    self.interval,
                );
            }
            self.url.clone()
        };
        let automatic = !matches!(self.kind, Kind::Select(_));
        let mut static_activity = None;
        if !configured.is_empty() {
            let activity = Arc::new(ProviderActivity::default());
            let interval = self
                .interval
                .or_else(|| automatic.then(|| Duration::from_secs(300)));
            if self.lazy && interval.is_some() {
                static_activity = Some(activity.clone());
            }
            compatible.insert(
                name.clone(),
                CompatibleGroup {
                    proxies: configured.clone(),
                    test_url: url.clone(),
                    expected_status: self.expected.clone(),
                    interval,
                    timeout: self.timeout,
                    lazy: self.lazy,
                    activity,
                },
            );
        }
        let members = GroupMembers {
            configured,
            sources,
            static_activity,
            include: self.include.clone(),
            exclude: self.exclude.clone(),
            exclude_types: self.exclude_types.clone(),
            disable_udp: self.disable_udp,
            fallback: Arc::from([fallback.clone()]),
            test_url: url.clone(),
            chain: self
                .chain_health
                .then(|| Box::new(chain::Chain::new(self.timeout))),
            failures: automatic.then(|| {
                let mut sources = self.sources.clone();
                if !self.proxies.is_empty() {
                    sources.push(name.clone());
                }
                Arc::new(DialFailures::new(sources, self.timeout, self.max_failures))
            }),
            cache: RwLock::new(None),
        };
        let meta = self.meta.clone();
        let name = name.clone();
        Ok(match &self.kind {
            Kind::Select(default) => Arc::new(SelectorGroup::with_members(
                name,
                members,
                selected.or(Some(default)),
                meta,
            )),
            Kind::UrlTest(tolerance) => Arc::new(UrlTestGroup::with_members(
                name,
                members,
                url,
                *tolerance,
                self.timeout,
                selected,
                meta,
            )),
            Kind::Smart(tolerance) => Arc::new(smart::SmartGroup::new(
                name,
                members,
                selected,
                *tolerance,
                self.timeout,
                meta,
            )),
            Kind::Fallback => Arc::new(FallbackGroup::with_members(
                name,
                members,
                self.expected.clone(),
                selected,
                meta,
            )),
            Kind::LoadBalance(strategy, user) => Arc::new(LoadBalanceGroup::with_members(
                name,
                members,
                Balance::new(*strategy, *user),
                meta,
            )),
        })
    }
}

#[cfg(all(test, feature = "embed"))]
mod embed_tests;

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

        // Resolve INNER first without changing the declaration order of GLOBAL.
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
