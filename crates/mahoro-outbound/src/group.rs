//! Proxy groups (`Selector`, `URLTest`, `Fallback`, `LoadBalance`) and `proxy-groups:` builder.
//!
//! Ported from `reference/mihomo/adapter/outboundgroup/`.

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use indexmap::IndexMap;
use mahoro_common::metadata::Metadata;
use mahoro_common::murmur3::sum32 as murmur3_sum32;
use mahoro_common::structure::DynValue;
use tokio::task::JoinSet;

use crate::adapter::{
    BoxFuture, BoxedStream, DelayHistory, DelayStore, DialContext, ProxyAdapter, ProxyInfo,
    ProxyType, url_test_delay,
};

/// Default health-check URL matching mihomo (`http://www.gstatic.com/generate_204`).
pub const DEFAULT_TEST_URL: &str = "http://www.gstatic.com/generate_204";
/// Default health-check timeout (5s).
pub const DEFAULT_TEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Default URLTest tolerance (150ms).
pub const DEFAULT_TOLERANCE_MS: u16 = 150;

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
    proxies: Vec<Arc<dyn ProxyAdapter>>,
    selected: RwLock<usize>,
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
        let idx = initial
            .and_then(|sel| proxies.iter().position(|p| p.name() == sel))
            .unwrap_or(0);
        Ok(Self {
            name,
            proxies,
            selected: RwLock::new(idx),
            delays: DelayStore::new(),
            meta,
        })
    }

    fn current(&self) -> Arc<dyn ProxyAdapter> {
        let idx = self
            .selected
            .read()
            .map(|g| (*g).min(self.proxies.len() - 1))
            .unwrap_or(0);
        Arc::clone(&self.proxies[idx])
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
        self.current().support_udp()
    }
    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let proxy = self.current();
            proxy.dial_tcp(metadata, ctx).await
        })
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
        Some(self.proxies.iter().map(|p| p.name().to_string()).collect())
    }
    fn select(&self, target: &str) -> Result<(), String> {
        let Some(idx) = self.proxies.iter().position(|p| p.name() == target) else {
            return Err(format!(
                "proxy `{target}` not found in selector group `{}`",
                self.name
            ));
        };
        if let Ok(mut guard) = self.selected.write() {
            *guard = idx;
        }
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
    proxies: Vec<Arc<dyn ProxyAdapter>>,
    test_url: String,
    tolerance: u16,
    timeout: Duration,
    fast_idx: RwLock<usize>,
    delays: DelayStore,
    meta: GroupMeta,
    fixed: RwLock<Option<usize>>,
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
        Ok(Self {
            name,
            proxies,
            test_url: if test_url.is_empty() {
                DEFAULT_TEST_URL.to_string()
            } else {
                test_url
            },
            tolerance,
            timeout,
            fast_idx: RwLock::new(0),
            delays: DelayStore::new(),
            fixed: RwLock::new(None),
            meta,
        })
    }

    /// Concurrently tests all members and updates the fastest member respecting `tolerance`.
    pub async fn refresh(&self, ctx: &DialContext) -> Vec<(String, Option<u16>)> {
        let mut set = JoinSet::new();
        for (idx, proxy) in self.proxies.iter().enumerate() {
            let p = Arc::clone(proxy);
            let c = ctx.clone();
            let url = self.test_url.clone();
            let timeout = self.timeout;
            set.spawn(async move {
                let res = url_test_delay(p.as_ref(), &c, &url, timeout).await.ok();
                (idx, res)
            });
        }

        let mut results = vec![None; self.proxies.len()];
        while let Some(Ok((idx, delay))) = set.join_next().await {
            results[idx] = delay;
        }

        let prev_idx = self.fast_idx.read().map(|g| *g).unwrap_or(0);
        let prev_delay = results.get(prev_idx).copied().flatten();

        if let Some((best_idx, best_delay)) = results
            .iter()
            .enumerate()
            .filter_map(|(i, d)| d.map(|ms| (i, ms)))
            .min_by_key(|&(_, ms)| ms)
        {
            let switch = match prev_delay {
                Some(cur_ms) => best_delay.saturating_add(self.tolerance) < cur_ms,
                None => true,
            };
            if switch && let Ok(mut guard) = self.fast_idx.write() {
                *guard = best_idx;
            }
        }

        self.proxies
            .iter()
            .enumerate()
            .map(|(i, p)| (p.name().to_string(), results[i]))
            .collect()
    }

    fn current(&self) -> Arc<dyn ProxyAdapter> {
        if let Ok(fixed) = self.fixed.read()
            && let Some(index) = *fixed
            && self.proxies[index].alive()
        {
            return Arc::clone(&self.proxies[index]);
        }

        let idx = self
            .fast_idx
            .read()
            .map(|g| (*g).min(self.proxies.len() - 1))
            .unwrap_or(0);
        Arc::clone(&self.proxies[idx])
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
        self.current().support_udp()
    }
    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let proxy = self.current();
            proxy.dial_tcp(metadata, ctx).await
        })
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
        self.proxies.iter().any(|p| p.alive())
    }
    fn now(&self) -> Option<String> {
        Some(self.current().name().to_string())
    }
    fn all(&self) -> Option<Vec<String>> {
        Some(self.proxies.iter().map(|p| p.name().to_string()).collect())
    }
    fn select(&self, target: &str) -> Result<(), String> {
        let index = if target.is_empty() {
            None
        } else {
            Some(
                self.proxies
                    .iter()
                    .position(|p| p.name() == target)
                    .ok_or("proxy not exist")?,
            )
        };
        *self.fixed.write().map_err(|_| "selection lock poisoned")? = index;
        Ok(())
    }

    fn fixed(&self) -> Option<String> {
        Some(
            self.fixed
                .read()
                .ok()
                .and_then(|index| *index)
                .map(|index| self.proxies[index].name().to_owned())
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
    proxies: Vec<Arc<dyn ProxyAdapter>>,
    delays: DelayStore,
    meta: GroupMeta,
    fixed: RwLock<Option<usize>>,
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
        Ok(Self {
            name,
            proxies,
            delays: DelayStore::new(),
            fixed: RwLock::new(None),
            meta,
        })
    }

    fn current(&self) -> Arc<dyn ProxyAdapter> {
        if let Ok(fixed) = self.fixed.read()
            && let Some(index) = *fixed
            && self.proxies[index].alive()
        {
            return Arc::clone(&self.proxies[index]);
        }

        self.proxies
            .iter()
            .find(|p| p.alive())
            .cloned()
            .unwrap_or_else(|| Arc::clone(&self.proxies[0]))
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
        self.current().support_udp()
    }
    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let proxy = self.current();
            proxy.dial_tcp(metadata, ctx).await
        })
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
        self.proxies.iter().any(|p| p.alive())
    }
    fn now(&self) -> Option<String> {
        Some(self.current().name().to_string())
    }
    fn all(&self) -> Option<Vec<String>> {
        Some(self.proxies.iter().map(|p| p.name().to_string()).collect())
    }
    fn select(&self, target: &str) -> Result<(), String> {
        let index = if target.is_empty() {
            None
        } else {
            Some(
                self.proxies
                    .iter()
                    .position(|p| p.name() == target)
                    .ok_or("proxy not exist")?,
            )
        };
        *self.fixed.write().map_err(|_| "selection lock poisoned")? = index;
        Ok(())
    }

    fn fixed(&self) -> Option<String> {
        Some(
            self.fixed
                .read()
                .ok()
                .and_then(|index| *index)
                .map(|index| self.proxies[index].name().to_owned())
                .unwrap_or_default(),
        )
    }

    fn info(&self) -> ProxyInfo {
        ProxyInfo {
            name: self.name.clone(),
            proxy_type: ProxyType::Fallback,
            udp: self.support_udp(),
            tfo: false,
            mptcp: false,
            xudp: false,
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
// LoadBalance (`type: load-balance`)
// =============================================================================

/// Load-balancing strategy (`load-balance.strategy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BalanceStrategy {
    #[default]
    ConsistentHashing,
    RoundRobin,
    StickySessions,
}

impl BalanceStrategy {
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "round-robin" => Self::RoundRobin,
            "sticky-sessions" => Self::StickySessions,
            _ => Self::ConsistentHashing,
        }
    }
}

/// Multi-node load-balancing proxy group (`load-balance`).
pub struct LoadBalanceGroup {
    name: String,
    proxies: Vec<Arc<dyn ProxyAdapter>>,
    strategy: BalanceStrategy,
    rr_counter: AtomicUsize,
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
        Ok(Self {
            name,
            proxies,
            strategy,
            rr_counter: AtomicUsize::new(0),
            delays: DelayStore::new(),
            meta,
        })
    }

    fn pick(&self, metadata: &Metadata) -> Arc<dyn ProxyAdapter> {
        let alive_list: Vec<&Arc<dyn ProxyAdapter>> =
            self.proxies.iter().filter(|p| p.alive()).collect();
        let candidates: Vec<&Arc<dyn ProxyAdapter>> = if alive_list.is_empty() {
            self.proxies.iter().collect()
        } else {
            alive_list
        };

        let idx = match self.strategy {
            BalanceStrategy::RoundRobin => {
                self.rr_counter.fetch_add(1, Ordering::Relaxed) % candidates.len()
            }
            BalanceStrategy::ConsistentHashing => {
                let key = if !metadata.host.is_empty() {
                    metadata.host.as_bytes()
                } else {
                    b"default"
                };
                (murmur3_sum32(key) as usize) % candidates.len()
            }
            BalanceStrategy::StickySessions => {
                let key = format!(
                    "{}:{}",
                    metadata.src_ip.map(|i| i.to_string()).unwrap_or_default(),
                    metadata.remote_address()
                );
                (murmur3_sum32(key.as_bytes()) as usize) % candidates.len()
            }
        };
        Arc::clone(candidates[idx])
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
        self.proxies.iter().any(|p| p.support_udp())
    }
    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let proxy = self.pick(metadata);
            proxy.dial_tcp(metadata, ctx).await
        })
    }
    fn chain(&self, metadata: &Metadata) -> Vec<String> {
        let mut c = self.pick(metadata).chain(metadata);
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
        self.proxies.iter().any(|p| p.alive())
    }
    fn all(&self) -> Option<Vec<String>> {
        Some(self.proxies.iter().map(|p| p.name().to_string()).collect())
    }
    fn info(&self) -> ProxyInfo {
        ProxyInfo {
            name: self.name.clone(),
            proxy_type: ProxyType::LoadBalance,
            udp: self.support_udp(),
            tfo: false,
            mptcp: false,
            xudp: false,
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

fn get_u16(map: &IndexMap<String, DynValue>, key: &str) -> Option<u16> {
    match map.get(key)? {
        DynValue::Uint(u) => u16::try_from(*u).ok(),
        DynValue::Int(i) => u16::try_from(*i).ok(),
        _ => None,
    }
}

fn get_bool(map: &IndexMap<String, DynValue>, key: &str, default: bool) -> bool {
    match map.get(key) {
        Some(DynValue::Bool(b)) => *b,
        _ => default,
    }
}

fn get_str_list(map: &IndexMap<String, DynValue>, key: &str) -> Vec<String> {
    match map.get(key) {
        Some(DynValue::Seq(items)) => items
            .iter()
            .filter_map(|v| match v {
                DynValue::String(s) => Some(s.clone()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// Builds all configured `proxy-groups:` into `registry` (resolving nested group references
/// iteratively) and ensures the synthetic `GLOBAL` selector group exists.
pub fn build_proxy_groups(
    group_defs: &[IndexMap<String, DynValue>],
    registry: &mut IndexMap<String, Arc<dyn ProxyAdapter>>,
    saved_selected: &std::collections::HashMap<String, String>,
) -> Result<(), String> {
    let mut pending: Vec<&IndexMap<String, DynValue>> = group_defs.iter().collect();
    let max_passes = pending.len().saturating_add(1);

    for _ in 0..max_passes {
        if pending.is_empty() {
            break;
        }
        let mut next_pending = Vec::new();
        let mut progressed = false;

        for def in pending {
            let name = get_str(def, "name").ok_or("proxy-group missing `name`")?;
            let gtype = get_str(def, "type")
                .ok_or_else(|| format!("proxy-group `{name}` missing `type`"))?
                .to_ascii_lowercase();
            let members = get_str_list(def, "proxies");

            if !members.iter().all(|m| registry.contains_key(m)) {
                next_pending.push(def);
                continue;
            }

            let resolved: Vec<Arc<dyn ProxyAdapter>> = members
                .iter()
                .filter_map(|m| registry.get(m).cloned())
                .collect();
            let meta = GroupMeta {
                hidden: get_bool(def, "hidden", false),
                icon: get_str(def, "icon").unwrap_or_default(),
            };

            let group: Arc<dyn ProxyAdapter> = match gtype.as_str() {
                "select" => Arc::new(SelectorGroup::new(
                    name.clone(),
                    resolved,
                    saved_selected.get(&name).map(String::as_str),
                    meta,
                )?),
                "url-test" => Arc::new(UrlTestGroup::new(
                    name.clone(),
                    resolved,
                    get_str(def, "url").unwrap_or_else(|| DEFAULT_TEST_URL.to_string()),
                    get_u16(def, "tolerance").unwrap_or(DEFAULT_TOLERANCE_MS),
                    DEFAULT_TEST_TIMEOUT,
                    meta,
                )?),
                "fallback" => Arc::new(FallbackGroup::new(name.clone(), resolved, meta)?),
                "load-balance" => {
                    let strat = get_str(def, "strategy")
                        .map(|s| BalanceStrategy::parse(&s))
                        .unwrap_or_default();
                    Arc::new(LoadBalanceGroup::new(name.clone(), resolved, strat, meta)?)
                }
                other => {
                    return Err(format!(
                        "unsupported proxy-group type `{other}` for `{name}`"
                    ));
                }
            };

            if matches!(group.proxy_type(), ProxyType::Fallback | ProxyType::UrlTest)
                && let Some(selected) = saved_selected.get(&name)
            {
                let _ = group.select(selected);
            }
            registry.insert(name, group);
            progressed = true;
        }

        pending = next_pending;
        if !progressed && !pending.is_empty() {
            let unresolved: Vec<String> =
                pending.iter().filter_map(|d| get_str(d, "name")).collect();
            return Err(format!(
                "unresolved or cyclic proxy-group references: {}",
                unresolved.join(", ")
            ));
        }
    }

    // Ensure `GLOBAL` selector exists (matching mihomo's synthetic GLOBAL group).
    if !registry.contains_key("GLOBAL") {
        let all_members: Vec<Arc<dyn ProxyAdapter>> = registry
            .values()
            .filter(|proxy| {
                !matches!(
                    proxy.name(),
                    "REJECT-DROP" | "PASS" | "PASS-RULE" | "COMPATIBLE"
                )
            })
            .cloned()
            .collect();
        if !all_members.is_empty() {
            let global = SelectorGroup::new(
                "GLOBAL".to_string(),
                all_members,
                saved_selected.get("GLOBAL").map(String::as_str),
                GroupMeta::default(),
            )?;
            registry.insert("GLOBAL".to_string(), Arc::new(global));
        }
    }

    Ok(())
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
        let c1 = lb.chain(&Metadata::default());
        let c2 = lb.chain(&Metadata::default());
        assert_ne!(c1[0], c2[0]);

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
