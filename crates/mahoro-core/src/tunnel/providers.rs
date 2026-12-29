use std::sync::Arc;
use std::time::Duration;

use mahoro_common::constant::LogLevel;
use mahoro_outbound::adapter::BoxFuture;
use tokio::sync::watch;

use super::Tunnel;
use crate::dial_proxy::runtime_log;
use crate::proxy_provider::{ProxyProvider, ProxyProviders};
use crate::resource::{PROVIDER_LOAD_CONCURRENCY, load_providers, report_update};
use crate::rule_provider::{RuleProvider, RuleProviders};

// Serialize local disk provider loads under embed so large rule sets compile on
// a single allocator arena without overlapping transient build spikes.
const LOCAL_LOAD_CONCURRENCY: usize = if cfg!(feature = "embed") {
    1
} else {
    PROVIDER_LOAD_CONCURRENCY
};

#[cfg(feature = "embed")]
pub(super) fn rule_load_order(
    dns: &std::collections::HashSet<String>,
    providers: &crate::rule_provider::RuleProviders,
    rules: &[mahoro_rules::rule::RuleRef],
) -> Vec<usize> {
    let mut pending: Vec<_> = providers
        .values()
        .enumerate()
        .filter_map(|(index, provider)| {
            (provider.vehicle() == mahoro_outbound::provider::VehicleType::Http).then_some(index)
        })
        .collect();
    if pending.len() < 2 {
        return pending;
    }
    let mut order = vec![usize::MAX; providers.len()];
    for name in dns {
        if let Some(index) = providers.get_index_of(name) {
            order[index] = 0;
        }
    }
    // DNS 依赖优先，再按分流规则首次引用排序；未引用的集合按名称稳定排序。
    for (rank, name) in rules
        .iter()
        .flat_map(|rule| rule.provider_names())
        .enumerate()
    {
        if let Some(index) = providers.get_index_of(&name)
            && order[index] == usize::MAX
        {
            order[index] = rank + 1;
        }
    }
    pending.sort_unstable_by_key(|&index| (order[index], providers.get_index(index).unwrap().0));
    pending
}

impl Tunnel {
    #[must_use]
    pub fn proxy_providers(&self) -> &ProxyProviders {
        &self.proxy_providers
    }

    pub async fn refresh_proxy_provider(
        self: &Arc<Self>,
        provider: &ProxyProvider,
    ) -> Result<(), String> {
        provider.update_with_changed(self).await.map(|_| ())
    }

    /// Prepares inline and fallback rules evaluated during configuration testing and startup.
    pub async fn prepare_rule_provider_payloads(&self) {
        for (name, provider) in &self.rule_providers {
            if let Err(error) = provider.prepare_payload().await {
                eprintln!("prepare rule provider {name} payload: {error}");
            }
        }
    }

    #[must_use]
    pub fn rule_providers(&self) -> &RuleProviders {
        &self.rule_providers
    }

    /// Subscribes to successful replacements of the rule provider contents.
    #[must_use]
    pub fn rule_provider_updates(&self) -> watch::Receiver<()> {
        self.rule_provider_updates.subscribe()
    }

    pub async fn refresh_rule_provider(
        self: &Arc<Self>,
        provider: &RuleProvider,
    ) -> Result<(), String> {
        provider.update_with_changed(self).await.map(|_| ())
    }

    pub fn stop_provider_updates(&self) {
        self.provider_tasks.stop();
    }

    /// 等待这一代的监听、下载与定时任务全部退出。停止后不可重新启动。
    #[cfg(feature = "embed")]
    pub async fn shutdown_providers(&self) {
        self.provider_tasks.shutdown().await;
    }

    /// 嵌入模式下，此调用是代次交接点。返回时本地数据已可用，远端缺失项由本代后台任务补齐。
    pub async fn initialize_providers(self: &Arc<Self>) {
        self.provider_tasks
            .initialize(|| Box::pin(self.start_providers()))
            .await;
    }

    async fn start_providers(self: &Arc<Self>) {
        #[cfg(feature = "embed")]
        if let Some(previous) = self.previous_providers.upgrade() {
            previous.shutdown().await;
        }
        // An empty replacement must still retire the previous generation.
        if self.proxy_providers.is_empty() && self.rule_providers.is_empty() {
            return;
        }
        self.prepare_rule_provider_payloads().await;
        let local = (0..self.proxy_providers.len()).map(|index| {
            let tunnel = self.clone();
            async move {
                let provider = &tunnel.proxy_providers[index];
                if let Err(error) = provider.initialize_local(&tunnel).await {
                    eprintln!("initialize proxy provider {}: {error}", provider.name());
                }
            }
        });
        load_providers("proxy", LOCAL_LOAD_CONCURRENCY, local).await;
        if let Err(error) = self
            .provider_tasks
            .watch(self.proxy_providers.values(), self.proxy_dialer.clone())
        {
            eprintln!("watch proxy providers: {error}");
        }
        let mut pending = Vec::new();
        let mut ready_proxies = Vec::new();
        for provider in self.proxy_providers.values() {
            if provider.pending_http() {
                pending.push(provider.clone());
            } else {
                ready_proxies.push(provider.clone());
            }
        }
        #[cfg(not(feature = "embed"))]
        self.load_remote_proxies(pending).await;

        let local = (0..self.rule_providers.len()).map(|index| {
            let tunnel = self.clone();
            async move {
                let (name, provider) = tunnel.rule_providers.get_index(index).unwrap();
                #[cfg(feature = "embed")]
                provider.bind_updates(
                    &tunnel.rule_provider_updates,
                    tunnel
                        .dns_rule_providers
                        .contains(name)
                        .then_some(&tunnel.resolver),
                    tunnel.cache(),
                    &tunnel.provider_tasks,
                );
                if let Err(error) = provider.initialize_local().await {
                    eprintln!("initialize rule provider {name}: {error}");
                }
            }
        });
        load_providers("rule", LOCAL_LOAD_CONCURRENCY, local).await;
        if let Err(error) = self
            .provider_tasks
            .watch(self.rule_providers.values(), self.proxy_dialer.clone())
        {
            eprintln!("watch rule providers: {error}");
        }
        // 等本地规则集解析与监听都就绪后再调度代理健康检查，避免首轮测速与启动解析争抢线程。
        for provider in &ready_proxies {
            self.schedule_proxy(provider);
        }
        #[cfg(feature = "embed")]
        let indices = self.rule_load_order.iter().copied();
        #[cfg(not(feature = "embed"))]
        let indices = 0..self.rule_providers.len();
        let rules: Vec<_> = indices
            .filter(|&index| {
                let (name, provider) = self.rule_providers.get_index(index).unwrap();
                if provider.pending_http() {
                    true
                } else {
                    self.schedule_rule(name, provider);
                    false
                }
            })
            .collect();
        #[cfg(feature = "embed")]
        {
            if !pending.is_empty() || !rules.is_empty() {
                let tunnel = self.clone();
                self.provider_tasks.spawn(async move {
                    // 规则集的下载出口可能引用刚拉取的代理集合。
                    tunnel.load_remote_proxies(pending).await;
                    tunnel.load_remote_rules(rules).await;
                });
            }
        }
        #[cfg(not(feature = "embed"))]
        self.load_remote_rules(rules).await;
    }

    async fn load_remote_proxies(self: &Arc<Self>, pending: Vec<Arc<ProxyProvider>>) {
        let jobs = pending.into_iter().map(|provider| {
            let tunnel = self.clone();
            async move {
                if let Err(error) = provider
                    .initialize_http(&tunnel, &tunnel.provider_http)
                    .await
                {
                    log_remote_error("proxy", provider.name(), &error);
                }
                tunnel.schedule_proxy(&provider);
            }
        });
        load_providers("HTTP proxy", PROVIDER_LOAD_CONCURRENCY, jobs).await;
    }

    async fn load_remote_rules(self: &Arc<Self>, indices: Vec<usize>) {
        let jobs = indices.into_iter().map(|index| {
            let tunnel = self.clone();
            async move {
                let (name, provider) = tunnel.rule_providers.get_index(index).unwrap();
                if let Err(error) = provider.initialize_http(&tunnel).await {
                    log_remote_error("rule", name, &error);
                }
                tunnel.schedule_rule(name, provider);
            }
        });
        load_providers("HTTP rule", PROVIDER_LOAD_CONCURRENCY, jobs).await;
    }

    fn schedule_proxy(self: &Arc<Self>, provider: &Arc<ProxyProvider>) {
        if let Some(interval) = provider.health_interval() {
            self.schedule_proxy_health_check(provider, interval);
        }
        if let Some(delay) = provider.initial_refresh_delay() {
            self.schedule_provider_refresh(
                provider,
                delay,
                provider.name().to_owned(),
                ProxyProvider::next_refresh_delay,
                |tunnel, provider| Box::pin(provider.update_with_changed(tunnel)),
            );
        }
    }

    fn schedule_rule(self: &Arc<Self>, name: &str, provider: &Arc<RuleProvider>) {
        if let Some(delay) = provider.initial_refresh_delay() {
            self.schedule_provider_refresh(
                provider,
                delay,
                name.to_owned(),
                RuleProvider::next_refresh_delay,
                |tunnel, provider| Box::pin(provider.update_with_changed(tunnel)),
            );
        }
    }

    fn schedule_proxy_health_check(
        self: &Arc<Self>,
        provider: &Arc<ProxyProvider>,
        interval: Duration,
    ) {
        let tunnel = Arc::downgrade(self);
        let mut updates = provider.health_updates();
        let provider = Arc::downgrade(provider);
        self.provider_tasks.spawn(async move {
            let start = tokio::time::Instant::now() + interval;
            let mut ticker = tokio::time::interval_at(start, interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut changed = true;
            loop {
                {
                    let (Some(tunnel), Some(provider)) = (tunnel.upgrade(), provider.upgrade())
                    else {
                        break;
                    };
                    if changed || provider.recently_used(interval) {
                        let Ok(_permit) = tunnel.background_permit().await else {
                            break;
                        };
                        #[cfg(feature = "embed")]
                        let budget = Some(&tunnel.scheduled_probes);
                        #[cfg(not(feature = "embed"))]
                        let budget = None;
                        provider
                            .automatic_health_check(&tunnel.dial_context(), budget)
                            .await;
                    }
                }
                tokio::select! {
                    _ = ticker.tick() => changed = false,
                    result = updates.changed() => {
                        if result.is_err() {
                            break;
                        }
                        changed = true;
                    },
                }
            }
        });
    }

    fn schedule_provider_refresh<P: Send + Sync + 'static>(
        self: &Arc<Self>,
        provider: &Arc<P>,
        initial: (Duration, bool),
        name: String,
        next_refresh_delay: fn(&P) -> Option<Duration>,
        update: impl for<'a> Fn(&'a Arc<Tunnel>, &'a P) -> BoxFuture<'a, Result<bool, String>>
        + Send
        + 'static,
    ) {
        let tunnel = Arc::downgrade(self);
        let provider = Arc::downgrade(provider);
        self.provider_tasks.spawn(async move {
            let (mut delay, mut stale_cache) = initial;
            loop {
                tokio::time::sleep(delay).await;
                let (Some(tunnel), Some(provider)) = (tunnel.upgrade(), provider.upgrade()) else {
                    break;
                };
                let Ok(_permit) = tunnel.background_permit().await else {
                    break;
                };
                let force = std::mem::take(&mut stale_cache);
                if force {
                    runtime_log!(
                        tunnel.proxy_dialer,
                        LogLevel::Warning,
                        "[Provider] {name} not updated for a long time, force refresh",
                    );
                }
                let result = update(&tunnel, &provider).await;
                report_update(&tunnel.proxy_dialer, &name, result);
                if force && !cfg!(feature = "embed") {
                    // The initial timer was already due when the stale cache forced a refresh.
                    delay = Duration::ZERO;
                    continue;
                }
                let Some(next) = next_refresh_delay(&provider) else {
                    break;
                };
                delay = next;
            }
        });
    }
}

fn log_remote_error(kind: &str, name: &str, error: &str) {
    if cfg!(feature = "embed") {
        eprintln!("initialize HTTP {kind} provider failed");
    } else {
        eprintln!("initialize {kind} provider {name}: {error}");
    }
}
