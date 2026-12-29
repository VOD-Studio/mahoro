//! Configured outbound subscriptions and the proxy snapshots consumed by groups.

mod override_expr;
mod rename;
mod subscription;
mod subscription_info;

use std::collections::HashSet;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use hickory_proto::op::Message;
use indexmap::IndexMap;
use mahoro_common::local_time;
use mahoro_common::metadata::Metadata;
use mahoro_common::singledo::Single;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_crypto::age;
use mahoro_outbound::adapter::{
    BoxFuture, BoxedStream, DelayHistory, DelayStore, DialContext, ProxyAdapter, ProxyType,
    RematchTarget, TrackedDatagram, url_test_delay_expected,
};
use mahoro_outbound::group::{CompatibleGroup, DEFAULT_TEST_TIMEOUT};
use mahoro_outbound::outbound::parse_proxy_from_provider;
use mahoro_outbound::provider::{
    NameFilters, ProviderActivity, ProxySnapshot, ProxySource, VehicleType, parse_expected_status,
};

use serde::Deserialize;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::sync::watch;

use crate::config::ConfigError;
use crate::resource::http::{HttpResource, HttpSettings};
use crate::resource::{ResourceFile, WatchedProvider};
use crate::tunnel::Tunnel;
use override_expr::OverrideExpr;
use rename::Rename;
pub use subscription_info::SubscriptionInfo;

type Definition = IndexMap<String, DynValue>;

pub type ProxyProviders = IndexMap<String, Arc<ProxyProvider>>;

pub struct ProxyProvider {
    name: String,
    source: Source,
    state: RwLock<ProxyProviderSnapshot>,
    resource_lock: tokio::sync::Mutex<()>,
    #[cfg(feature = "embed")]
    subscription_updates: watch::Sender<()>,
    health: HealthSettings,
    extra_health: RwLock<ExtraHealth>,
    activity: Arc<ProviderActivity>,
    health_check: Single<()>,
    #[cfg(feature = "embed")]
    embedded_health: EmbeddedHealth,
    health_updates: watch::Sender<()>,
}

enum Source {
    Inline,
    Compatible,
    File {
        file: ResourceFile,
        parser: Arc<ProxyParser>,
    },
    Http {
        resource: Box<HttpResource>,
        parser: Arc<ProxyParser>,
    },
}

#[derive(Clone)]
pub struct ProxyProviderSnapshot {
    pub proxies: ProxySnapshot,
    pub updated_at: OffsetDateTime,
    pub subscription_info: Option<SubscriptionInfo>,
    hash: Option<[u8; 32]>,
}

const HEALTH_CONCURRENCY: usize = 10;

/// 仅自动检查完成时发布。订阅方按节点实例和开始时间排除旧配置与旧选择的结果。
#[cfg(feature = "embed")]
#[derive(Clone, Debug)]
pub struct HealthCheckEvent {
    pub proxy_id: uuid::Uuid,
    pub url: Arc<str>,
    pub started: std::time::Instant,
    pub alive: bool,
}

#[cfg(feature = "embed")]
struct EmbeddedHealth {
    manual: Single<()>,
    slots: tokio::sync::Semaphore,
    events: std::sync::LazyLock<tokio::sync::broadcast::Sender<HealthCheckEvent>>,
}

#[cfg(feature = "embed")]
impl EmbeddedHealth {
    fn new() -> Self {
        Self {
            manual: Single::new(Duration::from_secs(1)),
            slots: tokio::sync::Semaphore::new(HEALTH_CONCURRENCY),
            events: std::sync::LazyLock::new(|| tokio::sync::broadcast::Sender::new(256)),
        }
    }
}

struct HealthSettings {
    url: String,
    timeout: Duration,
    expected: Vec<RangeInclusive<u16>>,
    interval: Option<Duration>,
    lazy: bool,
}

#[derive(Default)]
struct ExtraHealth {
    interval: Option<Duration>,
    probes: IndexMap<String, HealthProbe>,
}

#[derive(Clone)]
struct HealthProbe {
    expected: Vec<RangeInclusive<u16>>,
    filters: Vec<Arc<NameFilters>>,
}

impl HealthProbe {
    fn includes(&self, name: &str) -> bool {
        self.filters.is_empty() || self.filters.iter().any(|filter| filter.matches(name))
    }
}

impl HealthSettings {
    fn parse(definition: Option<&DynValue>) -> Result<Self, String> {
        let empty = Definition::new();
        let decoder = StructureDecoder::new_weak(match definition {
            None | Some(DynValue::Null) => &empty,
            Some(DynValue::Map(value)) => value,
            _ => return Err("health-check must be a mapping".to_owned()),
        });
        let url = string(&decoder, "url")?;
        let mut expected = parse_expected_status(&string(&decoder, "expected-status")?)?;
        let timeout = decoder
            .get_i64_opt("timeout")
            .map_err(|error| error.to_string())?;
        let enabled = decoder
            .get_bool_opt("enable")
            .map_err(|error| error.to_string())?
            .unwrap_or(false);
        let interval = decoder
            .get_i64_opt("interval")
            .map_err(|error| error.to_string())?
            .filter(|&seconds| seconds != 0)
            .unwrap_or(300)
            .wrapping_mul(1_000_000_000);
        let lazy = decoder
            .get_bool_opt("lazy")
            .map_err(|error| error.to_string())?
            .unwrap_or(true);
        if url.is_empty() {
            expected.clear();
        }
        Ok(Self {
            interval: (enabled && !url.is_empty() && interval > 0)
                .then(|| Duration::from_nanos(interval as u64)),
            lazy,
            url,
            timeout: timeout
                .filter(|&timeout| timeout != 0)
                .map_or(DEFAULT_TEST_TIMEOUT, |ms| {
                    Duration::from_nanos(ms.wrapping_mul(1_000_000).max(0) as u64)
                }),
            expected,
        })
    }
}

impl ProxyProvider {
    pub(crate) fn from_config(
        name: &str,
        definition: &Definition,
        home: &Path,
    ) -> Result<Self, ConfigError> {
        let decoder = StructureDecoder::new_weak(definition);
        let vehicle = string(&decoder, "type")?;
        let parser =
            ProxyParser::parse(&decoder, home).map_err(ConfigError::ReferenceDiagnostic)?;
        let payload = proxy_maps(decoder.get("payload"))?.unwrap_or_default();
        let (source, proxies, updated_at) = match vehicle.as_str() {
            "inline" => (
                Source::Inline,
                parser.nodes(name, payload)?,
                local_time::now(),
            ),
            "file" | "http" => {
                let proxies = if payload.is_empty() {
                    ProxySnapshot::default()
                } else {
                    parser.nodes(name, payload)?
                };
                let parser = Arc::new(parser);
                let source = if vehicle == "file" {
                    Source::File {
                        file: ResourceFile::new(home, Path::new(&string(&decoder, "path")?))
                            .map_err(ConfigError::ReferenceDiagnostic)?,
                        parser,
                    }
                } else {
                    Source::Http {
                        resource: Box::new(HttpResource::from_config(
                            &decoder, home, "proxies", name,
                        )?),
                        parser,
                    }
                };
                (source, proxies, local_time::GO_ZERO)
            }
            _ => return Err(format!("unsupport vehicle type: {vehicle}").into()),
        };
        Ok(Self {
            name: name.to_owned(),
            source,
            state: RwLock::new(ProxyProviderSnapshot {
                proxies,
                updated_at,
                hash: None,
                subscription_info: None,
            }),
            resource_lock: tokio::sync::Mutex::new(()),
            #[cfg(feature = "embed")]
            subscription_updates: watch::Sender::new(()),
            health: HealthSettings::parse(decoder.get("health-check"))?,
            extra_health: RwLock::default(),
            activity: Arc::default(),
            health_check: Single::new(Duration::from_secs(1)),
            #[cfg(feature = "embed")]
            embedded_health: EmbeddedHealth::new(),
            health_updates: watch::Sender::new(()),
        })
    }

    pub(crate) fn compatible(name: String, group: CompatibleGroup) -> Self {
        Self {
            name,
            source: Source::Compatible,
            state: RwLock::new(ProxyProviderSnapshot {
                proxies: group.proxies,
                updated_at: local_time::GO_ZERO,
                hash: None,
                subscription_info: None,
            }),
            resource_lock: tokio::sync::Mutex::new(()),
            #[cfg(feature = "embed")]
            subscription_updates: watch::Sender::new(()),
            health: HealthSettings {
                url: group.test_url,
                timeout: group.timeout,
                expected: group.expected_status,
                interval: group.interval,
                lazy: group.lazy,
            },
            extra_health: RwLock::default(),
            activity: group.activity,
            health_check: Single::new(Duration::from_secs(1)),
            #[cfg(feature = "embed")]
            embedded_health: EmbeddedHealth::new(),
            health_updates: watch::Sender::new(()),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn vehicle_type(&self) -> &'static str {
        self.vehicle().as_str()
    }

    pub fn vehicle(&self) -> VehicleType {
        match self.source {
            Source::Inline => VehicleType::Inline,
            Source::Compatible => VehicleType::Compatible,
            Source::File { .. } => VehicleType::File,
            Source::Http { .. } => VehicleType::Http,
        }
    }

    pub fn snapshot(&self) -> ProxyProviderSnapshot {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn find_proxy(&self, name: &str, kind: ProxyType) -> Option<Arc<dyn ProxyAdapter>> {
        if matches!(self.source, Source::Compatible) {
            return None;
        }
        self.snapshot()
            .proxies
            .iter()
            .find(|proxy| proxy.name() == name && proxy.proxy_type() == kind)
            .cloned()
    }

    pub fn expected_status(&self) -> String {
        if self.health.expected.is_empty() {
            return "*".to_owned();
        }
        self.health
            .expected
            .iter()
            .map(|range| {
                if range.start() == range.end() {
                    range.start().to_string()
                } else {
                    format!("{}-{}", range.start(), range.end())
                }
            })
            .collect::<Vec<_>>()
            .join("/")
    }

    pub fn test_url(&self) -> &str {
        &self.health.url
    }

    /// 返回节点内容是否改变。用量和更新时间变化不替换节点实例。
    pub async fn update_with_changed(&self, tunnel: &Arc<Tunnel>) -> Result<bool, String> {
        let result = if let Source::Http { resource, parser } = &self.source {
            let _update = self.resource_lock.lock().await;
            self.fetch(resource, parser, tunnel, &tunnel.provider_http)
                .await
        } else {
            self.refresh_local().await
        };
        if let Some(book) = tunnel.stats().logbook() {
            use crate::cache::logbook::Kind;
            book.outcome(
                result.is_ok(),
                Kind::ProxyProviderOutage,
                Kind::ProxyProviderRecovered,
            );
        }
        result
    }

    #[cfg(feature = "embed")]
    pub fn interval(&self) -> Duration {
        self.http_resource()
            .map_or(Duration::ZERO, HttpResource::interval)
    }

    /// 节点快照替换后唤醒；连续更新可以合并，订阅者从 snapshot 读取最新节点。
    #[cfg(feature = "embed")]
    pub fn content_updates(&self) -> watch::Receiver<()> {
        self.health_updates()
    }

    /// 仅在订阅用量变化时唤醒，订阅后通过 snapshot 读取最新值。
    #[cfg(feature = "embed")]
    pub fn subscription_updates(&self) -> watch::Receiver<()> {
        self.subscription_updates.subscribe()
    }

    #[cfg(feature = "embed")]
    pub async fn replace_from_bytes(&self, bytes: Vec<u8>) -> Result<bool, String> {
        let (file, parser) = match &self.source {
            Source::File { file, parser } => (file, parser),
            Source::Http { resource, parser } => {
                resource.check_limit(&bytes)?;
                (&resource.file, parser)
            }
            _ => return Err("provider has no replaceable file".to_owned()),
        };
        let _update = self.resource_lock.lock().await;
        let name = self.name.clone();
        let parser = parser.clone();
        let candidate = crate::resource::http::prepare_replacement(
            file,
            bytes,
            self.snapshot().hash,
            move |bytes| parser.decode(&name, bytes),
        )
        .await?;
        let changed = self.install(candidate)?;
        if let Some(resource) = self.http_resource() {
            resource.reset_backoff();
        }
        Ok(changed)
    }

    pub(crate) fn pending_http(&self) -> bool {
        matches!(self.source, Source::Http { .. })
            && (self.snapshot().hash.is_none()
                || cfg!(feature = "embed")
                    && self.initial_refresh_delay().is_some_and(|(_, stale)| stale))
    }

    async fn refresh_local(&self) -> Result<bool, String> {
        match &self.source {
            Source::Inline => self.set_updated_at(local_time::now()),
            Source::File { file, parser } => return self.load_file(file, parser, false).await,
            Source::Compatible | Source::Http { .. } => {}
        }
        Ok(false)
    }

    pub(crate) async fn initialize_local(&self, tunnel: &Tunnel) -> Result<(), String> {
        match &self.source {
            Source::File { file, parser } => {
                self.load_file(file, parser, true).await?;
                self.finish_initialization(tunnel);
                Ok(())
            }
            Source::Http { resource, parser } => {
                #[cfg(feature = "embed")]
                if let Some(cache) = tunnel.cache() {
                    let key = resource.source_key(&tunnel.provider_http.load());
                    if let Ok(Some(header)) = cache.get_subscription_info(&key) {
                        let info = SubscriptionInfo::parse(&header);
                        if info != SubscriptionInfo::default() {
                            let mut state = self
                                .state
                                .write()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            state.subscription_info.get_or_insert(info);
                        }
                    }
                }
                if self.load_file(&resource.file, parser, true).await.is_ok() {
                    self.finish_initialization(tunnel);
                }
                Ok(())
            }
            Source::Inline | Source::Compatible => Ok(()),
        }
    }

    pub(crate) async fn initialize_http(
        &self,
        tunnel: &Arc<Tunnel>,
        settings: &arc_swap::ArcSwap<HttpSettings>,
    ) -> Result<(), String> {
        let Source::Http { resource, parser } = &self.source else {
            return Ok(());
        };
        let _update = self.resource_lock.lock().await;
        if self.pending_http() {
            let missing = self.snapshot().hash.is_none();
            self.fetch(resource, parser, tunnel, settings).await?;
            if missing {
                self.finish_initialization(tunnel);
            }
        }
        Ok(())
    }

    // Only a successful File/HTTP Initial() restores the provider's cached metadata
    // and closes existing routes. Manual, watched and scheduled updates keep them open.
    fn finish_initialization(&self, tunnel: &Tunnel) {
        #[cfg(not(feature = "embed"))]
        if let Some(header) = tunnel
            .cache()
            .and_then(|cache| cache.get_subscription_info(&self.name).ok().flatten())
            .filter(|header| !header.is_empty())
        {
            self.set_subscription_info(SubscriptionInfo::parse(&header));
        }
        tunnel.stats().close_for_provider(&self.name);
    }

    pub(crate) fn initial_refresh_delay(&self) -> Option<(Duration, bool)> {
        let resource = self.http_resource()?;
        let state = self.snapshot();
        resource.initial_refresh_delay(state.hash.map(|_| state.updated_at))
    }

    pub(crate) fn next_refresh_delay(&self) -> Option<Duration> {
        self.http_resource()?.next_refresh_delay()
    }

    fn http_resource(&self) -> Option<&HttpResource> {
        match &self.source {
            Source::Http { resource, .. } => Some(resource),
            _ => None,
        }
    }

    async fn fetch(
        &self,
        resource: &HttpResource,
        parser: &Arc<ProxyParser>,
        tunnel: &Arc<Tunnel>,
        settings: &arc_swap::ArcSwap<HttpSettings>,
    ) -> Result<bool, String> {
        let name = self.name.clone();
        let parser = parser.clone();
        // 下载、ETag 和订阅用量的来源键必须使用同一份请求头快照。
        let settings = &settings.load_full();
        #[cfg(feature = "embed")]
        let subscription = std::sync::OnceLock::new();
        let content = resource
            .refresh(
                Some(tunnel),
                settings,
                self.snapshot().hash,
                move |bytes| parser.decode(&name, bytes),
                |headers| {
                    if let Some(value) = headers
                        .get("subscription-userinfo")
                        .and_then(|value| value.to_str().ok())
                        .filter(|value| !value.is_empty())
                    {
                        #[cfg(feature = "embed")]
                        let _ = subscription.set(SubscriptionInfo::parse(value));
                        #[cfg(not(feature = "embed"))]
                        {
                            self.set_subscription_info(SubscriptionInfo::parse(value));
                            if let Some(cache) = tunnel.cache() {
                                let _ = cache.set_subscription_info(&self.name, value);
                            }
                        }
                    }
                },
            )
            .await?;
        let changed = self.install(content)?;
        #[cfg(feature = "embed")]
        if let Some(info) = subscription.into_inner()
            && self.set_subscription_info(info)
            && let Some(cache) = tunnel.cache()
        {
            let key = resource.source_key(settings);
            let header = format!(
                "upload={}; download={}; total={}; expire={}",
                info.upload, info.download, info.total, info.expire
            );
            if cache.set_subscription_info(key.as_str(), &header).is_err() {
                eprintln!("cannot save subscription usage");
            }
        }
        Ok(changed)
    }

    fn install(
        &self,
        update: Option<crate::resource::http::Prepared<ProxySnapshot>>,
    ) -> Result<bool, String> {
        let Some(update) = update else {
            self.set_updated_at(local_time::now());
            return Ok(false);
        };
        update.file.commit()?;
        self.replace(update.content, update.hash, local_time::now());
        Ok(true)
    }

    fn set_subscription_info(&self, info: SubscriptionInfo) -> bool {
        if cfg!(feature = "embed") && info == SubscriptionInfo::default() {
            return false;
        }
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.subscription_info == Some(info) {
            return false;
        }
        state.subscription_info = Some(info);
        drop(state);
        #[cfg(feature = "embed")]
        self.subscription_updates.send_replace(());
        true
    }

    fn set_updated_at(&self, stamp: OffsetDateTime) {
        self.state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .updated_at = stamp;
    }

    async fn load_file(
        &self,
        file: &ResourceFile,
        parser: &Arc<ProxyParser>,
        initial: bool,
    ) -> Result<bool, String> {
        let _update = self.resource_lock.lock().await;
        let previous = self.snapshot().hash;
        let name = self.name.clone();
        let file = file.clone();
        let parser = parser.clone();
        let (proxies, hash, modified) = tokio::task::spawn_blocking(move || {
            let (bytes, modified) = file.read()?;
            let hash: [u8; 32] = Sha256::digest(&bytes).into();
            let proxies = (Some(hash) != previous)
                .then(|| parser.decode(&name, &bytes))
                .transpose();
            Ok::<_, String>((proxies, hash, modified))
        })
        .await
        .map_err(|error| error.to_string())??;
        let updated_at = if initial && let Some(modified) = modified {
            local_time::to_local(modified.into())
        } else {
            local_time::now()
        };
        if initial && proxies.is_err() {
            self.set_updated_at(updated_at);
        }
        if let Some(proxies) = proxies? {
            self.replace(proxies, hash, updated_at);
            Ok(true)
        } else {
            self.set_updated_at(updated_at);
            Ok(false)
        }
    }

    fn replace(&self, proxies: ProxySnapshot, hash: [u8; 32], updated_at: OffsetDateTime) {
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.proxies = proxies;
        state.hash = Some(hash);
        state.updated_at = updated_at;
        drop(state);
        self.notify_health_update();
    }

    pub(crate) fn health_interval(&self) -> Option<Duration> {
        self.health.interval.or_else(|| {
            self.extra_health
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .interval
        })
    }

    pub(crate) fn health_updates(&self) -> watch::Receiver<()> {
        self.health_updates.subscribe()
    }

    fn notify_health_update(&self) {
        #[cfg(feature = "embed")]
        {
            // 新快照不能复用旧节点的在途检查或一秒内的缓存结果。
            self.health_check.reset();
            self.embedded_health.manual.reset();
        }
        self.health_updates.send_replace(());
    }

    /// 慢订阅者通过 Lagged 得知丢失的结果，不阻塞检查和选路。
    #[cfg(feature = "embed")]
    pub fn subscribe_health_checks(&self) -> tokio::sync::broadcast::Receiver<HealthCheckEvent> {
        self.embedded_health.events.subscribe()
    }

    pub(crate) fn recently_used(&self, interval: Duration) -> bool {
        !self.health.lazy || self.activity.used_within(interval)
    }

    pub async fn health_check(&self, context: &DialContext) {
        #[cfg(feature = "embed")]
        let single = &self.embedded_health.manual;
        #[cfg(not(feature = "embed"))]
        let single = &self.health_check;
        single.run(|| self.probe_health(context, false, None)).await;
    }

    pub(crate) async fn automatic_health_check(
        &self,
        context: &DialContext,
        budget: Option<&tokio::sync::Semaphore>,
    ) {
        self.health_check
            .run(|| self.probe_health(context, true, budget))
            .await;
    }

    async fn probe_health(
        &self,
        context: &DialContext,
        _automatic: bool,
        budget: Option<&tokio::sync::Semaphore>,
    ) {
        let members = self.proxies();
        if members.is_empty() {
            // 未加载完成的空快照不占用下一次检查的缓存窗口。
            #[cfg(not(feature = "embed"))]
            self.health_check.reset();
            return;
        }
        let mut probes = Vec::new();
        let url = self.health.url.trim();
        if !url.is_empty() {
            probes.push((
                Arc::<str>::from(url),
                HealthProbe {
                    expected: self.health.expected.clone(),
                    filters: Vec::new(),
                },
            ));
        }
        probes.extend(
            self.extra_health
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .probes
                .iter()
                .map(|(url, probe)| (Arc::<str>::from(url.as_str()), probe.clone())),
        );
        // 子请求直接借用本轮快照，调用方丢弃检查时一起停止，不留后台写历史的任务。
        let mut pending = futures_util::stream::FuturesUnordered::new();
        for (url, probe) in &probes {
            for proxy in members.iter().filter(|proxy| probe.includes(proxy.name())) {
                if pending.len() >= HEALTH_CONCURRENCY {
                    let _ = futures_util::StreamExt::next(&mut pending).await;
                }
                let timeout = self.health.timeout;
                pending.push(async move {
                    // 先排定时任务的队。等待期间不占本组名额，不计入探测超时或延迟。
                    let _scheduled = match budget {
                        Some(slots) => Some(slots.acquire().await.expect("health semaphore")),
                        None => None,
                    };
                    // 手动和自动检查不共享结果，但共用同一提供方的并发额度。
                    #[cfg(feature = "embed")]
                    let _slot = self
                        .embedded_health
                        .slots
                        .acquire()
                        .await
                        .expect("health semaphore");
                    #[cfg(feature = "embed")]
                    if _automatic {
                        let started = std::time::Instant::now();
                        let alive = mahoro_outbound::adapter::url_test_health(
                            proxy.as_ref(),
                            context,
                            url,
                            timeout,
                            &probe.expected,
                        )
                        .await;
                        if let Some(events) = std::sync::LazyLock::get(&self.embedded_health.events)
                        {
                            let _ = events.send(HealthCheckEvent {
                                proxy_id: proxy.id(),
                                url: Arc::clone(url),
                                started,
                                alive,
                            });
                        }
                        return;
                    }
                    let _ = url_test_delay_expected(
                        proxy.as_ref(),
                        context,
                        url,
                        timeout,
                        &probe.expected,
                    )
                    .await;
                });
            }
        }
        while futures_util::StreamExt::next(&mut pending).await.is_some() {}
    }
}

impl WatchedProvider for ProxyProvider {
    fn label(&self) -> &str {
        &self.name
    }

    fn file_path(&self) -> Option<&Path> {
        match &self.source {
            Source::File { file, .. } => Some(file.path()),
            _ => None,
        }
    }

    fn update_file(&self) -> BoxFuture<'_, Result<bool, String>> {
        Box::pin(self.refresh_local())
    }
}

impl ProxySource for ProxyProvider {
    fn proxies(&self) -> ProxySnapshot {
        self.snapshot().proxies
    }

    fn health_url(&self) -> &str {
        &self.health.url
    }

    fn register_health_check(
        &self,
        url: &str,
        expected: &[RangeInclusive<u16>],
        filter: &Arc<NameFilters>,
        interval: Option<Duration>,
    ) {
        let url = url.trim();
        if url.is_empty() || url == self.health.url {
            return;
        }
        let mut extra = self
            .extra_health
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        extra.interval = extra.interval.or(interval);
        let probe = extra
            .probes
            .entry(url.to_owned())
            .or_insert_with(|| HealthProbe {
                expected: expected.to_vec(),
                filters: Vec::new(),
            });
        if let Some(filter) = filter.for_health_check() {
            probe.filters.push(filter);
        }
    }

    fn touch(&self) {
        if self.health.lazy && self.health_interval().is_some() {
            self.activity.touch();
        }
    }
}

struct ProxyParser {
    home: PathBuf,
    include: NameFilters,
    exclude: NameFilters,
    exclude_types: Vec<String>,
    overrides: ProviderOverrides,
    age_secret_key: String,
}

impl ProxyParser {
    fn parse(decoder: &StructureDecoder<'_>, home: &Path) -> Result<Self, String> {
        let exclude = NameFilters::parse(&string(decoder, "exclude-filter")?)
            .map_err(|error| format!("invalid excludeFilter regex: {error}"))?;
        let include = NameFilters::parse(&string(decoder, "filter")?)
            .map_err(|error| format!("invalid filter regex: {error}"))?;
        let exclude_types = string(decoder, "exclude-type")?;
        let exclude_types = if exclude_types.is_empty() {
            Vec::new()
        } else {
            exclude_types.split('|').map(str::to_owned).collect()
        };
        let age_secret_key = string(decoder, "age-secret-key")?;
        if !age_secret_key.is_empty() {
            age::verify_secret_keys(&[&age_secret_key])
                .map_err(|error| format!("invalid age-secret-key: {error}"))?;
        }
        Ok(Self {
            home: home.to_owned(),
            include,
            exclude,
            exclude_types,
            overrides: ProviderOverrides::parse(decoder)?,
            age_secret_key,
        })
    }

    fn decode(&self, name: &str, bytes: &[u8]) -> Result<ProxySnapshot, String> {
        #[derive(Deserialize)]
        struct Subscription {
            proxies: Option<Vec<Definition>>,
        }
        let data = age::decrypt_bytes(bytes, &[&self.age_secret_key])
            .map_err(|error| format!("decrypt config error: {error}"))?;
        let proxies = match mahoro_common::yaml::from_slice::<Option<Subscription>>(&data) {
            Ok(document) => document
                .and_then(|value| value.proxies)
                .ok_or("file must have a `proxies` field")?,
            Err(error) => subscription::convert(&data)
                .map_err(|conversion| format!("{error}, {conversion}"))?,
        };
        self.nodes(name, proxies).map_err(|error| error.to_string())
    }

    fn nodes(
        &self,
        name: &str,
        mut definitions: Vec<Definition>,
    ) -> Result<ProxySnapshot, ConfigError> {
        // Mihomo applies overrides in place. Each later filter sees the updated fields,
        // while the duplicate check uses the name seen before that pass's overrides.
        let mut seen = HashSet::new();
        let mut proxies = Vec::new();
        let mut passes = self.include.passes();
        while let Some(accepts) = passes.next() {
            for (index, definition) in definitions.iter_mut().enumerate() {
                if !self.exclude_types.is_empty() {
                    let Some(DynValue::String(kind)) = definition.get("type") else {
                        continue;
                    };
                    if self
                        .exclude_types
                        .iter()
                        .any(|excluded| excluded.eq_ignore_ascii_case(kind))
                    {
                        continue;
                    }
                }
                let Some(DynValue::String(original)) = definition.get("name") else {
                    continue;
                };
                if self.exclude.matches(original) || !accepts(original) || seen.contains(original) {
                    continue;
                }
                let original = original.clone();
                self.overrides
                    .apply(definition, &original)
                    .map_err(|error| format!("proxy {index} override error: {error}"))?;
                let adapter =
                    parse_proxy_from_provider(definition, &self.home, name).map_err(|error| {
                        ConfigError::from_proxy(definition, format!("proxy {index} error: {error}"))
                    })?;
                seen.insert(original);
                #[cfg(not(feature = "embed"))]
                let definition = if passes.len() == 0 {
                    std::mem::take(definition)
                } else {
                    definition.clone()
                };
                #[cfg(feature = "embed")]
                let definition = {
                    let fields = ProviderProxy::controller_fields(definition);
                    if passes.len() == 0 {
                        *definition = Definition::new();
                    }
                    fields
                };
                proxies.push(Arc::new(ProviderProxy {
                    provider_name: name.to_owned(),
                    adapter,
                    definition,
                }) as Arc<dyn ProxyAdapter>);
            }
        }
        if proxies.is_empty() {
            let message = if self.include.is_empty() {
                "file doesn't have any proxy"
            } else {
                "doesn't match any proxy, please check your filter"
            };
            return Err(ConfigError::ReferenceDiagnostic(message.to_owned()));
        }
        Ok(proxies.into())
    }
}

struct ProviderOverrides {
    options: Definition,
    prefix: String,
    suffix: String,
    renames: Vec<Rename>,
    expressions: Vec<OverrideExpr>,
}

impl ProviderOverrides {
    fn parse(provider: &StructureDecoder<'_>) -> Result<Self, String> {
        let mut options = Definition::new();
        let dialer_proxy = string(provider, "dialer-proxy")?;
        if !dialer_proxy.is_empty() {
            options.insert("dialer-proxy".to_owned(), DynValue::String(dialer_proxy));
        }
        let empty = Definition::new();
        let overrides = StructureDecoder::new_weak(match provider.get("override") {
            None | Some(DynValue::Null) => &empty,
            Some(DynValue::Map(map)) => map,
            _ => return Err("override must be a mapping".to_owned()),
        });
        for key in ["tfo", "mptcp", "udp", "udp-over-tcp", "skip-cert-verify"] {
            if let Some(value) = overrides
                .get_bool_opt(key)
                .map_err(|error| error.to_string())?
            {
                options.insert(key.to_owned(), DynValue::Bool(value));
            }
        }
        for key in [
            "up",
            "down",
            "dialer-proxy",
            "name-cert-verify",
            "interface-name",
            "ip-version",
        ] {
            if let Some(value) = overrides
                .get_string_opt(key)
                .map_err(|error| error.to_string())?
            {
                options.insert(key.to_owned(), DynValue::String(value));
            }
        }
        if let Some(mark) = overrides
            .get_i64_opt("routing-mark")
            .map_err(|error| error.to_string())?
        {
            options.insert("routing-mark".to_owned(), DynValue::Int(mark));
        }
        let renames = proxy_maps(overrides.get("proxy-name"))?
            .unwrap_or_default()
            .iter()
            .enumerate()
            .map(|(index, rule)| Rename::parse(index, rule))
            .collect::<Result<_, _>>()?;
        let expressions = OverrideExpr::parse_list(overrides.get("override-expr"))?;
        Ok(Self {
            options,
            renames,
            expressions,
            prefix: string(&overrides, "additional-prefix")?,
            suffix: string(&overrides, "additional-suffix")?,
        })
    }

    fn apply(&self, definition: &mut Definition, original: &str) -> Result<(), String> {
        for (key, value) in &self.options {
            definition.insert(key.clone(), value.clone());
        }
        let mut name = original.to_owned();
        for rename in &self.renames {
            name = rename
                .apply(&name)
                .map_err(|error| format!("proxy name replace error: {error}"))?;
        }
        definition.insert(
            "name".to_owned(),
            DynValue::String(format!("{}{name}{}", self.prefix, self.suffix)),
        );
        OverrideExpr::apply_all(&self.expressions, definition)
    }
}

fn proxy_maps(value: Option<&DynValue>) -> Result<Option<Vec<Definition>>, String> {
    match value {
        None | Some(DynValue::Null) => Ok(None),
        Some(DynValue::Seq(entries)) => entries
            .iter()
            .map(|entry| match entry {
                DynValue::Map(map) => Ok(map.clone()),
                DynValue::Null => Ok(Definition::new()),
                _ => Err("proxy list must contain mappings".to_owned()),
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        _ => Err("proxy list must be a sequence".to_owned()),
    }
}

fn string(decoder: &StructureDecoder<'_>, key: &str) -> Result<String, String> {
    decoder
        .get_string_opt(key)
        .map(|value| value.unwrap_or_default())
        .map_err(|error| error.to_string())
}

struct ProviderProxy {
    provider_name: String,
    adapter: Arc<dyn ProxyAdapter>,
    definition: Definition,
}

#[cfg(feature = "embed")]
impl ProviderProxy {
    // 对应 mahoro-api 的 proxy_json，避免列举节点时重复解码含凭证的完整 JSON。
    fn controller_fields(definition: &Definition) -> Definition {
        let options = StructureDecoder::new_proxy_or_inbound(definition);
        let mut fields = Definition::new();
        for key in ["interface-name", "routing-mark"] {
            if let Some(value) = options.get(key)
                && !matches!(value, DynValue::Map(_) | DynValue::Seq(_))
            {
                fields.insert(key.to_owned(), value.clone());
            }
        }
        for key in ["packet-encoding", "dialer-proxy"] {
            if let Some(value @ DynValue::String(_)) = definition.get(key) {
                fields.insert(key.to_owned(), value.clone());
            }
        }
        for key in ["udp-over-tcp", "xudp", "packet-addr"] {
            if let Some(DynValue::Bool(true)) = definition.get(key) {
                fields.insert(key.to_owned(), DynValue::Bool(true));
            }
        }
        fields
    }
}

impl ProxyAdapter for ProviderProxy {
    fn name(&self) -> &str {
        self.adapter.name()
    }
    fn proxy_type(&self) -> ProxyType {
        self.adapter.proxy_type()
    }
    fn support_udp(&self) -> bool {
        self.adapter.support_udp()
    }
    fn is_l3_protocol(&self, metadata: &Metadata) -> bool {
        self.adapter.is_l3_protocol(metadata)
    }
    fn rematch_target(&self) -> Option<&RematchTarget> {
        self.adapter.rematch_target()
    }
    fn dialer_proxy(&self) -> Option<&str> {
        self.adapter.dialer_proxy()
    }
    #[cfg(feature = "embed")]
    fn watch_tailscale_login<'a>(
        &'a self,
        context: &'a DialContext,
    ) -> BoxFuture<'a, std::io::Result<mahoro_outbound::adapter::TailscaleLoginStream>> {
        self.adapter.watch_tailscale_login(context)
    }
    fn exchange_dns<'a>(
        &'a self,
        request: &'a Message,
        context: &'a DialContext,
    ) -> BoxFuture<'a, std::io::Result<Message>> {
        self.adapter.exchange_dns(request, context)
    }
    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        context: &'a DialContext,
    ) -> BoxFuture<'a, std::io::Result<BoxedStream>> {
        self.adapter.dial_tcp(metadata, context)
    }
    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        context: &'a DialContext,
    ) -> BoxFuture<'a, std::io::Result<TrackedDatagram>> {
        Box::pin(async move {
            let mut dial = self.adapter.dial_datagram(metadata, context).await?;
            let name = self.provider_name();
            if let Some(provider) = dial.provider_chain.first_mut() {
                if provider != name {
                    name.clone_into(provider);
                }
            } else if !name.is_empty() {
                dial.provider_chain.push(name.to_owned());
            }
            Ok(dial)
        })
    }
    fn record_delay(&self, delay_ms: u16) {
        self.adapter.record_delay(delay_ms);
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        self.adapter.delay_history()
    }
    fn delay_store(&self) -> Option<&DelayStore> {
        self.adapter.delay_store()
    }
    fn provider_name(&self) -> &str {
        // The reference Reject constructor never attaches the provider name.
        if self.proxy_type() == ProxyType::Reject {
            self.adapter.provider_name()
        } else {
            &self.provider_name
        }
    }
    fn definition(&self) -> Option<&Definition> {
        Some(&self.definition)
    }
    fn info(&self) -> mahoro_outbound::adapter::ProxyInfo {
        self.adapter.info()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_durations_follow_signed_go_units_and_defaults() {
        let settings = |timeout, interval| {
            let value = serde_json::from_value(serde_json::json!({
                "url": "http://127.0.0.1/status", "enable": true,
                "timeout": timeout, "interval": interval
            }))
            .unwrap();
            HealthSettings::parse(Some(&value)).unwrap()
        };
        let defaults = settings("0", "0");
        assert_eq!(defaults.timeout, DEFAULT_TEST_TIMEOUT);
        assert_eq!(defaults.interval, Some(Duration::from_secs(300)));
        let expired = settings("-1", "012");
        assert_eq!(expired.timeout, Duration::ZERO);
        assert_eq!(expired.interval, Some(Duration::from_secs(10)));
        assert_eq!(settings("5", "1").timeout, Duration::from_millis(5));
    }

    #[test]
    fn provider_reports_effective_dialer_after_overrides() {
        let config = serde_json::from_value(serde_json::json!({
            "type": "inline",
            "dialer-proxy": "provider",
            "override": {"dialer-proxy": "manual"},
            "payload": [
                {"type": "socks5", "name": "exit", "server": "127.0.0.1", "port": 1080, "dialer-proxy": "node"},
                {"type": "direct", "name": "local"}
            ]
        })).unwrap();
        let provider = ProxyProvider::from_config("test", &config, Path::new(".")).unwrap();
        let proxies = provider.proxies();
        assert_eq!(proxies[0].dialer_proxy(), Some("manual"));
        assert_eq!(proxies[1].dialer_proxy(), None);
    }

    #[tokio::test]
    async fn compact_udp_keeps_provider_identity_for_retirement() {
        use mahoro_dns::resolver::{DnsResolver, ResolverConfig};
        use mahoro_net::dialer::{DialOptions, Dialer};

        let config = serde_json::from_value(serde_json::json!({
            "type": "inline",
            "payload": [{"type": "direct", "name": "local"}]
        }))
        .unwrap();
        let provider = ProxyProvider::from_config("source", &config, Path::new(".")).unwrap();
        let ctx = DialContext::new(
            Arc::new(Dialer::new(DialOptions::default())),
            Arc::new(DnsResolver::new(ResolverConfig::default())),
        );
        let metadata = Metadata {
            network: mahoro_common::metadata::Network::Udp,
            dst_ip: Some(std::net::Ipv4Addr::LOCALHOST.into()),
            dst_port: 53,
            ..Metadata::default()
        };
        let stats = crate::stats::ConnectionManager::new();
        let socket = mahoro_outbound::adapter::compact_relay(async {
            let dial = provider.proxies()[0]
                .dial_datagram(&metadata, &ctx)
                .await
                .unwrap();
            #[cfg(not(feature = "embed"))]
            assert!(dial.chain.is_empty());
            stats.track_datagram(dial, metadata, None)
        })
        .await;
        assert_eq!(stats.close_for_provider("other"), 0);
        assert_eq!(stats.close_for_provider("source"), 1);
        drop(socket);
    }

    #[test]
    fn filters_see_earlier_overrides_but_keep_each_snapshot() {
        let config = serde_json::from_value(serde_json::json!({
            "type": "inline",
            "filter": "^X$`^P-`^Y$",
            "override": {"additional-prefix": "P-", "override-expr": [".port += 1"]},
            "payload": [
                {"type": "socks5", "name": "X", "server": "127.0.0.1", "port": 5000},
                {"type": "socks5", "name": "Y", "server": "127.0.0.1", "port": 6000},
                {"type": "socks5", "name": "X", "server": "127.0.0.1", "port": 7000}
            ]
        }))
        .unwrap();
        let provider = ProxyProvider::from_config("test", &config, Path::new(".")).unwrap();
        let proxies = provider.proxies();
        let nodes: Vec<_> = proxies
            .iter()
            .map(|proxy| {
                #[cfg(feature = "embed")]
                let parsed: Definition =
                    serde_json::from_slice(proxy.raw_definition().unwrap()).unwrap();
                #[cfg(feature = "embed")]
                let decoder = StructureDecoder::new_weak(&parsed);
                #[cfg(not(feature = "embed"))]
                let decoder = StructureDecoder::new_weak(proxy.definition().unwrap());
                let name = decoder.get_string("name").unwrap();
                assert_eq!(proxy.name(), name);
                (name, decoder.get_i64_opt("port").unwrap().unwrap())
            })
            .collect();
        assert_eq!(
            nodes,
            [
                ("P-X".to_owned(), 5001),
                ("P-P-X".to_owned(), 5002),
                ("P-Y".to_owned(), 6001)
            ]
        );
    }
}
