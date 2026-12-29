//! Loaded rule providers shared by the tunnel and the controller.

use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use arc_swap::ArcSwap;
use indexmap::IndexMap;
use mahoro_common::local_time;
use mahoro_common::metadata::Metadata;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_outbound::provider::{ProviderType, VehicleType};
use mahoro_rules::cidr::IpCidrSet;
use mahoro_rules::geodata::router::DomainMatcher;
use mahoro_rules::mrs::{MrsRuleset, RuleBehavior, RuleFormat};
use mahoro_rules::provider::ProviderRules;
use mahoro_rules::rule::RuleMatchHelper;
use serde::Serialize;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::sync::watch;

#[cfg(feature = "embed")]
use crate::cache::rules::RuleCache;
use crate::geo_rules::GeoRuleLists;
use crate::geo_runtime::GeoRuntime;
use crate::resource::bundle::BundleEntry;
use crate::resource::http::{HttpResource, Prepared};
use crate::resource::{ResourceFile, WatchedProvider};
use crate::tunnel::Tunnel;
use mahoro_outbound::adapter::BoxFuture;

pub type RuleProviders = IndexMap<String, Arc<RuleProvider>>;

pub struct RuleProvider {
    name: String,
    behavior: RuleBehavior,
    format: RuleFormat,
    source: Source,
    bundle: Option<BundleEntry>,
    update_lock: tokio::sync::Mutex<()>,
    payload: Vec<String>,
    geo: Option<Arc<GeoRuntime>>,
    rules_fast: ArcSwap<ProviderRules>,
    state: RwLock<ProviderState>,
    updates: RwLock<Updates>,
}

struct Updates {
    sender: watch::Sender<()>,
    #[cfg(feature = "embed")]
    resolver: std::sync::Weak<mahoro_dns::resolver::DnsResolver>,
    #[cfg(feature = "embed")]
    cache: Option<RuleCache>,
}

enum Source {
    Inline,
    File(ResourceFile),
    Http(Box<HttpResource>),
}

struct ProviderState {
    rules: Arc<ProviderRules>,
    hash: Option<[u8; 32]>,
    updated_at: OffsetDateTime,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleProviderInfo {
    pub name: String,
    pub behavior: &'static str,
    pub format: &'static str,
    pub rule_count: usize,
    #[serde(rename = "type")]
    pub provider_type: &'static str,
    pub vehicle_type: &'static str,
    #[serde(serialize_with = "local_time::serialize")]
    pub updated_at: OffsetDateTime,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub payload: Vec<String>,
}

impl RuleProvider {
    pub(crate) fn from_config(
        name: &str,
        cfg: &IndexMap<String, DynValue>,
        home: &Path,
        geo: Arc<GeoRuntime>,
        updates: watch::Sender<()>,
    ) -> Result<Self, String> {
        let decoder = StructureDecoder::new_weak(cfg);
        let get = |key| {
            decoder
                .get_string_opt(key)
                .map(|value| value.unwrap_or_default())
                .map_err(|error| error.to_string())
        };
        let behavior = get("behavior")?;
        let behavior = RuleBehavior::parse(&behavior)
            .map_err(|_| format!("unsupported behavior type: {behavior}"))?;
        let format = get("format")?;
        let format =
            RuleFormat::parse(&format).map_err(|_| format!("unsupported format type: {format}"))?;
        let source = match get("type")?.as_str() {
            "inline" => Source::Inline,
            "file" => Source::File(ResourceFile::new(home, Path::new(&get("path")?))?),
            "http" => Source::Http(Box::new(HttpResource::from_config(
                &decoder, home, "rules", name,
            )?)),
            vehicle => return Err(format!("unsupported vehicle type: {vehicle}")),
        };
        let payload = decoder
            .get_string_slice_opt("payload")
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        let bundle = if matches!(source, Source::Inline) {
            None
        } else {
            BundleEntry::new(home, get("path-in-bundle")?)
        };
        let rules = Arc::new(
            ProviderRules::from_payload(&payload, behavior).map_err(|error| error.to_string())?,
        );
        let is_inline = matches!(source, Source::Inline);
        let updated_at = if is_inline {
            local_time::now()
        } else {
            local_time::GO_ZERO
        };
        Ok(Self {
            name: name.to_owned(),
            behavior,
            format,
            source,
            bundle,
            payload: if is_inline { payload } else { Vec::new() },
            geo: (behavior == RuleBehavior::Classical).then_some(geo),
            updates: RwLock::new(Updates {
                sender: updates,
                #[cfg(feature = "embed")]
                resolver: std::sync::Weak::new(),
                #[cfg(feature = "embed")]
                cache: None,
            }),
            update_lock: tokio::sync::Mutex::new(()),
            rules_fast: ArcSwap::new(Arc::clone(&rules)),
            state: RwLock::new(ProviderState {
                rules,
                hash: None,
                updated_at,
            }),
        })
    }

    pub(crate) fn payload_uses_geodata(cfg: &IndexMap<String, DynValue>) -> bool {
        let decoder = StructureDecoder::new_weak(cfg);
        let Ok(Some(behavior)) = decoder.get_string_opt("behavior") else {
            return false;
        };
        if RuleBehavior::parse(&behavior).ok() != Some(RuleBehavior::Classical) {
            return false;
        }
        let Ok(Some(payload)) = decoder.get_string_slice_opt("payload") else {
            return false;
        };
        let Ok(ProviderRules::Classical(rules)) =
            ProviderRules::from_payload(&payload, RuleBehavior::Classical)
        else {
            return false;
        };
        !GeoRuleLists::from_rules(rules.rules()).is_empty()
    }

    pub(crate) async fn prepare_payload(&self) -> Result<(), String> {
        if self.behavior != RuleBehavior::Classical {
            return Ok(());
        }
        let _update = self.update_lock.lock().await;
        let rules = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rules
            .clone();
        let ProviderRules::Classical(rules) = rules.as_ref() else {
            return Ok(());
        };
        if rules.is_empty() {
            return Ok(());
        }
        let prepared = self
            .geo
            .as_ref()
            .expect("classical rule provider")
            .prepare_provider(
                &self.name,
                ProviderRules::Classical(mahoro_rules::provider::ClassicalRules::new(
                    rules.rules().to_vec(),
                )),
                false,
            )
            .await?;
        let prepared = Arc::new(prepared);
        self.rules_fast.store(Arc::clone(&prepared));
        self.state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rules = prepared;
        Ok(())
    }

    pub fn vehicle(&self) -> VehicleType {
        match self.source {
            Source::Inline => VehicleType::Inline,
            Source::File(_) => VehicleType::File,
            Source::Http(_) => VehicleType::Http,
        }
    }

    pub fn info(&self) -> RuleProviderInfo {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let vehicle = self.vehicle();
        RuleProviderInfo {
            name: self.name.clone(),
            behavior: self.behavior.as_str(),
            format: if vehicle == VehicleType::Inline {
                ""
            } else {
                self.format.as_str()
            },
            rule_count: state.rules.count(),
            provider_type: ProviderType::Rule.as_str(),
            vehicle_type: vehicle.as_str(),
            updated_at: state.updated_at,
            payload: if matches!(self.source, Source::Inline) {
                self.payload.clone()
            } else {
                Vec::new()
            },
        }
    }

    pub async fn update_with_changed(&self, tunnel: &Arc<Tunnel>) -> Result<bool, String> {
        let result = match &self.source {
            Source::Http(http) => {
                let _update = self.update_lock.lock().await;
                self.fetch(http, tunnel).await
            }
            _ => self.update_local().await,
        };
        if let Some(book) = tunnel.stats().logbook() {
            use crate::cache::logbook::Kind;
            book.outcome(
                result.is_ok(),
                Kind::RuleProviderOutage,
                Kind::RuleProviderRecovered,
            );
        }
        result
    }

    #[cfg(feature = "embed")]
    pub fn interval(&self) -> Duration {
        self.http_resource()
            .map_or(Duration::ZERO, HttpResource::interval)
    }

    #[cfg(feature = "embed")]
    pub async fn replace_from_bytes(&self, bytes: Vec<u8>) -> Result<bool, String> {
        let file = match &self.source {
            Source::File(file) => file,
            Source::Http(http) => {
                http.check_limit(&bytes)?;
                &http.file
            }
            Source::Inline => return Err("provider has no replaceable file".to_owned()),
        };
        let _update = self.update_lock.lock().await;
        let (behavior, format) = (self.behavior, self.format);
        let candidate =
            crate::resource::http::prepare_replacement(file, bytes, self.hash(), move |bytes| {
                parse_rules(bytes, behavior, format)
            })
            .await?;
        let changed = self.install(candidate).await?;
        if let Some(http) = self.http_resource() {
            http.reset_backoff();
        }
        Ok(changed)
    }

    fn hash(&self) -> Option<[u8; 32]> {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .hash
    }

    #[cfg(feature = "embed")]
    pub(crate) fn reusable(&self) -> bool {
        // 回退 payload 不代表文件已经成功加载；Classical 可能持有旧配置的 Geo 数据。
        if self.behavior == RuleBehavior::Classical || matches!(self.source, Source::Inline) {
            return false;
        }
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.hash.is_some() && state.rules.count() > 0
    }

    #[cfg(feature = "embed")]
    pub(crate) fn bind_updates(
        &self,
        updates: &watch::Sender<()>,
        resolver: Option<&Arc<mahoro_dns::resolver::DnsResolver>>,
        cache: Option<&Arc<crate::cache::CacheStore>>,
        tasks: &Arc<crate::resource::ProviderRuntime>,
    ) {
        let mut current = self
            .updates
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !current.sender.same_channel(updates) {
            current.sender = updates.clone();
        }
        current.resolver = resolver.map(Arc::downgrade).unwrap_or_default();
        current.cache = RuleCache::bind(cache, tasks, self.behavior, self.format);
    }

    async fn update_local(&self) -> Result<bool, String> {
        let _update = self.update_lock.lock().await;
        match &self.source {
            Source::Inline => self.mark_updated(),
            Source::File(file) => return self.read_file(file, false).await,
            Source::Http(_) => return Err("HTTP providers require the runtime tunnel".to_owned()),
        }
        Ok(false)
    }

    pub(crate) async fn initialize_local(&self) -> Result<(), String> {
        let _update = self.update_lock.lock().await;
        if self.hash().is_some() {
            return Ok(());
        }
        match &self.source {
            Source::Inline => Ok(()),
            Source::File(file) => self.read_file(file, true).await.map(|_| ()),
            Source::Http(http) => {
                let _ = self.read_file(&http.file, true).await;
                Ok(())
            }
        }
    }

    pub(crate) fn pending_http(&self) -> bool {
        matches!(self.source, Source::Http(_))
            && (self.hash().is_none()
                || cfg!(feature = "embed")
                    && self.initial_refresh_delay().is_some_and(|(_, stale)| stale))
    }

    pub(crate) async fn initialize_http(&self, tunnel: &Arc<Tunnel>) -> Result<(), String> {
        let _update = self.update_lock.lock().await;
        if let Source::Http(http) = &self.source
            && self.pending_http()
        {
            self.fetch(http, tunnel).await?;
        }
        Ok(())
    }

    pub(crate) fn initial_refresh_delay(&self) -> Option<(Duration, bool)> {
        let http = self.http_resource()?;
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        http.initial_refresh_delay(state.hash.map(|_| state.updated_at))
    }

    pub(crate) fn next_refresh_delay(&self) -> Option<Duration> {
        self.http_resource()?.next_refresh_delay()
    }

    fn http_resource(&self) -> Option<&HttpResource> {
        match &self.source {
            Source::Http(http) => Some(http),
            _ => None,
        }
    }

    fn mark_updated(&self) {
        self.state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .updated_at = local_time::now();
    }

    async fn fetch(&self, http: &HttpResource, tunnel: &Arc<Tunnel>) -> Result<bool, String> {
        let (behavior, format) = (self.behavior, self.format);
        let update = http
            .refresh(
                Some(tunnel),
                &tunnel.provider_http.load_full(),
                self.hash(),
                move |bytes| parse_rules(bytes, behavior, format),
                |_| {},
            )
            .await?;
        self.install(update).await
    }

    async fn install(&self, update: Option<Prepared<ProviderRules>>) -> Result<bool, String> {
        let Some(update) = update else {
            self.mark_updated();
            return Ok(false);
        };
        self.publish(update.content, update.hash, Some(update.file), None, false)
            .await?;
        Ok(true)
    }

    async fn publish(
        &self,
        rules: ProviderRules,
        hash: [u8; 32],
        staged: Option<crate::resource::StagedFile>,
        modified: Option<OffsetDateTime>,
        cache_hit: bool,
    ) -> Result<(), String> {
        let rules = if let Some(geo) = &self.geo {
            let rules = geo.prepare_provider(&self.name, rules, true).await?;
            if cfg!(feature = "embed") && rules.count() == 0 {
                return Err("rule provider contains no usable rules".to_owned());
            }
            rules
        } else {
            rules
        };
        if let Some(file) = staged {
            file.commit()?;
        }
        let rules = Arc::new(rules);
        self.rules_fast.store(Arc::clone(&rules));
        *self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = ProviderState {
            rules,
            hash: Some(hash),
            updated_at: modified.unwrap_or_else(local_time::now),
        };
        let updates = self
            .updates
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // 复用的规则集在激活时换绑；新内容可见后、通知订阅者前清回答，不回收 FakeIP 租约。
        #[cfg(feature = "embed")]
        if let Some(resolver) = updates.resolver.upgrade() {
            resolver.flush_cache();
        }
        #[cfg(feature = "embed")]
        if !cache_hit && let Some(cache) = &updates.cache {
            cache.schedule(hash, &self.rules_fast.load());
        }
        #[cfg(not(feature = "embed"))]
        let _ = cache_hit;
        updates.sender.send_replace(());
        Ok(())
    }

    fn file_path(&self) -> Option<&Path> {
        match &self.source {
            Source::File(file) => Some(file.path()),
            Source::Inline | Source::Http(_) => None,
        }
    }

    async fn read_file(&self, file: &ResourceFile, initial: bool) -> Result<bool, String> {
        let file = file.clone();
        let bundle = self.bundle.as_ref().filter(|_| initial).cloned();
        let behavior = self.behavior;
        let format = self.format;
        let previous = self.hash();
        #[cfg(feature = "embed")]
        let cache = self
            .updates
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .cache
            .clone();
        let (rules, hash, modified, staged, cache_hit) = tokio::task::spawn_blocking(move || {
            let parse_owned = |bytes: Vec<u8>, modified| {
                let hash = Sha256::digest(&bytes).into();
                if Some(hash) == previous {
                    return Ok::<_, String>((None, hash, modified, None, false));
                }
                #[cfg(feature = "embed")]
                if let Some(rules) = cache.as_ref().and_then(|cache| cache.load(hash)) {
                    return Ok((Some(rules), hash, modified, None, true));
                }
                let rules = parse_rules_owned(bytes, behavior, format)?;
                Ok((Some(rules), hash, modified, None, false))
            };
            let local = file
                .read()
                .and_then(|(bytes, modified)| parse_owned(bytes, modified));
            let Some(bundle) = bundle.filter(|_| local.is_err()) else {
                return local;
            };
            let extract = || {
                let (bytes, modified) = bundle.read()?;
                let hash = Sha256::digest(&bytes).into();
                let rules = (Some(hash) != previous)
                    .then(|| parse_rules(&bytes, behavior, format))
                    .transpose()?;
                Ok::<_, String>((rules, hash, modified, Some(file.stage(&bytes)?), false))
            };
            match extract() {
                Ok(parsed) => Ok(parsed),
                Err(error) => {
                    eprintln!("read rule bundle for {}: {error}", file.path().display());
                    local
                }
            }
        })
        .await
        .map_err(|error| error.to_string())??;
        let updated_at = if initial && let Some(modified) = modified {
            local_time::to_local(modified.into())
        } else {
            local_time::now()
        };
        if let Some(rules) = rules {
            self.publish(rules, hash, staged, Some(updated_at), cache_hit)
                .await?;
            Ok(true)
        } else {
            self.state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .updated_at = updated_at;
            Ok(false)
        }
    }

    pub(crate) fn behavior(&self) -> RuleBehavior {
        self.behavior
    }

    /// Returns a snapshot of the addresses supplied by an IP CIDR provider.
    #[must_use]
    pub fn ip_cidr_set(&self) -> Option<IpCidrSet> {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match state.rules.as_ref() {
            ProviderRules::Compiled(MrsRuleset::IpCidr { set, .. }) => Some(set.clone()),
            ProviderRules::Empty if self.behavior == RuleBehavior::IpCidr => Some(IpCidrSet::new()),
            _ => None,
        }
    }

    pub fn matches(&self, metadata: &mut Metadata, helper: &mut RuleMatchHelper<'_>) -> bool {
        self.rules_fast.load().matches(metadata, helper)
    }
}

fn parse_rules(
    bytes: &[u8],
    behavior: RuleBehavior,
    format: RuleFormat,
) -> Result<ProviderRules, String> {
    let rules = ProviderRules::parse(bytes, behavior, format).map_err(|error| error.to_string())?;
    if cfg!(feature = "embed") && rules.count() == 0 {
        return Err("rule provider contains no usable rules".to_owned());
    }
    Ok(rules)
}

fn parse_rules_owned(
    bytes: Vec<u8>,
    behavior: RuleBehavior,
    format: RuleFormat,
) -> Result<ProviderRules, String> {
    let rules =
        ProviderRules::parse_owned(bytes, behavior, format).map_err(|error| error.to_string())?;
    if cfg!(feature = "embed") && rules.count() == 0 {
        return Err("rule provider contains no usable rules".to_owned());
    }
    Ok(rules)
}

impl DomainMatcher for RuleProvider {
    fn apply_domain(&self, domain: &str) -> bool {
        let mut metadata = Metadata {
            host: domain.into(),
            ..Default::default()
        };
        self.matches(
            &mut metadata,
            &mut RuleMatchHelper {
                match_geosite: Some(&|list, domain| {
                    self.geo
                        .as_ref()
                        .is_some_and(|geo| geo.sites.matches(list, domain))
                }),
                ..Default::default()
            },
        )
    }

    fn count(&self) -> usize {
        self.rules_fast.load().count()
    }
}

impl WatchedProvider for RuleProvider {
    fn label(&self) -> &str {
        &self.name
    }

    fn file_path(&self) -> Option<&Path> {
        self.file_path()
    }

    fn update_file(&self) -> BoxFuture<'_, Result<bool, String>> {
        Box::pin(self.update_local())
    }
}
