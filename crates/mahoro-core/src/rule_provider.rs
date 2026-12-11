//! Loaded rule providers shared by the tunnel and the controller.

use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use chrono::{DateTime, FixedOffset, Local};
use indexmap::IndexMap;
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
use tokio::sync::watch;

use crate::geo_rules::GeoRuleLists;
use crate::geo_runtime::GeoRuntime;
use crate::resource::bundle::BundleEntry;
use crate::resource::http::{HttpResource, HttpSettings};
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
    geo: Arc<GeoRuntime>,
    state: RwLock<ProviderState>,
    updates: watch::Sender<()>,
}

enum Source {
    Inline,
    File(ResourceFile),
    Http(Box<HttpResource>),
}

struct ProviderState {
    rules: Arc<ProviderRules>,
    hash: Option<[u8; 32]>,
    updated_at: DateTime<FixedOffset>,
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
    #[cfg_attr(
        target_os = "android",
        serde(serialize_with = "mahoro_common::local_time::serialize")
    )]
    pub updated_at: DateTime<FixedOffset>,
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
                &decoder, home, "rules",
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
        let rules =
            ProviderRules::from_payload(&payload, behavior).map_err(|error| error.to_string())?;
        let updated_at = if matches!(source, Source::Inline) {
            Local::now().fixed_offset()
        } else {
            DateTime::from_timestamp(-62_135_596_800, 0)
                .unwrap_or_default()
                .fixed_offset()
        };
        Ok(Self {
            name: name.to_owned(),
            behavior,
            format,
            source,
            bundle,
            payload,
            geo,
            updates,
            update_lock: tokio::sync::Mutex::new(()),
            state: RwLock::new(ProviderState {
                rules: Arc::new(rules),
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
        !GeoRuleLists::from_rules(&rules).is_empty()
    }

    pub(crate) async fn prepare_payload(&self) -> Result<(), String> {
        if self.payload.is_empty() || self.behavior != RuleBehavior::Classical {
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
        let prepared = self
            .geo
            .prepare_provider(&self.name, ProviderRules::Classical(rules.clone()), false)
            .await?;
        self.state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rules = Arc::new(prepared);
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

    pub(crate) async fn update(
        &self,
        tunnel: &Arc<Tunnel>,
        settings: &HttpSettings,
    ) -> Result<bool, String> {
        match &self.source {
            Source::Http(http) => {
                let _update = self.update_lock.lock().await;
                self.fetch(http, tunnel, settings).await
            }
            _ => self.update_local().await,
        }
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

    pub(crate) async fn initialize(
        &self,
        tunnel: &Arc<Tunnel>,
        settings: &HttpSettings,
    ) -> Result<(), String> {
        let _update = self.update_lock.lock().await;
        match &self.source {
            Source::Inline => Ok(()),
            Source::File(file) => self.read_file(file, true).await.map(|_| ()),
            Source::Http(http) => {
                if self.read_file(&http.file, true).await.is_ok() {
                    return Ok(());
                }
                self.fetch(http, tunnel, settings).await.map(|_| ())
            }
        }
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
            .updated_at = Local::now().fixed_offset();
    }

    async fn fetch(
        &self,
        http: &HttpResource,
        tunnel: &Arc<Tunnel>,
        settings: &HttpSettings,
    ) -> Result<bool, String> {
        let hash = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .hash;
        let behavior = self.behavior;
        let format = self.format;
        let content = http
            .refresh(
                Some(tunnel),
                settings,
                hash,
                move |bytes| {
                    ProviderRules::parse(bytes, behavior, format).map_err(|error| error.to_string())
                },
                |_| {},
            )
            .await?;

        if let Some((rules, new_hash)) = content {
            let rules = self.geo.prepare_provider(&self.name, rules, true).await?;
            *self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = ProviderState {
                rules: Arc::new(rules),
                hash: Some(new_hash),
                updated_at: Local::now().fixed_offset(),
            };
            self.updates.send_replace(());
            Ok(true)
        } else {
            self.mark_updated();
            Ok(false)
        }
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
        let previous = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .hash;
        let (rules, hash, modified) = tokio::task::spawn_blocking(move || {
            let parse = |bytes: &[u8], modified| {
                let hash = Sha256::digest(bytes).into();
                let rules = (Some(hash) != previous)
                    .then(|| ProviderRules::parse(bytes, behavior, format))
                    .transpose()
                    .map_err(|error| error.to_string())?;
                Ok::<_, String>((rules, hash, modified))
            };
            let local = file
                .read()
                .and_then(|(bytes, modified)| parse(&bytes, modified));
            let Some(bundle) = bundle.filter(|_| local.is_err()) else {
                return local;
            };
            let extract = || {
                let (bytes, modified) = bundle.read()?;
                let parsed = parse(&bytes, modified)?;
                file.write(&bytes)?;
                Ok::<_, String>(parsed)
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
        let updated_at = if initial {
            modified
                .map(DateTime::<Local>::from)
                .unwrap_or_else(Local::now)
        } else {
            Local::now()
        }
        .fixed_offset();
        if let Some(rules) = rules {
            let rules = self.geo.prepare_provider(&self.name, rules, true).await?;
            *self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = ProviderState {
                rules: Arc::new(rules),
                hash: Some(hash),
                updated_at,
            };
            self.updates.send_replace(());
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
        let rules = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rules
            .clone();
        rules.matches(metadata, helper)
    }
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
                match_geosite: Some(&|list, domain| self.geo.sites.matches(list, domain)),
                ..Default::default()
            },
        )
    }

    fn count(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rules
            .count()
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
