//! Loaded rule providers shared by the tunnel and the controller.

use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use chrono::{DateTime, FixedOffset, Local, Utc};
use indexmap::IndexMap;
use mahoro_common::metadata::Metadata;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_rules::mrs::{RuleBehavior, RuleFormat};
use mahoro_rules::provider::ProviderRules;
use mahoro_rules::rule::RuleMatchHelper;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::cache::EtagWithHash;
use crate::resource::http::{Fetch, HttpResource, HttpSettings};
use crate::resource::{ResourceFile, WatchedProvider};
use crate::tunnel::Tunnel;
use mahoro_outbound::adapter::BoxFuture;

pub type RuleProviders = IndexMap<String, Arc<RuleProvider>>;

pub struct RuleProvider {
    name: String,
    behavior: RuleBehavior,
    format: RuleFormat,
    source: Source,
    update_lock: tokio::sync::Mutex<()>,
    payload: Vec<String>,
    state: RwLock<ProviderState>,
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
    pub updated_at: DateTime<FixedOffset>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub payload: Vec<String>,
}

impl RuleProvider {
    pub(crate) fn from_config(
        name: &str,
        cfg: &IndexMap<String, DynValue>,
        home: &Path,
    ) -> Result<Self, String> {
        let decoder = StructureDecoder::new_weak(cfg);
        let get = |key| {
            decoder
                .get_string_opt(key)
                .map(|value| value.unwrap_or_default())
                .map_err(|error| error.to_string())
        };
        let behavior = RuleBehavior::parse(&get("behavior")?).map_err(|error| error.to_string())?;
        let format = match get("format")?.as_str() {
            "" => RuleFormat::Yaml,
            value => RuleFormat::parse(value).map_err(|error| error.to_string())?,
        };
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
            payload,
            update_lock: tokio::sync::Mutex::new(()),
            state: RwLock::new(ProviderState {
                rules: Arc::new(rules),
                hash: None,
                updated_at,
            }),
        })
    }

    pub fn info(&self) -> RuleProviderInfo {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        RuleProviderInfo {
            name: self.name.clone(),
            behavior: match self.behavior {
                RuleBehavior::Domain => "Domain",
                RuleBehavior::IpCidr => "IPCIDR",
                RuleBehavior::Classical => "Classical",
            },
            format: match (&self.source, self.format) {
                (Source::Inline, _) => "",
                (_, RuleFormat::Yaml) => "YamlRule",
                (_, RuleFormat::Text) => "TextRule",
                (_, RuleFormat::Mrs) => "MrsRule",
            },
            rule_count: state.rules.count(),
            provider_type: "Rule",
            vehicle_type: match self.source {
                Source::Inline => "Inline",
                Source::File(_) => "File",
                Source::Http(_) => "HTTP",
            },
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
        tunnel: &Tunnel,
        settings: &HttpSettings,
    ) -> Result<(), String> {
        match &self.source {
            Source::Http(http) => {
                let _update = self.update_lock.lock().await;
                self.fetch(http, tunnel, settings).await
            }
            _ => self.update_local().await,
        }
    }

    async fn update_local(&self) -> Result<(), String> {
        let _update = self.update_lock.lock().await;
        match &self.source {
            Source::Inline => self.mark_updated(),
            Source::File(file) => self.read_file(file, false).await?,
            Source::Http(_) => return Err("HTTP providers require the runtime tunnel".to_owned()),
        }
        Ok(())
    }

    pub(crate) async fn initialize(
        &self,
        tunnel: &Tunnel,
        settings: &HttpSettings,
    ) -> Result<(), String> {
        let _update = self.update_lock.lock().await;
        match &self.source {
            Source::Inline => Ok(()),
            Source::File(file) => self.read_file(file, true).await,
            Source::Http(http) => {
                if self.read_file(&http.file, true).await.is_ok() {
                    return Ok(());
                }
                self.fetch(http, tunnel, settings).await
            }
        }
    }

    pub(crate) fn refresh_interval(&self) -> Option<Duration> {
        match &self.source {
            Source::Http(http) if !http.interval.is_zero() => Some(http.interval),
            _ => None,
        }
    }

    pub(crate) fn initial_refresh_delay(&self, interval: Duration) -> Duration {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.hash.is_none() {
            return interval.min(Duration::from_secs(10));
        }
        let elapsed = Local::now()
            .signed_duration_since(state.updated_at)
            .to_std()
            .unwrap_or_default();
        interval.saturating_sub(elapsed)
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
        tunnel: &Tunnel,
        settings: &HttpSettings,
    ) -> Result<(), String> {
        let hash = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .hash;
        let stored = tunnel
            .cache()
            .filter(|_| settings.use_etag)
            .and_then(|cache| cache.get_etag_with_hash(http.url()).ok().flatten());
        let etag = stored
            .as_ref()
            .filter(|stored| Some(stored.hash) == hash && !stored.etag.is_empty())
            .map(|stored| stored.etag.as_str());

        let output = http.fetch(tunnel, settings, etag).await?;
        let Fetch::Content { bytes, etag } = output else {
            let file = http.file.clone();
            tokio::task::spawn_blocking(move || file.touch())
                .await
                .map_err(|error| error.to_string())?;
            self.mark_updated();
            return Ok(());
        };
        let file = http.file.clone();
        let behavior = self.behavior;
        let format = self.format;
        let (rules, new_hash) = tokio::task::spawn_blocking(move || {
            let new_hash = Sha256::digest(&bytes).into();
            if Some(new_hash) == hash {
                file.touch();
                return Ok((None, new_hash));
            }
            let rules = ProviderRules::parse(&bytes, behavior, format)
                .map_err(|error| error.to_string())?;
            file.write(&bytes)?;
            Ok::<_, String>((Some(rules), new_hash))
        })
        .await
        .map_err(|error| error.to_string())??;

        if let Some(rules) = rules {
            *self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = ProviderState {
                rules: Arc::new(rules),
                hash: Some(new_hash),
                updated_at: Local::now().fixed_offset(),
            };
        } else {
            self.mark_updated();
        }
        if let Some(cache) = tunnel.cache().filter(|_| settings.use_etag) {
            let value = EtagWithHash {
                hash: new_hash,
                etag,
                updated_unix_secs: Utc::now().timestamp().max(0) as u64,
            };
            if let Err(error) = cache.set_etag_with_hash(http.url(), &value) {
                eprintln!("cache validator for rule provider {}: {error}", self.name);
            }
        }
        Ok(())
    }

    fn file_path(&self) -> Option<&Path> {
        match &self.source {
            Source::File(file) => Some(file.path()),
            Source::Inline | Source::Http(_) => None,
        }
    }

    async fn read_file(&self, file: &ResourceFile, initial: bool) -> Result<(), String> {
        let file = file.clone();
        let behavior = self.behavior;
        let format = self.format;
        let (rules, hash, modified) = tokio::task::spawn_blocking(move || {
            let (bytes, modified) = file.read()?;
            let rules = ProviderRules::parse(&bytes, behavior, format)
                .map_err(|error| error.to_string())?;
            Ok::<_, String>((rules, Sha256::digest(&bytes).into(), modified))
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
        *self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = ProviderState {
            rules: Arc::new(rules),
            hash: Some(hash),
            updated_at,
        };
        Ok(())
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

impl WatchedProvider for RuleProvider {
    fn label(&self) -> &str {
        &self.name
    }

    fn file_path(&self) -> Option<&Path> {
        self.file_path()
    }

    fn update_file(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(self.update_local())
    }
}
