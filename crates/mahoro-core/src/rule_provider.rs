//! Loaded rule providers shared by the tunnel and the controller.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use chrono::{DateTime, FixedOffset, Local};
use indexmap::IndexMap;
use mahoro_common::metadata::Metadata;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_rules::mrs::{RuleBehavior, RuleFormat};
use mahoro_rules::provider::ProviderRules;
use mahoro_rules::rule::RuleMatchHelper;
use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use serde::Serialize;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::resource::ResourceFile;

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
}

struct ProviderState {
    rules: Arc<ProviderRules>,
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
            },
            updated_at: state.updated_at,
            payload: if matches!(self.source, Source::Inline) {
                self.payload.clone()
            } else {
                Vec::new()
            },
        }
    }

    pub async fn update(&self) -> Result<(), String> {
        let _update = self.update_lock.lock().await;
        match &self.source {
            Source::Inline => {
                self.state
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .updated_at = Local::now().fixed_offset();
                Ok(())
            }
            Source::File(file) => self.read_file(file, false).await,
        }
    }

    pub(crate) async fn initialize(&self) -> Result<(), String> {
        if let Source::File(file) = &self.source {
            let _update = self.update_lock.lock().await;
            self.read_file(file, true).await?;
        }
        Ok(())
    }

    fn file_path(&self) -> Option<&Path> {
        match &self.source {
            Source::File(file) => Some(file.path()),
            Source::Inline => None,
        }
    }

    async fn read_file(&self, file: &ResourceFile, initial: bool) -> Result<(), String> {
        let file = file.clone();
        let behavior = self.behavior;
        let format = self.format;
        let (rules, modified) = tokio::task::spawn_blocking(move || {
            let path = file.checked_path()?;
            let bytes = std::fs::read(&path).map_err(|error| {
                format!("open {}: {}", file.path().display(), file_error(&error))
            })?;
            let modified = path
                .metadata()
                .and_then(|metadata| metadata.modified())
                .ok();
            let rules = ProviderRules::parse(&bytes, behavior, format)
                .map_err(|error| error.to_string())?;
            Ok::<_, String>((rules, modified))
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

fn file_error(error: &std::io::Error) -> String {
    use std::io::ErrorKind;
    match error.kind() {
        ErrorKind::NotFound => "no such file or directory".to_owned(),
        ErrorKind::PermissionDenied => "permission denied".to_owned(),
        _ => error.to_string(),
    }
}

pub(crate) struct RuleFileWatcher {
    _watcher: RecommendedWatcher,
    task: JoinHandle<()>,
}

impl Drop for RuleFileWatcher {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl RuleFileWatcher {
    pub(crate) fn start(providers: &RuleProviders) -> Result<Option<Self>, notify::Error> {
        let mut files: HashMap<PathBuf, Vec<_>> = HashMap::new();
        for provider in providers.values() {
            if let Some(path) = provider.file_path() {
                files
                    .entry(path.to_owned())
                    .or_default()
                    .push(Arc::downgrade(provider));
            }
        }
        if files.is_empty() {
            return Ok(None);
        }
        let parents: HashSet<_> = files
            .keys()
            .filter_map(|path| path.parent().map(Path::to_owned))
            .collect();
        let files = Arc::new(files);
        let pending = Arc::new(Mutex::new(HashSet::new()));
        let (wake, mut events) = mpsc::channel(1);
        let queue = pending.clone();
        let watched_files = files.clone();
        let mut watcher =
            notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
                let Ok(event) = event else { return };
                if event.kind.is_access() {
                    return;
                }
                let mut changed = queue
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                changed.extend(
                    event
                        .paths
                        .into_iter()
                        .filter(|path| watched_files.contains_key(path)),
                );
                if !changed.is_empty() {
                    let _ = wake.try_send(());
                }
            })?;
        for parent in parents {
            if let Err(error) = watcher.watch(&parent, RecursiveMode::NonRecursive) {
                eprintln!(
                    "watch rule provider directory {}: {error}",
                    parent.display()
                );
            }
        }
        let task = tokio::spawn(async move {
            while events.recv().await.is_some() {
                // Coalesce the create/write/rename events emitted by a single file save.
                tokio::time::sleep(Duration::from_millis(100)).await;
                let paths = std::mem::take(
                    &mut *pending
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                );
                for path in paths {
                    for provider in files
                        .get(&path)
                        .into_iter()
                        .flatten()
                        .filter_map(std::sync::Weak::upgrade)
                    {
                        if let Err(error) = provider.update().await {
                            eprintln!("update rule provider {}: {error}", provider.name);
                        }
                    }
                }
            }
        });
        Ok(Some(Self {
            _watcher: watcher,
            task,
        }))
    }
}
