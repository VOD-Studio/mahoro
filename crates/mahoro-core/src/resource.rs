//! Files used by configured providers and their local caches.

pub(crate) mod bundle;
pub(crate) mod http;

use mahoro_outbound::adapter::BoxFuture;
use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

#[derive(Clone, Debug)]
pub(crate) struct ResourceFile {
    path: PathBuf,
    roots: Vec<PathBuf>,
}

impl ResourceFile {
    pub(crate) fn new(home: &Path, path: &Path) -> Result<Self, String> {
        let path = clean_absolute(&home.join(path)).map_err(|err| err.to_string())?;
        let mut roots = vec![home.to_owned()];
        if let Some(paths) = std::env::var_os("SAFE_PATHS") {
            roots.extend(std::env::split_paths(&paths).filter(|path| !path.as_os_str().is_empty()));
        }
        let checked = Self { path, roots };
        checked.checked_path()?;
        Ok(checked)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn read(&self) -> Result<(Vec<u8>, Option<SystemTime>), String> {
        let path = self.checked_path()?;
        let mut file = std::fs::File::open(&path)
            .map_err(|error| format!("open {}: {}", self.path().display(), file_error(&error)))?;
        let modified = file
            .metadata()
            .and_then(|metadata| metadata.modified())
            .ok();
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut bytes).map_err(|error| file_error(&error))?;
        Ok((bytes, modified))
    }

    pub(crate) fn write(&self, bytes: &[u8]) -> Result<(), String> {
        let path = self.checked_path()?;
        let parent = path
            .parent()
            .ok_or("provider path has no parent directory")?;
        std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        let mut temporary =
            tempfile::NamedTempFile::new_in(parent).map_err(|error| error.to_string())?;
        temporary
            .write_all(bytes)
            .and_then(|()| temporary.as_file().sync_all())
            .map_err(|error| error.to_string())?;
        temporary
            .persist(&path)
            .map_err(|error| error.error.to_string())?;
        Ok(())
    }

    pub(crate) fn touch(&self) {
        if let Ok(path) = self.checked_path()
            && let Ok(file) = std::fs::File::open(path)
        {
            let _ = file.set_modified(std::time::SystemTime::now());
        }
    }

    pub(crate) fn checked_path(&self) -> Result<PathBuf, String> {
        let resolved = resolve_existing_ancestor(&self.path).map_err(|err| err.to_string())?;
        if std::env::var("SKIP_SAFE_PATH_CHECK")
            .is_ok_and(|value| matches!(value.as_str(), "true" | "1" | "t" | "T" | "TRUE" | "True"))
            || self.roots.iter().any(|root| {
                clean_absolute(root)
                    .and_then(|root| resolve_existing_ancestor(&root))
                    .is_ok_and(|root| resolved.starts_with(root))
            })
        {
            return Ok(resolved);
        }
        let roots = self
            .roots
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(" ");
        Err(format!(
            "path is not subpath of home directory or SAFE_PATHS: {} \n allowed paths: [{roots}]",
            self.path.display()
        ))
    }
}

fn clean_absolute(path: &Path) -> io::Result<PathBuf> {
    let mut result = PathBuf::new();
    for component in std::path::absolute(path)?.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                result.pop();
            }
            other => result.push(other),
        }
    }
    Ok(result)
}

fn resolve_existing_ancestor(path: &Path) -> io::Result<PathBuf> {
    match path.canonicalize() {
        Ok(resolved) => Ok(resolved),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if path
                .symlink_metadata()
                .is_ok_and(|metadata| metadata.is_symlink())
            {
                return Err(error);
            }
            let Some(parent) = path.parent() else {
                return Err(error);
            };
            let Some(name) = path.file_name() else {
                return Err(error);
            };
            Ok(resolve_existing_ancestor(parent)?.join(name))
        }
        Err(error) => Err(error),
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

pub(crate) trait WatchedProvider: Send + Sync + 'static {
    fn label(&self) -> &str;
    fn file_path(&self) -> Option<&Path>;
    fn update_file(&self) -> BoxFuture<'_, Result<(), String>>;
}

pub(crate) struct ProviderFileWatcher {
    _watcher: RecommendedWatcher,
    task: JoinHandle<()>,
}

impl Drop for ProviderFileWatcher {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ProviderFileWatcher {
    pub(crate) fn start<'a, P: WatchedProvider>(
        providers: impl IntoIterator<Item = &'a Arc<P>>,
    ) -> Result<Option<Self>, notify::Error> {
        let mut files: HashMap<PathBuf, Vec<_>> = HashMap::new();
        for provider in providers {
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
                eprintln!("watch provider directory {}: {error}", parent.display());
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
                        if let Err(error) = provider.update_file().await {
                            eprintln!("update provider {}: {error}", provider.label());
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
