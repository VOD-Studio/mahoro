use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

pub fn watched_path(path: &Path) -> Option<PathBuf> {
    let parent = path.parent()?.canonicalize().ok()?;
    Some(parent.join(path.file_name()?))
}

pub struct CertificateReload {
    _watcher: RecommendedWatcher,
    task: JoinHandle<()>,
}

impl CertificateReload {
    pub fn watch(
        paths: BTreeSet<PathBuf>,
        reload: impl Fn() + Send + Sync + 'static,
    ) -> Result<Option<Self>, notify::Error> {
        if paths.is_empty() {
            return Ok(None);
        }
        let parents: BTreeSet<_> = paths
            .iter()
            .filter_map(|path| path.parent().map(Path::to_owned))
            .collect();
        let (wake, mut events) = mpsc::channel(1);
        let queue = wake.clone();
        let mut watcher =
            notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
                if event.is_ok_and(|event| {
                    !event.kind.is_access() && event.paths.iter().any(|path| paths.contains(path))
                }) {
                    let _ = queue.try_send(());
                }
            })?;
        for parent in parents {
            watcher.watch(&parent, RecursiveMode::NonRecursive)?;
        }
        // Recheck after registration in case a file changed during listener setup.
        let _ = wake.try_send(());
        let reload = Arc::new(reload);
        let task = tokio::spawn(async move {
            while events.recv().await.is_some() {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let reload = reload.clone();
                let _ = tokio::task::spawn_blocking(move || reload()).await;
            }
        });
        Ok(Some(Self {
            _watcher: watcher,
            task,
        }))
    }
}

impl Drop for CertificateReload {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Reads a configured YAML file, reporting its path when it contains no bytes.
pub fn read_config_file(path: &Path) -> io::Result<Vec<u8>> {
    let bytes = std::fs::read(path).map_err(|error| {
        let operation = match error.kind() {
            io::ErrorKind::NotFound => "stat",
            io::ErrorKind::IsADirectory => "read",
            _ => "open",
        };
        config_path_error(operation, path, &error)
    })?;
    if bytes.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("configuration file {} is empty", path.display()),
        ));
    }
    Ok(bytes)
}

pub fn config_path_error(operation: &str, path: &Path, error: &io::Error) -> io::Error {
    let rendered = error.to_string();
    let mut description = rendered
        .split(" (os error ")
        .next()
        .unwrap_or(&rendered)
        .to_owned();
    if cfg!(unix)
        && let Some(initial) = description.get_mut(..1)
    {
        initial.make_ascii_lowercase();
    }
    io::Error::new(
        error.kind(),
        format!("{operation} {}: {description}", path.display()),
    )
}

pub fn read_reload_path(home: &Path, path: &Path) -> Result<Vec<u8>, String> {
    if !path.is_absolute() {
        return Err("path is not a absolute path".to_owned());
    }
    let mut roots = vec![home.to_owned()];
    if let Some(paths) = std::env::var_os("SAFE_PATHS") {
        roots.extend(std::env::split_paths(&paths));
    }
    let resolved = path.canonicalize().map_err(|e| e.to_string())?;
    if !roots.iter().any(|root| {
        root.canonicalize()
            .ok()
            .is_some_and(|root| resolved.starts_with(root))
    }) {
        let allowed = roots
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(" ");
        return Err(format!(
            "path is not subpath of home directory or SAFE_PATHS: {} \n allowed paths: [{allowed}]",
            path.display()
        ));
    }
    read_config_file(&resolved).map_err(|error| error.to_string())
}
