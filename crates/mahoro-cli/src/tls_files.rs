use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

pub(crate) fn watched_path(path: &Path) -> Option<PathBuf> {
    let parent = path.parent()?.canonicalize().ok()?;
    Some(parent.join(path.file_name()?))
}

pub(crate) struct CertificateReload {
    _watcher: RecommendedWatcher,
    task: JoinHandle<()>,
}

impl CertificateReload {
    pub(crate) fn watch(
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
