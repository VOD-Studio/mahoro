//! Files used by configured providers and their local caches.

pub(crate) mod bundle;
pub(crate) mod http;

use futures_util::{FutureExt, StreamExt, stream};
use mahoro_common::constant::LogLevel;
use mahoro_common::safe_path::SafePath;
use mahoro_outbound::adapter::BoxFuture;
use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::{HashMap, HashSet};
use std::fs::{DirBuilder, OpenOptions};
use std::future::Future;
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::dial_proxy::{RuntimeProxyDialer, runtime_log};

pub(crate) const PROVIDER_LOAD_CONCURRENCY: usize = if cfg!(feature = "embed") {
    4
} else if cfg!(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "aarch64"
)) {
    usize::MAX
} else if cfg!(target_arch = "mips") {
    1
} else {
    5
};

/// Waits for every provider in a loading phase and bounds the number of active jobs.
pub(crate) async fn load_providers(
    phase: &str,
    limit: usize,
    jobs: impl IntoIterator<Item = impl Future<Output = ()> + Send + 'static>,
) {
    // 取消整个加载阶段时同步释放在途 HTTP，不能让脱离父任务的下载稍后覆盖新配置。
    stream::iter(jobs)
        .for_each_concurrent(limit, |job| async move {
            if std::panic::AssertUnwindSafe(job)
                .catch_unwind()
                .await
                .is_err()
            {
                eprintln!("initialize {phase} provider task panicked");
            }
        })
        .await;
}

/// 每个运行代次独占的下载、定时刷新、健康检查与文件监听任务。
#[derive(Default)]
pub(crate) struct ProviderRuntime {
    gate: Mutex<()>,
    tasks: TaskTracker,
    stop: CancellationToken,
    initialized: tokio::sync::OnceCell<()>,
}

impl ProviderRuntime {
    fn register(&self) -> Option<tokio_util::task::task_tracker::TaskTrackerToken> {
        let _gate = self
            .gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (!self.tasks.is_closed()).then(|| self.tasks.token())
    }

    pub(crate) async fn initialize<'a>(&self, work: impl FnOnce() -> BoxFuture<'a, ()> + Send) {
        let Some(_ticket) = self.register() else {
            return;
        };
        self.initialized
            .get_or_init(|| async {
                // 初始化包含 Geo 与 HTTP 状态机；只在取得初始化权后构造一次，避免并发等待者栈溢出。
                self.stop.run_until_cancelled(work()).await;
            })
            .await;
    }

    pub(crate) fn spawn(&self, job: impl Future<Output = ()> + Send + 'static) {
        let Some(ticket) = self.register() else {
            return;
        };
        let stop = self.stop.clone();
        tokio::spawn(async move {
            let _ticket = ticket;
            tokio::select! {
                biased;
                () = stop.cancelled() => {}
                () = job => {}
            }
        });
    }

    pub(crate) fn stop(&self) {
        {
            let _gate = self
                .gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.tasks.close();
        }
        self.stop.cancel();
    }

    #[cfg(feature = "embed")]
    pub(crate) async fn shutdown(&self) {
        self.stop();
        self.tasks.wait().await;
    }

    #[cfg(feature = "embed")]
    pub(crate) fn is_stopped(&self) -> bool {
        self.tasks.is_closed()
    }
}

impl Drop for ProviderRuntime {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

pub(crate) struct StagedFile {
    temporary: tempfile::NamedTempFile,
    target: PathBuf,
}

impl StagedFile {
    #[cfg(feature = "embed")]
    pub(crate) fn path(&self) -> &Path {
        self.temporary.path()
    }

    // 校验、写入和 fsync 都在后台完成；最终重命名与内存发布之间没有 await。
    pub(crate) fn commit(self) -> Result<(), String> {
        self.temporary
            .persist(self.target)
            .map_err(|error| error.error.to_string())?;
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ResourceFile {
    path: SafePath,
    #[cfg(unix)]
    mode: u32,
}

impl ResourceFile {
    pub(crate) fn new(home: &Path, path: &Path) -> Result<Self, String> {
        Ok(Self {
            path: SafePath::new(home, path)?,
            #[cfg(unix)]
            mode: 0o666,
        })
    }

    pub(crate) fn geodata(home: &Path, path: &Path) -> Result<Self, String> {
        #[cfg(feature = "embed")]
        if home.join(path).is_symlink() {
            return Err("geodata target is a symbolic link".into());
        }
        Ok(Self {
            path: SafePath::new(home, path)?,
            #[cfg(unix)]
            mode: 0o644,
        })
    }

    pub(crate) fn path(&self) -> &Path {
        self.path.path()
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

    pub(crate) fn stage(&self, bytes: &[u8]) -> Result<StagedFile, String> {
        let path = self.checked_path()?;
        let parent = path
            .parent()
            .ok_or("provider path has no parent directory")?;
        let mut directories = DirBuilder::new();
        directories.recursive(true);
        #[cfg(unix)]
        directories.mode(0o755);
        directories
            .create(parent)
            .map_err(|error| error.to_string())?;
        let permissions = match OpenOptions::new().write(true).open(&path) {
            Ok(file) => Some(
                file.metadata()
                    .map_err(|error| error.to_string())?
                    .permissions(),
            ),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(format!("open {}: {}", path.display(), file_error(&error))),
        };
        #[cfg(unix)]
        let temporary = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(self.mode))
            .tempfile_in(parent);
        #[cfg(not(unix))]
        let temporary = tempfile::NamedTempFile::new_in(parent);
        let mut temporary = temporary.map_err(|error| error.to_string())?;
        temporary
            .write_all(bytes)
            .map_err(|error| error.to_string())?;
        if let Some(permissions) = permissions {
            temporary
                .as_file()
                .set_permissions(permissions)
                .map_err(|error| error.to_string())?;
        }
        temporary
            .as_file()
            .sync_all()
            .map_err(|error| error.to_string())?;
        Ok(StagedFile {
            temporary,
            target: path,
        })
    }

    pub(crate) fn touch(&self) {
        if let Ok(path) = self.checked_path()
            && let Ok(file) = std::fs::File::open(path)
        {
            let _ = file.set_modified(std::time::SystemTime::now());
        }
    }

    pub(crate) fn checked_path(&self) -> Result<PathBuf, String> {
        self.path.checked_path()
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
    fn update_file(&self) -> BoxFuture<'_, Result<bool, String>>;
}

pub(crate) fn report_update(logger: &RuntimeProxyDialer, name: &str, result: Result<bool, String>) {
    match result {
        Ok(true) => runtime_log!(logger, LogLevel::Info, "[Provider] {name}'s content update"),
        Ok(false) => runtime_log!(
            logger,
            LogLevel::Debug,
            "[Provider] {name}'s content doesn't change"
        ),
        Err(error) => runtime_log!(
            logger,
            LogLevel::Error,
            "[Provider] {name} pull error: {error}"
        ),
    }
}

impl ProviderRuntime {
    pub(crate) fn watch<'a, P: WatchedProvider>(
        &self,
        providers: impl IntoIterator<Item = &'a Arc<P>>,
        logger: Arc<RuntimeProxyDialer>,
    ) -> Result<(), notify::Error> {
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
            return Ok(());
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
        let mut watcher: RecommendedWatcher =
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
        self.spawn(async move {
            let _watcher = watcher;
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
                        let result = provider.update_file().await;
                        report_update(&logger, provider.label(), result);
                    }
                }
            }
        });
        Ok(())
    }
}

#[cfg(test)]
mod provider_loading_tests {
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::sync::{Semaphore, mpsc};

    use super::load_providers;

    #[tokio::test]
    async fn provider_slots_refill_without_waiting_for_the_rest_of_the_phase() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for limit in [1, 5, usize::MAX] {
                let (started, mut arrivals) = mpsc::unbounded_channel();
                let release = Arc::new(Semaphore::new(0));
                let loading = tokio::spawn(load_providers(
                    "test",
                    limit,
                    (0..8).map({
                        let release = release.clone();
                        move |index| {
                            let started = started.clone();
                            let release = release.clone();
                            async move {
                                started.send(index).unwrap();
                                release.acquire().await.unwrap().forget();
                            }
                        }
                    }),
                ));
                let initial = limit.min(8);
                let mut seen = Vec::new();
                for _ in 0..initial {
                    seen.push(arrivals.recv().await.unwrap());
                }
                for _ in initial..8 {
                    tokio::task::yield_now().await;
                    assert!(
                        arrivals.try_recv().is_err(),
                        "provider ran outside its slot"
                    );
                    release.add_permits(1);
                    seen.push(arrivals.recv().await.unwrap());
                }
                assert!(!loading.is_finished());
                release.add_permits(initial);
                loading.await.unwrap();
                seen.sort_unstable();
                assert_eq!(seen, (0..8).collect::<Vec<_>>());
            }
        })
        .await
        .unwrap();
    }
}
