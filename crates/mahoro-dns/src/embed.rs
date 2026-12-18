use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::sync::Mutex;
use tokio::time::Instant;

use crate::system::REFRESH_INTERVAL;

static PROVIDER: RwLock<Option<Arc<SystemDnsProvider>>> = RwLock::new(None);

/// 注册进程级的物理网络 DNS 来源，返回原注册。传入 None 恢复平台发现策略。
pub fn set_system_dns_provider(
    provider: Option<Arc<SystemDnsProvider>>,
) -> Option<Arc<SystemDnsProvider>> {
    let mut slot = PROVIDER
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    std::mem::replace(&mut *slot, provider)
}

pub fn system_dns_provider() -> Option<Arc<SystemDnsProvider>> {
    PROVIDER
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

struct Snapshot {
    generation: usize,
    expires: Instant,
    servers: Result<Arc<[SocketAddr]>, Arc<io::Error>>,
}

impl Snapshot {
    fn result(&self) -> io::Result<Arc<[SocketAddr]>> {
        self.servers
            .clone()
            .map_err(|error| io::Error::new(error.kind(), error))
    }
}

/// 宿主只返回可经物理网络访问的数字地址，不得包含自己的 VPN DNS。
/// 所有 resolver 共用一次按需刷新；读取失败不能继续向上一张网络发包。
pub struct SystemDnsProvider {
    read: Box<dyn Fn() -> io::Result<Vec<SocketAddr>> + Send + Sync>,
    generation: AtomicUsize,
    cache: Arc<Mutex<Option<Snapshot>>>,
}

impl SystemDnsProvider {
    pub fn new(read: impl Fn() -> io::Result<Vec<SocketAddr>> + Send + Sync + 'static) -> Self {
        Self {
            read: Box::new(read),
            generation: AtomicUsize::new(0),
            cache: Arc::default(),
        }
    }

    /// 可直接在系统回调中调用。不重入网络服务，也不清理仍在 TTL 内的 DNS 答案。
    pub fn invalidate(&self) {
        self.generation.fetch_add(1, Ordering::Release);
    }

    pub async fn servers(self: &Arc<Self>) -> io::Result<Arc<[SocketAddr]>> {
        let mut cache = self.cache.clone().lock_owned().await;
        let generation = self.generation.load(Ordering::Acquire);
        if let Some(snapshot) = cache.as_ref()
            && snapshot.generation == generation
            && Instant::now() < snapshot.expires
        {
            return snapshot.result();
        }
        let provider = self.clone();
        if crate::resolver::scoped_request() {
            // 同步 IPC 无法撤销；只有仍在等待的请求才能写入发现结果。
            let result = tokio::task::spawn_blocking(move || (provider.read)())
                .await
                .map_err(io::Error::other)?;
            return self.publish(&mut cache, generation, result);
        }
        // 锁交给实际执行系统调用的任务。即使首个查询被取消，后续查询也不会重复发起 IPC。
        tokio::task::spawn_blocking(move || {
            provider.publish(&mut cache, generation, (provider.read)())
        })
        .await
        .map_err(io::Error::other)?
    }

    fn publish(
        &self,
        cache: &mut Option<Snapshot>,
        generation: usize,
        result: io::Result<Vec<SocketAddr>>,
    ) -> io::Result<Arc<[SocketAddr]>> {
        let result = result.and_then(|addresses| {
            if addresses.is_empty() {
                Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "no system DNS servers",
                ))
            } else {
                Ok(Arc::from(addresses))
            }
        });
        if generation != self.generation.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "network changed during DNS discovery",
            ));
        }
        let ttl = if result.is_ok() {
            REFRESH_INTERVAL
        } else {
            Duration::from_secs(1)
        };
        cache
            .insert(Snapshot {
                generation,
                expires: Instant::now() + ttl,
                servers: result.map_err(Arc::new),
            })
            .result()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::advance;

    #[tokio::test(start_paused = true)]
    async fn refreshes_only_on_demand_and_never_falls_back_to_stale_dns() {
        let reads = AtomicUsize::new(0);
        let provider = Arc::new(SystemDnsProvider::new(move || {
            match reads.fetch_add(1, Ordering::Relaxed) {
                0 => Ok(vec![([192, 0, 2, 1], 53).into()]),
                1 => Err(io::ErrorKind::PermissionDenied.into()),
                2 => Ok(Vec::new()),
                n => Ok(vec![([192, 0, 2, n as u8], 53).into()]),
            }
        }));
        let first = provider.servers().await.unwrap();
        advance(REFRESH_INTERVAL - Duration::from_secs(1)).await;
        assert!(Arc::ptr_eq(&first, &provider.servers().await.unwrap()));
        provider.invalidate();
        for _ in 0..2 {
            assert_eq!(
                provider.servers().await.unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
        advance(Duration::from_secs(1)).await;
        assert_eq!(
            provider.servers().await.unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        provider.invalidate();
        assert_eq!(
            provider.servers().await.unwrap()[0],
            ([192, 0, 2, 3], 53).into()
        );
        advance(REFRESH_INTERVAL).await;
        assert_eq!(
            provider.servers().await.unwrap()[0],
            ([192, 0, 2, 4], 53).into()
        );
    }

    #[tokio::test]
    async fn cancelled_waiter_leaves_one_refresh_and_network_changes_discard_old_reads() {
        let (started, mut ready) = tokio::sync::mpsc::unbounded_channel();
        let (finish, wait) = std::sync::mpsc::channel();
        let wait = std::sync::Mutex::new(wait);
        let count = AtomicUsize::new(0);
        let provider = Arc::new(SystemDnsProvider::new(move || {
            let n = count.fetch_add(1, Ordering::Relaxed);
            if n < 2 {
                started.send(n).unwrap();
                wait.lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(3))
                    .unwrap();
            }
            Ok(vec![([192, 0, 2, n as u8 + 1], 53).into()])
        }));
        let query = || {
            let provider = provider.clone();
            tokio::spawn(async move { provider.servers().await })
        };
        let first = query();
        assert_eq!(ready.recv().await, Some(0));
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        let second = query();
        finish.send(()).unwrap();
        assert_eq!(
            second.await.unwrap().unwrap()[0],
            ([192, 0, 2, 1], 53).into()
        );
        provider.invalidate();
        let switching = query();
        assert_eq!(ready.recv().await, Some(1));
        provider.invalidate();
        finish.send(()).unwrap();
        assert_eq!(
            switching.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        assert_eq!(
            provider.servers().await.unwrap()[0],
            ([192, 0, 2, 3], 53).into()
        );
    }
}
