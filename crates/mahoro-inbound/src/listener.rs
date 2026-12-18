use std::io;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use futures_util::FutureExt;
use mahoro_common::metadata::InboundType;
use mahoro_core::tunnel::{ForwardingGeneration, Tunnel};
#[cfg(feature = "embed")]
use mahoro_core::udp_dispatch::UdpAssociationId;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

/// 一个监听器及其所有已接收的连接、待分派的数据报和转发任务。
#[must_use]
pub struct ListenerHandle {
    stop: CancellationToken,
    task: JoinHandle<io::Result<()>>,
}

impl ListenerHandle {
    /// 接管已绑定的监听循环；外部接收器在循环中用 `spawn_connection` 交付连接。
    pub fn start(service: impl Future<Output = io::Result<()>> + Send + 'static) -> Self {
        let stop = CancellationToken::new();
        let task = tokio::spawn(supervise(stop.clone(), service));
        Self { stop, task }
    }

    /// 等待所有已接收的工作退出。绑定错误由启动前的 bind 单独返回。
    pub async fn close(mut self) -> io::Result<()> {
        self.stop.cancel();
        (&mut self.task).await.map_err(io::Error::other)?
    }
}

impl Drop for ListenerHandle {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

#[derive(Default)]
struct Owner {
    #[cfg(feature = "embed")]
    id: UdpAssociationId,
    tasks: TaskTracker,
    stop: CancellationToken,
    failed: AtomicBool,
}

tokio::task_local! {
    static CURRENT: Arc<Owner>;
}

async fn supervise(
    stop: CancellationToken,
    service: impl Future<Output = io::Result<()>>,
) -> io::Result<()> {
    let owner = Arc::new(Owner {
        stop,
        ..Owner::default()
    });
    let guard = owner.stop.clone().drop_guard();
    let result = tokio::select! {
        biased;
        result = AssertUnwindSafe(CURRENT.scope(owner.clone(), service)).catch_unwind() => {
            result.unwrap_or_else(|_| Err(io::Error::other("listener service panicked")))
        }
        _ = owner.stop.cancelled() => Ok(()),
    };
    // 此时监听循环已销毁；分派队列持有的票据必须等子任务登记后才可释放。
    drop(guard);
    owner.tasks.close();
    owner.tasks.wait().await;
    result?;
    if owner.failed.load(Ordering::Acquire) {
        return Err(io::Error::other("listener worker panicked"));
    }
    Ok(())
}

pub(crate) async fn serve(service: impl Future<Output = io::Result<()>>) -> io::Result<()> {
    if cfg!(feature = "embed") && CURRENT.try_with(|_| ()).is_err() {
        supervise(CancellationToken::new(), service).await
    } else {
        service.await
    }
}

/// 在握手前登记连接，未获准进入当前转发代次时直接释放连接。
pub fn spawn_connection(
    tunnel: &Tunnel,
    inbound: InboundType,
    work: impl Future<Output = ()> + Send + 'static,
) {
    if let Some(permit) = tunnel.admit_forwarding(inbound) {
        spawn(permit, work);
    }
}

pub(crate) fn spawn(permit: ForwardingGeneration, work: impl Future<Output = ()> + Send + 'static) {
    let Ok(owner) = CURRENT.try_with(Arc::clone) else {
        // 未托管的守护进程监听器沿用原有的跨监听器生命周期。
        tokio::spawn(permit.run(work));
        return;
    };
    // 混合协议握手的 Future 很大，先固定它，避免各层取消和任务包装在栈上反复搬运。
    let task = permit.run(Box::pin(work));
    let child = owner.clone();
    owner.tasks.spawn(CURRENT.scope(owner.clone(), async move {
        tokio::select! {
            biased;
            _ = child.stop.cancelled() => {}
            result = AssertUnwindSafe(task).catch_unwind() => {
                if result.is_err() {
                    child.failed.store(true, Ordering::Release);
                    child.stop.cancel();
                }
            }
        }
    }));
}

#[cfg(feature = "embed")]
pub(crate) fn owner_id() -> Option<UdpAssociationId> {
    CURRENT.try_with(|owner| owner.id).ok()
}

pub(crate) fn queued(job: impl FnOnce() + Send) -> impl FnOnce() + Send {
    let owner = if cfg!(feature = "embed") {
        CURRENT.try_with(Arc::clone).ok()
    } else {
        None
    };
    let ticket = owner.as_ref().map(|owner| owner.tasks.token());
    move || {
        let _ticket = ticket;
        if let Some(owner) = owner {
            if owner.stop.is_cancelled() {
                drop(job);
            } else {
                CURRENT.sync_scope(owner, job);
            }
        } else {
            job();
        }
    }
}
