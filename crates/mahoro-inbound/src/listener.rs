use std::io;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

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
    accept_error: OnceLock<io::ErrorKind>,
}

tokio::task_local! {
    static CURRENT: Arc<Owner>;
}

/// 一组监听器共享关闭边界；各服务先停止接收，再等待已接收及排队中的任务。
#[cfg(feature = "embed")]
#[derive(Default)]
pub(crate) struct Group(Arc<Owner>);

#[cfg(feature = "embed")]
impl Group {
    pub(crate) async fn scope<F: Future>(&self, future: F) -> F::Output {
        CURRENT.scope(self.0.clone(), future).await
    }

    pub(crate) fn cancel(&self) {
        self.0.stop.cancel();
    }

    pub(crate) async fn wait(&self) -> io::Result<()> {
        self.0.drain().await
    }
}

#[cfg(feature = "embed")]
impl Drop for Group {
    fn drop(&mut self) {
        self.cancel();
    }
}

impl Owner {
    async fn drain(&self) -> io::Result<()> {
        self.tasks.close();
        self.tasks.wait().await;
        if self.failed.load(Ordering::Acquire) {
            return Err(io::Error::other("listener worker panicked"));
        }
        if let Some(&kind) = self.accept_error.get() {
            return Err(io::Error::new(kind, "TCP listener accept failed"));
        }
        Ok(())
    }
}

// Tokio 不把 task_local 传给新任务。只有受管理的服务才继承宿主的所有权。
pub(crate) fn managed() -> bool {
    CURRENT.try_with(|_| ()).is_ok()
}

// Group-owned runtime tasks return (), so preserve a terminal accept failure
// for close() without stopping unrelated listeners or leaking their names.
pub(crate) fn record_accept_error(kind: io::ErrorKind) {
    let _ = CURRENT.try_with(|owner| {
        owner.accept_error.get_or_init(|| kind);
    });
}

pub(crate) fn owned<F: Future<Output = ()>>(service: F) -> impl Future<Output = ()> {
    use futures_util::future::Either;

    let Ok(owner) = CURRENT.try_with(Arc::clone) else {
        return Either::Right(service);
    };
    Either::Left(
        AssertUnwindSafe(CURRENT.scope(owner.clone(), service))
            .catch_unwind()
            .map(move |result| {
                if result.is_err() {
                    owner.failed.store(true, Ordering::Release);
                    owner.stop.cancel();
                }
            }),
    )
}

pub(crate) fn start_service(service: impl Future<Output = ()> + Send + 'static) -> JoinHandle<()> {
    tokio::spawn(owned(service))
}

pub(crate) fn accept(
    tunnel: &Tunnel,
    inbound: InboundType,
    work: impl Future<Output = ()> + Send + 'static,
) {
    if managed() {
        spawn_connection(tunnel, inbound, work);
    } else {
        tokio::spawn(work);
    }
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
    let drained = owner.drain().await;
    result.and(drained)
}

#[cfg(not(feature = "embed"))]
pub(crate) fn serve<F: Future<Output = io::Result<()>>>(service: F) -> F {
    service
}

#[cfg(feature = "embed")]
pub(crate) async fn serve(service: impl Future<Output = io::Result<()>>) -> io::Result<()> {
    if !managed() {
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
    spawn_managed(owner, permit, work.boxed());
}

fn spawn_managed(
    owner: Arc<Owner>,
    permit: ForwardingGeneration,
    work: futures_util::future::BoxFuture<'static, ()>,
) {
    let task = permit.run(work);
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
