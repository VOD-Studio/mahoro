use std::sync::{Arc, Mutex, Weak};

use tokio::task::JoinSet;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Request {
    Isolated,
    Forwarding,
}

tokio::task_local! {
    static REQUEST: Request;
}

/// 内置拨号只读取有效的缓存答案。未命中时独占上游查询和连接，不启动后台刷新。
/// 作用域只随当前 future 传播，另起 Tokio 任务时须在任务内建立作用域。
pub async fn isolated_request<F: Future>(work: F) -> F::Output {
    REQUEST.scope(Request::Isolated, work).await
}

/// 业务拨号可复用连接，同一问题的最后一个业务等待者离开时取消上游请求。
/// 嵌套使用不能解除外层内置请求的隔离。
pub async fn forwarding_request<F: Future>(work: F) -> F::Output {
    if scoped() {
        work.await
    } else {
        REQUEST.scope(Request::Forwarding, work).await
    }
}

pub(crate) fn scoped() -> bool {
    REQUEST.try_with(|_| ()).is_ok()
}

pub(crate) fn isolated() -> bool {
    REQUEST.try_with(|request| *request).ok() == Some(Request::Isolated)
}

// HTTP/2 和 QUIC 的协议栈另起任务驱动套接字。驱动只弱引用所属连接，
// 这样握手取消或私有连接销毁时也能中止它们，不必等待上游超时。
pub(crate) type Drivers = Arc<Mutex<JoinSet<()>>>;

#[derive(Clone, Debug)]
pub(crate) struct DriverExecutor(Weak<Mutex<JoinSet<()>>>);

impl DriverExecutor {
    pub(crate) fn new(drivers: &Drivers) -> Self {
        Self(Arc::downgrade(drivers))
    }

    pub(crate) fn run(&self, work: impl Future<Output = ()> + Send + 'static) {
        if let Some(drivers) = self.0.upgrade() {
            drivers.lock().expect("DNS driver lock").spawn(work);
        }
    }
}
