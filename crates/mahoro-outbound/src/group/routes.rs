use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{Notify, watch};
use tokio::time::{Instant, sleep_until};

use super::{GroupMembers, ProxySnapshot};

/// 测速线程只标脏并唤醒，不回调代理组，也不持有代理组或宿主。
#[derive(Default)]
pub(crate) struct RouteSignal {
    dirty: AtomicBool,
    ready: Notify,
}

impl RouteSignal {
    pub(crate) fn mark(&self) {
        if !self.dirty.swap(true, Ordering::AcqRel) {
            self.ready.notify_one();
        }
    }
}

pub(super) struct RouteWatch {
    signal: Arc<RouteSignal>,
    bound: Mutex<Option<ProxySnapshot>>,
    updates: watch::Sender<()>,
}

impl Default for RouteWatch {
    fn default() -> Self {
        Self {
            signal: Arc::default(),
            bound: Mutex::default(),
            updates: watch::Sender::new(()),
        }
    }
}

impl RouteWatch {
    pub(super) fn subscribe(&self) -> watch::Receiver<()> {
        self.updates.subscribe()
    }

    pub(super) fn changed(&self) {
        self.updates.send_replace(());
    }

    pub(super) fn bind(&self, proxies: &GroupMembers) {
        let mut bound = self
            .bound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let members = proxies.members();
        if let Some(previous) = bound.as_ref() {
            if Arc::ptr_eq(previous, &members) {
                return;
            }
            for member in previous.iter() {
                if let Some(store) = member.delay_store() {
                    store.unwatch_health(&self.signal);
                }
            }
        }
        for member in members.iter() {
            if let Some(store) = member.delay_store() {
                store.watch_health(&self.signal);
            }
        }
        *bound = Some(members);
        // 重绑期间已有结果可能写入了新成员，需按真实缓存期限重新选路。
        self.signal.mark();
    }

    /// 持选择锁、读取健康样本前调用。期间新到的结果留给下一批。
    pub(super) fn begin_selection(&self) {
        if self.signal.dirty.load(Ordering::Acquire) {
            self.signal.dirty.swap(false, Ordering::AcqRel);
        }
    }

    pub(super) async fn drive(&self, refresh: impl Fn() -> Option<Instant>) {
        loop {
            while self.signal.dirty.load(Ordering::Acquire) {
                if let Some(expiry) = refresh() {
                    // 真实拨号也可能先一步消费这批变化，醒来后只处理仍未应用的结果。
                    sleep_until(expiry).await;
                }
            }
            self.signal.ready.notified().await;
        }
    }
}
