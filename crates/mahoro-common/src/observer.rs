//! 嵌入宿主的同步回调。只在安装、撤销及最后一条在途回调唤醒撤销方时加锁。

use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use arc_swap::ArcSwapOption;

/// 读侧不持有写锁。回调只能做有界的同步工作，不能在其中替换自己的观察者。
pub struct ObserverSlot<T: ?Sized> {
    current: ArcSwapOption<Registration<T>>,
    replace: Mutex<()>,
}

impl<T: ?Sized> ObserverSlot<T> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            current: ArcSwapOption::const_empty(),
            replace: Mutex::new(()),
        }
    }

    /// 替换返回时，上一代回调已经退出。异步操作持有的旧快照不能再进入回调。
    pub fn set(&self, observer: Option<Arc<T>>) {
        let next = observer.map(|observer| {
            Arc::new(Registration {
                observer,
                calls: AtomicUsize::new(0),
                gate: Mutex::new(()),
                drained: Condvar::new(),
            })
        });
        let writer = self
            .replace
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let previous = self.current.swap(next);
        if let Some(previous) = &previous {
            previous.retire();
        }
        drop(writer);
    }

    /// 短事件直接借用当前观察者，未安装时不构造事件。
    pub fn notify(&self, deliver: impl FnOnce(&T)) {
        if let Some(registration) = self.current.load().as_ref() {
            registration.notify(deliver);
        }
    }

    /// 跨 await 只保留代次，不把网络等待算作正在执行的回调。
    #[must_use]
    pub fn snapshot(&self) -> Option<Arc<Registration<T>>> {
        self.current.load_full()
    }
}

impl<T: ?Sized> Default for ObserverSlot<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: ?Sized> fmt::Debug for ObserverSlot<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObserverSlot")
            .field("active", &self.current.load().is_some())
            .finish()
    }
}

// 最低位表示已撤销，其余位记录回调数。准入和撤销必须在同一个原子变量上排序。
const RETIRED: usize = 1;
const CALL: usize = 2;

pub struct Registration<T: ?Sized> {
    observer: Arc<T>,
    calls: AtomicUsize,
    gate: Mutex<()>,
    drained: Condvar,
}

impl<T: ?Sized> Registration<T> {
    pub fn notify(&self, deliver: impl FnOnce(&T)) {
        let mut state = self.calls.load(Ordering::Relaxed);
        loop {
            if state & RETIRED != 0 {
                return;
            }
            match self.calls.compare_exchange_weak(
                state,
                state + CALL,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => state = actual,
            }
        }
        let _call = InFlight(self);
        deliver(&self.observer);
    }

    fn retire(&self) {
        if self.calls.fetch_or(RETIRED, Ordering::AcqRel) != 0 {
            let guard = self
                .gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _drained = self
                .drained
                .wait_while(guard, |_| self.calls.load(Ordering::Acquire) != RETIRED)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

struct InFlight<'a, T: ?Sized>(&'a Registration<T>);

impl<T: ?Sized> Drop for InFlight<'_, T> {
    fn drop(&mut self) {
        let registration = self.0;
        if registration.calls.fetch_sub(CALL, Ordering::AcqRel) == RETIRED + CALL {
            let _guard = registration
                .gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            registration.drained.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Barrier, mpsc};
    use std::thread;

    use super::*;

    #[test]
    fn removal_drains_running_callbacks_but_not_an_idle_snapshot() {
        let slot = ObserverSlot::new();
        slot.set(Some(Arc::new(7)));
        let stale = slot.snapshot().unwrap();
        let entered = Barrier::new(3);
        let release = Barrier::new(3);
        let (done, finished) = mpsc::channel();
        thread::scope(|scope| {
            for _ in 0..2 {
                scope.spawn(|| {
                    slot.notify(|value| {
                        assert_eq!(*value, 7);
                        entered.wait();
                        release.wait();
                    })
                });
            }
            entered.wait();
            scope.spawn(|| {
                slot.set(None);
                done.send(()).unwrap();
            });
            while stale.calls.load(Ordering::Acquire) & RETIRED == 0 {
                thread::yield_now();
            }
            assert!(matches!(
                finished.try_recv(),
                Err(mpsc::TryRecvError::Empty)
            ));
            release.wait();
        });
        finished.try_recv().unwrap();
        slot.set(Some(Arc::new(9)));
        stale.notify(|_| panic!("retired observer"));
        let mut received = None;
        slot.notify(|n| received = Some(*n));
        assert_eq!(received, Some(9));
    }
}
