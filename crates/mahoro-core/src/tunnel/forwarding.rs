use std::io;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use mahoro_common::metadata::InboundType;
#[cfg(feature = "embed")]
use tokio_util::sync::CancellationToken;
#[cfg(feature = "embed")]
use tokio_util::task::{TaskTracker, task_tracker::TaskTrackerToken};

use super::Tunnel;

#[repr(u8)]
enum Phase {
    Running,
    Suspended,
    InnerOnly,
}

#[derive(Default)]
struct Gate {
    pauses: usize,
    strict: usize,
    #[cfg(feature = "embed")]
    cancel: CancellationToken,
}

#[derive(Default)]
pub(crate) struct ForwardingStatus {
    phase: AtomicU8,
    gate: Mutex<Gate>,
    #[cfg(feature = "embed")]
    tasks: TaskTracker,
}

impl ForwardingStatus {
    pub(crate) fn allows(&self, inbound: InboundType) -> bool {
        let phase = self.phase.load(Ordering::Acquire);
        phase == Phase::Running as u8
            || (phase == Phase::InnerOnly as u8 && inbound == InboundType::Inner)
    }

    fn publish(&self, gate: &Gate) {
        let phase = if gate.strict > 0 {
            Phase::Suspended
        } else if gate.pauses > 0 {
            Phase::InnerOnly
        } else {
            Phase::Running
        };
        self.phase.store(phase as u8, Ordering::Release);
    }

    fn pause(self: &Arc<Self>) -> ForwardingPause {
        let mut gate = self.gate.lock().expect("forwarding gate");
        gate.pauses += 1;
        gate.strict += 1;
        self.publish(&gate);
        #[cfg(feature = "embed")]
        if gate.pauses == 1 {
            self.tasks.close();
            let cancel = gate.cancel.clone();
            drop(gate);
            // 唤醒连接时不能占用准入锁：子任务可能正在向同一 Tunnel 申请准入。
            cancel.cancel();
        }
        ForwardingPause {
            status: self.clone(),
            internal: AtomicBool::new(false),
        }
    }
}

/// 持有期间禁止新的业务转发。多次暂停必须全部释放后才恢复，旧代次永不复用。
#[must_use]
pub struct ForwardingPause {
    // 宿主在未连接期间可跨配置持有门禁，不能借用或阻止回收上一代 Tunnel。
    status: Arc<ForwardingStatus>,
    internal: AtomicBool,
}

impl ForwardingPause {
    /// 嵌入模式下等待已准入的排队、握手、拨号和转发退出。调用方不能持有这些任务需要的锁。
    pub async fn wait(&self) {
        #[cfg(feature = "embed")]
        self.status.tasks.wait().await;
    }

    pub fn allow_internal(&self) {
        let mut gate = self.status.gate.lock().expect("forwarding gate");
        if !self.internal.swap(true, Ordering::Relaxed) {
            gate.strict -= 1;
            self.status.publish(&gate);
        }
    }
}

impl Drop for ForwardingPause {
    fn drop(&mut self) {
        let mut gate = self.status.gate.lock().expect("forwarding gate");
        gate.pauses -= 1;
        if !*self.internal.get_mut() {
            gate.strict -= 1;
        }
        #[cfg(feature = "embed")]
        if gate.pauses == 0 {
            gate.cancel = CancellationToken::new();
            // 等待者自身持有暂停凭据；若上次等待被取消，下一次暂停仍须涵盖未退出的旧任务。
            self.status.tasks.reopen();
        }
        self.status.publish(&gate);
    }
}

/// 在提交给调度器之前取得的准入凭据。队列丢包或 Future 被取消时也会释放计数。
#[derive(Clone)]
#[must_use]
pub struct ForwardingGeneration {
    #[cfg(feature = "embed")]
    registration: Option<(CancellationToken, TaskTrackerToken)>,
}

impl ForwardingGeneration {
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        #[cfg(feature = "embed")]
        if let Some((cancel, _)) = &self.registration {
            return cancel.is_cancelled();
        }
        false
    }

    // Without a generation token, adapt the output in place. An async wrapper
    // would reserve room for both the captured and the awaited relay.
    #[cfg(not(feature = "embed"))]
    pub fn run<F: Future>(self, work: F) -> impl Future<Output = Option<F::Output>> {
        use futures_util::FutureExt;
        work.map(Some)
    }

    /// 旧代次即使在恢复后才首次被调度，也不得启动其中的工作。
    #[cfg(feature = "embed")]
    pub async fn run<F: Future>(self, work: F) -> Option<F::Output> {
        if let Some((cancel, _)) = &self.registration {
            return tokio::select! {
                biased;
                () = cancel.cancelled() => None,
                result = mahoro_dns::resolver::forwarding_request(work) => Some(result),
            };
        }
        Some(work.await)
    }
}

impl Tunnel {
    fn forwarding_status(&self) -> &Arc<ForwardingStatus> {
        self.forwarding.get_or_init(Arc::default)
    }

    pub(crate) fn shared_forwarding_status(&self) -> Arc<ForwardingStatus> {
        self.forwarding_status().clone()
    }

    pub fn inherit_forwarding_status(&self, previous: &Self) {
        let _ = self.forwarding.set(previous.shared_forwarding_status());
    }

    /// 同步封住准入并通知业务任务取消。切换配置或销毁资源前应先等待返回值的 `wait()`。
    pub fn suspend_forwarding(&self) -> ForwardingPause {
        self.forwarding_status().pause()
    }

    #[must_use]
    pub fn allows_inbound(&self, inbound: InboundType) -> bool {
        self.forwarding
            .get()
            .is_none_or(|status| status.allows(inbound))
    }

    #[must_use]
    pub fn admit_forwarding(&self, inbound: InboundType) -> Option<ForwardingGeneration> {
        #[cfg(feature = "embed")]
        if inbound != InboundType::Inner {
            let status = self.forwarding_status();
            let gate = status.gate.lock().expect("forwarding gate");
            // 检查与计数必须在同一临界区；不能让 wait 看见零之后才增加一个旧任务。
            return (gate.pauses == 0).then(|| ForwardingGeneration {
                registration: Some((gate.cancel.clone(), status.tasks.token())),
            });
        }
        self.allows_inbound(inbound)
            .then_some(ForwardingGeneration {
                #[cfg(feature = "embed")]
                registration: None,
            })
    }

    #[cfg(feature = "embed")]
    pub(crate) async fn forward_inbound(
        &self,
        inbound: InboundType,
        work: impl Future<Output = io::Result<()>>,
    ) -> io::Result<()> {
        let Some(generation) = self.admit_forwarding(inbound) else {
            return Ok(());
        };
        generation.run(work).await.unwrap_or(Ok(()))
    }

    #[cfg(not(feature = "embed"))]
    pub(crate) fn forward_inbound<F: Future<Output = io::Result<()>>>(
        &self,
        _inbound: InboundType,
        work: F,
    ) -> F {
        work
    }
}
