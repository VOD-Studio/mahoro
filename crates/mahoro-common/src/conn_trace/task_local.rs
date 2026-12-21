//! Active flow trace handles, RAII finalization guard, and task-local recording hooks.

use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use super::store::ConnectionTraceStore;
use super::types::{FlowStatus, TraceStage};

tokio::task_local! {
    static CURRENT_FLOW: FlowTrace;
}

struct FlowTraceInner {
    store: Arc<ConnectionTraceStore>,
    id: String,
    generation: u64,
    started_at: Instant,
    active: AtomicBool,
}

/// Cheaply clonable handle to an active flow's trace sink.
#[derive(Clone)]
pub struct FlowTrace {
    inner: Arc<FlowTraceInner>,
}

impl std::fmt::Debug for FlowTrace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlowTrace")
            .field("id", &self.inner.id)
            .field("generation", &self.inner.generation)
            .finish()
    }
}

impl FlowTrace {
    /// Returns the correlation ID shared with any resulting `ConnectionTracker`.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.inner.id
    }

    /// Returns `true` while this flow has not yet finalized and belongs to the current generation.
    #[inline]
    #[must_use]
    pub fn is_recording(&self) -> bool {
        self.inner.active.load(Ordering::Acquire)
            && self.inner.store.generation.load(Ordering::Acquire) == self.inner.generation
    }

    /// Appends a structured decision stage to this flow's trace.
    pub fn record_stage(&self, stage: TraceStage) {
        if !self.is_recording() {
            return;
        }
        self.inner.store.record_stage(
            &self.inner.id,
            self.inner.generation,
            self.inner.started_at,
            stage,
        );
    }

    /// Updates the flow's sanitized destination after FakeIP mapping or SNI/HTTP sniffing.
    pub fn update_destination(&self, host: &str, dst_ip: Option<IpAddr>, dst_port: u16) {
        if !self.is_recording() {
            return;
        }
        self.inner.store.update_destination(
            &self.inner.id,
            self.inner.generation,
            host,
            dst_ip,
            dst_port,
        );
    }

    /// Records that a live `ConnectionTracker` was registered with the actual dialed proxy chain.
    pub fn mark_tracker_attached(&self, chains: &[String]) {
        if !self.is_recording() {
            return;
        }
        self.inner
            .store
            .mark_tracker_attached(&self.inner.id, self.inner.generation, chains);
    }
}

/// Owning RAII guard for a traced flow. Automatically records a terminal outcome on drop if
/// [`Self::finish`] was not called explicitly (for example, on task cancellation).
pub struct FlowTraceGuard {
    trace: FlowTrace,
    finished: bool,
}

impl FlowTraceGuard {
    pub(super) fn new(
        store: Arc<ConnectionTraceStore>,
        id: String,
        generation: u64,
        started_at: Instant,
    ) -> Self {
        let trace = FlowTrace {
            inner: Arc::new(FlowTraceInner {
                store,
                id,
                generation,
                started_at,
                active: AtomicBool::new(true),
            }),
        };
        Self {
            trace,
            finished: false,
        }
    }

    /// Returns a cheaply clonable handle for task-local scoping and MITM correlation.
    #[must_use]
    pub fn trace(&self) -> FlowTrace {
        self.trace.clone()
    }

    /// Returns the correlation ID string.
    #[must_use]
    pub fn id(&self) -> &str {
        self.trace.id()
    }

    /// Records a stage directly on this guard's flow.
    pub fn record(&self, stage: TraceStage) {
        self.trace.record_stage(stage);
    }

    /// Updates the sanitized destination on this guard's flow.
    pub fn update_destination(&self, host: &str, dst_ip: Option<IpAddr>, dst_port: u16) {
        self.trace.update_destination(host, dst_ip, dst_port);
    }

    /// Marks the flow as attached to a live tracker with the actual dialed chain.
    pub fn mark_tracker_attached(&self, chains: &[String]) {
        self.trace.mark_tracker_attached(chains);
    }

    /// Finalizes the flow with its always-preserved terminal outcome.
    pub fn finish(
        mut self,
        status: FlowStatus,
        reason: &str,
        error: Option<&str>,
        upload_bytes: i64,
        download_bytes: i64,
    ) {
        self.finish_inner(status, reason, error, upload_bytes, download_bytes);
    }

    fn finish_inner(
        &mut self,
        status: FlowStatus,
        reason: &str,
        error: Option<&str>,
        upload_bytes: i64,
        download_bytes: i64,
    ) {
        if self.finished {
            return;
        }
        self.finished = true;
        self.trace.inner.active.store(false, Ordering::Release);
        self.trace.inner.store.finish_flow(
            &self.trace.inner.id,
            self.trace.inner.generation,
            self.trace.inner.started_at,
            status,
            reason,
            error,
            upload_bytes,
            download_bytes,
        );
    }
}

impl Drop for FlowTraceGuard {
    fn drop(&mut self) {
        if !self.finished {
            self.finish_inner(FlowStatus::Closed, "cancelled", None, 0, 0);
        }
    }
}

/// Runs `future` with `flow` bound as the task-local active connection trace.
pub fn scope<F: Future>(flow: FlowTrace, future: F) -> impl Future<Output = F::Output> {
    CURRENT_FLOW.scope(flow, future)
}

/// Fast lock-free check whether the current Tokio task is executing inside an active flow trace.
#[inline]
#[must_use]
pub fn is_active() -> bool {
    CURRENT_FLOW
        .try_with(FlowTrace::is_recording)
        .unwrap_or(false)
}

/// Returns a cloned handle to the current task's active flow trace, if any.
#[inline]
#[must_use]
pub fn current() -> Option<FlowTrace> {
    CURRENT_FLOW
        .try_with(|flow| flow.is_recording().then(|| flow.clone()))
        .ok()
        .flatten()
}

/// Lazily builds and records a [`TraceStage`] ONLY when the current task has an active flow trace.
///
/// When tracing is disabled (default), `build` is never invoked: zero allocation, zero formatting.
#[inline]
pub fn record_with<F>(build: F)
where
    F: FnOnce() -> TraceStage,
{
    let _ = CURRENT_FLOW.try_with(|flow| {
        if flow.is_recording() {
            flow.record_stage(build());
        }
    });
}
