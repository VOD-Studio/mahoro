//! Opt-in, bounded per-connection decision tracing with strict redaction and zero disabled-path overhead.
//!
//! Disabled by default (ADR-002). When disabled, [`ConnectionTraceStore::is_enabled`] returns
//! `false` via a single atomic load and [`is_active`] returns `false` via a task-local probe,
//! performing zero trace allocation or string formatting on the hot path.

mod redaction;
mod store;
mod task_local;
#[cfg(test)]
mod tests;
mod types;

pub use redaction::{
    MAX_DNS_TRACE_IPS, MAX_SANITIZED_TEXT_BYTES, REDACTED_TOKEN, sanitize_destination,
    sanitize_host, sanitize_trace_text, sanitize_upstream_endpoint,
};
pub use store::ConnectionTraceStore;
pub use task_local::{FlowTrace, FlowTraceGuard, current, is_active, record_with, scope};
pub use types::{
    ConnectionTraceConfig, ConnectionTraceList, ConnectionTracePatch, ConnectionTraceStateSnapshot,
    DEFAULT_MAX_ACTIVE_LIFETIME, DEFAULT_MAX_BYTES_PER_FLOW, DEFAULT_MAX_EVENTS_PER_FLOW,
    DEFAULT_MAX_FLOWS, DEFAULT_MAX_TOTAL_BYTES, DEFAULT_RETENTION_TTL, FlowMetadataInit,
    FlowStatus, FlowTraceSnapshot, FlowTraceSummary, TerminalOutcome, TraceEvent, TraceStage,
};
