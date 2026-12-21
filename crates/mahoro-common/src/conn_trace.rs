//! Opt-in, bounded per-connection decision tracing with strict redaction and zero disabled-path overhead.
//!
//! Disabled by default (ADR-002). When disabled, [`ConnectionTraceStore::is_enabled`] returns
//! `false` via a single atomic load and [`is_active`] returns `false` via a task-local probe,
//! performing zero trace allocation or string formatting on the hot path.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use time::OffsetDateTime;

/// Default maximum structured events retained per flow (excluding the always-preserved terminal outcome).
pub const DEFAULT_MAX_EVENTS_PER_FLOW: usize = if cfg!(feature = "low-memory") { 32 } else { 64 };
/// Default maximum approximate bytes retained per flow for non-terminal events.
pub const DEFAULT_MAX_BYTES_PER_FLOW: usize = if cfg!(feature = "low-memory") {
    8 * 1024
} else {
    16 * 1024
};
/// Default maximum concurrent + retained closed/failed flows in memory.
pub const DEFAULT_MAX_FLOWS: usize = if cfg!(feature = "low-memory") {
    64
} else {
    256
};
/// Default maximum total approximate bytes across all retained flows.
pub const DEFAULT_MAX_TOTAL_BYTES: usize = if cfg!(feature = "low-memory") {
    1024 * 1024
} else {
    4 * 1024 * 1024
};
/// Default retention duration for closed or failed flow traces (60 seconds).
pub const DEFAULT_RETENTION_TTL: Duration = Duration::from_secs(60);
/// Default maximum lifetime for an active flow trace before automatic sweep eligibility (1 hour).
pub const DEFAULT_MAX_ACTIVE_LIFETIME: Duration = Duration::from_secs(3600);

/// Maximum character/byte ceiling for a single sanitized text/error field.
pub const MAX_SANITIZED_TEXT_BYTES: usize = 256;
/// Maximum number of resolved IP addresses retained inside a single DNS lookup event.
pub const MAX_DNS_TRACE_IPS: usize = 4;
/// Placeholder written over redacted credential or query values.
pub const REDACTED_TOKEN: &str = "[REDACTED]";

tokio::task_local! {
    static CURRENT_FLOW: FlowTrace;
}

/// Configuration bounds for [`ConnectionTraceStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionTraceConfig {
    /// Master opt-in switch. Strictly `false` by default.
    pub enable: bool,
    /// Maximum number of non-terminal events retained per flow.
    pub max_events_per_flow: usize,
    /// Maximum approximate bytes retained per flow for non-terminal events.
    pub max_bytes_per_flow: usize,
    /// Maximum number of flows (active + retained closed/failed) in the store.
    pub max_flows: usize,
    /// Maximum total approximate bytes across all retained flows in the store.
    pub max_total_bytes: usize,
    /// Bounded duration for which a closed or failed trace stays queryable.
    pub retention_ttl: Duration,
    /// Maximum duration an active flow trace may stay retained before expiry.
    pub max_active_lifetime: Duration,
}

impl Default for ConnectionTraceConfig {
    fn default() -> Self {
        Self {
            enable: false,
            max_events_per_flow: DEFAULT_MAX_EVENTS_PER_FLOW,
            max_bytes_per_flow: DEFAULT_MAX_BYTES_PER_FLOW,
            max_flows: DEFAULT_MAX_FLOWS,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            retention_ttl: DEFAULT_RETENTION_TTL,
            max_active_lifetime: DEFAULT_MAX_ACTIVE_LIFETIME,
        }
    }
}

impl ConnectionTraceConfig {
    /// Validates that configured numeric limits are strictly usable when tracing is enabled.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_flows == 0 {
            return Err("connection-trace.max-flows must be greater than 0".to_owned());
        }
        if self.max_total_bytes == 0 {
            return Err("connection-trace.max-total-bytes must be greater than 0".to_owned());
        }
        if self.max_active_lifetime.is_zero() {
            return Err(
                "connection-trace.max-active-lifetime-ms must be greater than 0".to_owned(),
            );
        }
        Ok(())
    }
}

/// Runtime state update patch applied via the authenticated Controller extension.
#[derive(Debug, Clone, Default)]
pub struct ConnectionTracePatch {
    pub enable: Option<bool>,
    pub max_events_per_flow: Option<usize>,
    pub max_bytes_per_flow: Option<usize>,
    pub max_flows: Option<usize>,
    pub max_total_bytes: Option<usize>,
    pub retention_ttl: Option<Duration>,
    pub max_active_lifetime: Option<Duration>,
    pub clear: bool,
}

/// Terminal or live lifecycle state of a traced flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowStatus {
    Active,
    Closed,
    Failed,
    Rejected,
}

impl FlowStatus {
    /// Parses a lowercase status filter name (`active`, `closed`, `failed`, `rejected`).
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "active" => Some(Self::Active),
            "closed" => Some(Self::Closed),
            "failed" => Some(Self::Failed),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }

    /// Returns `true` when the flow has terminated and is subject to `retention_ttl`.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::Active)
    }
}

/// Structured decision stage recorded at the exact point a routing, DNS, proxy, or MITM choice runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
pub enum TraceStage {
    FakeIp {
        outcome: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        host: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        dns_mode: Option<&'static str>,
    },
    Hosts {
        outcome: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        host: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        dst_ip: Option<String>,
    },
    Sniff {
        outcome: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        protocol: Option<&'static str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        host: Option<String>,
        overrode_destination: bool,
    },
    DnsLookup {
        initiator: &'static str,
        host: String,
        qtype: &'static str,
        cached: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        upstream: Option<String>,
        result_count: usize,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        ips: Vec<String>,
        duration_us: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    RuleMatch {
        mode: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        rule_index: Option<usize>,
        #[serde(skip_serializing_if = "Option::is_none")]
        sub_rule: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        rule_type: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        rule_payload: Option<String>,
        target: String,
        action: &'static str,
    },
    GroupSelect {
        group: String,
        group_type: &'static str,
        member: String,
        member_type: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        provider: Option<String>,
    },
    DialerProxy {
        via_proxy: String,
        network: &'static str,
        target_host: String,
        target_port: u16,
        outcome: &'static str,
        duration_us: u64,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        chain: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    DialAttempt {
        attempt: u32,
        adapter: String,
        network: &'static str,
        outcome: &'static str,
        duration_us: u64,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        chain: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        remote_dst: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    FirstReply {
        bytes: usize,
    },
    MitmIntercept {
        mode: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        alpn: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        handshake_ok: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pinning_alert: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    HttpRewrite {
        phase: &'static str,
        rule: String,
        short_circuited: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        short_circuit_source: Option<String>,
        dropped: bool,
    },
    HttpScript {
        name: String,
        kind: &'static str,
        duration_us: u64,
        ok: bool,
        short_circuited: bool,
        dropped: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
}

impl TraceStage {
    fn sanitize(&mut self) {
        match self {
            Self::FakeIp { host, .. } => {
                if let Some(h) = host {
                    *h = sanitize_host(h);
                }
            }
            Self::Hosts { host, dst_ip, .. } => {
                if let Some(h) = host {
                    *h = sanitize_host(h);
                }
                if let Some(ip) = dst_ip {
                    *ip = sanitize_trace_text(ip);
                }
            }
            Self::Sniff { host, .. } => {
                if let Some(h) = host {
                    *h = sanitize_host(h);
                }
            }
            Self::DnsLookup {
                host,
                upstream,
                ips,
                error,
                ..
            } => {
                *host = sanitize_host(host);
                if let Some(up) = upstream {
                    *up = sanitize_trace_text(up);
                }
                ips.truncate(MAX_DNS_TRACE_IPS);
                for ip in ips.iter_mut() {
                    *ip = sanitize_trace_text(ip);
                }
                if let Some(err) = error {
                    *err = sanitize_trace_text(err);
                }
            }
            Self::RuleMatch {
                sub_rule,
                rule_type,
                rule_payload,
                target,
                ..
            } => {
                if let Some(s) = sub_rule {
                    *s = sanitize_trace_text(s);
                }
                if let Some(rt) = rule_type {
                    *rt = sanitize_trace_text(rt);
                }
                if let Some(rp) = rule_payload {
                    *rp = sanitize_trace_text(rp);
                }
                *target = sanitize_trace_text(target);
            }
            Self::GroupSelect {
                group,
                member,
                provider,
                ..
            } => {
                *group = sanitize_trace_text(group);
                *member = sanitize_trace_text(member);
                if let Some(p) = provider {
                    *p = sanitize_trace_text(p);
                }
            }
            Self::DialerProxy {
                via_proxy,
                target_host,
                chain,
                error,
                ..
            } => {
                *via_proxy = sanitize_trace_text(via_proxy);
                *target_host = sanitize_host(target_host);
                for item in chain.iter_mut() {
                    *item = sanitize_trace_text(item);
                }
                if let Some(err) = error {
                    *err = sanitize_trace_text(err);
                }
            }
            Self::DialAttempt {
                adapter,
                chain,
                remote_dst,
                error,
                ..
            } => {
                *adapter = sanitize_trace_text(adapter);
                for item in chain.iter_mut() {
                    *item = sanitize_trace_text(item);
                }
                if let Some(dst) = remote_dst {
                    *dst = sanitize_host(dst);
                }
                if let Some(err) = error {
                    *err = sanitize_trace_text(err);
                }
            }
            Self::FirstReply { .. } => {}
            Self::MitmIntercept {
                alpn,
                pinning_alert,
                error,
                ..
            } => {
                if let Some(a) = alpn {
                    *a = sanitize_trace_text(a);
                }
                if let Some(alert) = pinning_alert {
                    *alert = sanitize_trace_text(alert);
                }
                if let Some(err) = error {
                    *err = sanitize_trace_text(err);
                }
            }
            Self::HttpRewrite {
                rule,
                short_circuit_source,
                ..
            } => {
                *rule = sanitize_trace_text(rule);
                if let Some(src) = short_circuit_source {
                    *src = sanitize_trace_text(src);
                }
            }
            Self::HttpScript { name, error, .. } => {
                *name = sanitize_trace_text(name);
                if let Some(err) = error {
                    *err = sanitize_trace_text(err);
                }
            }
        }
    }

    fn estimated_bytes(&self) -> usize {
        let base = std::mem::size_of::<Self>();
        let opt_len = |s: &Option<String>| s.as_ref().map_or(0, String::len);
        let vec_len =
            |v: &[String]| std::mem::size_of_val(v) + v.iter().map(String::len).sum::<usize>();
        base + match self {
            Self::FakeIp { host, .. } => opt_len(host),
            Self::Hosts { host, dst_ip, .. } => opt_len(host) + opt_len(dst_ip),
            Self::Sniff { host, .. } => opt_len(host),
            Self::DnsLookup {
                host,
                upstream,
                ips,
                error,
                ..
            } => host.len() + opt_len(upstream) + vec_len(ips) + opt_len(error),
            Self::RuleMatch {
                sub_rule,
                rule_type,
                rule_payload,
                target,
                ..
            } => opt_len(sub_rule) + opt_len(rule_type) + opt_len(rule_payload) + target.len(),
            Self::GroupSelect {
                group,
                member,
                provider,
                ..
            } => group.len() + member.len() + opt_len(provider),
            Self::DialerProxy {
                via_proxy,
                target_host,
                chain,
                error,
                ..
            } => via_proxy.len() + target_host.len() + vec_len(chain) + opt_len(error),
            Self::DialAttempt {
                adapter,
                chain,
                remote_dst,
                error,
                ..
            } => adapter.len() + vec_len(chain) + opt_len(remote_dst) + opt_len(error),
            Self::FirstReply { .. } => 0,
            Self::MitmIntercept {
                alpn,
                pinning_alert,
                error,
                ..
            } => opt_len(alpn) + opt_len(pinning_alert) + opt_len(error),
            Self::HttpRewrite {
                rule,
                short_circuit_source,
                ..
            } => rule.len() + opt_len(short_circuit_source),
            Self::HttpScript { name, error, .. } => name.len() + opt_len(error),
        }
    }
}

/// Single timestamped decision note within a flow trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TraceEvent {
    /// Monotonic elapsed microseconds since the flow began.
    pub elapsed_us: u64,
    #[serde(flatten)]
    pub stage: TraceStage,
}

impl TraceEvent {
    fn estimated_bytes(&self) -> usize {
        std::mem::size_of::<u64>() + self.stage.estimated_bytes()
    }
}

/// Always-preserved terminal outcome of a flow (even when intermediate events were omitted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TerminalOutcome {
    pub status: FlowStatus,
    pub reason: String,
    pub elapsed_us: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub upload_bytes: i64,
    pub download_bytes: i64,
}

impl TerminalOutcome {
    fn estimated_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.reason.len() + self.error.as_ref().map_or(0, String::len)
    }
}

/// Initial sanitized metadata passed when starting a flow trace.
#[derive(Debug, Clone)]
pub struct FlowMetadataInit {
    pub id: String,
    pub network: String,
    pub inbound_type: String,
    pub inbound_name: String,
    pub source: Option<SocketAddr>,
    pub host: String,
    pub dst_ip: Option<IpAddr>,
    pub dst_port: u16,
}

/// Lightweight summary of one flow trace for `GET /mahoro/traces`.
#[derive(Debug, Clone, Serialize)]
pub struct FlowTraceSummary {
    pub id: String,
    pub network: String,
    pub inbound_type: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub inbound_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub destination: String,
    pub status: FlowStatus,
    pub has_tracker: bool,
    #[serde(serialize_with = "crate::local_time::serialize_local")]
    pub started_at: OffsetDateTime,
    pub elapsed_us: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub chains: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_rule_index: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_rule_payload: Option<String>,
    pub event_count: usize,
    pub omitted_events: u64,
    pub omitted_bytes: u64,
    pub truncated: bool,
    pub retained_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terminal: Option<TerminalOutcome>,
}

/// Complete detail view of one flow trace for `GET /mahoro/traces/{id}`.
#[derive(Debug, Clone, Serialize)]
pub struct FlowTraceSnapshot {
    pub id: String,
    pub network: String,
    pub inbound_type: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub inbound_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub destination: String,
    pub status: FlowStatus,
    pub has_tracker: bool,
    #[serde(serialize_with = "crate::local_time::serialize_local")]
    pub started_at: OffsetDateTime,
    pub elapsed_us: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub chains: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_rule_index: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_rule_payload: Option<String>,
    pub event_count: usize,
    pub omitted_events: u64,
    pub omitted_bytes: u64,
    pub truncated: bool,
    pub retained_bytes: usize,
    pub events: Vec<TraceEvent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terminal: Option<TerminalOutcome>,
}

/// Store-level configuration and retention snapshot (`GET /mahoro/traces/state`).
#[derive(Debug, Clone, Serialize)]
pub struct ConnectionTraceStateSnapshot {
    pub enabled: bool,
    pub max_events_per_flow: usize,
    pub max_bytes_per_flow: usize,
    pub max_flows: usize,
    pub max_total_bytes: usize,
    pub retention_ttl_ms: u64,
    pub max_active_lifetime_ms: u64,
    pub active_flows: usize,
    pub retained_flows: usize,
    pub total_bytes: usize,
    pub evicted_flows: u64,
    pub expired_flows: u64,
    pub generation: u64,
}

/// Paginated/filtered trace list response (`GET /mahoro/traces`).
#[derive(Debug, Clone, Serialize)]
pub struct ConnectionTraceList {
    pub enabled: bool,
    pub active_flows: usize,
    pub retained_flows: usize,
    pub total_bytes: usize,
    pub max_total_bytes: usize,
    pub max_flows: usize,
    pub evicted_flows: u64,
    pub expired_flows: u64,
    pub traces: Vec<FlowTraceSummary>,
}

struct FlowRecord {
    seq: u64,
    id: String,
    network: String,
    inbound_type: String,
    inbound_name: String,
    source: Option<String>,
    destination: String,
    status: FlowStatus,
    has_tracker: bool,
    started_at_wall: OffsetDateTime,
    started_at_mono: Instant,
    completed_at: Option<Instant>,
    chains: Vec<String>,
    matched_rule_index: Option<usize>,
    matched_rule: Option<String>,
    matched_rule_payload: Option<String>,
    events: Vec<TraceEvent>,
    events_bytes: usize,
    omitted_events: u64,
    omitted_bytes: u64,
    terminal: Option<TerminalOutcome>,
    first_reply_recorded: bool,
    total_bytes: usize,
}

impl FlowRecord {
    fn compute_total_bytes(&self) -> usize {
        let base = std::mem::size_of::<Self>()
            + self.id.len()
            + self.network.len()
            + self.inbound_type.len()
            + self.inbound_name.len()
            + self.source.as_ref().map_or(0, String::len)
            + self.destination.len()
            + std::mem::size_of_val(self.chains.as_slice())
            + self.chains.iter().map(String::len).sum::<usize>()
            + self.matched_rule.as_ref().map_or(0, String::len)
            + self.matched_rule_payload.as_ref().map_or(0, String::len)
            + self
                .terminal
                .as_ref()
                .map_or(0, TerminalOutcome::estimated_bytes);
        base + self.events_bytes
    }

    fn elapsed_us(&self, now: Instant) -> u64 {
        if let Some(terminal) = &self.terminal {
            terminal.elapsed_us
        } else {
            now.saturating_duration_since(self.started_at_mono)
                .as_micros() as u64
        }
    }

    fn summary(&self, now: Instant) -> FlowTraceSummary {
        FlowTraceSummary {
            id: self.id.clone(),
            network: self.network.clone(),
            inbound_type: self.inbound_type.clone(),
            inbound_name: self.inbound_name.clone(),
            source: self.source.clone(),
            destination: self.destination.clone(),
            status: self.status,
            has_tracker: self.has_tracker,
            started_at: self.started_at_wall,
            elapsed_us: self.elapsed_us(now),
            chains: self.chains.clone(),
            matched_rule_index: self.matched_rule_index,
            matched_rule: self.matched_rule.clone(),
            matched_rule_payload: self.matched_rule_payload.clone(),
            event_count: self.events.len(),
            omitted_events: self.omitted_events,
            omitted_bytes: self.omitted_bytes,
            truncated: self.omitted_events > 0,
            retained_bytes: self.total_bytes,
            terminal: self.terminal.clone(),
        }
    }

    fn snapshot(&self, now: Instant) -> FlowTraceSnapshot {
        FlowTraceSnapshot {
            id: self.id.clone(),
            network: self.network.clone(),
            inbound_type: self.inbound_type.clone(),
            inbound_name: self.inbound_name.clone(),
            source: self.source.clone(),
            destination: self.destination.clone(),
            status: self.status,
            has_tracker: self.has_tracker,
            started_at: self.started_at_wall,
            elapsed_us: self.elapsed_us(now),
            chains: self.chains.clone(),
            matched_rule_index: self.matched_rule_index,
            matched_rule: self.matched_rule.clone(),
            matched_rule_payload: self.matched_rule_payload.clone(),
            event_count: self.events.len(),
            omitted_events: self.omitted_events,
            omitted_bytes: self.omitted_bytes,
            truncated: self.omitted_events > 0,
            retained_bytes: self.total_bytes,
            events: self.events.clone(),
            terminal: self.terminal.clone(),
        }
    }
}

#[derive(Default)]
struct StoreState {
    config: ConnectionTraceConfig,
    generation: u64,
    next_seq: u64,
    flows: HashMap<String, FlowRecord>,
    /// FIFO insertion order of all flow IDs currently in `flows`.
    order: VecDeque<String>,
    /// FIFO termination order of closed/failed/rejected flow IDs currently in `flows`.
    completed_order: VecDeque<String>,
    active_flows: usize,
    total_bytes: usize,
    evicted_flows: u64,
    expired_flows: u64,
}

impl StoreState {
    fn recompute_flow_bytes(&mut self, id: &str) {
        if let Some(flow) = self.flows.get_mut(id) {
            let old = flow.total_bytes;
            let next = flow.compute_total_bytes();
            flow.total_bytes = next;
            self.total_bytes = self.total_bytes.saturating_sub(old).saturating_add(next);
        }
    }

    fn remove_flow(&mut self, id: &str) -> Option<FlowRecord> {
        let removed = self.flows.remove(id)?;
        self.total_bytes = self.total_bytes.saturating_sub(removed.total_bytes);
        if removed.status == FlowStatus::Active {
            self.active_flows = self.active_flows.saturating_sub(1);
        }
        Some(removed)
    }

    fn prune_expired_at(&mut self, now: Instant) -> usize {
        let ttl = self.config.retention_ttl;
        let max_active = self.config.max_active_lifetime;
        let mut expired_ids = Vec::new();
        for (id, flow) in &self.flows {
            let expired = if let Some(completed_at) = flow.completed_at {
                now.saturating_duration_since(completed_at) >= ttl
            } else {
                now.saturating_duration_since(flow.started_at_mono) >= max_active
            };
            if expired {
                expired_ids.push(id.clone());
            }
        }
        let count = expired_ids.len();
        for id in expired_ids {
            if self.remove_flow(&id).is_some() {
                self.expired_flows = self.expired_flows.saturating_add(1);
            }
        }
        if count > 0 {
            self.compact_queues();
        }
        count
    }

    fn compact_queues(&mut self) {
        if self.order.len() > self.flows.len().saturating_mul(2).saturating_add(16) {
            self.order.retain(|id| self.flows.contains_key(id));
        }
        if self.completed_order.len() > self.flows.len().saturating_mul(2).saturating_add(16) {
            self.completed_order
                .retain(|id| self.flows.get(id).is_some_and(|f| f.status.is_terminal()));
        }
    }

    fn enforce_budget(&mut self, protect_id: Option<&str>) {
        let max_flows = self.config.max_flows;
        let max_total_bytes = self.config.max_total_bytes;

        while self.flows.len() > max_flows || self.total_bytes > max_total_bytes {
            // 1. Evict oldest terminated flow first (preserving any skipped `protect_id` in queue).
            let mut evicted = false;
            let completed_len = self.completed_order.len();
            for _ in 0..completed_len {
                let Some(candidate) = self.completed_order.pop_front() else {
                    break;
                };
                if protect_id.is_some_and(|p| p == candidate) {
                    self.completed_order.push_back(candidate);
                    continue;
                }
                if self
                    .flows
                    .get(&candidate)
                    .is_some_and(|f| f.status.is_terminal())
                {
                    self.remove_flow(&candidate);
                    self.evicted_flows = self.evicted_flows.saturating_add(1);
                    evicted = true;
                    break;
                }
            }
            if evicted {
                continue;
            }

            // 2. If no other terminated flows remain, evict oldest active flow (other than protect_id).
            let mut evicted_active = false;
            let order_len = self.order.len();
            for _ in 0..order_len {
                let Some(candidate) = self.order.pop_front() else {
                    break;
                };
                if protect_id.is_some_and(|p| p == candidate) {
                    self.order.push_back(candidate);
                    continue;
                }
                if self.remove_flow(&candidate).is_some() {
                    self.evicted_flows = self.evicted_flows.saturating_add(1);
                    evicted_active = true;
                    break;
                }
            }
            if !evicted_active {
                // Only `protect_id` remains and still exceeds `max_total_bytes`: trim its
                // non-terminal events while preserving header + terminal outcome.
                if let Some(pid) = protect_id
                    && let Some(flow) = self.flows.get_mut(pid)
                    && !flow.events.is_empty()
                {
                    while !flow.events.is_empty() && self.total_bytes > max_total_bytes {
                        let dropped = flow.events.remove(0);
                        let bytes = dropped.estimated_bytes();
                        flow.events_bytes = flow.events_bytes.saturating_sub(bytes);
                        flow.omitted_events = flow.omitted_events.saturating_add(1);
                        flow.omitted_bytes = flow.omitted_bytes.saturating_add(bytes as u64);
                        let old = flow.total_bytes;
                        let next = flow.compute_total_bytes();
                        flow.total_bytes = next;
                        self.total_bytes =
                            self.total_bytes.saturating_sub(old).saturating_add(next);
                    }
                }
                break;
            }
        }
        self.compact_queues();
    }

    fn state_snapshot(&self) -> ConnectionTraceStateSnapshot {
        ConnectionTraceStateSnapshot {
            enabled: self.config.enable,
            max_events_per_flow: self.config.max_events_per_flow,
            max_bytes_per_flow: self.config.max_bytes_per_flow,
            max_flows: self.config.max_flows,
            max_total_bytes: self.config.max_total_bytes,
            retention_ttl_ms: self.config.retention_ttl.as_millis() as u64,
            max_active_lifetime_ms: self.config.max_active_lifetime.as_millis() as u64,
            active_flows: self.active_flows,
            retained_flows: self.flows.len(),
            total_bytes: self.total_bytes,
            evicted_flows: self.evicted_flows,
            expired_flows: self.expired_flows,
            generation: self.generation,
        }
    }
}

/// Thread-safe, strictly bounded in-memory store for opt-in per-connection decision traces.
///
/// Never persists to disk. Strictly disabled by default (`is_enabled() == false`).
pub struct ConnectionTraceStore {
    enabled: AtomicBool,
    has_entries: AtomicBool,
    generation: AtomicU64,
    state: Mutex<StoreState>,
}

impl std::fmt::Debug for ConnectionTraceStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionTraceStore")
            .field("enabled", &self.is_enabled())
            .field("generation", &self.generation.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Default for ConnectionTraceStore {
    fn default() -> Self {
        Self::new(ConnectionTraceConfig::default())
    }
}

impl ConnectionTraceStore {
    /// Creates a new store with the provided configuration (wrapped in [`Arc`]).
    #[must_use]
    pub fn new(config: ConnectionTraceConfig) -> Self {
        let enabled = config.enable;
        Self {
            enabled: AtomicBool::new(enabled),
            has_entries: AtomicBool::new(false),
            generation: AtomicU64::new(1),
            state: Mutex::new(StoreState {
                config,
                generation: 1,
                ..StoreState::default()
            }),
        }
    }

    /// Creates a new default (disabled) store wrapped in [`Arc`].
    #[must_use]
    pub fn new_arc() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Fast lock-free check whether tracing is currently enabled.
    #[inline]
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    /// Fast lock-free check whether the store currently retains any entries.
    #[inline]
    #[must_use]
    pub fn has_entries(&self) -> bool {
        self.has_entries.load(Ordering::Acquire)
    }

    /// Reconfigures the store on startup or config reload, clearing all prior retained flows
    /// and advancing the generation so stale pre-reload flow handles cannot re-insert data.
    pub fn reconfigure_on_reload(&self, config: ConnectionTraceConfig) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.generation = guard.generation.saturating_add(1);
        let generation = guard.generation;
        guard.config = config;
        guard.flows.clear();
        guard.order.clear();
        guard.completed_order.clear();
        guard.active_flows = 0;
        guard.total_bytes = 0;
        self.generation.store(generation, Ordering::Release);
        self.enabled.store(guard.config.enable, Ordering::Release);
        self.has_entries.store(false, Ordering::Release);
    }

    /// Applies a runtime controller state patch (enable/disable, cap updates, optional clear).
    pub fn update_state(
        &self,
        patch: ConnectionTracePatch,
    ) -> Result<ConnectionTraceStateSnapshot, String> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut next = guard.config.clone();
        if let Some(enable) = patch.enable {
            next.enable = enable;
        }
        if let Some(v) = patch.max_events_per_flow {
            next.max_events_per_flow = v;
        }
        if let Some(v) = patch.max_bytes_per_flow {
            next.max_bytes_per_flow = v;
        }
        if let Some(v) = patch.max_flows {
            next.max_flows = v;
        }
        if let Some(v) = patch.max_total_bytes {
            next.max_total_bytes = v;
        }
        if let Some(v) = patch.retention_ttl {
            next.retention_ttl = v;
        }
        if let Some(v) = patch.max_active_lifetime {
            next.max_active_lifetime = v;
        }
        next.validate()?;
        guard.config = next;
        self.enabled.store(guard.config.enable, Ordering::Release);

        if patch.clear {
            guard.generation = guard.generation.saturating_add(1);
            self.generation.store(guard.generation, Ordering::Release);
            guard.flows.clear();
            guard.order.clear();
            guard.completed_order.clear();
            guard.active_flows = 0;
            guard.total_bytes = 0;
        } else {
            let now = Instant::now();
            guard.prune_expired_at(now);
            guard.enforce_budget(None);
        }
        self.has_entries
            .store(!guard.flows.is_empty(), Ordering::Release);
        Ok(guard.state_snapshot())
    }

    /// Begins a new flow trace if tracing is currently enabled.
    ///
    /// When disabled, returns `None` immediately without allocating or calling `build`.
    #[inline]
    pub fn begin_flow(
        self: &Arc<Self>,
        build: impl FnOnce() -> FlowMetadataInit,
    ) -> Option<FlowTraceGuard> {
        if !self.is_enabled() {
            return None;
        }
        self.begin_flow_enabled(build())
    }

    fn begin_flow_enabled(self: &Arc<Self>, init: FlowMetadataInit) -> Option<FlowTraceGuard> {
        let now = Instant::now();
        let started_at_wall = OffsetDateTime::now_utc();
        let destination = sanitize_destination(&init.host, init.dst_ip, init.dst_port);
        let source = init.source.map(|addr| addr.to_string());
        let id = sanitize_trace_text(&init.id);

        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.config.enable {
            return None;
        }
        guard.prune_expired_at(now);
        let generation = guard.generation;
        guard.next_seq = guard.next_seq.saturating_add(1);
        let seq = guard.next_seq;

        let mut record = FlowRecord {
            seq,
            id: id.clone(),
            network: sanitize_trace_text(&init.network),
            inbound_type: sanitize_trace_text(&init.inbound_type),
            inbound_name: sanitize_trace_text(&init.inbound_name),
            source,
            destination,
            status: FlowStatus::Active,
            has_tracker: false,
            started_at_wall,
            started_at_mono: now,
            completed_at: None,
            chains: Vec::new(),
            matched_rule_index: None,
            matched_rule: None,
            matched_rule_payload: None,
            events: Vec::new(),
            events_bytes: 0,
            omitted_events: 0,
            omitted_bytes: 0,
            terminal: None,
            first_reply_recorded: false,
            total_bytes: 0,
        };
        record.total_bytes = record.compute_total_bytes();
        let record_bytes = record.total_bytes;

        if guard.flows.insert(id.clone(), record).is_none() {
            guard.active_flows = guard.active_flows.saturating_add(1);
            guard.total_bytes = guard.total_bytes.saturating_add(record_bytes);
            guard.order.push_back(id.clone());
        }
        guard.enforce_budget(Some(&id));
        self.has_entries
            .store(!guard.flows.is_empty(), Ordering::Release);
        drop(guard);

        let trace = FlowTrace {
            inner: Arc::new(FlowTraceInner {
                store: Arc::clone(self),
                id,
                generation,
                started_at: now,
                active: AtomicBool::new(true),
            }),
        };
        Some(FlowTraceGuard {
            trace,
            finished: false,
        })
    }

    fn record_stage(&self, id: &str, generation: u64, started_at: Instant, mut stage: TraceStage) {
        if self.generation.load(Ordering::Acquire) != generation {
            return;
        }
        stage.sanitize();
        let now = Instant::now();
        let elapsed_us = now.saturating_duration_since(started_at).as_micros() as u64;
        let event = TraceEvent { elapsed_us, stage };
        let event_bytes = event.estimated_bytes();

        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.generation != generation {
            return;
        }
        let max_events = guard.config.max_events_per_flow;
        let max_flow_bytes = guard.config.max_bytes_per_flow;

        let Some(flow) = guard.flows.get_mut(id) else {
            return;
        };

        // Keep flow summary fields synchronized with key decision events.
        match &event.stage {
            TraceStage::FirstReply { .. } => {
                if flow.first_reply_recorded {
                    return;
                }
                flow.first_reply_recorded = true;
            }
            TraceStage::RuleMatch {
                rule_index,
                rule_type,
                rule_payload,
                action,
                ..
            } if *action == "match" || *action == "default_direct" => {
                flow.matched_rule_index = *rule_index;
                flow.matched_rule.clone_from(rule_type);
                flow.matched_rule_payload.clone_from(rule_payload);
            }
            TraceStage::DialAttempt {
                outcome: "ok",
                chain,
                ..
            } if !chain.is_empty() => {
                flow.chains.clone_from(chain);
            }
            _ => {}
        }

        if flow.events.len() >= max_events
            || flow.events_bytes.saturating_add(event_bytes) > max_flow_bytes
        {
            flow.omitted_events = flow.omitted_events.saturating_add(1);
            flow.omitted_bytes = flow.omitted_bytes.saturating_add(event_bytes as u64);
        } else {
            flow.events.push(event);
            flow.events_bytes = flow.events_bytes.saturating_add(event_bytes);
        }

        guard.recompute_flow_bytes(id);
        guard.enforce_budget(Some(id));
        self.has_entries
            .store(!guard.flows.is_empty(), Ordering::Release);
    }

    fn update_destination(
        &self,
        id: &str,
        generation: u64,
        host: &str,
        dst_ip: Option<IpAddr>,
        dst_port: u16,
    ) {
        if self.generation.load(Ordering::Acquire) != generation {
            return;
        }
        let destination = sanitize_destination(host, dst_ip, dst_port);
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.generation != generation {
            return;
        }
        if let Some(flow) = guard.flows.get_mut(id) {
            flow.destination = destination;
            guard.recompute_flow_bytes(id);
        }
    }

    fn mark_tracker_attached(&self, id: &str, generation: u64, chains: &[String]) {
        if self.generation.load(Ordering::Acquire) != generation {
            return;
        }
        let sanitized: Vec<String> = chains.iter().map(|s| sanitize_trace_text(s)).collect();
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.generation != generation {
            return;
        }
        if let Some(flow) = guard.flows.get_mut(id) {
            flow.has_tracker = true;
            if !sanitized.is_empty() {
                flow.chains = sanitized;
            }
            guard.recompute_flow_bytes(id);
            guard.enforce_budget(Some(id));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_flow(
        &self,
        id: &str,
        generation: u64,
        started_at: Instant,
        status: FlowStatus,
        reason: &str,
        error: Option<&str>,
        upload_bytes: i64,
        download_bytes: i64,
    ) {
        if self.generation.load(Ordering::Acquire) != generation {
            return;
        }
        let now = Instant::now();
        let elapsed_us = now.saturating_duration_since(started_at).as_micros() as u64;
        let terminal = TerminalOutcome {
            status,
            reason: sanitize_trace_text(reason),
            elapsed_us,
            error: error.map(sanitize_trace_text),
            upload_bytes: upload_bytes.max(0),
            download_bytes: download_bytes.max(0),
        };

        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.generation != generation {
            return;
        }
        let ttl_zero = guard.config.retention_ttl.is_zero();
        if let Some(flow) = guard.flows.get_mut(id) {
            let was_active = flow.status == FlowStatus::Active;
            flow.status = status;
            flow.has_tracker = false;
            flow.completed_at = Some(now);
            flow.terminal = Some(terminal);
            if was_active {
                guard.active_flows = guard.active_flows.saturating_sub(1);
                guard.completed_order.push_back(id.to_owned());
            }
            guard.recompute_flow_bytes(id);
        } else {
            return;
        }

        if ttl_zero {
            if guard.remove_flow(id).is_some() {
                guard.expired_flows = guard.expired_flows.saturating_add(1);
            }
            guard.compact_queues();
        } else {
            guard.prune_expired_at(now);
            guard.enforce_budget(Some(id));
        }
        self.has_entries
            .store(!guard.flows.is_empty(), Ordering::Release);
    }

    /// Removes expired closed/failed or over-lifetime active traces and reclaims their memory.
    ///
    /// Returns the number of expired flows removed. When empty, completes with a single atomic load.
    pub fn prune_expired(&self) -> usize {
        if !self.has_entries() {
            return 0;
        }
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let removed = guard.prune_expired_at(Instant::now());
        self.has_entries
            .store(!guard.flows.is_empty(), Ordering::Release);
        removed
    }

    /// Returns store status, limits, and memory/eviction counters.
    #[must_use]
    pub fn state(&self) -> ConnectionTraceStateSnapshot {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.prune_expired_at(Instant::now());
        self.has_entries
            .store(!guard.flows.is_empty(), Ordering::Release);
        guard.state_snapshot()
    }

    /// Lists retained traces (newest first), optionally filtered by status, network, and limit.
    #[must_use]
    pub fn list(
        &self,
        status: Option<FlowStatus>,
        network: Option<&str>,
        limit: Option<usize>,
    ) -> ConnectionTraceList {
        let now = Instant::now();
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.prune_expired_at(now);
        self.has_entries
            .store(!guard.flows.is_empty(), Ordering::Release);

        let mut rows: Vec<(u64, FlowTraceSummary)> = guard
            .flows
            .values()
            .filter(|flow| status.is_none_or(|wanted| flow.status == wanted))
            .filter(|flow| network.is_none_or(|net| flow.network.eq_ignore_ascii_case(net)))
            .map(|flow| (flow.seq, flow.summary(now)))
            .collect();
        rows.sort_by_key(|a| std::cmp::Reverse(a.0));
        if let Some(limit) = limit {
            rows.truncate(limit);
        }

        ConnectionTraceList {
            enabled: guard.config.enable,
            active_flows: guard.active_flows,
            retained_flows: guard.flows.len(),
            total_bytes: guard.total_bytes,
            max_total_bytes: guard.config.max_total_bytes,
            max_flows: guard.config.max_flows,
            evicted_flows: guard.evicted_flows,
            expired_flows: guard.expired_flows,
            traces: rows.into_iter().map(|(_, s)| s).collect(),
        }
    }

    /// Looks up one full flow trace by correlation ID.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<FlowTraceSnapshot> {
        let now = Instant::now();
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.prune_expired_at(now);
        self.has_entries
            .store(!guard.flows.is_empty(), Ordering::Release);
        guard.flows.get(id).map(|flow| flow.snapshot(now))
    }

    /// Deletes a single trace by correlation ID. Returns `true` if a trace was removed.
    pub fn remove(&self, id: &str) -> bool {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let removed = guard.remove_flow(id).is_some();
        if removed {
            guard.compact_queues();
        }
        self.has_entries
            .store(!guard.flows.is_empty(), Ordering::Release);
        removed
    }

    /// Clears all retained traces immediately.
    pub fn clear(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.generation = guard.generation.saturating_add(1);
        self.generation.store(guard.generation, Ordering::Release);
        guard.flows.clear();
        guard.order.clear();
        guard.completed_order.clear();
        guard.active_flows = 0;
        guard.total_bytes = 0;
        self.has_entries.store(false, Ordering::Release);
    }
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

// =============================================================================
// Redaction & Sanitization
// =============================================================================

/// Sanitizes a host or IP string for safe trace display.
///
/// Strips any accidental scheme, userinfo (`user:pass@`), path, query string, or fragment,
/// and caps output length.
#[must_use]
pub fn sanitize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let without_scheme = trimmed.split_once("://").map_or(trimmed, |(_, rest)| rest);
    // Strip path/query/fragment before checking for `@` so `@` in a query never confuses host extraction.
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let host_part = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    truncate_utf8(host_part.trim(), MAX_SANITIZED_TEXT_BYTES)
}

/// Formats a sanitized `host:port` (or `[ipv6]:port`) destination without credentials or queries.
#[must_use]
pub fn sanitize_destination(host: &str, dst_ip: Option<IpAddr>, port: u16) -> String {
    let clean_host = sanitize_host(host);
    if !clean_host.is_empty() {
        if clean_host.parse::<std::net::Ipv6Addr>().is_ok() {
            return format!("[{clean_host}]:{port}");
        }
        return format!("{clean_host}:{port}");
    }
    match dst_ip {
        Some(IpAddr::V6(v6)) => format!("[{v6}]:{port}"),
        Some(IpAddr::V4(v4)) => format!("{v4}:{port}"),
        None => format!(":{port}"),
    }
}

/// Formats a sanitized upstream endpoint (`scheme://host:port`) omitting userinfo, paths, and queries.
#[must_use]
pub fn sanitize_upstream_endpoint(scheme: &str, host: &str, port: u16) -> String {
    let clean_host = sanitize_host(host);
    let bare = clean_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&clean_host);
    if bare.contains(':') {
        format!("{scheme}://[{bare}]:{port}")
    } else {
        format!("{scheme}://{bare}:{port}")
    }
}

/// Redacts credentials, URL userinfo, raw query strings, bearer/basic auth tokens, cookies,
/// and secret key-value pairs from arbitrary error or diagnostic text, and caps its byte length.
#[must_use]
pub fn sanitize_trace_text(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    // Replace control characters/newlines with spaces so multi-line headers/scripts cannot smuggle content.
    let normalized: String = input
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();

    let step1 = redact_urls(&normalized);
    let step2 = redact_auth_schemes(&step1);
    let step3 = redact_sensitive_kv(&step2);
    truncate_utf8(step3.trim(), MAX_SANITIZED_TEXT_BYTES)
}

fn redact_urls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(scheme_pos) = rest.find("://") {
        let prefix = &rest[..scheme_pos];
        let scheme_start = prefix
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
            .map_or(0, |idx| idx + 1);
        out.push_str(&rest[..scheme_start]);

        let url_slice = &rest[scheme_start..];
        let url_end = url_slice
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']'))
            .unwrap_or(url_slice.len());
        let raw_url = &url_slice[..url_end];
        out.push_str(&redact_single_url(raw_url));
        rest = &url_slice[url_end..];
    }
    out.push_str(rest);
    out
}

fn redact_single_url(url: &str) -> String {
    let Some((scheme, after_scheme)) = url.split_once("://") else {
        return url.to_owned();
    };
    let (without_frag, has_frag) = match after_scheme.split_once('#') {
        Some((before, _)) => (before, true),
        None => (after_scheme, false),
    };
    let (without_query, has_query) = match without_frag.split_once('?') {
        Some((before, _)) => (before, true),
        None => (without_frag, false),
    };
    let (authority, path) = match without_query.find('/') {
        Some(idx) => (&without_query[..idx], &without_query[idx..]),
        None => (without_query, ""),
    };
    let clean_authority = match authority.rsplit_once('@') {
        Some((_, host_port)) => format!("{REDACTED_TOKEN}@{host_port}"),
        None => authority.to_owned(),
    };
    let mut result = format!("{scheme}://{clean_authority}{path}");
    if has_query {
        result.push('?');
        result.push_str(REDACTED_TOKEN);
    } else if has_frag {
        result.push('#');
        result.push_str(REDACTED_TOKEN);
    }
    result
}

fn redact_auth_schemes(text: &str) -> String {
    let mut result = text.to_owned();
    for scheme in ["bearer ", "basic ", "digest ", "token "] {
        result = redact_after_prefix_case_insensitive(&result, scheme);
    }
    result
}

fn redact_after_prefix_case_insensitive(text: &str, prefix_lower: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find(prefix_lower) {
        let start = cursor + rel;
        // Require token boundary before the scheme keyword.
        if start > 0 {
            let prev = text.as_bytes()[start - 1] as char;
            if prev.is_ascii_alphanumeric() || prev == '_' || prev == '-' {
                out.push_str(&text[cursor..start + prefix_lower.len()]);
                cursor = start + prefix_lower.len();
                continue;
            }
        }
        let val_start = start + prefix_lower.len();
        out.push_str(&text[cursor..val_start]);
        let rest = &text[val_start..];
        let val_end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, ';' | ',' | '"' | '\'' | ')' | '}'))
            .unwrap_or(rest.len());
        if val_end > 0 {
            out.push_str(REDACTED_TOKEN);
        }
        cursor = val_start + val_end;
    }
    out.push_str(&text[cursor..]);
    out
}

fn redact_sensitive_kv(text: &str) -> String {
    const SENSITIVE_KEYS: &[&str] = &[
        "proxy-authorization",
        "authorization",
        "set-cookie",
        "cookie",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "password",
        "passwd",
        "secret",
        "token",
        "pass",
        "auth",
        "pwd",
    ];
    let mut current = text.to_owned();
    // Also strip any bare query fragments (`?foo=bar`) that appeared without a URL scheme.
    current = redact_bare_queries(&current);
    for key in SENSITIVE_KEYS {
        current = redact_key_values(&current, key);
    }
    current
}

fn redact_bare_queries(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'?' {
            let rest = &text[i + 1..];
            if rest.starts_with(REDACTED_TOKEN) {
                out.push('?');
                out.push_str(REDACTED_TOKEN);
                i += 1 + REDACTED_TOKEN.len();
                continue;
            }
            let end = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '>'))
                .unwrap_or(rest.len());
            if rest[..end].contains('=') {
                out.push('?');
                out.push_str(REDACTED_TOKEN);
                i += 1 + end;
                continue;
            }
        }
        let ch = text[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_key_values(text: &str, key_lower: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find(key_lower) {
        let start = cursor + rel;
        if start > 0 {
            let prev = text.as_bytes()[start - 1] as char;
            if prev.is_ascii_alphanumeric() || prev == '_' || prev == '-' {
                out.push_str(&text[cursor..start + key_lower.len()]);
                cursor = start + key_lower.len();
                continue;
            }
        }
        let after_key = start + key_lower.len();
        let tail = &text[after_key..];
        let trimmed_ws = tail.trim_start_matches(' ');
        let ws_len = tail.len() - trimmed_ws.len();
        let Some(sep) = trimmed_ws.chars().next().filter(|&c| c == '=' || c == ':') else {
            out.push_str(&text[cursor..after_key]);
            cursor = after_key;
            continue;
        };
        let sep_pos = after_key + ws_len + sep.len_utf8();
        let val_tail = &text[sep_pos..];
        let leading_ws = val_tail.len() - val_tail.trim_start_matches(' ').len();
        let val_start = sep_pos + leading_ws;
        out.push_str(&text[cursor..val_start]);

        let val_rest = &text[val_start..];
        let val_end = if sep == ':' && (key_lower == "cookie" || key_lower == "set-cookie") {
            val_rest.find(['\r', '\n', ',']).unwrap_or(val_rest.len())
        } else {
            val_rest
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '&' | ';' | ',' | '"' | '\'' | ')' | '}')
                })
                .unwrap_or(val_rest.len())
        };
        if val_end > 0 {
            out.push_str(REDACTED_TOKEN);
        }
        cursor = val_start + val_end;
    }
    out.push_str(&text[cursor..]);
    out
}

fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let suffix = "...";
    let keep = max_bytes.saturating_sub(suffix.len());
    let mut end = keep.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + suffix.len());
    out.push_str(&text[..end]);
    out.push_str(suffix);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_init(id: &str, host: &str) -> FlowMetadataInit {
        FlowMetadataInit {
            id: id.to_owned(),
            network: "tcp".to_owned(),
            inbound_type: "Socks5".to_owned(),
            inbound_name: String::new(),
            source: Some("127.0.0.1:50000".parse().unwrap()),
            host: host.to_owned(),
            dst_ip: None,
            dst_port: 443,
        }
    }

    #[test]
    fn disabled_by_default_and_never_invokes_builder_closure() {
        let store = ConnectionTraceStore::new_arc();
        assert!(!store.is_enabled());
        assert!(!is_active());

        let mut called = false;
        let guard = store.begin_flow(|| {
            called = true;
            test_init("flow-1", "example.test")
        });
        assert!(guard.is_none());
        assert!(!called);

        let mut stage_called = false;
        record_with(|| {
            stage_called = true;
            TraceStage::FirstReply { bytes: 1 }
        });
        assert!(!stage_called);
        assert_eq!(store.state().retained_flows, 0);
        assert_eq!(store.state().total_bytes, 0);
    }

    #[test]
    fn per_flow_caps_record_omissions_and_preserve_terminal_outcome() {
        let store = Arc::new(ConnectionTraceStore::new(ConnectionTraceConfig {
            enable: true,
            max_events_per_flow: 2,
            max_bytes_per_flow: 4096,
            max_flows: 8,
            max_total_bytes: 64 * 1024,
            retention_ttl: Duration::from_secs(60),
            max_active_lifetime: Duration::from_secs(60),
        }));
        let guard = store
            .begin_flow(|| test_init("flow-cap", "example.test"))
            .unwrap();
        for idx in 0..5 {
            guard.record(TraceStage::DialAttempt {
                attempt: idx + 1,
                adapter: "PROXY".to_owned(),
                network: "tcp",
                outcome: "error",
                duration_us: 100,
                chain: Vec::new(),
                remote_dst: None,
                error: Some("connection refused".to_owned()),
            });
        }
        guard.finish(
            FlowStatus::Failed,
            "dial_failed",
            Some("all attempts failed"),
            0,
            0,
        );

        let snap = store.get("flow-cap").unwrap();
        assert_eq!(snap.events.len(), 2);
        assert_eq!(snap.omitted_events, 3);
        assert!(snap.omitted_bytes > 0);
        assert!(snap.truncated);
        let terminal = snap.terminal.expect("terminal outcome must be preserved");
        assert_eq!(terminal.status, FlowStatus::Failed);
        assert_eq!(terminal.reason, "dial_failed");
        assert_eq!(terminal.error.as_deref(), Some("all attempts failed"));
    }

    #[test]
    fn per_flow_byte_cap_omits_large_events_and_keeps_terminal() {
        let store = Arc::new(ConnectionTraceStore::new(ConnectionTraceConfig {
            enable: true,
            max_events_per_flow: 64,
            max_bytes_per_flow: 200,
            max_flows: 8,
            max_total_bytes: 64 * 1024,
            retention_ttl: Duration::from_secs(60),
            max_active_lifetime: Duration::from_secs(60),
        }));
        let guard = store
            .begin_flow(|| test_init("flow-byte-cap", "example.test"))
            .unwrap();
        for i in 0..6 {
            guard.record(TraceStage::RuleMatch {
                mode: "rule",
                rule_index: Some(i),
                sub_rule: None,
                rule_type: Some("DOMAIN-SUFFIX".to_owned()),
                rule_payload: Some("very-long-domain-name.example.test".to_owned()),
                target: "PROXY".to_owned(),
                action: "pass",
            });
        }
        guard.finish(FlowStatus::Closed, "eof", None, 10, 20);
        let snap = store.get("flow-byte-cap").unwrap();
        assert!(snap.truncated);
        assert!(snap.omitted_events > 0);
        assert!(snap.omitted_bytes > 0);
        assert_eq!(snap.terminal.as_ref().unwrap().reason, "eof");
        assert_eq!(snap.terminal.as_ref().unwrap().download_bytes, 20);
    }

    #[test]
    fn eviction_ttl_expiry_and_reload_cleanup_reclaim_bytes() {
        let store = Arc::new(ConnectionTraceStore::new(ConnectionTraceConfig {
            enable: true,
            max_events_per_flow: 16,
            max_bytes_per_flow: 4096,
            max_flows: 2,
            max_total_bytes: 64 * 1024,
            retention_ttl: Duration::from_millis(25),
            max_active_lifetime: Duration::from_secs(60),
        }));

        let g1 = store.begin_flow(|| test_init("f1", "a.test")).unwrap();
        g1.finish(FlowStatus::Closed, "eof", None, 0, 0);
        let g2 = store.begin_flow(|| test_init("f2", "b.test")).unwrap();
        let g3 = store.begin_flow(|| test_init("f3", "c.test")).unwrap();

        // f1 (completed) is evicted first when f3 arrives under max_flows=2.
        assert!(store.get("f1").is_none());
        assert!(store.get("f2").is_some());
        assert!(store.get("f3").is_some());
        assert_eq!(store.state().evicted_flows, 1);

        // Close f2 and wait for TTL expiry.
        g2.finish(FlowStatus::Failed, "dial_failed", Some("refused"), 0, 0);
        std::thread::sleep(Duration::from_millis(40));
        assert!(store.prune_expired() >= 1);
        assert!(store.get("f2").is_none());
        assert!(store.get("f3").is_some());

        // Reload clears everything and invalidates stale active guard g3.
        store.reconfigure_on_reload(ConnectionTraceConfig::default());
        assert!(!store.is_enabled());
        assert_eq!(store.state().retained_flows, 0);
        assert_eq!(store.state().total_bytes, 0);
        assert_eq!(store.state().active_flows, 0);

        // Pre-reload guard finishing after reload must NOT re-insert or mutate post-reload state.
        g3.record(TraceStage::FirstReply { bytes: 64 });
        g3.finish(FlowStatus::Closed, "eof", None, 1, 2);
        assert_eq!(store.state().retained_flows, 0);
        assert_eq!(store.state().total_bytes, 0);
    }

    #[test]
    fn redacts_credentials_query_strings_headers_and_tokens() {
        let fixtures = [
            (
                "dial https://alice:supersecret@proxy.test:8443/api/v1?token=tok123&api_key=k99#frag failed",
                &["alice", "supersecret", "tok123", "k99", "frag"][..],
                &["https://[REDACTED]@proxy.test:8443/api/v1?[REDACTED]"][..],
            ),
            (
                "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secretpayload Cookie: session=abc123xyz",
                &["eyJhbGciOiJIUzI1NiJ9", "secretpayload", "abc123xyz"][..],
                &["[REDACTED]"][..],
            ),
            (
                "upstream error password=my-pass-123 secret=topsecret /search?q=private-history&user=bob",
                &["my-pass-123", "topsecret", "private-history", "bob"][..],
                &["[REDACTED]"][..],
            ),
            (
                "Proxy-Authorization: Basic dXNlcjpwYXNz",
                &["dXNlcjpwYXNz"][..],
                &["[REDACTED]"][..],
            ),
        ];

        for (raw, forbidden, expected) in fixtures {
            let cleaned = sanitize_trace_text(raw);
            for secret in forbidden {
                assert!(
                    !cleaned.contains(secret),
                    "leaked `{secret}` in sanitized output `{cleaned}` (from `{raw}`)"
                );
            }
            for needle in expected {
                assert!(
                    cleaned.contains(needle),
                    "expected `{needle}` in `{cleaned}` (from `{raw}`)"
                );
            }
        }

        assert_eq!(
            sanitize_host("https://user:pass@api.example.test:443/secret?token=1"),
            "api.example.test:443"
        );
        assert_eq!(
            sanitize_destination("user:pass@sub.example.test/path?x=1", None, 443),
            "sub.example.test:443"
        );
        assert_eq!(
            sanitize_upstream_endpoint("https", "user:pass@dns.example.test/dns-query?k=v", 443),
            "https://dns.example.test:443"
        );
    }

    #[test]
    fn enforce_budget_evicts_other_flows_when_protected_flow_is_oldest_active() {
        let store = Arc::new(ConnectionTraceStore::new(ConnectionTraceConfig {
            enable: true,
            max_events_per_flow: 32,
            max_bytes_per_flow: 4096,
            max_flows: 4,
            max_total_bytes: 64 * 1024,
            retention_ttl: Duration::from_secs(60),
            max_active_lifetime: Duration::from_secs(60),
        }));

        // f1 is at the very front of `order`, followed by f2.
        let g1 = store.begin_flow(|| test_init("f1", "oldest.test")).unwrap();
        let _g2 = store.begin_flow(|| test_init("f2", "newer.test")).unwrap();

        // Set budget just below two flows + 1 event so recording on f1 (protect_id = "f1")
        // must scan past f1 in `order` and evict f2 instead of breaking early.
        let two_flows_bytes = store.state().total_bytes;
        store
            .update_state(ConnectionTracePatch {
                max_total_bytes: Some(two_flows_bytes + 16),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(store.state().retained_flows, 2);

        g1.record(TraceStage::RuleMatch {
            mode: "rule",
            rule_index: Some(0),
            sub_rule: None,
            rule_type: Some("DOMAIN".to_owned()),
            rule_payload: Some("oldest.test".to_owned()),
            target: "PROXY".to_owned(),
            action: "match",
        });

        let st = store.state();
        assert_eq!(st.retained_flows, 1);
        assert!(st.total_bytes <= st.max_total_bytes);
        assert!(store.get("f1").is_some(), "protected oldest flow kept");
        assert!(
            store.get("f2").is_none(),
            "other active flow behind protect_id must be evicted"
        );
        assert_eq!(store.get("f1").unwrap().events.len(), 1);
    }

    #[test]
    fn enforce_budget_keeps_protected_completed_flow_eligible_for_terminated_first_eviction() {
        let store = Arc::new(ConnectionTraceStore::new(ConnectionTraceConfig {
            enable: true,
            max_events_per_flow: 32,
            max_bytes_per_flow: 4096,
            max_flows: 2,
            max_total_bytes: 64 * 1024,
            retention_ttl: Duration::from_secs(60),
            max_active_lifetime: Duration::from_secs(60),
        }));

        let g1 = store.begin_flow(|| test_init("f1", "done.test")).unwrap();
        let _g2 = store.begin_flow(|| test_init("f2", "active.test")).unwrap();

        // Tighten byte budget slightly below two flows + terminal outcome so finishing f1
        // enters `enforce_budget(Some("f1"))`, pops f1 from `completed_order`, and MUST
        // push f1 back onto `completed_order` rather than discarding it from that queue.
        let two_flows = store.state().total_bytes;
        store
            .update_state(ConnectionTracePatch {
                max_total_bytes: Some(two_flows + 1),
                ..Default::default()
            })
            .unwrap();
        g1.finish(
            FlowStatus::Failed,
            "dial_failed",
            Some("connection refused by upstream peer"),
            0,
            0,
        );
        // f2 was evicted during f1's finish due to tight byte budget; restore budget and add f2 + f3.
        store
            .update_state(ConnectionTracePatch {
                max_total_bytes: Some(64 * 1024),
                ..Default::default()
            })
            .unwrap();
        let _g2_new = store
            .begin_flow(|| test_init("f2b", "active2.test"))
            .unwrap();
        assert_eq!(store.state().retained_flows, 2);

        // Adding f3 under max_flows=2 must evict completed `f1` first, NOT active `f2b`.
        let _g3 = store
            .begin_flow(|| test_init("f3", "active3.test"))
            .unwrap();
        assert!(
            store.get("f1").is_none(),
            "previously protected completed flow must still be evicted before active flows"
        );
        assert!(
            store.get("f2b").is_some(),
            "active flow must survive when a completed flow is available to evict"
        );
        assert!(store.get("f3").is_some());
    }
}
