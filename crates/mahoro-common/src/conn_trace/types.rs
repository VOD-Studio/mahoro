//! Configuration, stage variants, event records, and snapshot DTOs for connection tracing.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use serde::Serialize;
use time::OffsetDateTime;

use super::redaction::{MAX_DNS_TRACE_IPS, sanitize_host, sanitize_trace_text};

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

/// Configuration bounds for [`super::ConnectionTraceStore`].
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
    pub(super) fn sanitize(&mut self) {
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

    pub(super) fn estimated_bytes(&self) -> usize {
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
    pub(super) fn estimated_bytes(&self) -> usize {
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
    pub(super) fn estimated_bytes(&self) -> usize {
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
