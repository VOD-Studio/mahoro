//! Bounded in-memory trace store, flow records, TTL pruning, and eviction budgets.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use time::OffsetDateTime;

use super::redaction::{sanitize_destination, sanitize_trace_text};
use super::task_local::FlowTraceGuard;
use super::types::{
    ConnectionTraceConfig, ConnectionTraceList, ConnectionTracePatch, ConnectionTraceStateSnapshot,
    FlowMetadataInit, FlowStatus, FlowTraceSnapshot, FlowTraceSummary, TerminalOutcome, TraceEvent,
    TraceStage,
};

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
    pub(super) generation: AtomicU64,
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

        Some(FlowTraceGuard::new(Arc::clone(self), id, generation, now))
    }

    pub(super) fn record_stage(
        &self,
        id: &str,
        generation: u64,
        started_at: Instant,
        mut stage: TraceStage,
    ) {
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

    pub(super) fn update_destination(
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

    pub(super) fn mark_tracker_attached(&self, id: &str, generation: u64, chains: &[String]) {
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
    pub(super) fn finish_flow(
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
