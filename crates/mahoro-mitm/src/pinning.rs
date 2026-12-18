//! SSL Pinning alert detection and opt-in, client-scoped Pinning Bypass tracking.
//!
//! When a downstream client rejects a Leaf Certificate with a TLS certificate-rejection alert
//! (`unknown_ca`, `bad_certificate`, or `certificate_unknown`), [`PinningTracker`] records the
//! event in a bounded ring buffer regardless of whether `auto_bypass` is enabled.
//!
//! Only when [`PinningConfig::auto_bypass`] is `true` do consecutive rejections from the same
//! canonical `(client_ip, host)` pair within [`PinningConfig::failure_window`] activate a
//! TTL-bounded Pinning Bypass entry. Bypassed flows fall back to Passthrough while continuing
//! to follow normal proxy routing rules, and other client IPs remain unaffected.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::AlertDescription;

use crate::BoxFuture;
use crate::cert::CertIdentity;
use crate::interceptor::{
    BoxBody, Interceptor, MitmEvent, RequestAction, RequestBodyAction, RequestContext,
    ResponseAction, ResponseBodyAction, WsStreamObserver,
};
use bytes::Bytes;

/// Default number of consecutive certificate-rejection alerts required to activate a bypass.
pub const DEFAULT_PINNING_THRESHOLD: u32 = 2;
/// Default sliding window in which consecutive rejections are counted (60 seconds).
pub const DEFAULT_PINNING_FAILURE_WINDOW: Duration = Duration::from_secs(60);
/// Default lifetime of an active client-scoped Pinning Bypass entry (10 minutes).
pub const DEFAULT_PINNING_BYPASS_TTL: Duration = Duration::from_secs(600);
/// Default maximum number of recent pinning events retained in memory.
pub const DEFAULT_PINNING_MAX_EVENTS: usize = 128;
/// Default maximum number of active Pinning Bypass entries retained in memory.
pub const DEFAULT_PINNING_MAX_BYPASSES: usize = 1024;
/// Default maximum number of tracked failure-counter keys retained in memory.
pub const DEFAULT_PINNING_MAX_FAILURE_KEYS: usize = 1024;

/// Returns the canonical TLS alert name when `alert` indicates client certificate rejection
/// consistent with SSL Pinning (`unknown_ca`, `bad_certificate`, or `certificate_unknown`).
#[must_use]
pub fn pinning_alert_name(alert: AlertDescription) -> Option<&'static str> {
    match alert {
        AlertDescription::UnknownCA => Some("unknown_ca"),
        AlertDescription::BadCertificate => Some("bad_certificate"),
        AlertDescription::CertificateUnknown => Some("certificate_unknown"),
        _ => None,
    }
}

/// Returns `true` when `alert` is a TLS certificate-rejection alert classified as SSL Pinning.
#[must_use]
pub fn is_pinning_alert(alert: AlertDescription) -> bool {
    pinning_alert_name(alert).is_some()
}

/// Configuration for [`PinningTracker`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinningConfig {
    /// Whether consecutive certificate-rejection alerts insert a `(client_ip, host)` bypass.
    ///
    /// Defaults to `false` so an uninstalled Root CA is never silently masked.
    pub auto_bypass: bool,
    /// Consecutive certificate-rejection alerts within `failure_window` before bypassing.
    ///
    /// Values of `0` are treated as `1`. Defaults to [`DEFAULT_PINNING_THRESHOLD`].
    pub threshold: u32,
    /// Window measured from the first rejection in the current streak.
    ///
    /// Defaults to [`DEFAULT_PINNING_FAILURE_WINDOW`].
    pub failure_window: Duration,
    /// Monotonic TTL of an activated Pinning Bypass entry.
    ///
    /// Defaults to [`DEFAULT_PINNING_BYPASS_TTL`].
    pub bypass_ttl: Duration,
    /// Maximum number of recent [`PinningEvent`]s kept in the ring buffer.
    ///
    /// Defaults to [`DEFAULT_PINNING_MAX_EVENTS`].
    pub max_events: usize,
    /// Maximum number of active Pinning Bypass entries kept concurrently.
    ///
    /// Defaults to [`DEFAULT_PINNING_MAX_BYPASSES`].
    pub max_bypasses: usize,
    /// Maximum number of `(client_ip, host)` failure counters tracked concurrently.
    ///
    /// Defaults to [`DEFAULT_PINNING_MAX_FAILURE_KEYS`].
    pub max_failure_keys: usize,
}

impl Default for PinningConfig {
    fn default() -> Self {
        Self {
            auto_bypass: false,
            threshold: DEFAULT_PINNING_THRESHOLD,
            failure_window: DEFAULT_PINNING_FAILURE_WINDOW,
            bypass_ttl: DEFAULT_PINNING_BYPASS_TTL,
            max_events: DEFAULT_PINNING_MAX_EVENTS,
            max_bypasses: DEFAULT_PINNING_MAX_BYPASSES,
            max_failure_keys: DEFAULT_PINNING_MAX_FAILURE_KEYS,
        }
    }
}

/// Snapshot of a detected SSL Pinning certificate-rejection alert.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinningEvent {
    /// Unix timestamp (seconds since epoch) when the alert was recorded.
    pub timestamp_unix_secs: u64,
    /// Canonical downstream client IP address, when known.
    pub client_ip: Option<IpAddr>,
    /// Normalized target hostname or canonical destination IP (empty if unavailable).
    pub host: String,
    /// Canonical TLS alert name (`unknown_ca`, `bad_certificate`, or `certificate_unknown`).
    pub alert: String,
    /// Whether this alert activated or refreshed a Pinning Bypass entry.
    pub bypass_activated: bool,
}

/// Snapshot of an active, unexpired client-scoped Pinning Bypass entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinningBypassEntry {
    /// Canonical downstream client IP address.
    pub client_ip: IpAddr,
    /// Normalized target hostname or canonical destination IP.
    pub host: String,
    /// Approximate wall-clock Unix timestamp (seconds since epoch) when the entry expires.
    pub expires_at_unix_secs: u64,
    /// Remaining whole seconds until expiration (computed from a monotonic clock).
    pub remaining_secs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct PinningKey {
    client_ip: IpAddr,
    host: String,
}

#[derive(Clone, Copy, Debug)]
struct FailureRecord {
    count: u32,
    first_failure: Instant,
}

#[derive(Clone, Copy, Debug)]
struct BypassRecord {
    expires_at: Instant,
    expires_at_unix_secs: u64,
}

#[derive(Default)]
struct PinningState {
    events: VecDeque<PinningEvent>,
    failures: HashMap<PinningKey, FailureRecord>,
    bypasses: HashMap<PinningKey, BypassRecord>,
}

/// Thread-safe, bounded tracker for SSL Pinning alerts and client-scoped Pinning Bypass entries.
///
/// Expiration checks use monotonic [`Instant`] timestamps so wall-clock adjustments cannot
/// extend or prematurely expire bypass entries.
pub struct PinningTracker {
    config: PinningConfig,
    state: Mutex<PinningState>,
}

impl fmt::Debug for PinningTracker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f.debug_struct("PinningTracker")
            .field("config", &self.config)
            .field("events_len", &state.events.len())
            .field("failures_len", &state.failures.len())
            .field("bypasses_len", &state.bypasses.len())
            .finish()
    }
}

impl PinningTracker {
    /// Creates a new [`PinningTracker`] with the given configuration.
    #[must_use]
    pub fn new(config: PinningConfig) -> Self {
        Self {
            config,
            state: Mutex::new(PinningState::default()),
        }
    }

    /// Returns the active [`PinningConfig`].
    #[must_use]
    pub fn config(&self) -> &PinningConfig {
        &self.config
    }

    /// Returns `true` when automatic Pinning Bypass is enabled.
    #[must_use]
    pub fn auto_bypass_enabled(&self) -> bool {
        self.config.auto_bypass
    }

    /// Records a downstream TLS handshake failure carrying `alert`.
    ///
    /// Returns `None` when `alert` is not classified as a pinning alert. Otherwise always records
    /// a [`PinningEvent`] (even when `auto_bypass` is `false`) and returns it so the caller can
    /// emit a structured warning log.
    pub fn record_handshake_failure(
        &self,
        client_ip: Option<IpAddr>,
        host: &str,
        alert: AlertDescription,
    ) -> Option<PinningEvent> {
        let alert_name = pinning_alert_name(alert)?;
        let canonical_ip = client_ip.map(|ip| ip.to_canonical());
        let normalized_host = normalize_host(host);
        let now = Instant::now();
        let now_unix = current_unix_secs();

        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let mut bypass_activated = false;
        if self.config.auto_bypass
            && let Some(ip) = canonical_ip
            && !normalized_host.is_empty()
        {
            let key = PinningKey {
                client_ip: ip,
                host: normalized_host.clone(),
            };
            let threshold = self.config.threshold.max(1);
            let next_count = update_failure_counter(
                &mut state.failures,
                &key,
                now,
                self.config.failure_window,
                self.config.max_failure_keys,
            );
            if next_count >= threshold {
                state.failures.remove(&key);
                if self.config.max_bypasses > 0 && !self.config.bypass_ttl.is_zero() {
                    let expires_at = now + self.config.bypass_ttl;
                    let expires_at_unix_secs =
                        now_unix.saturating_add(self.config.bypass_ttl.as_secs());
                    insert_bypass(
                        &mut state.bypasses,
                        key,
                        BypassRecord {
                            expires_at,
                            expires_at_unix_secs,
                        },
                        now,
                        self.config.max_bypasses,
                    );
                    bypass_activated = true;
                }
            }
        }

        let event = PinningEvent {
            timestamp_unix_secs: now_unix,
            client_ip: canonical_ip,
            host: normalized_host,
            alert: alert_name.to_owned(),
            bypass_activated,
        };

        if self.config.max_events > 0 {
            if state.events.len() >= self.config.max_events {
                state.events.pop_front();
            }
            state.events.push_back(event.clone());
        }

        Some(event)
    }

    /// Resets the consecutive failure streak for `(client_ip, host)` after a successful handshake.
    pub fn record_handshake_success(&self, client_ip: Option<IpAddr>, host: &str) {
        if !self.config.auto_bypass {
            return;
        }
        let Some(ip) = client_ip else {
            return;
        };
        let normalized_host = normalize_host(host);
        if normalized_host.is_empty() {
            return;
        }
        let key = PinningKey {
            client_ip: ip.to_canonical(),
            host: normalized_host,
        };
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.failures.remove(&key);
    }

    /// Returns `true` when `(client_ip, host)` has an active, unexpired Pinning Bypass entry.
    ///
    /// Lazily removes an expired entry when encountered.
    #[must_use]
    pub fn is_bypassed(&self, client_ip: IpAddr, host: &str) -> bool {
        if !self.config.auto_bypass {
            return false;
        }
        let normalized_host = normalize_host(host);
        if normalized_host.is_empty() {
            return false;
        }
        let key = PinningKey {
            client_ip: client_ip.to_canonical(),
            host: normalized_host,
        };
        let now = Instant::now();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match state.bypasses.get(&key) {
            Some(record) if record.expires_at > now => true,
            Some(_) => {
                state.bypasses.remove(&key);
                false
            }
            None => false,
        }
    }

    /// Returns recent pinning events in **newest-first** order.
    #[must_use]
    pub fn recent_events(&self) -> Vec<PinningEvent> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.events.iter().rev().cloned().collect()
    }

    /// Prunes expired bypasses and returns all active entries sorted by `(expires_at, client_ip, host)`.
    #[must_use]
    pub fn active_bypasses(&self) -> Vec<PinningBypassEntry> {
        let now = Instant::now();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.bypasses.retain(|_, record| record.expires_at > now);
        let mut entries: Vec<(Instant, PinningBypassEntry)> = state
            .bypasses
            .iter()
            .map(|(key, record)| {
                let remaining_secs = record.expires_at.saturating_duration_since(now).as_secs();
                (
                    record.expires_at,
                    PinningBypassEntry {
                        client_ip: key.client_ip,
                        host: key.host.clone(),
                        expires_at_unix_secs: record.expires_at_unix_secs,
                        remaining_secs,
                    },
                )
            })
            .collect();
        entries.sort_by(|(exp_a, a), (exp_b, b)| {
            exp_a
                .cmp(exp_b)
                .then_with(|| a.client_ip.cmp(&b.client_ip))
                .then_with(|| a.host.cmp(&b.host))
        });
        entries.into_iter().map(|(_, entry)| entry).collect()
    }

    /// Clears all active Pinning Bypass entries and failure counters while retaining event history.
    pub fn clear_bypasses(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.bypasses.clear();
        state.failures.clear();
    }

    /// Clears all active Pinning Bypass entries, failure counters, and recorded event history.
    pub fn clear_all(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.bypasses.clear();
        state.failures.clear();
        state.events.clear();
    }
}

type PinningCallback = Arc<dyn Fn(&PinningEvent) + Send + Sync>;

/// [`Interceptor`] decorator that feeds TLS handshake outcomes into a [`PinningTracker`]
/// before forwarding all callbacks to an inner [`Interceptor`].
pub struct PinningInterceptor {
    inner: Arc<dyn Interceptor>,
    tracker: Arc<PinningTracker>,
    on_pinning: Option<PinningCallback>,
}

impl fmt::Debug for PinningInterceptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinningInterceptor")
            .field("tracker", &self.tracker)
            .field("has_callback", &self.on_pinning.is_some())
            .finish_non_exhaustive()
    }
}

impl PinningInterceptor {
    /// Wraps `inner` and reports handshake lifecycle events to `tracker`.
    #[must_use]
    pub fn new(inner: Arc<dyn Interceptor>, tracker: Arc<PinningTracker>) -> Self {
        Self {
            inner,
            tracker,
            on_pinning: None,
        }
    }

    /// Attaches a synchronous callback invoked whenever a pinning alert is recorded.
    #[must_use]
    pub fn with_callback(
        mut self,
        callback: impl Fn(&PinningEvent) + Send + Sync + 'static,
    ) -> Self {
        self.on_pinning = Some(Arc::new(callback));
        self
    }

    /// Returns the underlying [`PinningTracker`].
    #[must_use]
    pub fn tracker(&self) -> &Arc<PinningTracker> {
        &self.tracker
    }
}

impl Interceptor for PinningInterceptor {
    fn on_request<'a>(
        &'a self,
        ctx: &'a RequestContext,
        req: &'a mut http::Request<()>,
    ) -> BoxFuture<'a, RequestAction> {
        self.inner.on_request(ctx, req)
    }

    fn on_request_body<'a>(
        &'a self,
        ctx: &'a RequestContext,
        req: &'a mut http::Request<()>,
        body: &'a mut Bytes,
    ) -> BoxFuture<'a, RequestBodyAction> {
        self.inner.on_request_body(ctx, req, body)
    }

    fn on_response<'a>(
        &'a self,
        ctx: &'a RequestContext,
        resp: &'a mut http::Response<()>,
    ) -> BoxFuture<'a, ResponseAction> {
        self.inner.on_response(ctx, resp)
    }

    fn on_response_body<'a>(
        &'a self,
        ctx: &'a RequestContext,
        resp: &'a mut http::Response<()>,
        body: &'a mut Bytes,
    ) -> BoxFuture<'a, ResponseBodyAction> {
        self.inner.on_response_body(ctx, resp, body)
    }

    fn on_short_circuit(
        &self,
        ctx: &RequestContext,
        req: &http::Request<()>,
        resp: &mut http::Response<BoxBody>,
    ) {
        self.inner.on_short_circuit(ctx, req, resp);
    }

    fn on_request_dropped(&self, ctx: &RequestContext, req: &http::Request<()>) {
        self.inner.on_request_dropped(ctx, req);
    }

    fn tap_request_body(
        &self,
        ctx: &RequestContext,
        req: &http::Request<()>,
        body: BoxBody,
    ) -> BoxBody {
        self.inner.tap_request_body(ctx, req, body)
    }

    fn tap_response_body(&self, ctx: &RequestContext, resp: &mut http::Response<BoxBody>) {
        self.inner.tap_response_body(ctx, resp);
    }

    fn on_upstream_error(
        &self,
        ctx: &RequestContext,
        req: &http::Request<()>,
        error: &crate::MitmError,
    ) {
        self.inner.on_upstream_error(ctx, req, error);
    }

    fn on_websocket_upgrade(
        &self,
        ctx: &RequestContext,
        req: &http::Request<()>,
        resp: &http::Response<()>,
    ) -> Option<Arc<dyn WsStreamObserver>> {
        self.inner.on_websocket_upgrade(ctx, req, resp)
    }

    fn on_event(&self, event: MitmEvent) {
        match &event {
            MitmEvent::HandshakeFailed {
                client_addr,
                identity,
                alert: Some(alert),
                ..
            } => {
                let host = identity
                    .as_ref()
                    .map(CertIdentity::as_display_string)
                    .unwrap_or_default();
                if let Some(pinning_event) = self.tracker.record_handshake_failure(
                    client_addr.map(|addr| addr.ip()),
                    &host,
                    *alert,
                ) && let Some(callback) = &self.on_pinning
                {
                    callback(&pinning_event);
                }
            }
            MitmEvent::HandshakeSucceeded {
                client_addr,
                identity,
                ..
            } => {
                let host = identity.as_display_string();
                self.tracker
                    .record_handshake_success(client_addr.map(|addr| addr.ip()), &host);
            }
            _ => {}
        }
        self.inner.on_event(event);
    }
}

fn normalize_host(host: &str) -> String {
    CertIdentity::from_host_or_ip(Some(host), None)
        .map(|id| id.as_display_string())
        .unwrap_or_default()
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn update_failure_counter(
    failures: &mut HashMap<PinningKey, FailureRecord>,
    key: &PinningKey,
    now: Instant,
    window: Duration,
    max_keys: usize,
) -> u32 {
    if let Some(record) = failures.get_mut(key) {
        if now.saturating_duration_since(record.first_failure) <= window {
            record.count = record.count.saturating_add(1);
            return record.count;
        }
        record.count = 1;
        record.first_failure = now;
        return 1;
    }

    if max_keys == 0 {
        return 1;
    }

    if failures.len() >= max_keys {
        failures.retain(|_, record| now.saturating_duration_since(record.first_failure) <= window);
    }
    if failures.len() >= max_keys
        && let Some(oldest_key) = failures
            .iter()
            .min_by_key(|(_, record)| record.first_failure)
            .map(|(k, _)| k.clone())
    {
        failures.remove(&oldest_key);
    }

    failures.insert(
        key.clone(),
        FailureRecord {
            count: 1,
            first_failure: now,
        },
    );
    1
}

fn insert_bypass(
    bypasses: &mut HashMap<PinningKey, BypassRecord>,
    key: PinningKey,
    record: BypassRecord,
    now: Instant,
    max_bypasses: usize,
) {
    if !bypasses.contains_key(&key) {
        if bypasses.len() >= max_bypasses {
            bypasses.retain(|_, existing| existing.expires_at > now);
        }
        if bypasses.len() >= max_bypasses
            && let Some(earliest_key) = bypasses
                .iter()
                .min_by_key(|(_, existing)| existing.expires_at)
                .map(|(k, _)| k.clone())
        {
            bypasses.remove(&earliest_key);
        }
    }
    bypasses.insert(key, record);
}
