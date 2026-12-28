//! Opt-in, dual-bounded in-memory traffic capture store, record model, and query engine.
//!
//! Enforces strict hard limits on entry count (`max_entries`), approximate heap memory
//! (`max_memory`), per-message body bytes (`max_body_size`), and WebSocket frame capture
//! (`max_ws_frames`) with deterministic FIFO eviction and non-blocking broadcast events.

pub mod har;
pub mod tap;
pub use har::{HarExportOptions, export_har, export_har_string};
pub use tap::{CaptureInterceptor, TapBody, TappedBodyResult};

use std::collections::VecDeque;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use serde::Serialize;
use time::OffsetDateTime;
use tokio::sync::broadcast;

use crate::codec::{ContentEncoding, decode_encodings};
use crate::matcher::HostPortMatcher;
use crate::rewrite::{CompiledRegex, StatusFilter};

/// Default maximum number of captured transactions retained in the ring buffer.
pub const DEFAULT_CAPTURE_MAX_ENTRIES: usize = 1000;
/// Default maximum approximate heap memory budget for captured traffic (64 MiB).
pub const DEFAULT_CAPTURE_MAX_MEMORY: usize = 64 * 1024 * 1024;
/// Default maximum stored body bytes per request/response message (256 KiB).
pub const DEFAULT_CAPTURE_MAX_BODY_SIZE: usize = 256 * 1024;
/// Default maximum captured WebSocket frames per upgraded connection.
pub const DEFAULT_CAPTURE_MAX_WS_FRAMES: usize = 256;
/// Default maximum captured payload bytes per individual WebSocket frame (64 KiB).
pub const DEFAULT_CAPTURE_MAX_WS_FRAME_BYTES: usize = 64 * 1024;
/// Default bounded capacity of the live [`CaptureEvent`] broadcast channel.
pub const DEFAULT_CAPTURE_BROADCAST_CAPACITY: usize = 256;
/// Replacement string written over redacted header/cookie values.
pub const REDACTED_VALUE: &str = "[REDACTED]";

/// Configuration controlling [`CaptureStore`] bounds, filtering, and redaction.
#[derive(Clone, Debug)]
pub struct CaptureConfig {
    /// Initial live recording state (`true` records incoming traffic; runtime toggleable).
    pub recording: bool,
    /// Hard maximum number of retained entries (FIFO eviction when exceeded).
    pub max_entries: usize,
    /// Hard maximum approximate heap bytes across all retained entries.
    pub max_memory: usize,
    /// Maximum stored payload bytes per request/response body (excess is truncated).
    pub max_body_size: usize,
    /// Maximum captured WebSocket frames per upgraded connection.
    pub max_ws_frames: usize,
    /// Maximum stored bytes per individual WebSocket frame payload.
    pub max_ws_frame_bytes: usize,
    /// Whether plaintext `http-engine:` transactions are captured alongside TLS MITM.
    pub include_plaintext: bool,
    /// Optional hostname/port matcher scoping captured targets (`None` captures all).
    pub hostname_matcher: Option<Arc<HostPortMatcher>>,
    /// Header names (normalized lowercase) whose values are replaced with `[REDACTED]`
    /// before entering storage.
    pub redact_headers: Vec<String>,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            recording: true,
            max_entries: DEFAULT_CAPTURE_MAX_ENTRIES,
            max_memory: DEFAULT_CAPTURE_MAX_MEMORY,
            max_body_size: DEFAULT_CAPTURE_MAX_BODY_SIZE,
            max_ws_frames: DEFAULT_CAPTURE_MAX_WS_FRAMES,
            max_ws_frame_bytes: DEFAULT_CAPTURE_MAX_WS_FRAME_BYTES,
            include_plaintext: true,
            hostname_matcher: None,
            redact_headers: Vec::new(),
        }
    }
}

/// Lifecycle state of a captured HTTP/WebSocket transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", content = "error", rename_all = "snake_case")]
pub enum CaptureStatus {
    /// Request started; awaiting upstream response or body completion.
    Pending,
    /// Request and response completed normally.
    Completed,
    /// Answered locally before upstream dialing (e.g. M2 rewrite/Map Local or script).
    ShortCircuited,
    /// Upstream dial, TLS handshake, or HTTP exchange failed.
    Failed(String),
    /// Upgraded to a `101 Switching Protocols` WebSocket tunnel.
    WebSocket,
}

/// Per-transaction timing measurements in milliseconds.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct CaptureTimings {
    /// Upstream TCP connect time, when measured.
    pub connect_ms: Option<f64>,
    /// Upstream TLS handshake time, when measured.
    pub tls_ms: Option<f64>,
    /// Time from request receipt to response headers.
    pub ttfb_ms: Option<f64>,
    /// Total time from request receipt to body EOF / completion.
    pub total_ms: Option<f64>,
}

/// Bounded body capture descriptor plus stored prefix bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CapturedBody {
    /// Stored prefix bytes (`<= max_body_size`).
    pub data: Bytes,
    /// Total wire bytes observed on the stream (may exceed `data.len()` when truncated).
    pub total_bytes: u64,
    /// `true` when the wire stream exceeded `max_body_size` and only a prefix was stored.
    pub truncated: bool,
    /// Captured `Content-Type` header value, if present.
    pub content_type: Option<String>,
    /// Captured `Content-Encoding` header value, if present.
    pub content_encoding: Option<String>,
}

impl CapturedBody {
    /// Returns the lightweight metadata descriptor serialized in detail endpoints.
    #[must_use]
    pub fn descriptor(&self) -> CapturedBodyDescriptor {
        CapturedBodyDescriptor {
            stored_bytes: self.data.len(),
            total_bytes: self.total_bytes,
            truncated: self.truncated,
            content_type: self.content_type.clone(),
            content_encoding: self.content_encoding.clone(),
        }
    }

    fn enforce_cap(&mut self, max_bytes: usize) {
        let orig_len = self.data.len() as u64;
        if self.total_bytes < orig_len {
            self.total_bytes = orig_len;
        }
        if self.data.len() > max_bytes {
            self.data = self.data.slice(0..max_bytes);
            self.truncated = true;
        }
    }

    fn estimated_bytes(&self) -> usize {
        self.data.len()
            + self.content_type.as_ref().map_or(0, String::len)
            + self.content_encoding.as_ref().map_or(0, String::len)
    }

    /// Decodes the stored body bytes transparently using `content_encoding` when encoded.
    ///
    /// Returns `Ok(decoded_bytes)` on success or falls back gracefully on invalid/unsupported encoding.
    pub fn decode(
        &self,
        max_decompressed_bytes: usize,
    ) -> Result<Vec<u8>, crate::codec::CodecError> {
        let Some(enc_header) = &self.content_encoding else {
            return Ok(self.data.to_vec());
        };
        let encodings = parse_encoding_tokens(enc_header)?;
        if encodings.is_empty() || self.data.is_empty() {
            return Ok(self.data.to_vec());
        }
        decode_encodings(self.data.as_ref(), &encodings, max_decompressed_bytes)
    }
}

/// Serializable body descriptor omitting raw payload bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CapturedBodyDescriptor {
    pub stored_bytes: usize,
    pub total_bytes: u64,
    pub truncated: bool,
    pub content_type: Option<String>,
    pub content_encoding: Option<String>,
}

/// Direction of a captured WebSocket frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WsDirection {
    /// Client -> Server frame.
    Send,
    /// Server -> Client frame.
    Receive,
}

/// Bounded record of a single RFC 6455 WebSocket frame observed on an upgraded connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedWsFrame {
    pub direction: WsDirection,
    pub opcode: u8,
    pub fin: bool,
    pub timestamp_unix_ms: i64,
    pub payload: Bytes,
    pub total_bytes: u64,
    pub truncated: bool,
}

impl CapturedWsFrame {
    fn enforce_cap(&mut self, max_bytes: usize) {
        let orig_len = self.payload.len() as u64;
        if self.total_bytes < orig_len {
            self.total_bytes = orig_len;
        }
        if self.payload.len() > max_bytes {
            self.payload = self.payload.slice(0..max_bytes);
            self.truncated = true;
        }
    }

    fn estimated_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.payload.len()
    }
}

/// Complete captured HTTP/HTTPS/WebSocket transaction stored in [`CaptureStore`].
#[derive(Clone, Debug)]
pub struct CaptureEntry {
    pub id: u64,
    pub connection_id: u64,
    pub started_at_unix_ms: i64,
    pub timings: CaptureTimings,
    pub client_addr: Option<SocketAddr>,
    pub server_ip: Option<IpAddr>,
    pub host: String,
    pub port: u16,
    pub is_tls: bool,
    pub sni: Option<String>,
    pub http_version: String,
    pub method: String,
    pub original_url: String,
    pub effective_url: String,
    pub rule_tags: Vec<String>,
    pub short_circuited: bool,
    pub replayed_from: Option<u64>,
    pub request_headers: Vec<(String, String)>,
    pub request_body: CapturedBody,
    pub response_status: Option<u16>,
    pub response_reason: Option<String>,
    pub response_headers: Vec<(String, String)>,
    pub response_body: CapturedBody,
    pub ws_frames: Vec<CapturedWsFrame>,
    pub ws_frames_dropped: u64,
    pub status: CaptureStatus,
}

impl Default for CaptureEntry {
    fn default() -> Self {
        Self {
            id: 0,
            connection_id: 0,
            started_at_unix_ms: current_unix_ms(),
            timings: CaptureTimings::default(),
            client_addr: None,
            server_ip: None,
            host: String::new(),
            port: 0,
            is_tls: false,
            sni: None,
            http_version: "HTTP/1.1".to_owned(),
            method: "GET".to_owned(),
            original_url: String::new(),
            effective_url: String::new(),
            rule_tags: Vec::new(),
            short_circuited: false,
            replayed_from: None,
            request_headers: Vec::new(),
            request_body: CapturedBody::default(),
            response_status: None,
            response_reason: None,
            response_headers: Vec::new(),
            response_body: CapturedBody::default(),
            ws_frames: Vec::new(),
            ws_frames_dropped: 0,
            status: CaptureStatus::Pending,
        }
    }
}

impl CaptureEntry {
    /// Formats `started_at_unix_ms` as an RFC 3339 / ISO-8601 UTC timestamp string.
    #[must_use]
    pub fn started_at_iso8601(&self) -> String {
        format_unix_ms_iso8601(self.started_at_unix_ms)
    }

    /// Builds a lightweight [`CaptureSummary`] omitting raw body payloads and header lists.
    #[must_use]
    pub fn summary(&self) -> CaptureSummary {
        CaptureSummary {
            id: self.id,
            connection_id: self.connection_id,
            started_at: self.started_at_iso8601(),
            started_at_unix_ms: self.started_at_unix_ms,
            method: self.method.clone(),
            host: self.host.clone(),
            port: self.port,
            is_tls: self.is_tls,
            original_url: self.original_url.clone(),
            effective_url: self.effective_url.clone(),
            http_version: self.http_version.clone(),
            status: self.status.clone(),
            response_status: self.response_status,
            content_type: self.response_body.content_type.clone(),
            request_body_size: self.request_body.total_bytes,
            response_body_size: self.response_body.total_bytes,
            short_circuited: self.short_circuited,
            rule_tags: self.rule_tags.clone(),
            replayed_from: self.replayed_from,
            timings: self.timings.clone(),
            ws_frame_count: self.ws_frames.len(),
        }
    }

    /// Estimates approximate heap bytes occupied by this entry for `max_memory` accounting.
    #[must_use]
    pub fn estimated_memory_bytes(&self) -> usize {
        let mut total = std::mem::size_of::<Self>()
            + self.host.len()
            + self.sni.as_ref().map_or(0, String::len)
            + self.http_version.len()
            + self.method.len()
            + self.original_url.len()
            + self.effective_url.len()
            + self.response_reason.as_ref().map_or(0, String::len);
        for tag in &self.rule_tags {
            total += std::mem::size_of::<String>() + tag.len();
        }
        for (k, v) in &self.request_headers {
            total += std::mem::size_of::<(String, String)>() + k.len() + v.len();
        }
        for (k, v) in &self.response_headers {
            total += std::mem::size_of::<(String, String)>() + k.len() + v.len();
        }
        total += self.request_body.estimated_bytes();
        total += self.response_body.estimated_bytes();
        for frame in &self.ws_frames {
            total += frame.estimated_bytes();
        }
        if let CaptureStatus::Failed(msg) = &self.status {
            total += msg.len();
        }
        total
    }

    fn apply_redaction(&mut self, redact_headers: &[String]) {
        if redact_headers.is_empty() {
            return;
        }
        scrub_headers(&mut self.request_headers, redact_headers);
        scrub_headers(&mut self.response_headers, redact_headers);
    }

    fn enforce_caps(
        &mut self,
        max_body_size: usize,
        max_ws_frames: usize,
        max_ws_frame_bytes: usize,
    ) {
        self.request_body.enforce_cap(max_body_size);
        self.response_body.enforce_cap(max_body_size);
        if self.ws_frames.len() > max_ws_frames {
            let overflow = self.ws_frames.len() - max_ws_frames;
            self.ws_frames.truncate(max_ws_frames);
            self.ws_frames_dropped = self.ws_frames_dropped.saturating_add(overflow as u64);
        }
        for frame in &mut self.ws_frames {
            frame.enforce_cap(max_ws_frame_bytes);
        }
    }
}

fn scrub_headers(headers: &mut [(String, String)], redact_headers: &[String]) {
    for (name, value) in headers {
        if redact_headers
            .iter()
            .any(|target| name.eq_ignore_ascii_case(target))
        {
            *value = REDACTED_VALUE.to_owned();
        }
    }
}

/// Lightweight summary returned by list endpoints and live WebSocket streams.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CaptureSummary {
    pub id: u64,
    pub connection_id: u64,
    pub started_at: String,
    pub started_at_unix_ms: i64,
    pub method: String,
    pub host: String,
    pub port: u16,
    pub is_tls: bool,
    pub original_url: String,
    pub effective_url: String,
    pub http_version: String,
    pub status: CaptureStatus,
    pub response_status: Option<u16>,
    pub content_type: Option<String>,
    pub request_body_size: u64,
    pub response_body_size: u64,
    pub short_circuited: bool,
    pub rule_tags: Vec<String>,
    pub replayed_from: Option<u64>,
    pub timings: CaptureTimings,
    pub ws_frame_count: usize,
}

/// Live notification published over [`CaptureStore`]'s bounded broadcast channel.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "type", content = "entry", rename_all = "snake_case")]
pub enum CaptureEvent {
    Started(CaptureSummary),
    Updated(CaptureSummary),
    Completed(CaptureSummary),
}

impl CaptureEvent {
    /// Returns the summary carried by this event.
    #[must_use]
    pub fn summary(&self) -> &CaptureSummary {
        match self {
            Self::Started(s) | Self::Updated(s) | Self::Completed(s) => s,
        }
    }
}

/// Event kind emitted when updating an entry in [`CaptureStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureUpdateKind {
    /// Do not publish a broadcast event.
    Silent,
    /// Publish [`CaptureEvent::Updated`].
    Updated,
    /// Publish [`CaptureEvent::Completed`].
    Completed,
}

/// Snapshot of [`CaptureStore`] runtime state and memory accounting metrics.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CaptureStateSnapshot {
    pub recording: bool,
    pub entry_count: usize,
    pub memory_bytes: usize,
    pub evicted_count: u64,
    pub max_entries: usize,
    pub max_memory: usize,
    pub max_body_size: usize,
    pub max_ws_frames: usize,
}

/// URL predicate supporting either regex or case-insensitive substring matching.
#[derive(Debug)]
pub enum UrlFilter {
    Regex(CompiledRegex),
    Substring(String),
}

impl UrlFilter {
    /// Builds a [`UrlFilter`] from `raw`: compiles as case-insensitive regex if valid,
    /// falling back to a literal case-insensitive substring match otherwise.
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        let case_insensitive = format!("(?i){trimmed}");
        match CompiledRegex::compile(&case_insensitive) {
            Ok(re) => Self::Regex(re),
            Err(_) => Self::Substring(trimmed.to_ascii_lowercase()),
        }
    }

    /// Returns `true` when `url` matches this filter.
    #[must_use]
    pub fn matches(&self, url: &str) -> bool {
        match self {
            Self::Regex(re) => re.is_match(url),
            Self::Substring(needle) => url.to_ascii_lowercase().contains(needle),
        }
    }
}

/// Structured filter & pagination query evaluated over [`CaptureStore`] entries and live events.
#[derive(Debug, Default)]
pub struct CaptureFilter {
    /// Case-insensitive host filter (exact domain, subdomain suffix, or `*.domain` pattern).
    pub host: Option<String>,
    /// Case-insensitive exact HTTP method filter (e.g. `"GET"`, `"POST"`).
    pub method: Option<String>,
    /// Exact code (`200`), class (`2xx`), or range (`400-499`) response status filter.
    pub status: Option<StatusFilter>,
    /// Case-insensitive substring matched against response `Content-Type`.
    pub content_type: Option<String>,
    /// Regex or case-insensitive substring matched against `original_url` or `effective_url`.
    pub url: Option<UrlFilter>,
    /// Filter by pre-dial short-circuit status.
    pub short_circuited: Option<bool>,
    /// Return only entries with `id > since_id`.
    pub since_id: Option<u64>,
    /// Return only entries with `id < before_id`.
    pub before_id: Option<u64>,
    /// Maximum number of entries to return (`None` = unbounded).
    pub limit: Option<usize>,
    /// Case-insensitive full-text search across URL, headers, tags, and decoded UTF-8 bodies.
    pub q: Option<String>,
}

impl CaptureFilter {
    /// Evaluates the filter against a lightweight [`CaptureSummary`] (used for live WS events).
    #[must_use]
    pub fn matches_summary(&self, summary: &CaptureSummary) -> bool {
        if !self.matches_common(
            summary.id,
            &summary.host,
            &summary.method,
            summary.response_status,
            summary.content_type.as_deref(),
            &summary.original_url,
            &summary.effective_url,
            summary.short_circuited,
        ) {
            return false;
        }
        if let Some(q) = self.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let needle = q.to_ascii_lowercase();
            let in_summary = contains_ascii_ci(&summary.original_url, &needle)
                || contains_ascii_ci(&summary.effective_url, &needle)
                || contains_ascii_ci(&summary.host, &needle)
                || contains_ascii_ci(&summary.method, &needle)
                || summary
                    .rule_tags
                    .iter()
                    .any(|tag| contains_ascii_ci(tag, &needle));
            if !in_summary {
                return false;
            }
        }
        true
    }

    /// Evaluates the filter against a full [`CaptureEntry`], including headers and
    /// transparently decoded UTF-8 request/response bodies for full-text `q` search.
    #[must_use]
    pub fn matches_entry(&self, entry: &CaptureEntry, max_decode_bytes: usize) -> bool {
        if !self.matches_common(
            entry.id,
            &entry.host,
            &entry.method,
            entry.response_status,
            entry.response_body.content_type.as_deref(),
            &entry.original_url,
            &entry.effective_url,
            entry.short_circuited,
        ) {
            return false;
        }
        if let Some(q) = self.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let needle = q.to_ascii_lowercase();
            if !entry_matches_full_text(entry, &needle, max_decode_bytes) {
                return false;
            }
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn matches_common(
        &self,
        id: u64,
        host: &str,
        method: &str,
        response_status: Option<u16>,
        content_type: Option<&str>,
        original_url: &str,
        effective_url: &str,
        short_circuited: bool,
    ) -> bool {
        if let Some(since_id) = self.since_id
            && id <= since_id
        {
            return false;
        }
        if let Some(before_id) = self.before_id
            && id >= before_id
        {
            return false;
        }
        if let Some(expected_sc) = self.short_circuited
            && short_circuited != expected_sc
        {
            return false;
        }
        if let Some(expected_method) = self
            .method
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !method.eq_ignore_ascii_case(expected_method)
        {
            return false;
        }
        if let Some(host_filter) = self
            .host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !matches_host_filter(host, host_filter)
        {
            return false;
        }
        if let Some(status_filter) = self.status {
            let Some(code) = response_status.and_then(|c| http::StatusCode::from_u16(c).ok())
            else {
                return false;
            };
            if !status_filter.matches(code) {
                return false;
            }
        }
        if let Some(ct_filter) = self
            .content_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let needle = ct_filter.to_ascii_lowercase();
            if !content_type.is_some_and(|ct| contains_ascii_ci(ct, &needle)) {
                return false;
            }
        }
        if let Some(url_filter) = &self.url
            && !url_filter.matches(original_url)
            && !url_filter.matches(effective_url)
        {
            return false;
        }
        true
    }
}

fn matches_host_filter(entry_host: &str, filter: &str) -> bool {
    let entry_lower = entry_host.trim().trim_end_matches('.').to_ascii_lowercase();
    let filter_lower = filter.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = filter_lower.strip_prefix("*.") {
        return entry_lower
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.'));
    }
    entry_lower == filter_lower
        || entry_lower
            .strip_suffix(&filter_lower)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn contains_ascii_ci(haystack: &str, needle_lower: &str) -> bool {
    haystack.to_ascii_lowercase().contains(needle_lower)
}

fn entry_matches_full_text(
    entry: &CaptureEntry,
    needle_lower: &str,
    max_decode_bytes: usize,
) -> bool {
    if contains_ascii_ci(&entry.original_url, needle_lower)
        || contains_ascii_ci(&entry.effective_url, needle_lower)
        || contains_ascii_ci(&entry.host, needle_lower)
        || contains_ascii_ci(&entry.method, needle_lower)
        || entry
            .rule_tags
            .iter()
            .any(|tag| contains_ascii_ci(tag, needle_lower))
    {
        return true;
    }
    for (k, v) in entry
        .request_headers
        .iter()
        .chain(entry.response_headers.iter())
    {
        if contains_ascii_ci(k, needle_lower) || contains_ascii_ci(v, needle_lower) {
            return true;
        }
    }
    if body_matches_full_text(&entry.request_body, needle_lower, max_decode_bytes) {
        return true;
    }
    body_matches_full_text(&entry.response_body, needle_lower, max_decode_bytes)
}

fn body_matches_full_text(
    body: &CapturedBody,
    needle_lower: &str,
    max_decode_bytes: usize,
) -> bool {
    if body.data.is_empty() {
        return false;
    }
    if let Ok(decoded) = body.decode(max_decode_bytes)
        && let Ok(text) = std::str::from_utf8(&decoded)
        && contains_ascii_ci(text, needle_lower)
    {
        return true;
    }
    std::str::from_utf8(body.data.as_ref())
        .is_ok_and(|raw_text| contains_ascii_ci(raw_text, needle_lower))
}

struct TrackedEntry {
    entry: CaptureEntry,
    mem_bytes: usize,
}

#[derive(Default)]
struct StoreInner {
    entries: VecDeque<TrackedEntry>,
    last_id: u64,
    memory_bytes: usize,
    max_memory: usize,
}

/// Thread-safe, dual-bounded FIFO ring buffer for captured HTTP/HTTPS/WebSocket traffic.
pub struct CaptureStore {
    config: CaptureConfig,
    recording: AtomicBool,
    pressure_paused: AtomicBool,
    pressure_skips: AtomicU64,
    evicted_count: AtomicU64,
    inner: Mutex<StoreInner>,
    events_tx: broadcast::Sender<CaptureEvent>,
}

impl fmt::Debug for CaptureStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state();
        f.debug_struct("CaptureStore")
            .field("recording", &state.recording)
            .field("entry_count", &state.entry_count)
            .field("memory_bytes", &state.memory_bytes)
            .field("evicted_count", &state.evicted_count)
            .field("max_entries", &state.max_entries)
            .field("max_memory", &state.max_memory)
            .finish()
    }
}

impl CaptureStore {
    /// Creates a new [`CaptureStore`] with the given configuration.
    #[must_use]
    pub fn new(mut config: CaptureConfig) -> Self {
        config.redact_headers = config
            .redact_headers
            .into_iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        let recording = config.recording;
        let max_memory = config.max_memory;
        let (events_tx, _) = broadcast::channel(DEFAULT_CAPTURE_BROADCAST_CAPACITY);
        Self {
            config,
            recording: AtomicBool::new(recording),
            pressure_paused: AtomicBool::new(false),
            pressure_skips: AtomicU64::new(0),
            evicted_count: AtomicU64::new(0),
            inner: Mutex::new(StoreInner {
                max_memory,
                ..StoreInner::default()
            }),
            events_tx,
        }
    }

    /// Returns the immutable [`CaptureConfig`] limits and filters.
    #[must_use]
    pub fn config(&self) -> &CaptureConfig {
        &self.config
    }

    /// Returns `true` when new transactions are actively recorded.
    #[must_use]
    pub fn is_recording(&self) -> bool {
        self.recording.load(Ordering::Acquire) && !self.pressure_paused.load(Ordering::Acquire)
    }

    /// Change the effective ceiling without overriding the operator's
    /// recording switch. Returns estimated payload and metadata bytes freed.
    pub fn set_memory_budget(&self, bytes: usize, pause: bool) -> usize {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.pressure_paused.store(pause, Ordering::Release);
        inner.max_memory = bytes.min(self.config.max_memory);
        let before = inner.memory_bytes;
        self.evict_if_needed(&mut inner);
        before - inner.memory_bytes
    }

    /// Number of recording decisions skipped before constructing a new entry.
    pub fn pressure_skips(&self) -> u64 {
        self.pressure_skips.load(Ordering::Relaxed)
    }

    /// Pauses (`false`) or resumes (`true`) recording without disturbing existing entries.
    pub fn set_recording(&self, recording: bool) -> bool {
        self.recording.store(recording, Ordering::Release);
        recording
    }

    /// Returns `true` when a transaction to `(host, dst_ip, port, is_tls)` is eligible
    /// for capture under `include_plaintext`, `hostname_matcher`, and `recording`.
    #[must_use]
    pub fn should_capture(
        &self,
        host: &str,
        dst_ip: Option<IpAddr>,
        port: u16,
        is_tls: bool,
    ) -> bool {
        if !self.recording.load(Ordering::Acquire) || (!is_tls && !self.config.include_plaintext) {
            return false;
        }
        if let Some(matcher) = &self.config.hostname_matcher
            && !matcher.matches_target(host, dst_ip, port)
        {
            return false;
        }
        if self.pressure_paused.load(Ordering::Acquire) {
            self.pressure_skips.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        true
    }

    /// Subscribes to live [`CaptureEvent`] notifications.
    ///
    /// Slow subscribers lag/drop events inside `tokio::sync::broadcast` without ever
    /// applying backpressure to proxied HTTP forwarding.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<CaptureEvent> {
        self.events_tx.subscribe()
    }

    /// Returns a consistent snapshot of store occupancy, memory usage, and limits.
    #[must_use]
    pub fn state(&self) -> CaptureStateSnapshot {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        CaptureStateSnapshot {
            recording: self.is_recording(),
            entry_count: inner.entries.len(),
            memory_bytes: inner.memory_bytes,
            evicted_count: self.evicted_count.load(Ordering::Relaxed),
            max_entries: self.config.max_entries,
            max_memory: inner.max_memory,
            max_body_size: self.config.max_body_size,
            max_ws_frames: self.config.max_ws_frames,
        }
    }

    /// Inserts a new [`CaptureEntry`], returning its assigned monotonic `id` or `None`
    /// if recording is paused, the store limits prevent storing it, or IDs are exhausted.
    pub fn insert(&self, mut entry: CaptureEntry) -> Option<u64> {
        if !self.is_recording() || self.config.max_entries == 0 || self.config.max_memory == 0 {
            return None;
        }

        if entry.effective_url.is_empty() {
            entry.effective_url = entry.original_url.clone();
        }
        entry.apply_redaction(&self.config.redact_headers);
        entry.enforce_caps(
            self.config.max_body_size,
            self.config.max_ws_frames,
            self.config.max_ws_frame_bytes,
        );

        // Format and clone the event fields before taking the admission lock.
        let mut summary = entry.summary();
        let mut mem_bytes = entry.estimated_memory_bytes();
        let id = {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // Linearize admission and budget changes under the same lock.
            if !self.is_recording() {
                return None;
            }
            if mem_bytes > inner.max_memory {
                shed_entry_payloads(&mut entry);
                summary.ws_frame_count = entry.ws_frames.len();
                mem_bytes = entry.estimated_memory_bytes();
                if mem_bytes > inner.max_memory {
                    self.evicted_count.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
            }
            // IDs are pagination cursors: assign in FIFO order and never wrap or reuse.
            let id = inner.last_id.checked_add(1)?;
            inner.last_id = id;
            entry.id = id;
            inner.entries.push_back(TrackedEntry { entry, mem_bytes });
            inner.memory_bytes = inner.memory_bytes.saturating_add(mem_bytes);
            self.evict_if_needed(&mut inner);
            id
        };

        summary.id = id;
        let event = match summary.status {
            CaptureStatus::Pending => CaptureEvent::Started(summary),
            _ => CaptureEvent::Completed(summary),
        };
        let _ = self.events_tx.send(event);
        Some(id)
    }

    /// Mutates an existing entry in-place by `id`, re-enforcing redaction, body caps,
    /// and memory budgets, and optionally publishing a live broadcast event.
    /// The store-assigned `id` is preserved even if the callback replaces the entry.
    pub fn update_entry<F>(&self, id: u64, emit: CaptureUpdateKind, f: F) -> bool
    where
        F: FnOnce(&mut CaptureEntry),
    {
        let event = {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(pos) = find_entry_index(&inner.entries, id) else {
                return false;
            };

            let max_memory = inner.max_memory;
            let old_mem = inner.entries[pos].mem_bytes;
            let entry = &mut inner.entries[pos].entry;
            f(entry);
            entry.id = id;
            if entry.effective_url.is_empty() {
                entry.effective_url = entry.original_url.clone();
            }
            entry.apply_redaction(&self.config.redact_headers);
            entry.enforce_caps(
                self.config.max_body_size,
                self.config.max_ws_frames,
                self.config.max_ws_frame_bytes,
            );
            let mut new_mem = entry.estimated_memory_bytes();
            if new_mem > max_memory {
                shed_entry_payloads(entry);
                new_mem = entry.estimated_memory_bytes();
            }

            let summary = match emit {
                CaptureUpdateKind::Silent => None,
                CaptureUpdateKind::Updated => Some(CaptureEvent::Updated(entry.summary())),
                CaptureUpdateKind::Completed => Some(CaptureEvent::Completed(entry.summary())),
            };

            inner.entries[pos].mem_bytes = new_mem;
            inner.memory_bytes = inner
                .memory_bytes
                .saturating_sub(old_mem)
                .saturating_add(new_mem);
            self.evict_if_needed(&mut inner);
            summary
        };

        if let Some(ev) = event {
            let _ = self.events_tx.send(ev);
        }
        true
    }

    /// Appends a bounded WebSocket frame to captured entry `id` (dropping silently once
    /// `max_ws_frames` is reached while incrementing `ws_frames_dropped`).
    pub fn append_ws_frame(&self, id: u64, mut frame: CapturedWsFrame) -> bool {
        frame.enforce_cap(self.config.max_ws_frame_bytes);
        let max_ws_frames = self.config.max_ws_frames;
        self.update_entry(id, CaptureUpdateKind::Updated, move |entry| {
            if entry.ws_frames.len() >= max_ws_frames {
                entry.ws_frames_dropped = entry.ws_frames_dropped.saturating_add(1);
            } else {
                entry.ws_frames.push(frame);
            }
        })
    }

    /// Returns a cloned copy of entry `id`, if still present in the ring buffer.
    #[must_use]
    pub fn get(&self, id: u64) -> Option<CaptureEntry> {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pos = find_entry_index(&inner.entries, id)?;
        Some(inner.entries[pos].entry.clone())
    }

    /// Removes entry `id` from the store, returning `true` if it existed.
    pub fn remove(&self, id: u64) -> bool {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(pos) = find_entry_index(&inner.entries, id) else {
            return false;
        };
        if let Some(removed) = inner.entries.remove(pos) {
            inner.memory_bytes = inner.memory_bytes.saturating_sub(removed.mem_bytes);
            true
        } else {
            false
        }
    }

    /// Removes all captured entries from the store and resets tracked memory to `0`.
    pub fn clear(&self) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.entries.clear();
        inner.memory_bytes = 0;
    }

    /// Evaluates `filter` and returns matching lightweight [`CaptureSummary`] items
    /// ordered oldest-to-newest (by ascending `id`).
    #[must_use]
    pub fn query(&self, filter: &CaptureFilter) -> Vec<CaptureSummary> {
        let decode_cap = self.config.max_body_size.max(256 * 1024);
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut results = Vec::new();
        for tracked in &inner.entries {
            if filter.matches_entry(&tracked.entry, decode_cap) {
                results.push(tracked.entry.summary());
                if let Some(limit) = filter.limit
                    && results.len() >= limit
                {
                    break;
                }
            }
        }
        results
    }

    /// Evaluates `filter` and returns full matching [`CaptureEntry`] clones (e.g. for HAR export).
    #[must_use]
    pub fn query_entries(&self, filter: &CaptureFilter) -> Vec<CaptureEntry> {
        let decode_cap = self.config.max_body_size.max(256 * 1024);
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut results = Vec::new();
        for tracked in &inner.entries {
            if filter.matches_entry(&tracked.entry, decode_cap) {
                results.push(tracked.entry.clone());
                if let Some(limit) = filter.limit
                    && results.len() >= limit
                {
                    break;
                }
            }
        }
        results
    }

    /// Fetches entries matching explicit `ids` in ascending `id` order, ignoring missing/evicted IDs.
    #[must_use]
    pub fn get_many(&self, ids: &[u64]) -> Vec<CaptureEntry> {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out = Vec::new();
        for &id in ids {
            if let Some(pos) = find_entry_index(&inner.entries, id) {
                out.push(inner.entries[pos].entry.clone());
            }
        }
        out
    }

    fn evict_if_needed(&self, inner: &mut StoreInner) {
        while inner.entries.len() > self.config.max_entries || inner.memory_bytes > inner.max_memory
        {
            let Some(oldest) = inner.entries.pop_front() else {
                inner.memory_bytes = 0;
                break;
            };
            inner.memory_bytes = inner.memory_bytes.saturating_sub(oldest.mem_bytes);
            self.evicted_count.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn find_entry_index(entries: &VecDeque<TrackedEntry>, id: u64) -> Option<usize> {
    // Entries are inserted with strictly increasing `id`s, so binary search is O(log n).
    entries.binary_search_by_key(&id, |t| t.entry.id).ok()
}

fn shed_entry_payloads(entry: &mut CaptureEntry) {
    if !entry.request_body.data.is_empty() {
        entry.request_body.data = Bytes::new();
        entry.request_body.truncated = true;
    }
    if !entry.response_body.data.is_empty() {
        entry.response_body.data = Bytes::new();
        entry.response_body.truncated = true;
    }
    if !entry.ws_frames.is_empty() {
        entry.ws_frames_dropped = entry
            .ws_frames_dropped
            .saturating_add(entry.ws_frames.len() as u64);
        entry.ws_frames.clear();
    }
}

fn parse_encoding_tokens(
    header_val: &str,
) -> Result<Vec<ContentEncoding>, crate::codec::CodecError> {
    let mut encodings = Vec::new();
    for raw in header_val.split(',') {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let enc = ContentEncoding::parse(trimmed)?;
        if enc != ContentEncoding::Identity {
            encodings.push(enc);
        }
    }
    Ok(encodings)
}

/// Returns current wall-clock Unix time in milliseconds.
#[must_use]
pub fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Formats a Unix timestamp in milliseconds as an ISO-8601 UTC string (`YYYY-MM-DDTHH:MM:SS.sssZ`).
#[must_use]
pub fn format_unix_ms_iso8601(unix_ms: i64) -> String {
    let nanos = i128::from(unix_ms) * 1_000_000;
    let dt = OffsetDateTime::from_unix_timestamp_nanos(nanos).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
        dt.millisecond(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_id_exhaustion_preserves_existing_cursors() {
        let mut store = CaptureStore::new(CaptureConfig::default());
        store.inner.get_mut().unwrap().last_id = u64::MAX - 1;
        assert_eq!(store.insert(CaptureEntry::default()), Some(u64::MAX));
        assert_eq!(store.insert(CaptureEntry::default()), None);
        assert_eq!(store.get(u64::MAX).unwrap().id, u64::MAX);
        assert_eq!(store.state().entry_count, 1);

        store.clear();
        assert_eq!(store.insert(CaptureEntry::default()), None);
    }
}
