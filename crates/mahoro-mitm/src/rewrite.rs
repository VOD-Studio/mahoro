//! Compiled HTTP rewrite matcher, URL redirects, reverse-proxy URL rewrites,
//! ad-block short-circuits, and sequential header/body rewriters.
//!
//! Uses linear-time [`regex::Regex`] as the fast path and falls back automatically
//! to [`fancy_regex::Regex`] (with a bounded backtrack limit) only when lookaround
//! or backreferences are used.

use std::collections::HashSet;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use bytes::Bytes;
use http::header::{
    CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderMap, HeaderName, HeaderValue, LOCATION,
};
use http::{Method, Response, StatusCode, Uri};

use crate::interceptor::{
    Interceptor, RequestAction, RequestBodyAction, RequestContext, ResponseAction,
    ResponseBodyAction, current_request_url, empty_body, full_body,
};
use crate::jq::CompiledJq;
use crate::{BoxFuture, MitmError};

/// Default backtrack ceiling applied to [`fancy_regex::Regex`] fallback patterns
/// to guard against catastrophic backtracking (ReDoS).
pub const DEFAULT_FANCY_REGEX_BACKTRACK_LIMIT: usize = 100_000;

/// Default maximum buffered/decompressed body size for `request-body` / `response-body` rules (2 MiB).
pub const DEFAULT_MAX_BODY_SIZE: usize = 2 * 1024 * 1024;

/// Annotation key storing the rewritten effective request URL after a `header` URL rewrite.
pub const EFFECTIVE_URL_ATTR: &str = "effective_url";

/// Canonical 43-byte 1x1 transparent GIF89a returned by `reject-img` / `reject-tinygif`.
pub const TINY_GIF_1X1: [u8; 43] = [
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, // GIF89a
    0x01, 0x00, 0x01, 0x00, // 1x1
    0x80, 0x00, 0x00, // Global Color Table flag (2 colors)
    0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, // Black, White
    0x21, 0xF9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, // GCE (transparent index 0)
    0x2C, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, // Image descriptor (1x1)
    0x02, 0x02, 0x44, 0x01, 0x00, // Image data
    0x3B, // Trailer
];

/// Runtime status snapshot for a compiled rewrite or Map Local rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSummary {
    /// Stable unique identifier of the rule (for runtime toggling).
    pub id: String,
    /// Optional human-readable name.
    pub name: String,
    /// Optional grouping tag (used for batch toggles and capture annotations).
    pub tag: String,
    /// Rule action kind (e.g. `"302"`, `"header"`, `"reject-img"`, `"response-body"`, `"map-local"`).
    pub kind: String,
    /// Source URL regex pattern.
    pub pattern: String,
    /// Whether the rule is currently active.
    pub enabled: bool,
    /// Number of times this rule has matched and applied since initialization.
    pub hits: u64,
}

enum RegexEngine {
    Linear(regex::Regex),
    Fancy(Box<fancy_regex::Regex>),
}

/// Compiled regular expression using linear-time [`regex::Regex`] when possible
/// and bounded-backtrack [`fancy_regex::Regex`] for lookaround/backreference patterns.
pub struct CompiledRegex {
    pattern: String,
    engine: RegexEngine,
}

impl fmt::Debug for CompiledRegex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledRegex")
            .field("pattern", &self.pattern)
            .field("linear", &self.is_linear())
            .finish()
    }
}

impl CompiledRegex {
    /// Compiles `pattern`, preferring linear-time [`regex::Regex`] and falling back
    /// to [`fancy_regex::Regex`] with [`DEFAULT_FANCY_REGEX_BACKTRACK_LIMIT`].
    pub fn compile(pattern: &str) -> Result<Self, MitmError> {
        Self::compile_with_backtrack_limit(pattern, DEFAULT_FANCY_REGEX_BACKTRACK_LIMIT)
    }

    /// Compiles `pattern` with an explicit backtrack limit for the `fancy-regex` fallback.
    pub fn compile_with_backtrack_limit(
        pattern: &str,
        backtrack_limit: usize,
    ) -> Result<Self, MitmError> {
        if pattern.is_empty() {
            return Err(MitmError::InvalidConfig(
                "regex pattern must not be empty".to_owned(),
            ));
        }
        match regex::Regex::new(pattern) {
            Ok(re) => Ok(Self {
                pattern: pattern.to_owned(),
                engine: RegexEngine::Linear(re),
            }),
            Err(_) => {
                let fancy = fancy_regex::RegexBuilder::new(pattern)
                    .backtrack_limit(backtrack_limit)
                    .build()
                    .map_err(|error| {
                        MitmError::InvalidConfig(format!("invalid regex {pattern:?}: {error}"))
                    })?;
                Ok(Self {
                    pattern: pattern.to_owned(),
                    engine: RegexEngine::Fancy(Box::new(fancy)),
                })
            }
        }
    }

    /// Returns the original pattern string.
    #[must_use]
    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    /// Returns `true` if the fast linear-time `regex` engine was selected.
    #[must_use]
    pub fn is_linear(&self) -> bool {
        matches!(self.engine, RegexEngine::Linear(_))
    }

    /// Returns `true` if `text` matches the pattern (failing closed to `false` on backtrack exhaustion).
    #[must_use]
    pub fn is_match(&self, text: &str) -> bool {
        match &self.engine {
            RegexEngine::Linear(re) => re.is_match(text),
            RegexEngine::Fancy(re) => re.is_match(text).unwrap_or(false),
        }
    }

    /// Matches `text` and expands capture references (`$0`, `$1`, `${1}`, `$name`, `${name}`, `$$`)
    /// into `template`. Returns `None` if `text` does not match.
    #[must_use]
    pub fn expand_first(&self, text: &str, template: &str) -> Option<String> {
        match &self.engine {
            RegexEngine::Linear(re) => {
                let caps = re.captures(text)?;
                let mut out = String::with_capacity(template.len());
                caps.expand(template, &mut out);
                Some(out)
            }
            RegexEngine::Fancy(re) => {
                let caps = re.captures(text).ok()??;
                let mut out = String::with_capacity(template.len());
                caps.expand(template, &mut out);
                Some(out)
            }
        }
    }

    /// Replaces all non-overlapping matches in `text` using capture-group expansion.
    ///
    /// Returns `Some(replaced)` if at least one match was found, or `None` when `text`
    /// did not match (avoiding unnecessary allocations).
    #[must_use]
    pub fn replace_all(&self, text: &str, replacement: &str) -> Option<String> {
        match &self.engine {
            RegexEngine::Linear(re) => {
                if !re.is_match(text) {
                    return None;
                }
                Some(re.replace_all(text, replacement).into_owned())
            }
            RegexEngine::Fancy(re) => {
                let mut out = String::with_capacity(text.len());
                let mut last_end = 0;
                let mut pos = 0;
                let mut matched_any = false;
                while let Ok(Some(caps)) = re.captures_from_pos(text, pos) {
                    let Some(m) = caps.get(0) else {
                        break;
                    };
                    matched_any = true;
                    out.push_str(&text[last_end..m.start()]);
                    caps.expand(replacement, &mut out);
                    last_end = m.end();
                    pos = last_end;
                    if m.start() == m.end() {
                        if let Some(ch) = text[pos..].chars().next() {
                            pos += ch.len_utf8();
                        } else {
                            break;
                        }
                    }
                }
                if !matched_any {
                    return None;
                }
                out.push_str(&text[last_end..]);
                Some(out)
            }
        }
    }

    /// Replaces the first match in `text` using capture-group expansion, or returns `None`.
    #[must_use]
    pub fn replace_first(&self, text: &str, replacement: &str) -> Option<String> {
        match &self.engine {
            RegexEngine::Linear(re) => {
                if !re.is_match(text) {
                    return None;
                }
                Some(re.replace(text, replacement).into_owned())
            }
            RegexEngine::Fancy(re) => {
                let caps = re.captures(text).ok()??;
                let m = caps.get(0)?;
                let mut out = String::with_capacity(text.len());
                out.push_str(&text[..m.start()]);
                caps.expand(replacement, &mut out);
                out.push_str(&text[m.end()..]);
                Some(out)
            }
        }
    }
}

/// Predicate matching HTTP response status codes (`200`, `2xx`, `200-299`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusFilter {
    /// Exact three-digit status code (e.g. `200`).
    Exact(u16),
    /// Status class `1..=5` (`1xx`..`5xx`).
    Class(u8),
    /// Inclusive status code range (`start..=end`).
    Range { start: u16, end: u16 },
}

impl StatusFilter {
    /// Parses a status filter token such as `"200"`, `"2xx"`, or `"200-299"`.
    pub fn parse(raw: &str) -> Result<Self, MitmError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(MitmError::InvalidConfig(
                "status filter must not be empty".to_owned(),
            ));
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.len() == 3 && lower.ends_with("xx") {
            let class = lower.as_bytes()[0].wrapping_sub(b'0');
            if (1..=5).contains(&class) {
                return Ok(Self::Class(class));
            }
            return Err(MitmError::InvalidConfig(format!(
                "invalid status class {raw:?}: expected 1xx..5xx"
            )));
        }
        if let Some((start_str, end_str)) = lower.split_once('-') {
            let start = parse_status_code(start_str, raw)?;
            let end = parse_status_code(end_str, raw)?;
            if start > end {
                return Err(MitmError::InvalidConfig(format!(
                    "invalid status range {raw:?}: start > end"
                )));
            }
            return Ok(Self::Range { start, end });
        }
        Ok(Self::Exact(parse_status_code(&lower, raw)?))
    }

    /// Returns `true` if `status` satisfies this filter.
    #[must_use]
    pub fn matches(self, status: StatusCode) -> bool {
        let code = status.as_u16();
        match self {
            Self::Exact(expected) => code == expected,
            Self::Class(class) => code / 100 == u16::from(class),
            Self::Range { start, end } => (start..=end).contains(&code),
        }
    }
}

fn parse_status_code(token: &str, original: &str) -> Result<u16, MitmError> {
    let code = token.trim().parse::<u16>().map_err(|_| {
        MitmError::InvalidConfig(format!("invalid HTTP status filter {original:?}"))
    })?;
    if !(100..=599).contains(&code) {
        return Err(MitmError::InvalidConfig(format!(
            "HTTP status filter {original:?} out of range 100..=599"
        )));
    }
    Ok(code)
}

/// Supported HTTP redirect status codes for pre-dial URL redirect rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedirectStatus {
    /// `301 Moved Permanently`
    MovedPermanently,
    /// `302 Found`
    Found,
    /// `307 Temporary Redirect`
    TemporaryRedirect,
    /// `308 Permanent Redirect`
    PermanentRedirect,
}

impl RedirectStatus {
    /// Returns the HTTP [`StatusCode`].
    #[must_use]
    pub const fn status_code(self) -> StatusCode {
        match self {
            Self::MovedPermanently => StatusCode::MOVED_PERMANENTLY,
            Self::Found => StatusCode::FOUND,
            Self::TemporaryRedirect => StatusCode::TEMPORARY_REDIRECT,
            Self::PermanentRedirect => StatusCode::PERMANENT_REDIRECT,
        }
    }

    /// Returns the canonical action kind name (`"301"`, `"302"`, `"307"`, `"308"`).
    #[must_use]
    pub const fn kind_name(self) -> &'static str {
        match self {
            Self::MovedPermanently => "301",
            Self::Found => "302",
            Self::TemporaryRedirect => "307",
            Self::PermanentRedirect => "308",
        }
    }
}

/// Supported pre-dial ad-block short-circuit actions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectKind {
    /// `reject`: `403 Forbidden` with empty body.
    Forbidden,
    /// `reject-200`: `200 OK`, `text/plain; charset=utf-8`, empty body.
    Ok200,
    /// `reject-img` / `reject-tinygif`: `200 OK`, `image/gif`, 43-byte 1x1 transparent GIF.
    Img,
    /// `reject-dict`: `200 OK`, `application/json`, `{}`.
    Dict,
    /// `reject-array`: `200 OK`, `application/json`, `[]`.
    Array,
    /// `reject-no-drop`: `404 Not Found` with empty body.
    NoDrop,
    /// `reject-drop`: clean connection abort (HTTP/1.1) or `RST_STREAM` (HTTP/2).
    Drop,
}

impl RejectKind {
    /// Returns the canonical action kind name.
    #[must_use]
    pub const fn kind_name(self) -> &'static str {
        match self {
            Self::Forbidden => "reject",
            Self::Ok200 => "reject-200",
            Self::Img => "reject-img",
            Self::Dict => "reject-dict",
            Self::Array => "reject-array",
            Self::NoDrop => "reject-no-drop",
            Self::Drop => "reject-drop",
        }
    }

    /// Builds the local [`RequestAction`] for this reject action (zero upstream dials).
    #[must_use]
    pub fn to_request_action(self) -> RequestAction {
        match self {
            Self::Drop => RequestAction::Drop,
            Self::Forbidden => RequestAction::ShortCircuit(
                Response::builder()
                    .status(StatusCode::FORBIDDEN)
                    .header(CONTENT_LENGTH, "0")
                    .body(empty_body())
                    .expect("static 403 response is valid"),
            ),
            Self::Ok200 => RequestAction::ShortCircuit(
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                    .header(CONTENT_LENGTH, "0")
                    .body(empty_body())
                    .expect("static reject-200 response is valid"),
            ),
            Self::Img => RequestAction::ShortCircuit(
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "image/gif")
                    .header(CONTENT_LENGTH, TINY_GIF_1X1.len().to_string())
                    .body(full_body(&TINY_GIF_1X1[..]))
                    .expect("static reject-img response is valid"),
            ),
            Self::Dict => RequestAction::ShortCircuit(
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .header(CONTENT_LENGTH, "2")
                    .body(full_body("{}"))
                    .expect("static reject-dict response is valid"),
            ),
            Self::Array => RequestAction::ShortCircuit(
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .header(CONTENT_LENGTH, "2")
                    .body(full_body("[]"))
                    .expect("static reject-array response is valid"),
            ),
            Self::NoDrop => RequestAction::ShortCircuit(
                Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .header(CONTENT_LENGTH, "0")
                    .body(empty_body())
                    .expect("static reject-no-drop response is valid"),
            ),
        }
    }
}

/// Declarative header mutation operation for `request-header` and `response-header` rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeaderOp {
    /// Replaces all existing values of `name` with `value`.
    Set { name: String, value: String },
    /// Appends `value` to `name` without removing existing values (e.g., `Set-Cookie`).
    Add { name: String, value: String },
    /// Removes all occurrences of `name`.
    Del { name: String },
    /// Applies regex replacement across each existing value of `name`, preserving multi-value order.
    Replace {
        name: String,
        pattern: String,
        replacement: String,
    },
}

enum CompiledHeaderOp {
    Set {
        name: HeaderName,
        value: HeaderValue,
    },
    Add {
        name: HeaderName,
        value: HeaderValue,
    },
    Del {
        name: HeaderName,
    },
    Replace {
        name: HeaderName,
        regex: CompiledRegex,
        replacement: String,
    },
}

impl CompiledHeaderOp {
    fn compile(rule_id: &str, op: HeaderOp) -> Result<Self, MitmError> {
        match op {
            HeaderOp::Set { name, value } => {
                let name = parse_header_name(rule_id, &name)?;
                let value = parse_header_value(rule_id, &value)?;
                Ok(Self::Set { name, value })
            }
            HeaderOp::Add { name, value } => {
                let name = parse_header_name(rule_id, &name)?;
                let value = parse_header_value(rule_id, &value)?;
                Ok(Self::Add { name, value })
            }
            HeaderOp::Del { name } => {
                let name = parse_header_name(rule_id, &name)?;
                Ok(Self::Del { name })
            }
            HeaderOp::Replace {
                name,
                pattern,
                replacement,
            } => {
                let name = parse_header_name(rule_id, &name)?;
                let regex = CompiledRegex::compile(&pattern)?;
                Ok(Self::Replace {
                    name,
                    regex,
                    replacement,
                })
            }
        }
    }

    fn touches_host(&self) -> bool {
        match self {
            Self::Set { name, .. }
            | Self::Add { name, .. }
            | Self::Del { name }
            | Self::Replace { name, .. } => name == HOST,
        }
    }

    /// Applies the operation to `headers` and returns `true` when the header map was modified.
    fn apply(&self, headers: &mut HeaderMap) -> bool {
        match self {
            Self::Set { name, value } => {
                headers.insert(name.clone(), value.clone());
                true
            }
            Self::Add { name, value } => {
                headers.append(name.clone(), value.clone());
                true
            }
            Self::Del { name } => headers.remove(name).is_some(),
            Self::Replace {
                name,
                regex,
                replacement,
            } => {
                let existing: Vec<HeaderValue> = headers.get_all(name).iter().cloned().collect();
                if existing.is_empty() {
                    return false;
                }
                let mut changed = false;
                let mut updated = Vec::with_capacity(existing.len());
                for val in existing {
                    if let Ok(text) = val.to_str()
                        && let Some(replaced) = regex.replace_all(text, replacement)
                        && !replaced.contains('\r')
                        && !replaced.contains('\n')
                        && let Ok(next_val) = HeaderValue::from_str(&replaced)
                    {
                        updated.push(next_val);
                        changed = true;
                        continue;
                    }
                    updated.push(val);
                }
                if changed {
                    headers.remove(name);
                    for val in updated {
                        headers.append(name.clone(), val);
                    }
                }
                changed
            }
        }
    }
}

fn parse_header_name(rule_id: &str, raw: &str) -> Result<HeaderName, MitmError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with(':') {
        return Err(MitmError::InvalidConfig(format!(
            "rewrite rule {rule_id:?}: invalid HTTP header name {raw:?}"
        )));
    }
    HeaderName::from_bytes(trimmed.to_ascii_lowercase().as_bytes()).map_err(|error| {
        MitmError::InvalidConfig(format!(
            "rewrite rule {rule_id:?}: invalid HTTP header name {raw:?}: {error}"
        ))
    })
}

fn parse_header_value(rule_id: &str, raw: &str) -> Result<HeaderValue, MitmError> {
    if raw.contains('\r') || raw.contains('\n') {
        return Err(MitmError::InvalidConfig(format!(
            "rewrite rule {rule_id:?}: header value must not contain CR/LF"
        )));
    }
    HeaderValue::from_str(raw).map_err(|error| {
        MitmError::InvalidConfig(format!(
            "rewrite rule {rule_id:?}: invalid HTTP header value: {error}"
        ))
    })
}

/// Action executed when a [`RewriteRuleSpec`] matches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RewriteActionSpec {
    /// Pre-dial HTTP redirect (`301`/`302`/`307`/`308`) with capture expansion into `Location`.
    Redirect {
        status: RedirectStatus,
        target: String,
    },
    /// Transparent reverse-proxy URL rewrite (`header`) with capture expansion into target URL.
    UrlHeader { target: String },
    /// Pre-dial ad-block short-circuit response or stream drop.
    Reject(RejectKind),
    /// Request header mutation (`set`/`add`/`del`/`replace`).
    RequestHeader(HeaderOp),
    /// Response header mutation (`set`/`add`/`del`/`replace`).
    ResponseHeader(HeaderOp),
    /// Bounded, decompression-aware regex replacement on request bodies.
    RequestBody {
        pattern: String,
        replacement: String,
        max_body_size: Option<usize>,
    },
    /// Bounded, decompression-aware regex replacement on response bodies.
    ResponseBody {
        pattern: String,
        replacement: String,
        max_body_size: Option<usize>,
    },
    /// Bounded, decompression-aware `jq` JSON transformation on request bodies.
    RequestBodyJq {
        expression: String,
        max_body_size: Option<usize>,
    },
    /// Bounded, decompression-aware `jq` JSON transformation on response bodies.
    ResponseBodyJq {
        expression: String,
        max_body_size: Option<usize>,
    },
}

impl RewriteActionSpec {
    /// Returns the canonical action kind name.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::Redirect { status, .. } => status.kind_name(),
            Self::UrlHeader { .. } => "header",
            Self::Reject(kind) => kind.kind_name(),
            Self::RequestHeader(_) => "request-header",
            Self::ResponseHeader(_) => "response-header",
            Self::RequestBody { .. } => "request-body",
            Self::ResponseBody { .. } => "response-body",
            Self::RequestBodyJq { .. } => "request-body-jq",
            Self::ResponseBodyJq { .. } => "response-body-jq",
        }
    }
}

/// Declarative specification of a single HTTP rewrite rule before compilation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RewriteRuleSpec {
    /// Optional unique identifier; defaults to `"rewrite-{1-based-index}"` if `None` or blank.
    pub id: Option<String>,
    /// Optional human-readable name.
    pub name: String,
    /// Optional grouping tag.
    pub tag: String,
    /// Initial enabled state (runtime toggleable).
    pub enabled: bool,
    /// Regular expression matched against the canonical full request URL.
    pub url_pattern: String,
    /// Optional HTTP method allowlist (empty matches all methods).
    pub methods: Vec<Method>,
    /// Optional response status filters (empty matches all statuses).
    pub statuses: Vec<StatusFilter>,
    /// Optional `Content-Type` pattern filters (empty uses text-like allowlist for body rules
    /// and matches all types for header rules).
    pub content_types: Vec<String>,
    /// Action executed when the rule matches.
    pub action: RewriteActionSpec,
}

impl RewriteRuleSpec {
    /// Constructs an enabled rewrite rule matching `url_pattern` with `action`.
    #[must_use]
    pub fn new(url_pattern: impl Into<String>, action: RewriteActionSpec) -> Self {
        Self {
            id: None,
            name: String::new(),
            tag: String::new(),
            enabled: true,
            url_pattern: url_pattern.into(),
            methods: Vec::new(),
            statuses: Vec::new(),
            content_types: Vec::new(),
            action,
        }
    }

    /// Sets an explicit unique rule `id`.
    #[must_use]
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    /// Sets the rule's human-readable `name`.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Sets the rule's grouping `tag`.
    #[must_use]
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tag = tag.into();
        self
    }

    /// Sets the initial enabled state.
    #[must_use]
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Restricts matching to the specified HTTP methods.
    #[must_use]
    pub fn with_methods(mut self, methods: Vec<Method>) -> Self {
        self.methods = methods;
        self
    }

    /// Restricts response rule matching to the specified HTTP status filters.
    #[must_use]
    pub fn with_statuses(mut self, statuses: Vec<StatusFilter>) -> Self {
        self.statuses = statuses;
        self
    }

    /// Restricts matching to messages whose `Content-Type` matches any pattern.
    #[must_use]
    pub fn with_content_types(mut self, content_types: Vec<String>) -> Self {
        self.content_types = content_types;
        self
    }
}

enum CompiledAction {
    Redirect {
        status: RedirectStatus,
        target: String,
    },
    UrlHeader {
        target: String,
    },
    Reject(RejectKind),
    RequestHeader(CompiledHeaderOp),
    ResponseHeader(CompiledHeaderOp),
    RequestBody {
        regex: CompiledRegex,
        replacement: String,
        max_body_size: usize,
    },
    ResponseBody {
        regex: CompiledRegex,
        replacement: String,
        max_body_size: usize,
    },
    RequestBodyJq {
        jq: CompiledJq,
        max_body_size: usize,
    },
    ResponseBodyJq {
        jq: CompiledJq,
        max_body_size: usize,
    },
}

impl CompiledAction {
    const fn kind_name(&self) -> &'static str {
        match self {
            Self::Redirect { status, .. } => status.kind_name(),
            Self::UrlHeader { .. } => "header",
            Self::Reject(kind) => kind.kind_name(),
            Self::RequestHeader(_) => "request-header",
            Self::ResponseHeader(_) => "response-header",
            Self::RequestBody { .. } => "request-body",
            Self::ResponseBody { .. } => "response-body",
            Self::RequestBodyJq { .. } => "request-body-jq",
            Self::ResponseBodyJq { .. } => "response-body-jq",
        }
    }
}

#[derive(Clone, Debug)]
enum ContentTypePattern {
    Any,
    Exact(String),
    TypeWildcard(String),
    Suffix(String),
}

impl ContentTypePattern {
    fn parse(raw: &str) -> Result<Self, MitmError> {
        let lower = raw.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return Err(MitmError::InvalidConfig(
                "content-type filter must not be empty".to_owned(),
            ));
        }
        if lower == "*" || lower == "*/*" {
            return Ok(Self::Any);
        }
        if let Some(prefix) = lower.strip_suffix("/*")
            && !prefix.is_empty()
            && !prefix.contains('/')
        {
            return Ok(Self::TypeWildcard(format!("{prefix}/")));
        }
        if let Some(suffix) = lower.strip_prefix('*')
            && suffix.starts_with('+')
            && suffix.len() > 1
        {
            return Ok(Self::Suffix(suffix.to_owned()));
        }
        if !lower.contains('/') {
            return Err(MitmError::InvalidConfig(format!(
                "invalid content-type filter {raw:?}: expected type/subtype, type/*, *+suffix, or */*"
            )));
        }
        Ok(Self::Exact(lower))
    }

    fn matches(&self, media_type: Option<&str>) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(expected) => media_type == Some(expected.as_str()),
            Self::TypeWildcard(prefix) => media_type.is_some_and(|mt| mt.starts_with(prefix)),
            Self::Suffix(suffix) => media_type.is_some_and(|mt| mt.ends_with(suffix)),
        }
    }
}

/// Returns `true` if a lowercased media type (`type/subtype` without parameters)
/// is eligible for default text-like body rewriting.
#[must_use]
pub fn is_default_text_content_type(media_type: &str) -> bool {
    if media_type.starts_with("text/") {
        return true;
    }
    if matches!(
        media_type,
        "application/json"
            | "application/javascript"
            | "application/x-javascript"
            | "application/ecmascript"
            | "application/xml"
            | "application/xhtml+xml"
            | "application/x-www-form-urlencoded"
            | "application/graphql"
    ) {
        return true;
    }
    media_type.contains('/') && (media_type.ends_with("+json") || media_type.ends_with("+xml"))
}

fn extract_media_type(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(CONTENT_TYPE)?.to_str().ok()?;
    let media = raw.split(';').next()?.trim();
    if media.is_empty() {
        return None;
    }
    Some(media.to_ascii_lowercase())
}

struct CompiledRewriteRule {
    id: String,
    name: String,
    tag: String,
    enabled: AtomicBool,
    hits: AtomicU64,
    url_regex: CompiledRegex,
    methods: Vec<Method>,
    statuses: Vec<StatusFilter>,
    content_types: Vec<ContentTypePattern>,
    action: CompiledAction,
}

impl CompiledRewriteRule {
    fn compile(
        index: usize,
        spec: RewriteRuleSpec,
        default_max_body_size: usize,
    ) -> Result<Self, MitmError> {
        let id = spec
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| format!("rewrite-{}", index + 1), str::to_owned);
        let url_regex = CompiledRegex::compile(&spec.url_pattern)?;
        let content_types = spec
            .content_types
            .iter()
            .map(|ct| ContentTypePattern::parse(ct))
            .collect::<Result<Vec<_>, _>>()?;

        let action = match spec.action {
            RewriteActionSpec::Redirect { status, target } => {
                if target.trim().is_empty() {
                    return Err(MitmError::InvalidConfig(format!(
                        "rewrite rule {id:?}: target URL template must not be empty"
                    )));
                }
                CompiledAction::Redirect { status, target }
            }
            RewriteActionSpec::UrlHeader { target } => {
                if target.trim().is_empty() {
                    return Err(MitmError::InvalidConfig(format!(
                        "rewrite rule {id:?}: target URL template must not be empty"
                    )));
                }
                CompiledAction::UrlHeader { target }
            }
            RewriteActionSpec::Reject(kind) => CompiledAction::Reject(kind),
            RewriteActionSpec::RequestHeader(op) => {
                CompiledAction::RequestHeader(CompiledHeaderOp::compile(&id, op)?)
            }
            RewriteActionSpec::ResponseHeader(op) => {
                CompiledAction::ResponseHeader(CompiledHeaderOp::compile(&id, op)?)
            }
            RewriteActionSpec::RequestBody {
                pattern,
                replacement,
                max_body_size,
            } => CompiledAction::RequestBody {
                regex: CompiledRegex::compile(&pattern)?,
                replacement,
                max_body_size: max_body_size.unwrap_or(default_max_body_size),
            },
            RewriteActionSpec::ResponseBody {
                pattern,
                replacement,
                max_body_size,
            } => CompiledAction::ResponseBody {
                regex: CompiledRegex::compile(&pattern)?,
                replacement,
                max_body_size: max_body_size.unwrap_or(default_max_body_size),
            },
            RewriteActionSpec::RequestBodyJq {
                expression,
                max_body_size,
            } => CompiledAction::RequestBodyJq {
                jq: CompiledJq::compile(&expression)?,
                max_body_size: max_body_size.unwrap_or(default_max_body_size),
            },
            RewriteActionSpec::ResponseBodyJq {
                expression,
                max_body_size,
            } => CompiledAction::ResponseBodyJq {
                jq: CompiledJq::compile(&expression)?,
                max_body_size: max_body_size.unwrap_or(default_max_body_size),
            },
        };

        Ok(Self {
            id,
            name: spec.name,
            tag: spec.tag,
            enabled: AtomicBool::new(spec.enabled),
            hits: AtomicU64::new(0),
            url_regex,
            methods: spec.methods,
            statuses: spec.statuses,
            content_types,
            action,
        })
    }

    fn summary(&self) -> RuleSummary {
        RuleSummary {
            id: self.id.clone(),
            name: self.name.clone(),
            tag: self.tag.clone(),
            kind: self.action.kind_name().to_owned(),
            pattern: self.url_regex.pattern().to_owned(),
            enabled: self.enabled.load(Ordering::Relaxed),
            hits: self.hits.load(Ordering::Relaxed),
        }
    }

    fn annotation_label(&self) -> &str {
        if !self.tag.is_empty() {
            &self.tag
        } else if !self.name.is_empty() {
            &self.name
        } else {
            &self.id
        }
    }

    fn matches_method(&self, method: &Method) -> bool {
        self.methods.is_empty() || self.methods.iter().any(|allowed| allowed == method)
    }

    fn matches_status(&self, status: StatusCode) -> bool {
        self.statuses.is_empty() || self.statuses.iter().any(|filter| filter.matches(status))
    }

    fn matches_content_type(&self, headers: &HeaderMap, default_text_only: bool) -> bool {
        if !self.content_types.is_empty() {
            let media_type = extract_media_type(headers);
            return self
                .content_types
                .iter()
                .any(|pat| pat.matches(media_type.as_deref()));
        }
        if !default_text_only {
            return true;
        }
        extract_media_type(headers).is_some_and(|mt| is_default_text_content_type(&mt))
    }

    fn matches_response_url(&self, ctx: &RequestContext, effective_url: Option<&str>) -> bool {
        self.url_regex.is_match(&ctx.original_url)
            || effective_url.is_some_and(|url| self.url_regex.is_match(url))
    }

    fn record_hit(&self, ctx: &RequestContext) {
        mahoro_common::notes::mark("rewrite", "matched");
        self.hits.fetch_add(1, Ordering::Relaxed);
        ctx.annotations.record_rule_tag(self.annotation_label());
    }

    fn record_trace_hit(
        &self,
        ctx: &RequestContext,
        phase: &'static str,
        short_circuited: bool,
        short_circuit_source: Option<&str>,
        dropped: bool,
    ) {
        self.record_hit(ctx);
        if ctx.annotations.trace_enabled() {
            ctx.annotations
                .record_rewrite_note(crate::interceptor::RewriteTraceNote {
                    phase,
                    rule: self.annotation_label().to_owned(),
                    short_circuited,
                    short_circuit_source: short_circuit_source.map(str::to_owned),
                    dropped,
                });
        }
    }
}

/// Compiled HTTP rewrite interceptor executing URL redirects, reverse-proxy URL
/// rewrites, ad-block `reject-*` short-circuits, header edits, and bounded
/// decompression-aware body rewrites in deterministic configuration order.
pub struct RewriteInterceptor {
    rules: Vec<CompiledRewriteRule>,
}

impl fmt::Debug for RewriteInterceptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RewriteInterceptor")
            .field("rules_len", &self.rules.len())
            .finish()
    }
}

impl RewriteInterceptor {
    /// Compiles and validates `specs` using [`DEFAULT_MAX_BODY_SIZE`] as the default
    /// per-rule body buffering ceiling.
    pub fn new(specs: Vec<RewriteRuleSpec>) -> Result<Self, MitmError> {
        Self::with_default_max_body_size(specs, DEFAULT_MAX_BODY_SIZE)
    }

    /// Compiles and validates `specs` with an explicit default `max_body_size` for
    /// `request-body` / `response-body` rules that do not override it individually.
    pub fn with_default_max_body_size(
        specs: Vec<RewriteRuleSpec>,
        default_max_body_size: usize,
    ) -> Result<Self, MitmError> {
        let mut rules = Vec::with_capacity(specs.len());
        let mut seen_ids = HashSet::with_capacity(specs.len());
        for (idx, spec) in specs.into_iter().enumerate() {
            let compiled = CompiledRewriteRule::compile(idx, spec, default_max_body_size)?;
            if !seen_ids.insert(compiled.id.clone()) {
                return Err(MitmError::InvalidConfig(format!(
                    "duplicate rewrite rule id {:?}",
                    compiled.id
                )));
            }
            rules.push(compiled);
        }
        Ok(Self { rules })
    }

    /// Returns the number of compiled rules.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Returns `true` if no rewrite rules are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Returns a snapshot of all compiled rules with live `enabled` states and `hits` counts.
    #[must_use]
    pub fn summaries(&self) -> Vec<RuleSummary> {
        self.rules
            .iter()
            .map(CompiledRewriteRule::summary)
            .collect()
    }

    /// Toggles the rule matching `id`, returning the updated rule summary if found.
    pub fn set_enabled_by_id(&self, id: &str, enabled: bool) -> Option<RuleSummary> {
        let rule = self.rules.iter().find(|r| r.id == id)?;
        rule.enabled.store(enabled, Ordering::Relaxed);
        Some(rule.summary())
    }

    /// Toggles all rules matching `name`, returning updated summaries.
    pub fn set_enabled_by_name(&self, name: &str, enabled: bool) -> Vec<RuleSummary> {
        let mut updated = Vec::new();
        for rule in &self.rules {
            if !name.is_empty() && rule.name == name {
                rule.enabled.store(enabled, Ordering::Relaxed);
                updated.push(rule.summary());
            }
        }
        updated
    }

    /// Toggles all rules matching `tag`, returning updated summaries.
    pub fn set_enabled_by_tag(&self, tag: &str, enabled: bool) -> Vec<RuleSummary> {
        let mut updated = Vec::new();
        for rule in &self.rules {
            if !tag.is_empty() && rule.tag == tag {
                rule.enabled.store(enabled, Ordering::Relaxed);
                updated.push(rule.summary());
            }
        }
        updated
    }
}

fn build_redirect_response(
    status: RedirectStatus,
    location: &str,
) -> Option<Response<crate::interceptor::BoxBody>> {
    let trimmed = location.trim();
    if trimmed.is_empty() || trimmed.contains('\r') || trimmed.contains('\n') {
        return None;
    }
    let header_val = HeaderValue::from_str(trimmed).ok()?;
    Response::builder()
        .status(status.status_code())
        .header(LOCATION, header_val)
        .header(CONTENT_LENGTH, "0")
        .body(empty_body())
        .ok()
}

fn parse_rewritten_uri(expanded: &str, current: &Uri) -> Option<Uri> {
    let trimmed = expanded.trim();
    if trimmed.is_empty() || trimmed.contains('\r') || trimmed.contains('\n') {
        return None;
    }

    if trimmed.starts_with('/') {
        let pq = trimmed.parse::<http::uri::PathAndQuery>().ok()?;
        let mut builder = Uri::builder();
        if let Some(scheme) = current.scheme() {
            builder = builder.scheme(scheme.clone());
        }
        if let Some(authority) = current.authority() {
            builder = builder.authority(authority.clone());
        }
        return builder.path_and_query(pq).build().ok();
    }

    let uri = trimmed.parse::<Uri>().ok()?;
    let scheme = uri.scheme_str()?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = uri.authority()?;
    let path_and_query = uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    Uri::builder()
        .scheme(scheme.to_ascii_lowercase().as_str())
        .authority(authority.as_str())
        .path_and_query(path_and_query)
        .build()
        .ok()
}

impl Interceptor for RewriteInterceptor {
    fn on_request<'a>(
        &'a self,
        ctx: &'a RequestContext,
        req: &'a mut http::Request<()>,
    ) -> BoxFuture<'a, RequestAction> {
        Box::pin(async move {
            if self.rules.is_empty() {
                return RequestAction::Continue;
            }

            let mut current_url = current_request_url(ctx, req);
            let mut max_buffer: Option<usize> = None;

            for rule in &self.rules {
                if !rule.enabled.load(Ordering::Relaxed) || !rule.matches_method(req.method()) {
                    continue;
                }

                match &rule.action {
                    CompiledAction::Reject(kind) => {
                        if rule.url_regex.is_match(&current_url) {
                            let dropped = matches!(kind, RejectKind::Drop);
                            rule.record_trace_hit(
                                ctx,
                                "request",
                                !dropped,
                                Some(kind.kind_name()),
                                dropped,
                            );
                            ctx.annotations.mark_short_circuited(kind.kind_name());
                            return kind.to_request_action();
                        }
                    }
                    CompiledAction::Redirect { status, target } => {
                        if let Some(expanded) = rule.url_regex.expand_first(&current_url, target)
                            && let Some(response) = build_redirect_response(*status, &expanded)
                        {
                            rule.record_trace_hit(
                                ctx,
                                "request",
                                true,
                                Some(status.kind_name()),
                                false,
                            );
                            ctx.annotations.mark_short_circuited(status.kind_name());
                            return RequestAction::ShortCircuit(response);
                        }
                    }
                    CompiledAction::UrlHeader { target } => {
                        if let Some(expanded) = rule.url_regex.expand_first(&current_url, target)
                            && let Some(rewritten_uri) = parse_rewritten_uri(&expanded, req.uri())
                        {
                            *req.uri_mut() = rewritten_uri;
                            current_url = current_request_url(ctx, req);
                            ctx.annotations
                                .set_attribute(EFFECTIVE_URL_ATTR, current_url.clone());
                            rule.record_trace_hit(ctx, "request", false, None, false);
                        }
                    }
                    CompiledAction::RequestHeader(op) => {
                        if rule.url_regex.is_match(&current_url)
                            && rule.matches_content_type(req.headers(), false)
                            && op.apply(req.headers_mut())
                        {
                            if op.touches_host() {
                                ctx.annotations.mark_host_header_overridden();
                            }
                            rule.record_trace_hit(ctx, "request", false, None, false);
                        }
                    }
                    CompiledAction::RequestBody { max_body_size, .. }
                    | CompiledAction::RequestBodyJq { max_body_size, .. } => {
                        if rule.url_regex.is_match(&current_url)
                            && rule.matches_content_type(req.headers(), true)
                        {
                            max_buffer = Some(
                                max_buffer.map_or(*max_body_size, |prev| prev.max(*max_body_size)),
                            );
                        }
                    }
                    CompiledAction::ResponseHeader(_)
                    | CompiledAction::ResponseBody { .. }
                    | CompiledAction::ResponseBodyJq { .. } => {}
                }
            }

            match max_buffer {
                Some(max_bytes) => RequestAction::BufferBody { max_bytes },
                None => RequestAction::Continue,
            }
        })
    }

    fn on_request_body<'a>(
        &'a self,
        ctx: &'a RequestContext,
        req: &'a mut http::Request<()>,
        body: &'a mut Bytes,
    ) -> BoxFuture<'a, RequestBodyAction> {
        Box::pin(async move {
            if self.rules.is_empty() || body.is_empty() {
                return RequestBodyAction::Continue;
            }
            let Ok(initial_text) = std::str::from_utf8(body) else {
                return RequestBodyAction::Continue;
            };

            let current_url = current_request_url(ctx, req);
            let effective_url = (current_url != ctx.original_url).then_some(current_url.as_str());
            let mut text: Option<String> = None;

            for rule in &self.rules {
                let max_body_size = match &rule.action {
                    CompiledAction::RequestBody { max_body_size, .. }
                    | CompiledAction::RequestBodyJq { max_body_size, .. } => *max_body_size,
                    _ => continue,
                };
                if !rule.enabled.load(Ordering::Relaxed)
                    || !rule.matches_method(req.method())
                    || !rule.matches_response_url(ctx, effective_url)
                    || !rule.matches_content_type(req.headers(), true)
                {
                    continue;
                }
                let current = text.as_deref().unwrap_or(initial_text);
                if current.len() > max_body_size {
                    continue;
                }
                let updated = match &rule.action {
                    CompiledAction::RequestBody {
                        regex, replacement, ..
                    } => regex.replace_all(current, replacement),
                    CompiledAction::RequestBodyJq { jq, .. } => jq.rewrite_json_body(current),
                    _ => None,
                };
                if let Some(replaced) = updated {
                    text = Some(replaced);
                    rule.record_trace_hit(ctx, "request", false, None, false);
                }
            }

            if let Some(updated) = text {
                *body = Bytes::from(updated);
                RequestBodyAction::Mutated
            } else {
                RequestBodyAction::Continue
            }
        })
    }

    fn on_response<'a>(
        &'a self,
        ctx: &'a RequestContext,
        resp: &'a mut http::Response<()>,
    ) -> BoxFuture<'a, ResponseAction> {
        Box::pin(async move {
            if self.rules.is_empty() {
                return ResponseAction::Continue;
            }

            let effective_url = ctx.annotations.attribute(EFFECTIVE_URL_ATTR);
            let mut max_buffer: Option<usize> = None;

            for rule in &self.rules {
                if !rule.enabled.load(Ordering::Relaxed)
                    || !rule.matches_method(&ctx.method)
                    || !rule.matches_status(resp.status())
                {
                    continue;
                }

                match &rule.action {
                    CompiledAction::ResponseHeader(op) => {
                        if rule.matches_response_url(ctx, effective_url.as_deref())
                            && rule.matches_content_type(resp.headers(), false)
                            && op.apply(resp.headers_mut())
                        {
                            rule.record_trace_hit(ctx, "response", false, None, false);
                        }
                    }
                    CompiledAction::ResponseBody { max_body_size, .. }
                    | CompiledAction::ResponseBodyJq { max_body_size, .. } => {
                        if rule.matches_response_url(ctx, effective_url.as_deref())
                            && rule.matches_content_type(resp.headers(), true)
                        {
                            max_buffer = Some(
                                max_buffer.map_or(*max_body_size, |prev| prev.max(*max_body_size)),
                            );
                        }
                    }
                    CompiledAction::Redirect { .. }
                    | CompiledAction::UrlHeader { .. }
                    | CompiledAction::Reject(_)
                    | CompiledAction::RequestHeader(_)
                    | CompiledAction::RequestBody { .. }
                    | CompiledAction::RequestBodyJq { .. } => {}
                }
            }

            match max_buffer {
                Some(max_bytes) => ResponseAction::BufferBody { max_bytes },
                None => ResponseAction::Continue,
            }
        })
    }

    fn on_response_body<'a>(
        &'a self,
        ctx: &'a RequestContext,
        resp: &'a mut http::Response<()>,
        body: &'a mut Bytes,
    ) -> BoxFuture<'a, ResponseBodyAction> {
        Box::pin(async move {
            if self.rules.is_empty() || body.is_empty() {
                return ResponseBodyAction::Continue;
            }
            let Ok(initial_text) = std::str::from_utf8(body) else {
                return ResponseBodyAction::Continue;
            };

            let effective_url = ctx.annotations.attribute(EFFECTIVE_URL_ATTR);
            let mut text: Option<String> = None;

            for rule in &self.rules {
                let max_body_size = match &rule.action {
                    CompiledAction::ResponseBody { max_body_size, .. }
                    | CompiledAction::ResponseBodyJq { max_body_size, .. } => *max_body_size,
                    _ => continue,
                };
                if !rule.enabled.load(Ordering::Relaxed)
                    || !rule.matches_method(&ctx.method)
                    || !rule.matches_status(resp.status())
                    || !rule.matches_response_url(ctx, effective_url.as_deref())
                    || !rule.matches_content_type(resp.headers(), true)
                {
                    continue;
                }
                let current = text.as_deref().unwrap_or(initial_text);
                if current.len() > max_body_size {
                    continue;
                }
                let updated = match &rule.action {
                    CompiledAction::ResponseBody {
                        regex, replacement, ..
                    } => regex.replace_all(current, replacement),
                    CompiledAction::ResponseBodyJq { jq, .. } => jq.rewrite_json_body(current),
                    _ => None,
                };
                if let Some(replaced) = updated {
                    text = Some(replaced);
                    rule.record_trace_hit(ctx, "response", false, None, false);
                }
            }

            if let Some(updated) = text {
                *body = Bytes::from(updated);
                ResponseBodyAction::Mutated
            } else {
                ResponseBodyAction::Continue
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiled_regex_prefers_linear_and_falls_back_to_fancy() {
        let linear = CompiledRegex::compile(r"^https://example\.com/(\d+)$").unwrap();
        assert!(linear.is_linear());
        assert_eq!(
            linear.expand_first("https://example.com/42", "https://new.example/item/$1"),
            Some("https://new.example/item/42".to_owned())
        );

        let lookahead =
            CompiledRegex::compile(r"^https://example\.com/(?!admin/)(?P<rest>.+)$").unwrap();
        assert!(!lookahead.is_linear());
        assert!(!lookahead.is_match("https://example.com/admin/panel"));
        assert_eq!(
            lookahead.expand_first("https://example.com/user/7", "https://cdn.example/${rest}"),
            Some("https://cdn.example/user/7".to_owned())
        );

        let backref = CompiledRegex::compile(r"^https://example\.com/(\w+)/\1$").unwrap();
        assert!(!backref.is_linear());
        assert!(backref.is_match("https://example.com/foo/foo"));
        assert!(!backref.is_match("https://example.com/foo/bar"));
    }

    #[test]
    fn compiled_regex_rejects_malformed_and_empty_patterns() {
        assert!(CompiledRegex::compile("").is_err());
        let err = CompiledRegex::compile(r"^https://example\.com/([a-z").unwrap_err();
        assert!(matches!(err, MitmError::InvalidConfig(_)));
    }

    #[test]
    fn compiled_regex_replace_all_works_for_both_engines() {
        let linear = CompiledRegex::compile(r"item=(\d+)").unwrap();
        assert_eq!(
            linear.replace_all("a=1&item=10&item=20", "id=$1"),
            Some("a=1&id=10&id=20".to_owned())
        );
        assert_eq!(linear.replace_all("no match", "id=$1"), None);

        let fancy = CompiledRegex::compile(r"(\w+)(?==yes)").unwrap();
        assert!(!fancy.is_linear());
        assert_eq!(
            fancy.replace_all("foo=yes&bar=no&baz=yes", "[$1]"),
            Some("[foo]=yes&bar=no&[baz]=yes".to_owned())
        );
        assert_eq!(fancy.replace_all("bar=no", "[$1]"), None);
    }

    #[test]
    fn status_filter_parses_exact_class_and_range() {
        assert!(StatusFilter::parse("200").unwrap().matches(StatusCode::OK));
        assert!(
            !StatusFilter::parse("200")
                .unwrap()
                .matches(StatusCode::CREATED)
        );
        assert!(
            StatusFilter::parse("2xx")
                .unwrap()
                .matches(StatusCode::NO_CONTENT)
        );
        assert!(
            !StatusFilter::parse("2xx")
                .unwrap()
                .matches(StatusCode::NOT_FOUND)
        );
        let range = StatusFilter::parse("400-499").unwrap();
        assert!(range.matches(StatusCode::BAD_REQUEST));
        assert!(range.matches(StatusCode::NOT_FOUND));
        assert!(!range.matches(StatusCode::INTERNAL_SERVER_ERROR));

        assert!(StatusFilter::parse("9xx").is_err());
        assert!(StatusFilter::parse("500-400").is_err());
        assert!(StatusFilter::parse("abc").is_err());
    }

    #[test]
    fn default_text_content_type_allowlist_skips_binary_media() {
        assert!(is_default_text_content_type("text/plain"));
        assert!(is_default_text_content_type("text/html"));
        assert!(is_default_text_content_type("application/json"));
        assert!(is_default_text_content_type("application/javascript"));
        assert!(is_default_text_content_type("application/xml"));
        assert!(is_default_text_content_type("application/vnd.api+json"));
        assert!(is_default_text_content_type("image/svg+xml"));
        assert!(is_default_text_content_type(
            "application/x-www-form-urlencoded"
        ));

        assert!(!is_default_text_content_type("application/octet-stream"));
        assert!(!is_default_text_content_type("image/png"));
        assert!(!is_default_text_content_type("video/mp4"));
    }

    #[test]
    fn header_op_rejects_h2_pseudo_headers_and_crlf() {
        let bad_pseudo = RewriteRuleSpec::new(
            r"^https://example\.com/",
            RewriteActionSpec::RequestHeader(HeaderOp::Set {
                name: ":authority".to_owned(),
                value: "evil.com".to_owned(),
            }),
        );
        assert!(RewriteInterceptor::new(vec![bad_pseudo]).is_err());

        let bad_crlf = RewriteRuleSpec::new(
            r"^https://example\.com/",
            RewriteActionSpec::ResponseHeader(HeaderOp::Add {
                name: "x-test".to_owned(),
                value: "ok\r\nX-Injected: 1".to_owned(),
            }),
        );
        assert!(RewriteInterceptor::new(vec![bad_crlf]).is_err());
    }

    #[test]
    fn tiny_gif_is_exact_43_byte_gif89a() {
        assert_eq!(TINY_GIF_1X1.len(), 43);
        assert_eq!(&TINY_GIF_1X1[..6], b"GIF89a");
        assert_eq!(*TINY_GIF_1X1.last().unwrap(), 0x3B);
    }
}
