//! Compiled HTTP rewrite matcher, URL redirects, reverse-proxy URL rewrites,
//! and pre-dial ad-block short-circuit actions.
//!
//! Uses linear-time [`regex::Regex`] as the fast path and falls back automatically
//! to [`fancy_regex::Regex`] (with a bounded backtrack limit) only when lookaround
//! or backreferences are used.

use std::collections::HashSet;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use http::header::{CONTENT_LENGTH, CONTENT_TYPE, HeaderValue, LOCATION};
use http::{Method, Response, StatusCode, Uri};

use crate::interceptor::{
    Interceptor, RequestAction, RequestContext, current_request_url, empty_body, full_body,
};
use crate::{BoxFuture, MitmError};

/// Default backtrack ceiling applied to [`fancy_regex::Regex`] fallback patterns
/// to guard against catastrophic backtracking (ReDoS).
pub const DEFAULT_FANCY_REGEX_BACKTRACK_LIMIT: usize = 100_000;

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
    /// Rule action kind (e.g. `"302"`, `"header"`, `"reject-img"`, `"map-local"`).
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
}

impl RewriteActionSpec {
    /// Returns the canonical action kind name.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::Redirect { status, .. } => status.kind_name(),
            Self::UrlHeader { .. } => "header",
            Self::Reject(kind) => kind.kind_name(),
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
}

struct CompiledRewriteRule {
    id: String,
    name: String,
    tag: String,
    enabled: AtomicBool,
    hits: AtomicU64,
    url_regex: CompiledRegex,
    methods: Vec<Method>,
    action: RewriteActionSpec,
}

impl CompiledRewriteRule {
    fn compile(index: usize, spec: RewriteRuleSpec) -> Result<Self, MitmError> {
        let id = spec
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| format!("rewrite-{}", index + 1), str::to_owned);
        let url_regex = CompiledRegex::compile(&spec.url_pattern)?;
        match &spec.action {
            RewriteActionSpec::Redirect { target, .. }
            | RewriteActionSpec::UrlHeader { target } => {
                if target.trim().is_empty() {
                    return Err(MitmError::InvalidConfig(format!(
                        "rewrite rule {id:?}: target URL template must not be empty"
                    )));
                }
            }
            RewriteActionSpec::Reject(_) => {}
        }
        Ok(Self {
            id,
            name: spec.name,
            tag: spec.tag,
            enabled: AtomicBool::new(spec.enabled),
            hits: AtomicU64::new(0),
            url_regex,
            methods: spec.methods,
            action: spec.action,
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

    fn record_hit(&self, ctx: &RequestContext) {
        self.hits.fetch_add(1, Ordering::Relaxed);
        ctx.annotations.record_rule_tag(self.annotation_label());
    }
}

/// Compiled HTTP rewrite interceptor executing URL redirects, reverse-proxy URL
/// rewrites, and ad-block `reject-*` actions in deterministic configuration order.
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
    /// Compiles and validates `specs` into an immutable rule list with atomic
    /// per-rule `enabled` toggles and `hits` counters.
    pub fn new(specs: Vec<RewriteRuleSpec>) -> Result<Self, MitmError> {
        let mut rules = Vec::with_capacity(specs.len());
        let mut seen_ids = HashSet::with_capacity(specs.len());
        for (idx, spec) in specs.into_iter().enumerate() {
            let compiled = CompiledRewriteRule::compile(idx, spec)?;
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
            for rule in &self.rules {
                if !rule.enabled.load(Ordering::Relaxed) || !rule.matches_method(req.method()) {
                    continue;
                }

                match &rule.action {
                    RewriteActionSpec::Reject(kind) => {
                        if rule.url_regex.is_match(&current_url) {
                            rule.record_hit(ctx);
                            ctx.annotations.mark_short_circuited(kind.kind_name());
                            return kind.to_request_action();
                        }
                    }
                    RewriteActionSpec::Redirect { status, target } => {
                        if let Some(expanded) = rule.url_regex.expand_first(&current_url, target)
                            && let Some(response) = build_redirect_response(*status, &expanded)
                        {
                            rule.record_hit(ctx);
                            ctx.annotations.mark_short_circuited(status.kind_name());
                            return RequestAction::ShortCircuit(response);
                        }
                    }
                    RewriteActionSpec::UrlHeader { target } => {
                        if let Some(expanded) = rule.url_regex.expand_first(&current_url, target)
                            && let Some(rewritten_uri) = parse_rewritten_uri(&expanded, req.uri())
                        {
                            *req.uri_mut() = rewritten_uri;
                            current_url = current_request_url(ctx, req);
                            rule.record_hit(ctx);
                        }
                    }
                }
            }

            RequestAction::Continue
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

        // Negative lookahead requires fancy-regex fallback.
        let lookahead =
            CompiledRegex::compile(r"^https://example\.com/(?!admin/)(?P<rest>.+)$").unwrap();
        assert!(!lookahead.is_linear());
        assert!(!lookahead.is_match("https://example.com/admin/panel"));
        assert_eq!(
            lookahead.expand_first("https://example.com/user/7", "https://cdn.example/${rest}"),
            Some("https://cdn.example/user/7".to_owned())
        );

        // Backreference requires fancy-regex fallback.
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
    fn tiny_gif_is_exact_43_byte_gif89a() {
        assert_eq!(TINY_GIF_1X1.len(), 43);
        assert_eq!(&TINY_GIF_1X1[..6], b"GIF89a");
        assert_eq!(*TINY_GIF_1X1.last().unwrap(), 0x3B);
    }
}
