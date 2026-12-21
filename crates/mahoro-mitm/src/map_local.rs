//! Map Local pre-dial HTTP/HTTPS mocking from inline payloads, streaming files,
//! and directory prefixes with strict path-traversal and symlink-escape protection.

use std::collections::HashSet;
use std::fmt;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};

use base64::Engine as _;
use bytes::{Bytes, BytesMut};
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, HeaderName, HeaderValue};
use http::{Method, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, SizeHint};
use tokio::fs::File;
use tokio::io::{AsyncRead, ReadBuf};

use crate::interceptor::{
    BoxBody, Interceptor, RequestAction, RequestContext, current_request_url, empty_body, full_body,
};
use crate::rewrite::{CompiledRegex, RuleSummary};
use crate::{BoxFuture, MitmError};

const FILE_STREAM_CHUNK_SIZE: usize = 16 * 1024;

/// Backing content source for a [`MapLocalRuleSpec`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MapLocalSource {
    /// Inline UTF-8 response body.
    InlineText(String),
    /// Inline base64-encoded binary response body (decoded and validated at compile time).
    InlineBase64(String),
    /// Single local file streamed asynchronously on each matching request.
    File(PathBuf),
    /// Local directory prefix mapping request URL suffix beneath `root`.
    Directory {
        /// Local filesystem root directory; all resolved paths must remain strictly inside it.
        root: PathBuf,
        /// Optional URL path prefix stripped when the URL regex has no capture group or suffix.
        url_prefix: Option<String>,
    },
}

impl MapLocalSource {
    /// Constructs a [`Self::Directory`] if `path` currently exists and is a directory,
    /// or [`Self::File`] otherwise.
    #[must_use]
    pub fn from_path(path: PathBuf) -> Self {
        if path.is_dir() {
            Self::Directory {
                root: path,
                url_prefix: None,
            }
        } else {
            Self::File(path)
        }
    }
}

/// Declarative specification of a single Map Local rule before compilation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MapLocalRuleSpec {
    /// Optional unique identifier; defaults to `"map-local-{1-based-index}"` if `None` or blank.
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
    /// HTTP response status code (defaults to `200 OK`).
    pub status: StatusCode,
    /// Optional explicit `Content-Type` header (inferred from extension for files when omitted).
    pub content_type: Option<String>,
    /// Additional response headers (applied in order, preserving duplicates).
    pub headers: Vec<(String, String)>,
    /// Content source (inline text, inline base64, single file, or directory).
    pub source: MapLocalSource,
}

impl MapLocalRuleSpec {
    /// Constructs an enabled `200 OK` Map Local rule for `url_pattern` and `source`.
    #[must_use]
    pub fn new(url_pattern: impl Into<String>, source: MapLocalSource) -> Self {
        Self {
            id: None,
            name: String::new(),
            tag: String::new(),
            enabled: true,
            url_pattern: url_pattern.into(),
            methods: Vec::new(),
            status: StatusCode::OK,
            content_type: None,
            headers: Vec::new(),
            source,
        }
    }

    /// Sets an explicit unique rule `id`.
    #[must_use]
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    /// Sets the human-readable rule `name`.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Sets the rule grouping `tag`.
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

    /// Overrides the response HTTP status code.
    #[must_use]
    pub fn with_status(mut self, status: StatusCode) -> Self {
        self.status = status;
        self
    }

    /// Sets an explicit `Content-Type` header value.
    #[must_use]
    pub fn with_content_type(mut self, content_type: impl Into<String>) -> Self {
        self.content_type = Some(content_type.into());
        self
    }

    /// Appends a custom response header.
    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

enum CompiledSource {
    Inline {
        bytes: Bytes,
        default_content_type: &'static str,
    },
    File(PathBuf),
    Directory {
        root: PathBuf,
        canonical_root: Option<PathBuf>,
        url_prefix: Option<String>,
    },
}

struct CompiledMapLocalRule {
    id: String,
    name: String,
    tag: String,
    enabled: AtomicBool,
    hits: AtomicU64,
    url_regex: CompiledRegex,
    methods: Vec<Method>,
    status: StatusCode,
    content_type: Option<HeaderValue>,
    headers: Vec<(HeaderName, HeaderValue)>,
    has_header_content_type: bool,
    source: CompiledSource,
}

impl CompiledMapLocalRule {
    fn compile(index: usize, spec: MapLocalRuleSpec) -> Result<Self, MitmError> {
        let id = spec
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| format!("map-local-{}", index + 1), str::to_owned);
        let url_regex = CompiledRegex::compile(&spec.url_pattern)?;

        let content_type = match spec.content_type {
            Some(ref raw) if !raw.trim().is_empty() => {
                Some(parse_header_value(&id, "content-type", raw.trim())?)
            }
            _ => None,
        };

        let mut headers = Vec::with_capacity(spec.headers.len());
        let mut has_header_content_type = false;
        for (raw_name, raw_val) in spec.headers {
            let name = parse_header_name(&id, &raw_name)?;
            let value = parse_header_value(&id, &raw_name, &raw_val)?;
            if name == CONTENT_TYPE {
                has_header_content_type = true;
            }
            headers.push((name, value));
        }

        let source = match spec.source {
            MapLocalSource::InlineText(text) => CompiledSource::Inline {
                bytes: Bytes::from(text),
                default_content_type: "text/plain; charset=utf-8",
            },
            MapLocalSource::InlineBase64(encoded) => {
                let compact: String = encoded.chars().filter(|c| !c.is_whitespace()).collect();
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(&compact)
                    .map_err(|error| {
                        MitmError::InvalidConfig(format!(
                            "map-local rule {id:?}: invalid body-base64: {error}"
                        ))
                    })?;
                CompiledSource::Inline {
                    bytes: Bytes::from(decoded),
                    default_content_type: "application/octet-stream",
                }
            }
            MapLocalSource::File(path) => {
                if path.as_os_str().is_empty() {
                    return Err(MitmError::InvalidConfig(format!(
                        "map-local rule {id:?}: file path must not be empty"
                    )));
                }
                CompiledSource::File(path)
            }
            MapLocalSource::Directory { root, url_prefix } => {
                if root.as_os_str().is_empty() {
                    return Err(MitmError::InvalidConfig(format!(
                        "map-local rule {id:?}: directory root path must not be empty"
                    )));
                }
                let canonical_root = std::fs::canonicalize(&root).ok();
                CompiledSource::Directory {
                    root,
                    canonical_root,
                    url_prefix,
                }
            }
        };

        Ok(Self {
            id,
            name: spec.name,
            tag: spec.tag,
            enabled: AtomicBool::new(spec.enabled),
            hits: AtomicU64::new(0),
            url_regex,
            methods: spec.methods,
            status: spec.status,
            content_type,
            headers,
            has_header_content_type,
            source,
        })
    }

    fn summary(&self) -> RuleSummary {
        RuleSummary {
            id: self.id.clone(),
            name: self.name.clone(),
            tag: self.tag.clone(),
            kind: "map-local".to_owned(),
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

    async fn build_response(
        &self,
        req: &http::Request<()>,
        current_url: &str,
    ) -> Response<BoxBody> {
        let is_head = req.method() == Method::HEAD;
        match &self.source {
            CompiledSource::Inline {
                bytes,
                default_content_type,
            } => {
                let body = if is_head {
                    empty_body()
                } else {
                    full_body(bytes.clone())
                };
                self.assemble_response(
                    self.status,
                    Some(HeaderValue::from_static(default_content_type)),
                    bytes.len() as u64,
                    body,
                )
            }
            CompiledSource::File(path) => self.serve_single_file(path, is_head).await,
            CompiledSource::Directory {
                root,
                canonical_root,
                url_prefix,
            } => {
                let raw_rel = extract_relative_url_path(
                    &self.url_regex,
                    current_url,
                    req.uri().path(),
                    url_prefix.as_deref(),
                );
                self.serve_directory_entry(root, canonical_root.as_deref(), &raw_rel, is_head)
                    .await
            }
        }
    }

    async fn serve_single_file(&self, path: &Path, is_head: bool) -> Response<BoxBody> {
        let Ok(file) = File::open(path).await else {
            return plain_error_response(StatusCode::NOT_FOUND, "Not Found");
        };
        let Ok(meta) = file.metadata().await else {
            return plain_error_response(StatusCode::NOT_FOUND, "Not Found");
        };
        if !meta.is_file() {
            return plain_error_response(StatusCode::NOT_FOUND, "Not Found");
        }
        let len = meta.len();
        let inferred = infer_content_type(path);
        let body = if is_head {
            empty_body()
        } else {
            FileStreamBody::new(file, len).boxed()
        };
        self.assemble_response(self.status, Some(inferred), len, body)
    }

    async fn serve_directory_entry(
        &self,
        root: &Path,
        cached_canonical_root: Option<&Path>,
        raw_rel: &str,
        is_head: bool,
    ) -> Response<BoxBody> {
        let rel_path = match sanitize_relative_path(raw_rel) {
            Ok(rel) => rel,
            Err(PathReject::Forbidden) => {
                return plain_error_response(StatusCode::FORBIDDEN, "Forbidden");
            }
        };

        let owned_root;
        let canonical_root = if let Some(cached) = cached_canonical_root {
            cached
        } else {
            match tokio::fs::canonicalize(root).await {
                Ok(dir) => {
                    owned_root = dir;
                    owned_root.as_path()
                }
                Err(_) => return plain_error_response(StatusCode::NOT_FOUND, "Not Found"),
            }
        };

        let candidate = if rel_path.as_os_str().is_empty() {
            canonical_root.join("index.html")
        } else {
            canonical_root.join(&rel_path)
        };

        let resolved = match resolve_inside_root(&candidate, canonical_root).await {
            Ok(path) => path,
            Err(PathResolveError::Forbidden) => {
                return plain_error_response(StatusCode::FORBIDDEN, "Forbidden");
            }
            Err(PathResolveError::NotFound) => {
                return plain_error_response(StatusCode::NOT_FOUND, "Not Found");
            }
        };

        let final_path = match tokio::fs::metadata(&resolved).await {
            Ok(meta) if meta.is_dir() => {
                let index_candidate = resolved.join("index.html");
                match resolve_inside_root(&index_candidate, canonical_root).await {
                    Ok(path) => path,
                    Err(PathResolveError::Forbidden) => {
                        return plain_error_response(StatusCode::FORBIDDEN, "Forbidden");
                    }
                    Err(PathResolveError::NotFound) => {
                        return plain_error_response(StatusCode::NOT_FOUND, "Not Found");
                    }
                }
            }
            Ok(meta) if meta.is_file() => resolved,
            _ => return plain_error_response(StatusCode::NOT_FOUND, "Not Found"),
        };

        self.serve_single_file(&final_path, is_head).await
    }

    fn assemble_response(
        &self,
        status: StatusCode,
        inferred_content_type: Option<HeaderValue>,
        content_length: u64,
        body: BoxBody,
    ) -> Response<BoxBody> {
        let mut resp = Response::builder()
            .status(status)
            .body(body)
            .expect("valid map-local response");
        let headers = resp.headers_mut();

        for (name, value) in &self.headers {
            headers.append(name.clone(), value.clone());
        }

        if let Some(ct) = &self.content_type {
            headers.insert(CONTENT_TYPE, ct.clone());
        } else if !self.has_header_content_type
            && let Some(inferred) = inferred_content_type
        {
            headers.insert(CONTENT_TYPE, inferred);
        }

        if let Ok(len_val) = HeaderValue::from_str(&content_length.to_string()) {
            headers.insert(CONTENT_LENGTH, len_val);
        }
        resp
    }
}

/// Pre-dial Map Local [`Interceptor`] answering matching requests locally from inline
/// payloads, streaming files, or sandboxed directory trees with zero upstream dials.
pub struct MapLocalInterceptor {
    rules: Vec<CompiledMapLocalRule>,
}

impl fmt::Debug for MapLocalInterceptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MapLocalInterceptor")
            .field("rules_len", &self.rules.len())
            .finish()
    }
}

impl MapLocalInterceptor {
    /// Compiles and validates `specs` into an immutable Map Local rule list with atomic
    /// per-rule `enabled` toggles and `hits` counters.
    pub fn new(specs: Vec<MapLocalRuleSpec>) -> Result<Self, MitmError> {
        let mut rules = Vec::with_capacity(specs.len());
        let mut seen_ids = HashSet::with_capacity(specs.len());
        for (idx, spec) in specs.into_iter().enumerate() {
            let compiled = CompiledMapLocalRule::compile(idx, spec)?;
            if !seen_ids.insert(compiled.id.clone()) {
                return Err(MitmError::InvalidConfig(format!(
                    "duplicate map-local rule id {:?}",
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

    /// Returns `true` when no Map Local rules are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Returns a snapshot of all compiled rules with live `enabled` states and `hits` counts.
    #[must_use]
    pub fn summaries(&self) -> Vec<RuleSummary> {
        self.rules
            .iter()
            .map(CompiledMapLocalRule::summary)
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

impl Interceptor for MapLocalInterceptor {
    fn on_request<'a>(
        &'a self,
        ctx: &'a RequestContext,
        req: &'a mut http::Request<()>,
    ) -> BoxFuture<'a, RequestAction> {
        Box::pin(async move {
            if self.rules.is_empty() {
                return RequestAction::Continue;
            }
            let current_url = current_request_url(ctx, req);
            for rule in &self.rules {
                if !rule.enabled.load(Ordering::Relaxed) || !rule.matches_method(req.method()) {
                    continue;
                }
                if !rule.url_regex.is_match(&current_url) {
                    continue;
                }
                rule.hits.fetch_add(1, Ordering::Relaxed);
                let label = rule.annotation_label();
                ctx.annotations.record_rule_tag(label);
                ctx.annotations.mark_short_circuited("map-local");
                if ctx.annotations.trace_enabled() {
                    ctx.annotations
                        .record_rewrite_note(crate::interceptor::RewriteTraceNote {
                            phase: "request",
                            rule: label.to_owned(),
                            short_circuited: true,
                            short_circuit_source: Some("map-local".to_owned()),
                            dropped: false,
                        });
                }
                let response = rule.build_response(req, &current_url).await;
                return RequestAction::ShortCircuit(response);
            }
            RequestAction::Continue
        })
    }
}

/// Streaming [`Body`] backed by an async [`tokio::fs::File`] reading fixed-size chunks
/// without buffering the entire file into RAM.
struct FileStreamBody {
    file: File,
    remaining: u64,
    buf: BytesMut,
}

impl FileStreamBody {
    fn new(file: File, total_len: u64) -> Self {
        Self {
            file,
            remaining: total_len,
            buf: BytesMut::new(),
        }
    }
}

impl Body for FileStreamBody {
    type Data = Bytes;
    type Error = MitmError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.remaining == 0 {
            return Poll::Ready(None);
        }

        let to_read = usize::try_from(this.remaining)
            .unwrap_or(FILE_STREAM_CHUNK_SIZE)
            .min(FILE_STREAM_CHUNK_SIZE);
        if this.buf.len() < to_read {
            this.buf.resize(to_read, 0);
        }
        let mut read_buf = ReadBuf::new(&mut this.buf[..to_read]);
        match Pin::new(&mut this.file).poll_read(cx, &mut read_buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                let n = read_buf.filled().len();
                if n == 0 {
                    this.remaining = 0;
                    return Poll::Ready(None);
                }
                this.remaining = this.remaining.saturating_sub(n as u64);
                let chunk = this.buf.split_to(n).freeze();
                Poll::Ready(Some(Ok(Frame::data(chunk))))
            }
            Poll::Ready(Err(error)) => {
                this.remaining = 0;
                Poll::Ready(Some(Err(MitmError::Io(format!(
                    "read map-local file: {error}"
                )))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.remaining == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining)
    }
}

#[derive(Debug)]
enum PathReject {
    Forbidden,
}

enum PathResolveError {
    Forbidden,
    NotFound,
}

async fn resolve_inside_root(
    candidate: &Path,
    canonical_root: &Path,
) -> Result<PathBuf, PathResolveError> {
    match tokio::fs::canonicalize(candidate).await {
        Ok(resolved) => {
            if resolved.starts_with(canonical_root) {
                Ok(resolved)
            } else {
                Err(PathResolveError::Forbidden)
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Err(PathResolveError::NotFound),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            Err(PathResolveError::Forbidden)
        }
        Err(_) => Err(PathResolveError::NotFound),
    }
}

/// Extracts the relative URL path segment for a directory Map Local rule:
/// 1. Named capture `${path}` or first capture group `$1`, if present and non-empty;
/// 2. Otherwise the trailing suffix after the regex match end (when match ended before the
///    end of the URL path);
/// 3. Otherwise `req_path` with `url_prefix` stripped (if configured) or `req_path` itself.
fn extract_relative_url_path(
    regex: &CompiledRegex,
    current_url: &str,
    req_path: &str,
    url_prefix: Option<&str>,
) -> String {
    if let Some(captured) = regex.expand_first(current_url, "${path}")
        && !captured.is_empty()
    {
        return strip_query_and_fragment(&captured).to_owned();
    }
    if let Some(captured) = regex.expand_first(current_url, "$1")
        && !captured.is_empty()
    {
        return strip_query_and_fragment(&captured).to_owned();
    }
    if let Some(matched) = regex.expand_first(current_url, "$0") {
        let url_no_query = strip_query_and_fragment(current_url);
        let matched_no_query = strip_query_and_fragment(&matched);
        if let Some(rest) = url_no_query.strip_prefix(matched_no_query)
            && !rest.is_empty()
        {
            return rest.to_owned();
        }
    }
    let clean_path = strip_query_and_fragment(req_path);
    if let Some(prefix) = url_prefix
        && let Some(stripped) = clean_path.strip_prefix(prefix)
    {
        return stripped.to_owned();
    }
    clean_path.to_owned()
}

fn strip_query_and_fragment(input: &str) -> &str {
    let without_frag = input.split('#').next().unwrap_or(input);
    without_frag.split('?').next().unwrap_or(without_frag)
}

/// Strictly decodes and validates a relative URL path for directory-prefix mapping.
///
/// Rejects null bytes, backslashes, `..` / `.` segments (raw or percent-encoded),
/// encoded path separators (`%2f`, `%5c`), invalid percent encodings, and non-normal
/// path components.
fn sanitize_relative_path(raw: &str) -> Result<PathBuf, PathReject> {
    let stripped = strip_query_and_fragment(raw);
    if stripped.contains('\0') || stripped.contains('\\') {
        return Err(PathReject::Forbidden);
    }

    let trimmed = stripped.trim_start_matches('/');
    if trimmed.is_empty() {
        return Ok(PathBuf::new());
    }

    let mut out = PathBuf::new();
    for raw_seg in trimmed.split('/') {
        if raw_seg.is_empty() {
            continue;
        }
        let decoded = percent_decode_segment(raw_seg)?;
        if decoded.is_empty()
            || decoded == "."
            || decoded == ".."
            || decoded.contains('/')
            || decoded.contains('\\')
            || decoded.contains('\0')
        {
            return Err(PathReject::Forbidden);
        }
        let candidate = Path::new(&decoded);
        let mut comps = candidate.components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(os)), None) => out.push(os),
            _ => return Err(PathReject::Forbidden),
        }
    }
    Ok(out)
}

fn percent_decode_segment(seg: &str) -> Result<String, PathReject> {
    let bytes = seg.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(PathReject::Forbidden);
            }
            let hi = decode_hex_nibble(bytes[i + 1]).ok_or(PathReject::Forbidden)?;
            let lo = decode_hex_nibble(bytes[i + 2]).ok_or(PathReject::Forbidden)?;
            let byte = (hi << 4) | lo;
            if byte == 0 {
                return Err(PathReject::Forbidden);
            }
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| PathReject::Forbidden)
}

fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn infer_content_type(path: &Path) -> HeaderValue {
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    HeaderValue::from_str(mime.as_ref())
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"))
}

fn plain_error_response(status: StatusCode, body: &'static str) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(CONTENT_LENGTH, body.len().to_string())
        .body(full_body(body))
        .expect("static error response is valid")
}

fn parse_header_name(rule_id: &str, raw: &str) -> Result<HeaderName, MitmError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with(':') {
        return Err(MitmError::InvalidConfig(format!(
            "map-local rule {rule_id:?}: invalid HTTP header name {raw:?}"
        )));
    }
    HeaderName::from_bytes(trimmed.to_ascii_lowercase().as_bytes()).map_err(|error| {
        MitmError::InvalidConfig(format!(
            "map-local rule {rule_id:?}: invalid HTTP header name {raw:?}: {error}"
        ))
    })
}

fn parse_header_value(rule_id: &str, field: &str, raw: &str) -> Result<HeaderValue, MitmError> {
    if raw.contains('\r') || raw.contains('\n') {
        return Err(MitmError::InvalidConfig(format!(
            "map-local rule {rule_id:?}: {field} must not contain CR/LF"
        )));
    }
    HeaderValue::from_str(raw).map_err(|error| {
        MitmError::InvalidConfig(format!(
            "map-local rule {rule_id:?}: invalid {field}: {error}"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_relative_path_blocks_traversal_and_allows_normal_paths() {
        assert_eq!(
            sanitize_relative_path("js/app.min.js?v=1").unwrap(),
            PathBuf::from("js/app.min.js")
        );
        assert_eq!(
            sanitize_relative_path("/css/my%20style.css").unwrap(),
            PathBuf::from("css/my style.css")
        );

        for attack in [
            "../secret.txt",
            "a/../../secret.txt",
            "%2e%2e/secret.txt",
            "%2E%2E%2Fsecret.txt",
            "sub/%2e%2e/secret.txt",
            r"sub\..\..\secret.txt",
            "sub%5c..%5csecret.txt",
            "foo%00bar.txt",
            "foo\0bar.txt",
            "%ZZ/bad.txt",
        ] {
            assert!(
                sanitize_relative_path(attack).is_err(),
                "expected traversal attack to be rejected: {attack:?}"
            );
        }
    }

    #[test]
    fn rejects_invalid_base64_and_pseudo_headers_at_compile_time() {
        let bad_b64 = MapLocalRuleSpec::new(
            r"^https://mock\.test/bin$",
            MapLocalSource::InlineBase64("not!!valid!!base64".to_owned()),
        );
        assert!(MapLocalInterceptor::new(vec![bad_b64]).is_err());

        let bad_hdr = MapLocalRuleSpec::new(
            r"^https://mock\.test/ok$",
            MapLocalSource::InlineText("ok".to_owned()),
        )
        .with_header(":status", "200");
        assert!(MapLocalInterceptor::new(vec![bad_hdr]).is_err());
    }
}
