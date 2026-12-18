use axum::Json;
use axum::body::Bytes;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use std::collections::BTreeMap;
use std::time::Duration;

use mahoro_core::mitm::{
    CaptureEntry, CaptureFilter, CaptureStore, CapturedBody, DEFAULT_REPLAY_MAX_BODY_SIZE,
    DEFAULT_REPLAY_TIMEOUT_MS, HarExportOptions, ReplayError, ReplayRequest, ReplayResponse,
    RuleSummary, StatusFilter, UrlFilter, execute_replay, export_har_string,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::broadcast::error::RecvError;

use crate::{ApiError, Controller, is_websocket};

const DEFAULT_CAPTURES_LIMIT: usize = 100;
const MAX_CAPTURES_LIMIT: usize = 500;
const MAX_API_DECODE_BYTES: usize = 16 * 1024 * 1024;

enum CaFormat {
    Pem,
    Der,
}

impl CaFormat {
    fn from_query(params: &[(String, String)]) -> Result<Self, ApiError> {
        match params
            .iter()
            .find(|(key, _)| key == "format")
            .map(|(_, value)| value.as_str())
        {
            None | Some("") => Ok(Self::Pem),
            Some(value) if value.eq_ignore_ascii_case("pem") => Ok(Self::Pem),
            Some(value) if value.eq_ignore_ascii_case("der") => Ok(Self::Der),
            Some(other) => Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("unsupported certificate format: {other}"),
            )),
        }
    }
}

/// Returns live MITM Interception status, Root CA fingerprint, and Pinning state.
pub async fn status(State(state): State<Controller>) -> Json<Value> {
    let Some(runtime) = state.tunnel().mitm_runtime() else {
        return Json(json!({
            "enabled": false,
            "ca_fingerprint": null,
            "leaf_cache_size": 0,
            "auto_bypass_on_pinning": false,
            "pinning_events": [],
            "pinning_bypasses": [],
        }));
    };

    let snapshot = runtime.ca_store.current();
    let leaf_cache_size = runtime.engine.cert_issuer().cache_len();
    let pinning_events: Vec<Value> = runtime
        .pinning
        .recent_events()
        .into_iter()
        .map(|event| {
            json!({
                "timestamp_unix_secs": event.timestamp_unix_secs,
                "client_ip": event.client_ip.map(|ip| ip.to_string()),
                "host": event.host,
                "alert": event.alert,
                "bypass_activated": event.bypass_activated,
            })
        })
        .collect();
    let pinning_bypasses: Vec<Value> = runtime
        .pinning
        .active_bypasses()
        .into_iter()
        .map(|entry| {
            json!({
                "client_ip": entry.client_ip.to_string(),
                "host": entry.host,
                "expires_at_unix_secs": entry.expires_at_unix_secs,
                "remaining_secs": entry.remaining_secs,
            })
        })
        .collect();

    Json(json!({
        "enabled": true,
        "ca_fingerprint": snapshot.ca.fingerprint_sha256(),
        "leaf_cache_size": leaf_cache_size,
        "auto_bypass_on_pinning": runtime.pinning.auto_bypass_enabled(),
        "pinning_events": pinning_events,
        "pinning_bypasses": pinning_bypasses,
    }))
}

/// Exports the active public Root CA certificate as PEM (default) or DER.
///
/// Private key material is never read or returned.
pub async fn ca(
    State(state): State<Controller>,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<Response, ApiError> {
    let format = CaFormat::from_query(&params)?;
    let runtime = state.tunnel().mitm_runtime().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "MITM is disabled or no Root CA is loaded",
        )
    })?;
    let ca = runtime.ca_store.current().ca;
    let response = match format {
        CaFormat::Pem => (
            [
                (header::CONTENT_TYPE, "application/x-pem-file"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"mahoro-mitm-ca.crt\"",
                ),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            ca.cert_pem().as_bytes().to_vec(),
        )
            .into_response(),
        CaFormat::Der => (
            [
                (header::CONTENT_TYPE, "application/pkix-cert"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"mahoro-mitm-ca.der\"",
                ),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            ca.cert_der().to_vec(),
        )
            .into_response(),
    };
    Ok(response)
}

fn rule_summary_json(rule: RuleSummary) -> Value {
    json!({
        "id": rule.id,
        "name": rule.name,
        "tag": rule.tag,
        "kind": rule.kind,
        "pattern": rule.pattern,
        "enabled": rule.enabled,
        "hits": rule.hits,
    })
}

/// Lists all compiled `map-local:` and `rewrite:` rules with live hit counts and enabled state.
pub async fn rewrites(State(state): State<Controller>) -> Json<Value> {
    let rules: Vec<Value> = state
        .tunnel()
        .mitm_rules()
        .map(|bundle| {
            bundle
                .summaries()
                .into_iter()
                .map(rule_summary_json)
                .collect()
        })
        .unwrap_or_default();
    Json(json!({ "rules": rules }))
}

#[derive(Debug, Deserialize)]
struct PatchRewritesRequest {
    id: Option<String>,
    name: Option<String>,
    tag: Option<String>,
    enabled: bool,
}

/// Toggles compiled `map-local:` or `rewrite:` rules at runtime by `id`, `name`, or `tag`.
pub async fn patch_rewrites(
    State(state): State<Controller>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let payload: PatchRewritesRequest = serde_json::from_slice(&body).map_err(|error| {
        ApiError::new(StatusCode::BAD_REQUEST, format!("invalid JSON: {error}"))
    })?;

    let id = payload
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let name = payload
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let tag = payload
        .tag
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let selector_count =
        usize::from(id.is_some()) + usize::from(name.is_some()) + usize::from(tag.is_some());
    if selector_count != 1 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "exactly one of `id`, `name`, or `tag` must be specified",
        ));
    }

    let Some(rules) = state.tunnel().mitm_rules() else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "no rewrite or map-local rules are configured",
        ));
    };

    let updated: Vec<RuleSummary> = if let Some(id) = id {
        rules
            .set_enabled_by_id(id, payload.enabled)
            .into_iter()
            .collect()
    } else if let Some(name) = name {
        rules.set_enabled_by_name(name, payload.enabled)
    } else if let Some(tag) = tag {
        rules.set_enabled_by_tag(tag, payload.enabled)
    } else {
        Vec::new()
    };

    if updated.is_empty() {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "no matching rewrite or map-local rule found",
        ));
    }

    let updated_json: Vec<Value> = updated.into_iter().map(rule_summary_json).collect();
    Ok(Json(json!({ "updated": updated_json })))
}

fn capture_state_json(store: Option<&CaptureStore>) -> Value {
    let Some(store) = store else {
        return json!({
            "enabled": false,
            "recording": false,
            "entry_count": 0,
            "memory_bytes": 0,
            "evicted_count": 0,
            "max_entries": 0,
            "max_memory": 0,
            "max_body_size": 0,
            "max_ws_frames": 0,
        });
    };
    let st = store.state();
    json!({
        "enabled": true,
        "recording": st.recording,
        "entry_count": st.entry_count,
        "memory_bytes": st.memory_bytes,
        "evicted_count": st.evicted_count,
        "max_entries": st.max_entries,
        "max_memory": st.max_memory,
        "max_body_size": st.max_body_size,
        "max_ws_frames": st.max_ws_frames,
    })
}

/// Returns live traffic capture state, memory accounting, and configured limits.
pub async fn capture_state(State(state): State<Controller>) -> Json<Value> {
    let store = state.tunnel().capture_store();
    Json(capture_state_json(store.as_deref()))
}

#[derive(Debug, Deserialize)]
struct PatchCaptureStateRequest {
    recording: bool,
}

/// Toggles live traffic capture recording (`recording: true|false`) at runtime.
pub async fn patch_capture_state(
    State(state): State<Controller>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let payload: PatchCaptureStateRequest = serde_json::from_slice(&body).map_err(|error| {
        ApiError::new(StatusCode::BAD_REQUEST, format!("invalid JSON: {error}"))
    })?;
    let store = state
        .tunnel()
        .capture_store()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "traffic capture is disabled"))?;
    store.set_recording(payload.recording);
    Ok(Json(capture_state_json(Some(&store))))
}

fn query_param<'a>(params: &'a [(String, String)], key: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .filter(|v| !v.is_empty())
}

fn parse_bool_param(params: &[(String, String)], key: &str) -> Result<Option<bool>, ApiError> {
    match query_param(params, key) {
        None => Ok(None),
        Some(v) if v.eq_ignore_ascii_case("true") || v == "1" => Ok(Some(true)),
        Some(v) if v.eq_ignore_ascii_case("false") || v == "0" => Ok(Some(false)),
        Some(other) => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            format!("invalid boolean `{key}`: {other}"),
        )),
    }
}

fn parse_capture_filter(
    params: &[(String, String)],
    apply_default_limit: bool,
) -> Result<CaptureFilter, ApiError> {
    let status = match query_param(params, "status") {
        None => None,
        Some(raw) => Some(StatusFilter::parse(raw).map_err(|error| {
            ApiError::new(StatusCode::BAD_REQUEST, format!("invalid status: {error}"))
        })?),
    };
    let since_id = match query_param(params, "since_id") {
        None => None,
        Some(raw) => Some(raw.parse::<u64>().map_err(|_| {
            ApiError::new(StatusCode::BAD_REQUEST, format!("invalid since_id: {raw}"))
        })?),
    };
    let before_id = match query_param(params, "before_id") {
        None => None,
        Some(raw) => Some(raw.parse::<u64>().map_err(|_| {
            ApiError::new(StatusCode::BAD_REQUEST, format!("invalid before_id: {raw}"))
        })?),
    };
    let limit = match query_param(params, "limit") {
        None if apply_default_limit => Some(DEFAULT_CAPTURES_LIMIT),
        None => None,
        Some(raw) => {
            let parsed = raw.parse::<usize>().map_err(|_| {
                ApiError::new(StatusCode::BAD_REQUEST, format!("invalid limit: {raw}"))
            })?;
            if parsed == 0 {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "limit must be greater than 0",
                ));
            }
            Some(parsed.min(MAX_CAPTURES_LIMIT))
        }
    };
    let short_circuited = parse_bool_param(params, "short_circuited")?;
    let url = query_param(params, "url").map(UrlFilter::parse);

    Ok(CaptureFilter {
        host: query_param(params, "host").map(str::to_owned),
        method: query_param(params, "method").map(str::to_owned),
        status,
        content_type: query_param(params, "content_type").map(str::to_owned),
        url,
        short_circuited,
        since_id,
        before_id,
        limit,
        q: query_param(params, "q").map(str::to_owned),
    })
}

/// Paginated list of capture summaries (or live WebSocket stream when upgraded).
pub async fn captures(
    State(state): State<Controller>,
    Query(params): Query<Vec<(String, String)>>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
    request: Request,
) -> Result<Response, ApiError> {
    if is_websocket(request.headers()) {
        let filter = parse_capture_filter(&params, false)?;
        let store = state
            .tunnel()
            .capture_store()
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "traffic capture is disabled"))?;
        let upgrade = ws.map_err(|err| ApiError::new(StatusCode::BAD_REQUEST, err.to_string()))?;
        return Ok(upgrade.on_upgrade(move |socket| serve_capture_ws(socket, store, filter)));
    }

    let filter = parse_capture_filter(&params, true)?;
    let entries = state
        .tunnel()
        .capture_store()
        .map(|store| store.query(&filter))
        .unwrap_or_default();
    let total = entries.len();
    Ok(Json(json!({ "entries": entries, "total": total })).into_response())
}

/// Dedicated live WebSocket endpoint streaming filtered `CaptureEvent` JSON messages.
pub async fn captures_stream(
    State(state): State<Controller>,
    Query(params): Query<Vec<(String, String)>>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Result<Response, ApiError> {
    let filter = parse_capture_filter(&params, false)?;
    let store = state
        .tunnel()
        .capture_store()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "traffic capture is disabled"))?;
    let upgrade = ws.map_err(|err| ApiError::new(StatusCode::BAD_REQUEST, err.to_string()))?;
    Ok(upgrade.on_upgrade(move |socket| serve_capture_ws(socket, store, filter)))
}

async fn serve_capture_ws(
    mut socket: WebSocket,
    store: std::sync::Arc<CaptureStore>,
    filter: CaptureFilter,
) {
    let mut rx = store.subscribe();
    loop {
        tokio::select! {
            event = rx.recv() => {
                match event {
                    Ok(ev) => {
                        if !filter.matches_summary(ev.summary()) {
                            continue;
                        }
                        let Ok(text) = serde_json::to_string(&ev) else {
                            continue;
                        };
                        if socket.send(Message::Text(text.into())).await.is_err() {
                            break;
                        }
                    }
                    Err(RecvError::Lagged(skipped)) => {
                        let notice = json!({ "type": "lagged", "skipped": skipped }).to_string();
                        if socket.send(Message::Text(notice.into())).await.is_err() {
                            break;
                        }
                    }
                    Err(RecvError::Closed) => break,
                }
            }
            inbound = socket.recv() => {
                match inbound {
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}

fn capture_detail_json(entry: &CaptureEntry) -> Value {
    let b64 = base64::engine::general_purpose::STANDARD;
    let ws_frames: Vec<Value> = entry
        .ws_frames
        .iter()
        .map(|frame| {
            let payload_text = (frame.opcode == 1)
                .then(|| std::str::from_utf8(frame.payload.as_ref()).ok())
                .flatten();
            json!({
                "direction": frame.direction,
                "opcode": frame.opcode,
                "fin": frame.fin,
                "timestamp_unix_ms": frame.timestamp_unix_ms,
                "total_bytes": frame.total_bytes,
                "truncated": frame.truncated,
                "payload_base64": b64.encode(frame.payload.as_ref()),
                "payload_text": payload_text,
            })
        })
        .collect();

    json!({
        "id": entry.id,
        "connection_id": entry.connection_id,
        "started_at": entry.started_at_iso8601(),
        "started_at_unix_ms": entry.started_at_unix_ms,
        "timings": entry.timings,
        "client_addr": entry.client_addr.map(|a| a.to_string()),
        "server_ip": entry.server_ip.map(|ip| ip.to_string()),
        "host": entry.host,
        "port": entry.port,
        "is_tls": entry.is_tls,
        "sni": entry.sni,
        "http_version": entry.http_version,
        "method": entry.method,
        "original_url": entry.original_url,
        "effective_url": entry.effective_url,
        "rule_tags": entry.rule_tags,
        "short_circuited": entry.short_circuited,
        "replayed_from": entry.replayed_from,
        "status": entry.status,
        "response_status": entry.response_status,
        "response_reason": entry.response_reason,
        "request_headers": entry.request_headers,
        "request_body": entry.request_body.descriptor(),
        "response_headers": entry.response_headers,
        "response_body": entry.response_body.descriptor(),
        "ws_frames": ws_frames,
        "ws_frames_dropped": entry.ws_frames_dropped,
    })
}

/// Returns full transaction detail for captured entry `{id}`.
pub async fn capture_detail(
    State(state): State<Controller>,
    Path(id): Path<u64>,
) -> Result<Json<Value>, ApiError> {
    let store = state
        .tunnel()
        .capture_store()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "traffic capture is disabled"))?;
    let entry = store.get(id).ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            format!("capture entry {id} not found"),
        )
    })?;
    Ok(Json(capture_detail_json(&entry)))
}

/// Clears all entries from the active capture ring buffer.
pub async fn clear_captures(State(state): State<Controller>) -> StatusCode {
    if let Some(store) = state.tunnel().capture_store() {
        store.clear();
    }
    StatusCode::NO_CONTENT
}

/// Deletes a single captured entry `{id}` from the ring buffer.
pub async fn delete_capture(
    State(state): State<Controller>,
    Path(id): Path<u64>,
) -> Result<StatusCode, ApiError> {
    let store = state
        .tunnel()
        .capture_store()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "traffic capture is disabled"))?;
    if store.remove(id) {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("capture entry {id} not found"),
        ))
    }
}

/// Downloads stored request body bytes for captured entry `{id}`.
pub async fn capture_request_body(
    State(state): State<Controller>,
    Path(id): Path<u64>,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<Response, ApiError> {
    serve_captured_body(&state, id, &params, |entry| &entry.request_body)
}

/// Downloads stored response body bytes for captured entry `{id}`.
pub async fn capture_response_body(
    State(state): State<Controller>,
    Path(id): Path<u64>,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<Response, ApiError> {
    serve_captured_body(&state, id, &params, |entry| &entry.response_body)
}

fn serve_captured_body(
    state: &Controller,
    id: u64,
    params: &[(String, String)],
    pick: impl FnOnce(&CaptureEntry) -> &CapturedBody,
) -> Result<Response, ApiError> {
    let decode = parse_bool_param(params, "decode")?.unwrap_or(false);
    let as_base64 = match query_param(params, "format") {
        None => false,
        Some(v) if v.eq_ignore_ascii_case("raw") => false,
        Some(v) if v.eq_ignore_ascii_case("base64") => true,
        Some(other) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("unsupported body format: {other}"),
            ));
        }
    };

    let store = state
        .tunnel()
        .capture_store()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "traffic capture is disabled"))?;
    let entry = store.get(id).ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            format!("capture entry {id} not found"),
        )
    })?;
    let body = pick(&entry);

    let payload: Vec<u8> = if decode {
        let decode_limit = store.config().max_body_size.max(MAX_API_DECODE_BYTES);
        body.decode(decode_limit).map_err(|error| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("failed to decode body: {error}"),
            )
        })?
    } else {
        body.data.to_vec()
    };

    if as_base64 {
        let encoded = base64::engine::general_purpose::STANDARD.encode(&payload);
        return Ok(Json(json!({
            "data": encoded,
            "encoding": "base64",
            "decoded": decode,
            "content_type": body.content_type,
            "content_encoding": if decode { None } else { body.content_encoding.clone() },
            "stored_bytes": body.data.len(),
            "total_bytes": body.total_bytes,
            "truncated": body.truncated,
        }))
        .into_response());
    }

    let mut headers = HeaderMap::new();
    let ct = body
        .content_type
        .as_deref()
        .and_then(|v| HeaderValue::from_str(v).ok())
        .unwrap_or_else(|| HeaderValue::from_static("application/octet-stream"));
    headers.insert(header::CONTENT_TYPE, ct);
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::HeaderName::from_static("x-body-truncated"),
        HeaderValue::from_static(if body.truncated { "true" } else { "false" }),
    );
    if let Ok(total_val) = HeaderValue::from_str(&body.total_bytes.to_string()) {
        headers.insert(
            header::HeaderName::from_static("x-body-total-bytes"),
            total_val,
        );
    }
    if !decode
        && let Some(enc) = body
            .content_encoding
            .as_deref()
            .and_then(|v| HeaderValue::from_str(v).ok())
    {
        headers.insert(header::CONTENT_ENCODING, enc);
    }
    Ok((headers, payload).into_response())
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ReplayHeadersInput {
    Pairs(Vec<(String, String)>),
    Map(BTreeMap<String, String>),
}

impl ReplayHeadersInput {
    fn into_pairs(self) -> Vec<(String, String)> {
        match self {
            Self::Pairs(pairs) => pairs,
            Self::Map(map) => map.into_iter().collect(),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ReplayOverridePayload {
    method: Option<String>,
    url: Option<String>,
    headers: Option<ReplayHeadersInput>,
    body: Option<String>,
    body_base64: Option<String>,
    timeout_ms: Option<u64>,
    max_body_size: Option<usize>,
    follow_redirects: Option<bool>,
    max_redirects: Option<usize>,
    skip_rewrites: Option<bool>,
    proxy: Option<String>,
}

fn apply_replay_overrides(
    req: &mut ReplayRequest,
    overrides: ReplayOverridePayload,
) -> Result<Option<String>, ApiError> {
    if overrides.body.is_some() && overrides.body_base64.is_some() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "cannot specify both `body` and `body_base64`",
        ));
    }
    if let Some(method_str) = overrides.method {
        let trimmed = method_str.trim();
        if trimmed.is_empty() {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "method must not be empty",
            ));
        }
        req.method = axum::http::Method::from_bytes(trimmed.to_ascii_uppercase().as_bytes())
            .map_err(|error| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    format!("invalid HTTP method {method_str:?}: {error}"),
                )
            })?;
    }
    if let Some(url) = overrides.url {
        let trimmed = url.trim();
        if trimmed.is_empty() {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "url must not be empty",
            ));
        }
        req.url = trimmed.to_owned();
    }
    if let Some(headers) = overrides.headers {
        req.headers = headers.into_pairs();
    }
    if let Some(text) = overrides.body {
        req.body = Bytes::from(text);
    } else if let Some(b64) = overrides.body_base64 {
        let compact: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&compact)
            .map_err(|error| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    format!("invalid body_base64: {error}"),
                )
            })?;
        req.body = Bytes::from(decoded);
    }
    if let Some(timeout_ms) = overrides.timeout_ms {
        if timeout_ms == 0 {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "timeout_ms must be greater than 0",
            ));
        }
        req.timeout = Duration::from_millis(timeout_ms);
    }
    if let Some(max_body_size) = overrides.max_body_size {
        if max_body_size == 0 {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "max_body_size must be greater than 0",
            ));
        }
        req.max_response_bytes = max_body_size;
    }
    if let Some(follow) = overrides.follow_redirects {
        req.follow_redirects = follow;
    }
    if let Some(max_redirects) = overrides.max_redirects {
        req.max_redirects = max_redirects;
    }
    if let Some(skip_rewrites) = overrides.skip_rewrites {
        req.skip_rewrites = skip_rewrites;
    }
    Ok(overrides.proxy)
}

fn replay_response_json(resp: ReplayResponse) -> Value {
    let (body_str, body_encoding) = match std::str::from_utf8(resp.body.as_ref()) {
        Ok(text) => (text.to_owned(), "utf-8"),
        Err(_) => (
            base64::engine::general_purpose::STANDARD.encode(resp.body.as_ref()),
            "base64",
        ),
    };
    json!({
        "capture_id": resp.capture_id,
        "status": resp.status,
        "reason": resp.reason,
        "http_version": resp.http_version,
        "effective_url": resp.effective_url,
        "headers": resp.headers,
        "timings": resp.timings,
        "body_size": resp.body_size,
        "truncated": resp.truncated,
        "short_circuited": resp.short_circuited,
        "rule_tags": resp.rule_tags,
        "body": body_str,
        "body_encoding": body_encoding,
    })
}

fn map_replay_error(error: ReplayError) -> ApiError {
    match error {
        ReplayError::InvalidRequest(msg) => ApiError::new(StatusCode::BAD_REQUEST, msg),
        ReplayError::Timeout(d) => ApiError::new(
            StatusCode::GATEWAY_TIMEOUT,
            format!("replay timed out after {}ms", d.as_millis()),
        ),
        ReplayError::Upstream(msg) => ApiError::new(StatusCode::BAD_GATEWAY, msg),
    }
}

/// Replays captured entry `{id}` through Mahoro's Tunnel (`skip_mitm = true`) with optional overrides.
pub async fn replay_capture(
    State(state): State<Controller>,
    Path(id): Path<u64>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let running = state.runtime.current();
    let store = running
        .tunnel
        .capture_store()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "traffic capture is disabled"))?;
    let entry = store.get(id).ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            format!("capture entry {id} not found"),
        )
    })?;

    let overrides: ReplayOverridePayload = if body.iter().all(u8::is_ascii_whitespace) {
        ReplayOverridePayload::default()
    } else {
        serde_json::from_slice(&body).map_err(|error| {
            ApiError::new(StatusCode::BAD_REQUEST, format!("invalid JSON: {error}"))
        })?
    };

    let mut req = ReplayRequest::from_capture(&entry).map_err(map_replay_error)?;
    let proxy = apply_replay_overrides(&mut req, overrides)?;
    let response = execute_replay(&running.raw, &running.tunnel, req, proxy)
        .await
        .map_err(map_replay_error)?;
    Ok(Json(replay_response_json(response)))
}

/// Executes a standalone custom HTTP/HTTPS replay request through Mahoro's Tunnel (`skip_mitm = true`).
pub async fn replay_standalone(
    State(state): State<Controller>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let overrides: ReplayOverridePayload = serde_json::from_slice(&body).map_err(|error| {
        ApiError::new(StatusCode::BAD_REQUEST, format!("invalid JSON: {error}"))
    })?;
    let url = overrides
        .url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "missing required `url`"))?
        .to_owned();

    let mut req = ReplayRequest::standalone(axum::http::Method::GET, url);
    req.timeout = Duration::from_millis(DEFAULT_REPLAY_TIMEOUT_MS);
    req.max_response_bytes = DEFAULT_REPLAY_MAX_BODY_SIZE;
    let proxy = apply_replay_overrides(&mut req, overrides)?;

    let running = state.runtime.current();
    let response = execute_replay(&running.raw, &running.tunnel, req, proxy)
        .await
        .map_err(map_replay_error)?;
    Ok(Json(replay_response_json(response)))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct HarFilterPayload {
    host: Option<String>,
    method: Option<String>,
    status: Option<String>,
    content_type: Option<String>,
    url: Option<String>,
    q: Option<String>,
    short_circuited: Option<bool>,
    since_id: Option<u64>,
    before_id: Option<u64>,
    limit: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct HarPostPayload {
    ids: Option<Vec<u64>>,
    filter: Option<HarFilterPayload>,
    redact: Option<bool>,
}

fn build_har_response(
    store: Option<&CaptureStore>,
    entries: &[CaptureEntry],
    redact: bool,
) -> Result<Response, ApiError> {
    let extra_redact_headers = store
        .map(|s| s.config().redact_headers.clone())
        .unwrap_or_default();
    let opts = HarExportOptions {
        redact,
        extra_redact_headers,
        creator_version: mahoro_common::constant::VERSION.to_owned(),
        ..HarExportOptions::default()
    };
    let payload = export_har_string(entries, &opts)
        .map_err(|error| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()))?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"mahoro-capture.har\"",
            ),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        payload,
    )
        .into_response())
}

/// Exports filtered captured traffic as a standards-compliant HAR 1.2 archive (`?redact=true`).
pub async fn export_har_get(
    State(state): State<Controller>,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<Response, ApiError> {
    let redact = parse_bool_param(&params, "redact")?.unwrap_or(false);
    let filter = parse_capture_filter(&params, false)?;
    let store = state.tunnel().capture_store();
    let entries = store
        .as_deref()
        .map(|s| s.query_entries(&filter))
        .unwrap_or_default();
    build_har_response(store.as_deref(), &entries, redact)
}

/// Exports selected `ids[]` and/or filtered captured traffic as a HAR 1.2 archive.
pub async fn export_har_post(
    State(state): State<Controller>,
    Query(params): Query<Vec<(String, String)>>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let query_redact = parse_bool_param(&params, "redact")?;
    let payload: HarPostPayload = if body.iter().all(u8::is_ascii_whitespace) {
        HarPostPayload::default()
    } else {
        serde_json::from_slice(&body).map_err(|error| {
            ApiError::new(StatusCode::BAD_REQUEST, format!("invalid JSON: {error}"))
        })?
    };
    let redact = payload.redact.or(query_redact).unwrap_or(false);
    let filter = match payload.filter {
        None => CaptureFilter::default(),
        Some(f) => {
            let status = match f.status.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                None => None,
                Some(raw) => Some(StatusFilter::parse(raw).map_err(|error| {
                    ApiError::new(StatusCode::BAD_REQUEST, format!("invalid status: {error}"))
                })?),
            };
            let limit = match f.limit {
                Some(0) => {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "limit must be greater than 0",
                    ));
                }
                Some(n) => Some(n.min(MAX_CAPTURES_LIMIT)),
                None => None,
            };
            CaptureFilter {
                host: f.host,
                method: f.method,
                status,
                content_type: f.content_type,
                url: f
                    .url
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(UrlFilter::parse),
                short_circuited: f.short_circuited,
                since_id: f.since_id,
                before_id: f.before_id,
                limit,
                q: f.q,
            }
        }
    };

    let store = state.tunnel().capture_store();
    let entries = match (store.as_deref(), payload.ids) {
        (None, _) => Vec::new(),
        (Some(s), Some(ids)) if !ids.is_empty() => {
            let decode_cap = s.config().max_body_size.max(256 * 1024);
            s.get_many(&ids)
                .into_iter()
                .filter(|entry| filter.matches_entry(entry, decode_cap))
                .collect()
        }
        (Some(s), _) => s.query_entries(&filter),
    };
    build_har_response(store.as_deref(), &entries, redact)
}

#[cfg(feature = "mitm-script")]
#[derive(Deserialize)]
struct ScriptTogglePayload {
    enabled: bool,
}

#[cfg(feature = "mitm-script")]
#[derive(Deserialize)]
struct StorePutPayload {
    value: String,
}

#[cfg(feature = "mitm-script")]
#[derive(Deserialize)]
struct ModuleTogglePayload {
    enabled: bool,
}

/// Lists all loaded scripts with telemetry, error counters, and bounded recent console logs.
#[cfg(feature = "mitm-script")]
pub async fn scripts(State(state): State<Controller>) -> Json<Value> {
    let list = state
        .tunnel()
        .script_manager()
        .map_or_else(Vec::new, |mgr| mgr.summaries());
    Json(json!({ "scripts": list }))
}

/// Toggles runtime enabled state for a single named script (`PATCH /mitm/scripts/{name}`).
#[cfg(feature = "mitm-script")]
pub async fn patch_script(
    State(state): State<Controller>,
    Path(name): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let payload: ScriptTogglePayload = serde_json::from_slice(&body)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, format!("invalid JSON: {e}")))?;
    let Some(mgr) = state.tunnel().script_manager() else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("script {name:?} not found"),
        ));
    };
    let Some(updated) = mgr.set_enabled(&name, payload.enabled) else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("script {name:?} not found"),
        ));
    };
    Ok(Json(
        serde_json::to_value(updated).unwrap_or_else(|_| json!({})),
    ))
}

/// Manually executes a `cron` or `event` script immediately (`POST /mitm/scripts/{name}/run`).
#[cfg(feature = "mitm-script")]
pub async fn run_script(
    State(state): State<Controller>,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let Some(mgr) = state.tunnel().script_manager() else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("script {name:?} not found"),
        ));
    };
    let Some(result) = mgr.run_script_now(&name).await else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("scheduled script {name:?} not found"),
        ));
    };
    Ok(Json(
        serde_json::to_value(result).unwrap_or_else(|_| json!({})),
    ))
}

/// Lists all `$persistentStore` entries persisted in `CacheStore` (`GET /mitm/scripts/store`).
#[cfg(feature = "mitm-script")]
pub async fn script_store_list(State(state): State<Controller>) -> Result<Json<Value>, ApiError> {
    let tunnel = state.tunnel();
    let Some(cache) = tunnel.cache() else {
        return Ok(Json(json!({ "entries": {}, "count": 0 })));
    };
    let rows = cache
        .list_script_store()
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let count = rows.len();
    let entries: BTreeMap<String, String> = rows.into_iter().collect();
    Ok(Json(json!({ "entries": entries, "count": count })))
}

/// Reads a single `$persistentStore` key (`GET /mitm/scripts/store/{key}`).
#[cfg(feature = "mitm-script")]
pub async fn script_store_get(
    State(state): State<Controller>,
    Path(key): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let tunnel = state.tunnel();
    let Some(cache) = tunnel.cache() else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("store key {key:?} not found"),
        ));
    };
    let val = cache
        .get_script_store(&key)
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    match val {
        Some(value) => Ok(Json(json!({ "key": key, "value": value }))),
        None => Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("store key {key:?} not found"),
        )),
    }
}

/// Writes a `$persistentStore` key enforcing quota bounds (`PUT /mitm/scripts/store/{key}`).
#[cfg(feature = "mitm-script")]
pub async fn script_store_put(
    State(state): State<Controller>,
    Path(key): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let payload: StorePutPayload = serde_json::from_slice(&body)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, format!("invalid JSON: {e}")))?;
    let tunnel = state.tunnel();
    let Some(cache) = tunnel.cache() else {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "persistent cache store is unavailable",
        ));
    };
    cache
        .set_script_store(&key, &payload.value)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(json!({ "key": key, "value": payload.value })))
}

/// Deletes a `$persistentStore` key (`DELETE /mitm/scripts/store/{key}`).
#[cfg(feature = "mitm-script")]
pub async fn script_store_delete(
    State(state): State<Controller>,
    Path(key): Path<String>,
) -> Result<StatusCode, ApiError> {
    let tunnel = state.tunnel();
    let Some(cache) = tunnel.cache() else {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "persistent cache store is unavailable",
        ));
    };
    cache
        .delete_script_store(&key)
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

/// Lists all loaded third-party modules with counts and compiler warnings (`GET /mitm/modules`).
#[cfg(feature = "mitm-script")]
pub async fn modules(State(state): State<Controller>) -> Json<Value> {
    let list = state
        .tunnel()
        .module_registry()
        .map_or_else(Vec::new, |reg| reg.summaries());
    Json(json!({ "modules": list }))
}

/// Toggles a named module's enabled state (`PATCH /mitm/modules/{name}`).
#[cfg(feature = "mitm-script")]
pub async fn patch_module(
    State(state): State<Controller>,
    Path(name): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let payload: ModuleTogglePayload = serde_json::from_slice(&body)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, format!("invalid JSON: {e}")))?;
    let updated = state
        .runtime
        .update_module(name, Some(payload.enabled), false)
        .await
        .map_err(|(code, msg)| {
            ApiError::new(
                StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                msg,
            )
        })?;
    Ok(Json(
        serde_json::to_value(updated).unwrap_or_else(|_| json!({})),
    ))
}

/// Triggers remote refresh and atomic rebuild for a named module (`PUT /mitm/modules/{name}`).
#[cfg(feature = "mitm-script")]
pub async fn put_module(
    State(state): State<Controller>,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let updated = state
        .runtime
        .update_module(name, None, true)
        .await
        .map_err(|(code, msg)| {
            ApiError::new(
                StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                msg,
            )
        })?;
    Ok(Json(
        serde_json::to_value(updated).unwrap_or_else(|_| json!({})),
    ))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, RwLock};

    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode, header};
    use mahoro_core::config::{RawConfig, RawMitm};
    use mahoro_core::mitm::MitmRuntime;
    use mahoro_core::tunnel::Tunnel;
    use mahoro_mitm::ca::{RootCa, RootCaStore};
    use mahoro_mitm::cert::CertIdentity;
    use mahoro_mitm::interceptor::NoopInterceptor;
    use mahoro_mitm::matcher::HostPortMatcher;
    use mahoro_outbound::adapter::BoxFuture;
    use rustls::AlertDescription;
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use crate::{ConfigChange, ConfigRuntime, Controller, RunningConfig};

    struct SwappableRuntime(RwLock<RunningConfig>);

    impl ConfigRuntime for SwappableRuntime {
        fn current(&self) -> RunningConfig {
            self.0.read().unwrap().clone()
        }

        fn apply(&self, _change: ConfigChange) -> BoxFuture<'_, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
    }

    fn build_runtime(secret: &str) -> (Arc<SwappableRuntime>, axum::Router) {
        let raw = RawConfig {
            secret: secret.to_owned(),
            ..Default::default()
        };
        let tunnel = Tunnel::from_raw_config(&raw, None).unwrap();
        let runtime = Arc::new(SwappableRuntime(RwLock::new(RunningConfig {
            raw: Arc::new(raw),
            tunnel,
        })));
        let router = Controller::new(runtime.clone()).router();
        (runtime, router)
    }

    fn enable_mitm(tunnel: &Arc<Tunnel>, auto_bypass: bool) -> (Arc<RootCa>, Arc<MitmRuntime>) {
        let raw = RawConfig {
            mitm: RawMitm {
                enable: true,
                auto_bypass_on_pinning: auto_bypass,
                client_fingerprint: "none".to_owned(),
                ..Default::default()
            },
            ..Default::default()
        };
        let ca = Arc::new(RootCa::generate().unwrap());
        let store = Arc::new(RootCaStore::new(Arc::clone(&ca)));
        let matcher = Arc::new(HostPortMatcher::new(&["*.example.com"], &["443"]).unwrap());
        let mitm = Arc::new(
            MitmRuntime::from_config(&raw, matcher, store, tunnel, Arc::new(NoopInterceptor))
                .unwrap(),
        );
        tunnel.set_mitm_runtime(Some(Arc::clone(&mitm)));
        (ca, mitm)
    }

    async fn get_response(
        router: &axum::Router,
        uri: &str,
        auth: Option<&str>,
    ) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let mut req = Request::builder().uri(uri);
        if let Some(auth) = auth {
            req = req.header(header::AUTHORIZATION, auth);
        }
        let resp = router
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        (status, headers, body)
    }

    #[tokio::test]
    async fn mitm_routes_require_bearer_secret() {
        let (runtime, router) = build_runtime("top-secret");
        enable_mitm(&runtime.current().tunnel, false);

        for path in [
            "/mitm/status",
            "/mitm/ca",
            "/mitm/status?token=top-secret",
            "/mitm/ca?token=top-secret",
        ] {
            let (status, _, _) = get_response(&router, path, None).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "no auth for {path}");

            let (status, _, _) = get_response(&router, path, Some("Bearer wrong")).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "wrong auth for {path}");
        }

        let (status, _, _) = get_response(&router, "/mitm/status", Some("Bearer top-secret")).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, _) = get_response(&router, "/mitm/ca", Some("Bearer top-secret")).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn mitm_routes_when_disabled() {
        let (_runtime, router) = build_runtime("");

        let (status, _, body) = get_response(&router, "/mitm/status", None).await;
        assert_eq!(status, StatusCode::OK);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            parsed,
            json!({
                "enabled": false,
                "ca_fingerprint": null,
                "leaf_cache_size": 0,
                "auto_bypass_on_pinning": false,
                "pinning_events": [],
                "pinning_bypasses": [],
            })
        );

        let (status, _, body) = get_response(&router, "/mitm/ca", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert!(parsed["message"].is_string());

        let (status, _, body) = get_response(&router, "/mitm/ca?format=p12", None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert!(parsed["message"].is_string());
    }

    #[tokio::test]
    async fn mitm_ca_exports_public_pem_and_der_without_private_key() {
        let (runtime, router) = build_runtime("secret");
        let (ca, _) = enable_mitm(&runtime.current().tunnel, false);
        let auth = Some("Bearer secret");

        for uri in ["/mitm/ca", "/mitm/ca?format=pem", "/mitm/ca?format=PEM"] {
            let (status, headers, body) = get_response(&router, uri, auth).await;
            assert_eq!(status, StatusCode::OK, "{uri}");
            assert_eq!(headers[header::CONTENT_TYPE], "application/x-pem-file");
            assert_eq!(
                headers[header::CONTENT_DISPOSITION],
                "attachment; filename=\"mahoro-mitm-ca.crt\""
            );
            assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
            assert_eq!(body, ca.cert_pem().as_bytes());
            let text = std::str::from_utf8(&body).unwrap();
            assert!(text.contains("BEGIN CERTIFICATE"));
            assert!(!text.contains("PRIVATE KEY"));
            assert!(!text.contains(ca.key_pem()));
        }

        for uri in ["/mitm/ca?format=der", "/mitm/ca?format=DER"] {
            let (status, headers, body) = get_response(&router, uri, auth).await;
            assert_eq!(status, StatusCode::OK, "{uri}");
            assert_eq!(headers[header::CONTENT_TYPE], "application/pkix-cert");
            assert_eq!(
                headers[header::CONTENT_DISPOSITION],
                "attachment; filename=\"mahoro-mitm-ca.der\""
            );
            assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
            assert_eq!(body, ca.cert_der());
            assert!(
                !body
                    .windows(b"PRIVATE KEY".len())
                    .any(|w| w == b"PRIVATE KEY")
            );
        }

        let (status, _, body) = get_response(&router, "/mitm/ca?format=p12", auth).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert!(parsed["message"].is_string());
    }

    #[tokio::test]
    async fn mitm_status_reflects_leaf_cache_pinning_and_tunnel_swap() {
        let (runtime, router) = build_runtime("secret");
        let auth = Some("Bearer secret");
        let (ca1, mitm1) = enable_mitm(&runtime.current().tunnel, true);

        mitm1
            .engine
            .cert_issuer()
            .issue(&CertIdentity::dns("api.example.com"))
            .await
            .unwrap();
        let client_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        mitm1.pinning.record_handshake_failure(
            Some(client_ip),
            "pin.example.com",
            AlertDescription::UnknownCA,
        );
        mitm1.pinning.record_handshake_failure(
            Some(client_ip),
            "pin.example.com",
            AlertDescription::UnknownCA,
        );

        let (status, _, body) = get_response(&router, "/mitm/status", auth).await;
        assert_eq!(status, StatusCode::OK);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["enabled"], true);
        assert_eq!(parsed["ca_fingerprint"], ca1.fingerprint_sha256());
        assert_eq!(parsed["leaf_cache_size"], 1);
        assert_eq!(parsed["auto_bypass_on_pinning"], true);

        let events = parsed["pinning_events"].as_array().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["client_ip"], "127.0.0.1");
        assert_eq!(events[0]["host"], "pin.example.com");
        assert_eq!(events[0]["alert"], "unknown_ca");
        assert_eq!(events[0]["bypass_activated"], true);
        assert!(events[0]["timestamp_unix_secs"].as_u64().unwrap() > 0);
        assert_eq!(events[1]["bypass_activated"], false);

        let bypasses = parsed["pinning_bypasses"].as_array().unwrap();
        assert_eq!(bypasses.len(), 1);
        assert_eq!(bypasses[0]["client_ip"], "127.0.0.1");
        assert_eq!(bypasses[0]["host"], "pin.example.com");
        assert!(bypasses[0]["expires_at_unix_secs"].as_u64().unwrap() > 0);
        assert!(bypasses[0]["remaining_secs"].as_u64().unwrap() > 0);

        // Swapping to a new Tunnel with a fresh MitmRuntime is reflected immediately.
        let next_raw = RawConfig {
            secret: "secret".to_owned(),
            ..Default::default()
        };
        let next_tunnel = Tunnel::from_raw_config(&next_raw, None).unwrap();
        let (ca2, _) = enable_mitm(&next_tunnel, false);
        *runtime.0.write().unwrap() = RunningConfig {
            raw: Arc::new(next_raw),
            tunnel: next_tunnel,
        };

        let (status, _, body) = get_response(&router, "/mitm/status", auth).await;
        assert_eq!(status, StatusCode::OK);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["enabled"], true);
        assert_eq!(parsed["ca_fingerprint"], ca2.fingerprint_sha256());
        assert_eq!(parsed["leaf_cache_size"], 0);
        assert_eq!(parsed["auto_bypass_on_pinning"], false);
        assert_eq!(parsed["pinning_events"], json!([]));
        assert_eq!(parsed["pinning_bypasses"], json!([]));
    }

    async fn patch_response(
        router: &axum::Router,
        uri: &str,
        auth: Option<&str>,
        body: Value,
    ) -> (StatusCode, Vec<u8>) {
        let mut req = Request::builder()
            .method("PATCH")
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = auth {
            req = req.header(header::AUTHORIZATION, token);
        }
        let resp = router
            .clone()
            .oneshot(req.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        (status, bytes)
    }

    #[tokio::test]
    async fn mitm_rewrites_requires_auth_lists_rules_and_toggles_by_id_name_tag() {
        use mahoro_core::mitm::MitmRules;
        use mahoro_mitm::map_local::{MapLocalInterceptor, MapLocalRuleSpec, MapLocalSource};
        use mahoro_mitm::rewrite::{
            RejectKind, RewriteActionSpec, RewriteInterceptor, RewriteRuleSpec,
        };

        let (runtime, router) = build_runtime("secret");
        let auth = Some("Bearer secret");

        // Unauthenticated requests are rejected with 401.
        let (status, _, _) = get_response(&router, "/mitm/rewrites", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _) = patch_response(
            &router,
            "/mitm/rewrites",
            None,
            json!({ "id": "r1", "enabled": false }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // Empty list before rules are attached; PATCH returns 404.
        let (status, _, body) = get_response(&router, "/mitm/rewrites", auth).await;
        assert_eq!(status, StatusCode::OK);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["rules"], json!([]));
        let (status, _) = patch_response(
            &router,
            "/mitm/rewrites",
            auth,
            json!({ "id": "r1", "enabled": false }),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Attach compiled rules to the tunnel.
        let map_local = Arc::new(
            MapLocalInterceptor::new(vec![
                MapLocalRuleSpec::new(
                    r"^https://mock\.test/a$",
                    MapLocalSource::InlineText("ok".to_owned()),
                )
                .with_id("ml-1")
                .with_name("Mock A")
                .with_tag("dev"),
            ])
            .unwrap(),
        );
        let rewrite = Arc::new(
            RewriteInterceptor::new(vec![
                RewriteRuleSpec::new(
                    r"^https://ads\.test/.*",
                    RewriteActionSpec::Reject(RejectKind::Img),
                )
                .with_id("rw-1")
                .with_name("Block Ads")
                .with_tag("ads"),
                RewriteRuleSpec::new(
                    r"^https://track\.test/.*",
                    RewriteActionSpec::Reject(RejectKind::Dict),
                )
                .with_id("rw-2")
                .with_name("Block Track")
                .with_tag("ads"),
            ])
            .unwrap(),
        );
        runtime
            .current()
            .tunnel
            .set_mitm_rules(Some(Arc::new(MitmRules::new(map_local, rewrite))));

        let (status, _, body) = get_response(&router, "/mitm/rewrites", auth).await;
        assert_eq!(status, StatusCode::OK);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["rules"].as_array().unwrap().len(), 3);

        // Invalid selector combinations return 400.
        let (status, _) =
            patch_response(&router, "/mitm/rewrites", auth, json!({ "enabled": false })).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = patch_response(
            &router,
            "/mitm/rewrites",
            auth,
            json!({ "id": "rw-1", "tag": "ads", "enabled": false }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Toggle by tag disables both `ads` rules at once.
        let (status, body) = patch_response(
            &router,
            "/mitm/rewrites",
            auth,
            json!({ "tag": "ads", "enabled": false }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["updated"].as_array().unwrap().len(), 2);
        assert!(
            parsed["updated"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r["enabled"] == false)
        );

        // Toggle by id re-enables rw-1 only.
        let (status, body) = patch_response(
            &router,
            "/mitm/rewrites",
            auth,
            json!({ "id": "rw-1", "enabled": true }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["updated"][0]["id"], "rw-1");
        assert_eq!(parsed["updated"][0]["enabled"], true);

        // Toggle by name disables Mock A.
        let (status, body) = patch_response(
            &router,
            "/mitm/rewrites",
            auth,
            json!({ "name": "Mock A", "enabled": false }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["updated"][0]["id"], "ml-1");
        assert_eq!(parsed["updated"][0]["enabled"], false);

        // Unknown rule returns 404.
        let (status, _) = patch_response(
            &router,
            "/mitm/rewrites",
            auth,
            json!({ "id": "does-not-exist", "enabled": true }),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn capture_endpoints_enforce_auth_filter_decode_toggle_and_delete() {
        use axum::body::Bytes;
        use base64::Engine as _;
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use mahoro_core::mitm::{
            CaptureConfig, CaptureEntry, CaptureStatus, CaptureStore, CapturedBody,
        };
        use std::io::Write;

        let (runtime, router) = build_runtime("secret");
        let auth = Some("Bearer secret");

        // 1. Auth enforcement across all capture routes.
        for path in [
            "/mitm/capture/state",
            "/mitm/captures",
            "/mitm/captures/1",
            "/mitm/captures/1/request-body",
            "/mitm/captures/1/response-body",
        ] {
            let (status, _, _) = get_response(&router, path, None).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "missing auth on {path}");
        }
        let (status, _) = patch_response(
            &router,
            "/mitm/capture/state",
            None,
            json!({ "recording": false }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // 2. Disabled state returns enabled:false and 404 on PATCH / detail.
        let (status, _, body) = get_response(&router, "/mitm/capture/state", auth).await;
        assert_eq!(status, StatusCode::OK);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["enabled"], false);
        let (status, _) = patch_response(
            &router,
            "/mitm/capture/state",
            auth,
            json!({ "recording": false }),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // 3. Attach CaptureStore with gzipped JSON entry and binary entry.
        let store = Arc::new(CaptureStore::new(CaptureConfig::default()));
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(br#"{"msg":"hello-capture"}"#).unwrap();
        let gz_bytes = gz.finish().unwrap();

        let id1 = store
            .insert(CaptureEntry {
                host: "api.example.com".to_owned(),
                port: 443,
                is_tls: true,
                method: "POST".to_owned(),
                original_url: "https://api.example.com/v1/chat".to_owned(),
                effective_url: "https://api.example.com/v1/chat".to_owned(),
                request_body: CapturedBody {
                    data: Bytes::from_static(b"req-hello"),
                    total_bytes: 9,
                    truncated: false,
                    content_type: Some("text/plain".to_owned()),
                    content_encoding: None,
                },
                response_status: Some(200),
                response_body: CapturedBody {
                    data: Bytes::from(gz_bytes.clone()),
                    total_bytes: gz_bytes.len() as u64,
                    truncated: false,
                    content_type: Some("application/json".to_owned()),
                    content_encoding: Some("gzip".to_owned()),
                },
                status: CaptureStatus::Completed,
                ..CaptureEntry::default()
            })
            .unwrap();

        let id2 = store
            .insert(CaptureEntry {
                host: "cdn.example.com".to_owned(),
                port: 443,
                is_tls: true,
                method: "GET".to_owned(),
                original_url: "https://cdn.example.com/img.bin".to_owned(),
                effective_url: "https://cdn.example.com/img.bin".to_owned(),
                response_status: Some(200),
                response_body: CapturedBody {
                    data: Bytes::from_static(&[0x00, 0xFF, 0x42]),
                    total_bytes: 3,
                    truncated: false,
                    content_type: Some("application/octet-stream".to_owned()),
                    content_encoding: None,
                },
                short_circuited: true,
                status: CaptureStatus::ShortCircuited,
                ..CaptureEntry::default()
            })
            .unwrap();

        runtime
            .current()
            .tunnel
            .set_capture_store(Some(Arc::clone(&store)));

        // 4. Filter + full-text `q` search across gzipped response body omits raw body blobs.
        let (status, _, body) =
            get_response(&router, "/mitm/captures?q=hello-capture&status=2xx", auth).await;
        assert_eq!(status, StatusCode::OK);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["total"], 1);
        assert_eq!(parsed["entries"][0]["id"], id1);
        assert!(parsed["entries"][0].get("response_body").is_none());

        // 5. Detail endpoint returns full metadata & body descriptors.
        let (status, _, body) = get_response(&router, &format!("/mitm/captures/{id1}"), auth).await;
        assert_eq!(status, StatusCode::OK);
        let detail: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(detail["id"], id1);
        assert_eq!(detail["response_body"]["content_encoding"], "gzip");

        // 6. Response body raw vs `?decode=true` vs `?format=base64`.
        let (status, headers, raw_body) = get_response(
            &router,
            &format!("/mitm/captures/{id1}/response-body"),
            auth,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[header::CONTENT_ENCODING], "gzip");
        assert_eq!(raw_body, gz_bytes);

        let (status, headers, decoded_body) = get_response(
            &router,
            &format!("/mitm/captures/{id1}/response-body?decode=true"),
            auth,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.get(header::CONTENT_ENCODING).is_none());
        assert_eq!(decoded_body, br#"{"msg":"hello-capture"}"#);

        let (status, _, b64_json) = get_response(
            &router,
            &format!("/mitm/captures/{id2}/response-body?format=base64"),
            auth,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let parsed: Value = serde_json::from_slice(&b64_json).unwrap();
        assert_eq!(parsed["encoding"], "base64");
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(parsed["data"].as_str().unwrap())
                .unwrap(),
            vec![0x00, 0xFF, 0x42]
        );

        let (status, _, req_body) =
            get_response(&router, &format!("/mitm/captures/{id1}/request-body"), auth).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(req_body, b"req-hello");

        // 7. PATCH /mitm/capture/state toggles recording live.
        let (status, body) = patch_response(
            &router,
            "/mitm/capture/state",
            auth,
            json!({ "recording": false }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["recording"], false);
        assert!(!store.is_recording());

        // 8. DELETE single entry and DELETE all entries.
        let del_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/mitm/captures/{id1}"))
                    .header(header::AUTHORIZATION, "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);
        assert!(store.get(id1).is_none());

        let clear_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/mitm/captures")
                    .header(header::AUTHORIZATION, "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(clear_resp.status(), StatusCode::NO_CONTENT);
        assert_eq!(store.state().entry_count, 0);
    }

    #[tokio::test]
    async fn capture_stream_websocket_delivers_filtered_live_events() {
        use mahoro_core::mitm::{CaptureConfig, CaptureEntry, CaptureStatus, CaptureStore};
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let (runtime, router) = build_runtime("ws-secret");
        let store = Arc::new(CaptureStore::new(CaptureConfig::default()));
        runtime
            .current()
            .tunnel
            .set_capture_store(Some(Arc::clone(&store)));

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let mut tcp = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET /mitm/captures/stream?host=api.live.test&token=ws-secret HTTP/1.1\r\n\
             Host: 127.0.0.1:{}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n",
            addr.port()
        );
        tcp.write_all(req.as_bytes()).await.unwrap();
        tcp.flush().await.unwrap();

        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            tokio::time::timeout(Duration::from_secs(2), tcp.read_exact(&mut b))
                .await
                .unwrap()
                .unwrap();
            head.push(b[0]);
        }
        let head_str = std::str::from_utf8(&head).unwrap();
        assert!(head_str.starts_with("HTTP/1.1 101"), "{head_str}");

        // Give the upgraded WS handler a brief moment to subscribe.
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Unmatched host should be filtered out; matched host should arrive as a WS text frame.
        store.insert(CaptureEntry {
            host: "other.test".to_owned(),
            original_url: "https://other.test/skip".to_owned(),
            status: CaptureStatus::Completed,
            ..CaptureEntry::default()
        });
        let matched_id = store
            .insert(CaptureEntry {
                host: "api.live.test".to_owned(),
                original_url: "https://api.live.test/live".to_owned(),
                status: CaptureStatus::Completed,
                ..CaptureEntry::default()
            })
            .unwrap();

        // Read single unmasked server->client WS text frame.
        let mut hdr = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(2), tcp.read_exact(&mut hdr))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(hdr[0] & 0x0F, 1, "expected text frame");
        let len_code = hdr[1] & 0x7F;
        let payload_len = match len_code {
            126 => {
                let mut ext = [0u8; 2];
                tcp.read_exact(&mut ext).await.unwrap();
                usize::from(u16::from_be_bytes(ext))
            }
            n => usize::from(n),
        };
        let mut payload = vec![0u8; payload_len];
        tcp.read_exact(&mut payload).await.unwrap();
        let msg: Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(msg["type"], "completed");
        assert_eq!(msg["entry"]["id"], matched_id);
        assert_eq!(msg["entry"]["host"], "api.live.test");

        server.abort();
    }

    #[tokio::test]
    async fn replay_endpoints_enforce_auth_routing_overrides_timeout_and_size_caps() {
        use std::io;
        use std::net::SocketAddr;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::time::Duration;

        use mahoro_common::metadata::Metadata;
        use mahoro_core::mitm::{CaptureConfig, CaptureEntry, CaptureStatus, CaptureStore};
        use mahoro_outbound::adapter::{
            BoxedStream, DelayHistory, DialContext, ProxyAdapter, ProxyType,
        };
        use mahoro_tls::ca::build_server_config;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};
        use tokio_rustls::TlsAcceptor;

        struct RecordingReplayProxy {
            name: String,
            target: SocketAddr,
            dials: Arc<AtomicUsize>,
            all_skip_mitm: Arc<AtomicBool>,
        }

        impl ProxyAdapter for RecordingReplayProxy {
            fn name(&self) -> &str {
                &self.name
            }

            fn proxy_type(&self) -> ProxyType {
                ProxyType::Direct
            }

            fn support_udp(&self) -> bool {
                false
            }

            fn record_delay(&self, _: u16) {}

            fn delay_history(&self) -> Vec<DelayHistory> {
                Vec::new()
            }

            fn dial_tcp<'a>(
                &'a self,
                metadata: &'a Metadata,
                _ctx: &'a DialContext,
            ) -> BoxFuture<'a, io::Result<BoxedStream>> {
                self.dials.fetch_add(1, Ordering::SeqCst);
                if !metadata.skip_mitm {
                    self.all_skip_mitm.store(false, Ordering::SeqCst);
                }
                let addr = self.target;
                Box::pin(async move {
                    let s = TcpStream::connect(addr).await?;
                    Ok(Box::new(s) as BoxedStream)
                })
            }
        }

        // Spawn loopback HTTPS origin supporting normal echo, oversized body, and stalled timeout.
        let cert = rcgen::generate_simple_self_signed(vec!["replay.test".to_owned()]).unwrap();
        let cert_pem = cert.cert.pem();
        let server_cfg = build_server_config(
            cert_pem.as_bytes(),
            cert.signing_key.serialize_pem().as_bytes(),
            vec![b"http/1.1".to_vec()],
        )
        .unwrap();
        let acceptor = TlsAcceptor::from(server_cfg);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let origin_addr = listener.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut buf = vec![0u8; 8192];
                    let Ok(n) = tls.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let text = String::from_utf8_lossy(&buf[..n]);
                    let first_line = text.lines().next().unwrap_or("");
                    if first_line.contains("/slow") {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        return;
                    }
                    if first_line.contains("/huge") {
                        let payload = vec![b'H'; 4096];
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        );
                        let _ = tls.write_all(head.as_bytes()).await;
                        let _ = tls.write_all(&payload).await;
                        let _ = tls.shutdown().await;
                        return;
                    }
                    let hdr_tag = text
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("x-replay-tag").then(|| v.trim())
                        })
                        .unwrap_or("");
                    let body_part = text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                    let out = format!("{first_line}|tag={hdr_tag}|body={body_part}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        out.len(),
                        out
                    );
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.shutdown().await;
                });
            }
        });

        let mut raw = RawConfig {
            secret: "replay-secret".to_owned(),
            mitm: RawMitm {
                client_fingerprint: "none".to_owned(),
                ..RawMitm::default()
            },
            ..Default::default()
        };
        raw.tls.custom_certificates.push(cert_pem);
        let tunnel = Tunnel::from_raw_config(&raw, None).unwrap();

        let direct_dials = Arc::new(AtomicUsize::new(0));
        let all_skip = Arc::new(AtomicBool::new(true));
        let custom_dials = Arc::new(AtomicUsize::new(0));
        tunnel.insert_proxy(Arc::new(RecordingReplayProxy {
            name: "DIRECT".to_owned(),
            target: origin_addr,
            dials: Arc::clone(&direct_dials),
            all_skip_mitm: Arc::clone(&all_skip),
        }));
        tunnel.insert_proxy(Arc::new(RecordingReplayProxy {
            name: "CUSTOM_OUT".to_owned(),
            target: origin_addr,
            dials: Arc::clone(&custom_dials),
            all_skip_mitm: Arc::clone(&all_skip),
        }));

        let store = Arc::new(CaptureStore::new(CaptureConfig::default()));
        let orig_id = store
            .insert(CaptureEntry {
                host: "replay.test".to_owned(),
                port: origin_addr.port(),
                is_tls: true,
                method: "GET".to_owned(),
                original_url: format!("https://replay.test:{}/orig", origin_addr.port()),
                effective_url: format!("https://replay.test:{}/orig", origin_addr.port()),
                request_headers: vec![("x-replay-tag".to_owned(), "initial".to_owned())],
                status: CaptureStatus::Completed,
                ..CaptureEntry::default()
            })
            .unwrap();
        tunnel.set_capture_store(Some(Arc::clone(&store)));

        let runtime = Arc::new(SwappableRuntime(RwLock::new(RunningConfig {
            raw: Arc::new(raw),
            tunnel,
        })));
        let router = Controller::new(runtime).router();
        let auth = Some("Bearer replay-secret");

        async fn post_json(
            router: &axum::Router,
            uri: &str,
            auth: Option<&str>,
            body: Value,
        ) -> (StatusCode, Vec<u8>) {
            let mut req = Request::builder()
                .method("POST")
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/json");
            if let Some(tok) = auth {
                req = req.header(header::AUTHORIZATION, tok);
            }
            let resp = router
                .clone()
                .oneshot(req.body(Body::from(body.to_string())).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let bytes = to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec();
            (status, bytes)
        }

        // 1. Auth required on both replay routes.
        for path in [
            format!("/mitm/captures/{orig_id}/replay"),
            "/mitm/replay".to_owned(),
        ] {
            let (status, _) = post_json(&router, &path, None, json!({})).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "missing auth on {path}");
        }

        // 2. Replay captured entry with overrides (`method`, `headers`, `body`, explicit `proxy`).
        let (status, body) = post_json(
            &router,
            &format!("/mitm/captures/{orig_id}/replay"),
            auth,
            json!({
                "method": "POST",
                "headers": { "X-Replay-Tag": "edited" },
                "body": "hello-replay",
                "proxy": "CUSTOM_OUT"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["status"], 200);
        assert_eq!(
            parsed["body"],
            "POST /orig HTTP/1.1|tag=edited|body=hello-replay"
        );
        let new_capture_id = parsed["capture_id"].as_u64().expect("recorded replay");
        assert_ne!(new_capture_id, orig_id);
        assert_eq!(
            store.get(new_capture_id).unwrap().replayed_from,
            Some(orig_id)
        );
        assert_eq!(custom_dials.load(Ordering::SeqCst), 1);
        assert!(all_skip.load(Ordering::SeqCst));

        // 3. Standalone replay enforces `max_body_size` truncation cleanly.
        let (status, body) = post_json(
            &router,
            "/mitm/replay",
            auth,
            json!({
                "method": "GET",
                "url": format!("https://replay.test:{}/huge", origin_addr.port()),
                "max_body_size": 128,
                "proxy": "DIRECT"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["truncated"], true);
        assert_eq!(parsed["body"].as_str().unwrap().len(), 128);
        assert_eq!(direct_dials.load(Ordering::SeqCst), 1);

        // 4. Stalled origin triggers 504 Gateway Timeout promptly under `timeout_ms`.
        let (status, _) = post_json(
            &router,
            "/mitm/replay",
            auth,
            json!({
                "method": "GET",
                "url": format!("https://replay.test:{}/slow", origin_addr.port()),
                "timeout_ms": 150,
                "proxy": "DIRECT"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);

        // 5. Missing capture ID returns 404; unknown proxy returns 400.
        let (status, _) = post_json(&router, "/mitm/captures/999999/replay", auth, json!({})).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = post_json(
            &router,
            "/mitm/replay",
            auth,
            json!({
                "url": format!("https://replay.test:{}/orig", origin_addr.port()),
                "proxy": "NO_SUCH_PROXY"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        origin_task.abort();
    }

    #[tokio::test]
    async fn har_export_endpoints_enforce_auth_headers_selection_and_redaction() {
        use axum::body::Bytes;
        use mahoro_core::mitm::{
            CaptureConfig, CaptureEntry, CaptureStatus, CaptureStore, CapturedBody,
        };

        let (runtime, router) = build_runtime("har-secret");
        let auth = Some("Bearer har-secret");

        // Auth enforcement.
        let (status, _, _) = get_response(&router, "/mitm/captures/har", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let store = Arc::new(CaptureStore::new(CaptureConfig::default()));
        let id1 = store
            .insert(CaptureEntry {
                host: "har.test".to_owned(),
                method: "GET".to_owned(),
                original_url: "https://har.test/one".to_owned(),
                effective_url: "https://har.test/one".to_owned(),
                request_headers: vec![
                    ("authorization".to_owned(), "Bearer raw-jwt".to_owned()),
                    ("cookie".to_owned(), "sid=cookie-secret".to_owned()),
                    ("x-safe".to_owned(), "keep-me".to_owned()),
                ],
                response_status: Some(200),
                response_headers: vec![(
                    "set-cookie".to_owned(),
                    "tok=resp-secret; HttpOnly".to_owned(),
                )],
                response_body: CapturedBody {
                    data: Bytes::from_static(b"entry-one"),
                    total_bytes: 9,
                    truncated: false,
                    content_type: Some("text/plain".to_owned()),
                    content_encoding: None,
                },
                status: CaptureStatus::Completed,
                ..CaptureEntry::default()
            })
            .unwrap();
        let id2 = store
            .insert(CaptureEntry {
                host: "har.test".to_owned(),
                method: "GET".to_owned(),
                original_url: "https://har.test/two".to_owned(),
                effective_url: "https://har.test/two".to_owned(),
                response_status: Some(200),
                response_body: CapturedBody {
                    data: Bytes::from_static(b"entry-two"),
                    total_bytes: 9,
                    truncated: false,
                    content_type: Some("text/plain".to_owned()),
                    content_encoding: None,
                },
                status: CaptureStatus::Completed,
                ..CaptureEntry::default()
            })
            .unwrap();
        runtime.current().tunnel.set_capture_store(Some(store));

        // GET /mitm/captures/har?redact=true
        let (status, headers, body) =
            get_response(&router, "/mitm/captures/har?redact=true", auth).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers[header::CONTENT_DISPOSITION],
            "attachment; filename=\"mahoro-capture.har\""
        );
        let text = std::str::from_utf8(&body).unwrap();
        assert!(!text.contains("raw-jwt"));
        assert!(!text.contains("cookie-secret"));
        assert!(!text.contains("resp-secret"));
        assert!(text.contains("keep-me"));
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["log"]["version"], "1.2");
        assert_eq!(parsed["log"]["entries"].as_array().unwrap().len(), 2);

        // POST /mitm/captures/har with explicit ids[] selects only id2.
        let post_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mitm/captures/har")
                    .header(header::AUTHORIZATION, "Bearer har-secret")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "ids": [id2], "redact": true }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(post_resp.status(), StatusCode::OK);
        let post_body = to_bytes(post_resp.into_body(), usize::MAX).await.unwrap();
        let post_har: Value = serde_json::from_slice(&post_body).unwrap();
        let entries = post_har["log"]["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["request"]["url"], "https://har.test/two");
        let _ = id1;
    }

    #[cfg(feature = "mitm-script")]
    #[tokio::test]
    async fn scripts_store_and_modules_endpoints_enforce_auth_run_toggle_and_crud() {
        use mahoro_core::cache::CacheStore;
        use mahoro_core::config::parse_and_validate_at;
        use mahoro_core::script::{ModuleRegistry, ModuleSummary, ResolvedScript, ScriptManager};

        let home = tempfile::tempdir().unwrap();
        let cache = Arc::new(CacheStore::open(home.path().join("mahoro-cache.redb")).unwrap());
        let cfg = parse_and_validate_at(
            br#"
secret: script-secret
scripts:
  - name: cron-job
    type: cron
    cron: "0 0 1 1 *"
    code: |
      console.log("manual-cron-ok");
      $persistentStore.write("from-cron", "cron_key");
      $done();
"#,
            home.path(),
        )
        .unwrap();
        let tunnel = Tunnel::from_raw_config(&cfg.raw, Some(Arc::clone(&cache))).unwrap();
        let resolved = ResolvedScript::from_local_validated(&cfg.scripts);
        let mgr = Arc::new(
            ScriptManager::new(&cfg.raw, &tunnel, Some(Arc::clone(&cache)), resolved).unwrap(),
        );
        tunnel.set_script_manager(Some(mgr));
        tunnel.set_module_registry(Some(Arc::new(ModuleRegistry::new(vec![ModuleSummary {
            name: "demo-mod".to_owned(),
            format: Some("sgmodule".to_owned()),
            source: "demo.sgmodule".to_owned(),
            enabled: true,
            sha256: Some("a".repeat(64)),
            last_updated: 1_700_000_000,
            mitm_hostnames: 2,
            rewrites: 1,
            map_locals: 0,
            scripts: 0,
            rules: 1,
            warnings: Vec::new(),
        }]))));

        let runtime = Arc::new(SwappableRuntime(RwLock::new(RunningConfig {
            raw: Arc::new(cfg.raw),
            tunnel,
        })));
        let router = Controller::new(runtime).router();

        // 1. All /mitm/scripts* and /mitm/modules* routes reject missing auth with 401.
        for (method, path) in [
            ("GET", "/mitm/scripts"),
            ("PATCH", "/mitm/scripts/cron-job"),
            ("POST", "/mitm/scripts/cron-job/run"),
            ("GET", "/mitm/scripts/store"),
            ("GET", "/mitm/scripts/store/k"),
            ("PUT", "/mitm/scripts/store/k"),
            ("DELETE", "/mitm/scripts/store/k"),
            ("GET", "/mitm/modules"),
            ("PATCH", "/mitm/modules/demo-mod"),
            ("PUT", "/mitm/modules/demo-mod"),
        ] {
            let resp = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{method} {path}");
        }

        let auth = "Bearer script-secret";

        // 2. POST /mitm/scripts/cron-job/run executes manually and returns logs + duration.
        let run_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mitm/scripts/cron-job/run")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(run_resp.status(), StatusCode::OK);
        let run_json: Value =
            serde_json::from_slice(&to_bytes(run_resp.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(run_json["ok"], true);
        assert_eq!(run_json["logs"][0]["message"], "manual-cron-ok");

        // 3. GET /mitm/scripts shows run_count == 1, PATCH disables it.
        let list_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/mitm/scripts")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let list_json: Value =
            serde_json::from_slice(&to_bytes(list_resp.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(list_json["scripts"][0]["name"], "cron-job");
        assert_eq!(list_json["scripts"][0]["run_count"], 1);

        let patch_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/mitm/scripts/cron-job")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "enabled": false }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(patch_resp.status(), StatusCode::OK);
        let patch_json: Value =
            serde_json::from_slice(&to_bytes(patch_resp.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(patch_json["enabled"], false);

        // 4. $persistentStore GET / PUT / DELETE endpoints reflect script writes and CRUD.
        let get_k = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/mitm/scripts/store/cron_key")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_k.status(), StatusCode::OK);
        let get_k_json: Value =
            serde_json::from_slice(&to_bytes(get_k.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(get_k_json["value"], "from-cron");

        let put_k = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/mitm/scripts/store/api_key")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "value": "via-api" }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_k.status(), StatusCode::OK);

        let store_all = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/mitm/scripts/store")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let store_json: Value =
            serde_json::from_slice(&to_bytes(store_all.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(store_json["count"], 2);
        assert_eq!(store_json["entries"]["api_key"], "via-api");

        let del_k = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/mitm/scripts/store/api_key")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_k.status(), StatusCode::NO_CONTENT);

        // 5. GET / PATCH / PUT /mitm/modules.
        let mods_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/mitm/modules")
                    .header(header::AUTHORIZATION, auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let mods_json: Value =
            serde_json::from_slice(&to_bytes(mods_resp.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(mods_json["modules"][0]["name"], "demo-mod");

        let mod_patch = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/mitm/modules/demo-mod")
                    .header(header::AUTHORIZATION, auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "enabled": false }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mod_patch.status(), StatusCode::OK);
        let mod_patch_json: Value =
            serde_json::from_slice(&to_bytes(mod_patch.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(mod_patch_json["enabled"], false);
    }
}
