use std::collections::BTreeMap;
use std::time::Duration;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use base64::Engine as _;
use mahoro_core::mitm::{
    DEFAULT_REPLAY_MAX_BODY_SIZE, DEFAULT_REPLAY_TIMEOUT_MS, ReplayError, ReplayRequest,
    ReplayResponse, execute_replay,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{ApiError, Controller};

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
