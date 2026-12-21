use axum::Json;
use axum::body::Bytes;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use mahoro_core::mitm::{
    CaptureEntry, CaptureFilter, CaptureStore, CapturedBody, StatusFilter, UrlFilter,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::broadcast::error::RecvError;

use crate::{ApiError, Controller, is_websocket};

const DEFAULT_CAPTURES_LIMIT: usize = 100;
pub(super) const MAX_CAPTURES_LIMIT: usize = 500;
const MAX_API_DECODE_BYTES: usize = 16 * 1024 * 1024;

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

pub(super) fn parse_bool_param(
    params: &[(String, String)],
    key: &str,
) -> Result<Option<bool>, ApiError> {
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

pub(super) fn parse_capture_filter(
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
