//! Authenticated Mahoro Controller extension for opt-in, bounded per-connection decision traces.
//!
//! Isolated under `/mahoro/traces*` so Mihomo-compatible `/connections`, WebSocket snapshots,
//! connection deletion, and `/configs` remain completely unchanged (ADR-002).

use std::time::Duration;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use mahoro_common::conn_trace::{ConnectionTracePatch, FlowStatus};
use serde::Deserialize;
use serde_json::Value;

use crate::{ApiError, Controller};

const DEFAULT_TRACES_LIMIT: usize = 200;
const MAX_TRACES_LIMIT: usize = 1000;

fn require_trace_auth(state: &Controller) -> Result<(), ApiError> {
    if state.trace_auth_configured {
        return Ok(());
    }
    Err(ApiError::new(
        StatusCode::FORBIDDEN,
        "connection trace API requires a non-empty controller secret or local IPC",
    ))
}

/// Returns live connection-trace configuration, memory accounting, and eviction counters.
pub async fn state(State(state): State<Controller>) -> Result<Json<Value>, ApiError> {
    require_trace_auth(&state)?;
    let snapshot = state.tunnel().stats().traces().state();
    serde_json::to_value(snapshot)
        .map(Json)
        .map_err(ApiError::timestamp)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchTraceStateRequest {
    enable: Option<bool>,
    max_events_per_flow: Option<usize>,
    max_bytes_per_flow: Option<usize>,
    max_flows: Option<usize>,
    max_total_bytes: Option<usize>,
    retention_ttl_ms: Option<u64>,
    max_active_lifetime_ms: Option<u64>,
    #[serde(default)]
    clear: bool,
}

/// Opts in/out of connection decision tracing or updates bounded retention limits at runtime.
pub async fn patch_state(
    State(state): State<Controller>,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    require_trace_auth(&state)?;
    let payload: PatchTraceStateRequest = serde_json::from_slice(&body).map_err(|error| {
        ApiError::new(StatusCode::BAD_REQUEST, format!("invalid JSON: {error}"))
    })?;
    let patch = ConnectionTracePatch {
        enable: payload.enable,
        max_events_per_flow: payload.max_events_per_flow,
        max_bytes_per_flow: payload.max_bytes_per_flow,
        max_flows: payload.max_flows,
        max_total_bytes: payload.max_total_bytes,
        retention_ttl: payload.retention_ttl_ms.map(Duration::from_millis),
        max_active_lifetime: payload.max_active_lifetime_ms.map(Duration::from_millis),
        clear: payload.clear,
    };
    let updated = state
        .tunnel()
        .stats()
        .traces()
        .update_state(patch)
        .map_err(|error| ApiError::new(StatusCode::BAD_REQUEST, error))?;
    serde_json::to_value(updated)
        .map(Json)
        .map_err(ApiError::timestamp)
}

/// Lists bounded summaries of active and retained closed/failed flow traces.
pub async fn list(
    State(state): State<Controller>,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<Json<Value>, ApiError> {
    require_trace_auth(&state)?;
    let status = match param(&params, "status").filter(|v| !v.is_empty()) {
        Some(raw) => Some(FlowStatus::parse(raw).ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("invalid status filter: {raw}"),
            )
        })?),
        None => None,
    };
    let network = match param(&params, "network").filter(|v| !v.is_empty()) {
        Some(raw) if raw.eq_ignore_ascii_case("tcp") => Some("tcp"),
        Some(raw) if raw.eq_ignore_ascii_case("udp") => Some("udp"),
        Some(raw) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("invalid network filter: {raw}"),
            ));
        }
        None => None,
    };
    let limit = match param(&params, "limit").filter(|v| !v.is_empty()) {
        Some(raw) => raw
            .parse::<usize>()
            .ok()
            .filter(|&n| (1..=MAX_TRACES_LIMIT).contains(&n))
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    format!("limit must be between 1 and {MAX_TRACES_LIMIT}"),
                )
            })?,
        None => DEFAULT_TRACES_LIMIT,
    };

    let listing = state
        .tunnel()
        .stats()
        .traces()
        .list(status, network, Some(limit));
    serde_json::to_value(listing)
        .map(Json)
        .map_err(ApiError::timestamp)
}

/// Returns the full structured decision trace for one correlation ID.
pub async fn detail(
    State(state): State<Controller>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require_trace_auth(&state)?;
    let Some(snapshot) = state.tunnel().stats().traces().get(&id) else {
        return Err(ApiError::not_found());
    };
    serde_json::to_value(snapshot)
        .map(Json)
        .map_err(ApiError::timestamp)
}

/// Deletes one retained trace by correlation ID.
pub async fn delete_one(
    State(state): State<Controller>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    require_trace_auth(&state)?;
    let _ = state.tunnel().stats().traces().remove(&id);
    Ok(StatusCode::NO_CONTENT)
}

/// Clears all retained connection traces immediately.
pub async fn clear_all(State(state): State<Controller>) -> Result<StatusCode, ApiError> {
    require_trace_auth(&state)?;
    state.tunnel().stats().traces().clear();
    Ok(StatusCode::NO_CONTENT)
}

fn param<'a>(query: &'a [(String, String)], key: &str) -> Option<&'a str> {
    query
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}
