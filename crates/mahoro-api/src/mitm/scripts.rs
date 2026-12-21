use std::collections::BTreeMap;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{ApiError, Controller};

#[derive(Deserialize)]
struct ScriptTogglePayload {
    enabled: bool,
}

#[derive(Deserialize)]
struct StorePutPayload {
    value: String,
}

#[derive(Deserialize)]
struct ModuleTogglePayload {
    enabled: bool,
}

/// Lists all loaded scripts with telemetry, error counters, and bounded recent console logs.
pub async fn scripts(State(state): State<Controller>) -> Json<Value> {
    let list = state
        .tunnel()
        .script_manager()
        .map_or_else(Vec::new, |mgr| mgr.summaries());
    Json(json!({ "scripts": list }))
}

/// Toggles runtime enabled state for a single named script (`PATCH /mitm/scripts/{name}`).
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
pub async fn modules(State(state): State<Controller>) -> Json<Value> {
    let list = state
        .tunnel()
        .module_registry()
        .map_or_else(Vec::new, |reg| reg.summaries());
    Json(json!({ "modules": list }))
}

/// Toggles a named module's enabled state (`PATCH /mitm/modules/{name}`).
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
