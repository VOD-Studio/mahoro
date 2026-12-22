use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use mahoro_core::mitm::{
    CaptureEntry, CaptureFilter, CaptureStore, HarExportOptions, StatusFilter, UrlFilter,
    export_har_string,
};
use serde::Deserialize;

use super::captures::{MAX_CAPTURES_LIMIT, parse_bool_param, parse_capture_filter};
use crate::{ApiError, Controller};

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
