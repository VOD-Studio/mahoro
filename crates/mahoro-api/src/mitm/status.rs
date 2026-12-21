use axum::Json;
use axum::extract::{Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::{ApiError, Controller};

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
