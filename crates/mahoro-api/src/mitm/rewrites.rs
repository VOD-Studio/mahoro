use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use mahoro_core::mitm::RuleSummary;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{ApiError, Controller};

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
