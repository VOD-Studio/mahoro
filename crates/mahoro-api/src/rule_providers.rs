use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{MethodRouter, put};
use mahoro_core::rule_provider::RuleProvider;
use serde_json::{Value, json};

use crate::{ApiError, Controller};

pub fn detail() -> MethodRouter<Controller> {
    put(update).fallback(reject_method)
}

pub async fn list(State(state): State<Controller>) -> Json<Value> {
    let tunnel = state.tunnel();
    let providers: BTreeMap<_, _> = tunnel
        .rule_providers()
        .iter()
        .map(|(name, provider)| (name, provider.info()))
        .collect();
    Json(json!({"providers": providers}))
}

fn find(state: &Controller, name: &str) -> Result<Arc<RuleProvider>, ApiError> {
    state
        .tunnel()
        .rule_providers()
        .get(name)
        .cloned()
        .ok_or_else(ApiError::not_found)
}

async fn update(
    State(state): State<Controller>,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let tunnel = state.tunnel();
    let provider = tunnel
        .rule_providers()
        .get(&name)
        .ok_or_else(ApiError::not_found)?;
    tunnel
        .refresh_rule_provider(provider)
        .await
        .map_err(|error| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, error))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn reject_method(
    State(state): State<Controller>,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    find(&state, &name)?;
    Ok(StatusCode::METHOD_NOT_ALLOWED)
}
