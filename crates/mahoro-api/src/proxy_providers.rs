use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use mahoro_core::proxy_provider::ProxyProvider;
use mahoro_outbound::adapter::ProxyAdapter;
use serde_json::{Value, json};

use crate::{ApiError, Controller, RunningConfig, proxies};

pub async fn list(State(state): State<Controller>) -> Json<Value> {
    let config = state.runtime.current();
    let providers: BTreeMap<_, _> = config
        .tunnel
        .proxy_providers()
        .iter()
        .map(|(name, provider)| (name, provider_json(&config, provider)))
        .collect();
    Json(json!({"providers": providers}))
}

pub async fn get(
    State(state): State<Controller>,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let config = state.runtime.current();
    Ok(Json(provider_json(&config, find(&config, &name)?)))
}

pub async fn update(
    State(state): State<Controller>,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let config = state.runtime.current();
    let provider = find(&config, &name)?;
    config
        .tunnel
        .refresh_proxy_provider(provider)
        .await
        .map_err(|error| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, error))?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn check(
    State(state): State<Controller>,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let config = state.runtime.current();
    find(&config, &name)?
        .health_check(&config.tunnel.dial_context())
        .await;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn node(
    State(state): State<Controller>,
    Path((provider, node)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let config = state.runtime.current();
    let proxy = get_node(&config, &provider, &node)?;
    Ok(Json(proxies::proxy_json(&config.raw, &*proxy)))
}

pub async fn node_check(
    State(state): State<Controller>,
    Path((provider, node)): Path<(String, String)>,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Json<Value>, ApiError> {
    let config = state.runtime.current();
    let proxy = get_node(&config, &provider, &node)?;
    proxies::proxy_delay(&config, &*proxy, &query).await
}

fn find<'a>(config: &'a RunningConfig, name: &str) -> Result<&'a ProxyProvider, ApiError> {
    config
        .tunnel
        .proxy_providers()
        .get(name)
        .map(Arc::as_ref)
        .ok_or_else(ApiError::not_found)
}

fn get_node(
    config: &RunningConfig,
    provider: &str,
    node: &str,
) -> Result<Arc<dyn ProxyAdapter>, ApiError> {
    find(config, provider)?
        .snapshot()
        .proxies
        .iter()
        .find(|proxy| proxy.name() == node)
        .cloned()
        .ok_or_else(ApiError::not_found)
}

fn provider_json(config: &RunningConfig, provider: &ProxyProvider) -> Value {
    let snapshot = provider.snapshot();
    let proxies: Vec<_> = snapshot
        .proxies
        .iter()
        .map(|proxy| proxies::proxy_json(&config.raw, &**proxy))
        .collect();
    let mut response = json!({
        "name": provider.name(),
        "type": "Proxy",
        "vehicleType": provider.vehicle_type(),
        "proxies": proxies,
        "testUrl": provider.test_url(),
        "expectedStatus": provider.expected_status(),
        "updatedAt": snapshot.updated_at.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
    });
    if let Some(info) = snapshot.subscription_info {
        response["subscriptionInfo"] = json!(info);
    }
    response
}
