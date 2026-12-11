use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use mahoro_common::local_time::wire_timestamp;
use mahoro_core::proxy_provider::ProxyProvider;
use mahoro_outbound::adapter::ProxyAdapter;
use mahoro_outbound::provider::{ProviderType, VehicleType};
use serde_json::{Value, json};

use crate::{ApiError, Controller, RunningConfig, proxies};

pub async fn list(State(state): State<Controller>) -> Result<Json<Value>, ApiError> {
    let config = state.runtime.current();
    // Go marshals provider maps in key order, including the first encoding error.
    let providers: BTreeMap<_, _> = config.tunnel.proxy_providers().iter().collect();
    let providers = providers
        .into_iter()
        .map(|(name, provider)| Ok((name, provider_json(&config, provider)?)))
        .collect::<Result<BTreeMap<_, _>, ApiError>>()?;
    Ok(Json(json!({"providers": providers})))
}

pub async fn get(
    State(state): State<Controller>,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let config = state.runtime.current();
    Ok(Json(provider_json(&config, find(&config, &name)?)?))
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
    Ok(Json(proxies::proxy_json(&config.raw, &*proxy)?))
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

fn provider_json(config: &RunningConfig, provider: &ProxyProvider) -> Result<Value, ApiError> {
    let snapshot = provider.snapshot();
    let vehicle = provider.vehicle();
    let provider_type = match vehicle {
        VehicleType::Inline => "*provider.InlineProvider",
        VehicleType::Compatible => "*provider.CompatibleProvider",
        VehicleType::File | VehicleType::Http => "*provider.ProxySetProvider",
    };
    let proxies = snapshot
        .proxies
        .iter()
        .map(|proxy| proxies::proxy_json(&config.raw, &**proxy))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| error.with_marshaler(provider_type))?;
    let updated_at = wire_timestamp(&snapshot.updated_at)
        .map_err(|error| ApiError::timestamp(error).with_marshaler(provider_type))?;
    let mut response = json!({
        "name": provider.name(),
        "type": ProviderType::Proxy.as_str(),
        "vehicleType": vehicle.as_str(),
        "proxies": proxies,
        "testUrl": provider.test_url(),
        "expectedStatus": provider.expected_status(),
        "updatedAt": updated_at,
    });
    if let Some(info) = snapshot.subscription_info {
        response["subscriptionInfo"] = json!(info);
    }
    Ok(response)
}
