//! Authenticated aggregate accounting; never expose a raw cache error or store a
//! potentially sensitive grouped response in an HTTP cache.

use std::sync::Arc;

use axum::extract::{Query, RawQuery, State};
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use mahoro_core::cache::ledger::{Ledger, Query as LedgerQuery, QueryError};

use crate::{ApiError, Controller};

pub(super) fn routes() -> Router<Controller> {
    Router::new().route("/mahoro/traffic-ledger", get(snapshot).delete(clear))
}

fn ledger(state: &Controller) -> Result<Arc<Ledger>, ApiError> {
    state
        .tunnel()
        .stats()
        .ledger()
        .ok_or_else(ApiError::not_found)
}

fn unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "Traffic ledger unavailable",
    )
}

async fn snapshot(
    State(state): State<Controller>,
    Query(query): Query<LedgerQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let data = ledger(&state)?
        .query(query)
        .await
        .map_err(|error| match error {
            QueryError::Invalid(message) => ApiError::new(StatusCode::BAD_REQUEST, message),
            QueryError::Cache(_) => unavailable(),
        })?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(data)))
}

async fn clear(
    State(state): State<Controller>,
    RawQuery(query): RawQuery,
) -> Result<StatusCode, ApiError> {
    // Never silently turn a filtered delete into deletion of all history.
    if query.is_some_and(|query| !query.is_empty()) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Clear takes no filters",
        ));
    }
    ledger(&state)?.clear().await.map_err(|_| unavailable())?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use axum::http::{Method, Request};
    use mahoro_common::metadata::Metadata;
    use mahoro_core::cache::CacheStore;
    use mahoro_core::cache::ledger::Settings;
    use mahoro_core::config::RawConfig;
    use mahoro_core::stats::NewTrackerParams;
    use mahoro_core::tunnel::Tunnel;
    use mahoro_outbound::adapter::BoxFuture;
    use tower::ServiceExt;

    use crate::{ConfigChange, ConfigRuntime, RunningConfig};

    struct Runtime(RunningConfig);

    impl ConfigRuntime for Runtime {
        fn current(&self) -> RunningConfig {
            self.0.clone()
        }

        fn apply(&self, _: ConfigChange) -> BoxFuture<'_, Result<(), String>> {
            Box::pin(async { Err("read-only".to_owned()) })
        }
    }

    #[tokio::test]
    async fn only_authenticated_requests_can_query_or_clear_accounting() {
        let home = tempfile::tempdir().unwrap();
        let cache = Arc::new(CacheStore::open(home.path().join("cache.redb")).unwrap());
        let raw = RawConfig {
            secret: "test-secret".to_owned(),
            ..RawConfig::default()
        };
        let tunnel = Tunnel::from_raw_config(&raw, None).unwrap();
        let manager = tunnel.stats().clone();
        let controller = Controller::new(Arc::new(Runtime(RunningConfig {
            raw: Arc::new(raw),
            tunnel,
        })))
        .with_embed_mode(false);
        let app = controller.clone().router();
        let request = |method: Method, suffix: &str, token: &str| {
            Request::builder()
                .method(method)
                .uri(format!("/mahoro/traffic-ledger{suffix}"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap()
        };
        let get = || request(Method::GET, "?group-by=policy", "test-secret");
        assert_eq!(
            app.clone().oneshot(get()).await.unwrap().status(),
            StatusCode::NOT_FOUND
        );
        let settings = Settings {
            enable: true,
            ..Settings::default()
        };
        let ledger = Ledger::start(cache, &settings);
        manager.set_ledger(Some(Arc::clone(&ledger)));
        let tracker = manager.track(NewTrackerParams {
            metadata: Metadata::default(),
            chains: vec!["proxy".into(), "office".into()],
            provider_chains: Vec::new(),
            rule: String::new(),
            rule_payload: String::new(),
            initial_upload: 7,
            initial_download: 0,
            push_to_manager: true,
        });
        tracker.record_download(41);
        tracker.close();
        let public = controller.router_with_config(&RawConfig::default());
        assert_eq!(
            public.oneshot(get()).await.unwrap().status(),
            StatusCode::NOT_FOUND
        );
        for (method, suffix, token, expected) in [
            (Method::GET, "", "wrong", StatusCode::UNAUTHORIZED),
            (Method::DELETE, "", "wrong", StatusCode::UNAUTHORIZED),
            (
                Method::DELETE,
                "?from=2025-01-01",
                "test-secret",
                StatusCode::BAD_REQUEST,
            ),
            (
                Method::GET,
                "?group-by=host",
                "test-secret",
                StatusCode::BAD_REQUEST,
            ),
            (
                Method::GET,
                "?from=2025-02-29",
                "test-secret",
                StatusCode::BAD_REQUEST,
            ),
            (
                Method::GET,
                "?from=2025-01-01&to=2025-02-01",
                "test-secret",
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let response = app
                .clone()
                .oneshot(request(method, suffix, token))
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
        }
        let response = app.clone().oneshot(get()).await.unwrap();
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            value["days"][0]["rows"],
            serde_json::json!([
                {"key":"office", "upload":7, "download":41, "connections":1}
            ])
        );
        let response = app
            .oneshot(request(Method::DELETE, "", "test-secret"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert!(
            ledger
                .query(LedgerQuery::default())
                .await
                .unwrap()
                .days
                .is_empty()
        );
        ledger.shutdown().await.unwrap();
    }
}
