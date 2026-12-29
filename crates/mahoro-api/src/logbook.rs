use std::sync::Arc;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use mahoro_core::cache::logbook::{Kind, Logbook, MAX_PAGE};
use serde::Deserialize;
use serde_json::json;

use crate::{ApiError, Controller};

pub(super) fn routes() -> Router<Controller> {
    Router::new().route("/mahoro/logbook", get(list).delete(clear))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Filter {
    kind: Option<Kind>,
    cursor: Option<String>,
    limit: Option<usize>,
}

fn active(state: &Controller) -> Result<Arc<Logbook>, ApiError> {
    state
        .tunnel()
        .stats()
        .logbook()
        .ok_or_else(ApiError::not_found)
}

fn unavailable(book: &Logbook) -> Response {
    let (dropped, write_failures) = book.loss_counts();
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({"message":"Logbook unavailable", "dropped":dropped, "write_failures":write_failures})),
    ).into_response()
}

async fn list(
    State(state): State<Controller>,
    query: Result<Query<Filter>, QueryRejection>,
) -> Result<Response, ApiError> {
    let book = active(&state)?;
    // Axum's default extractor error can echo attacker-controlled query values.
    let invalid = || ApiError::new(StatusCode::BAD_REQUEST, "Invalid logbook query");
    let Query(filter) = query.map_err(|_| invalid())?;
    let limit = filter.limit.unwrap_or(50);
    if !(1..=MAX_PAGE).contains(&limit) {
        return Err(invalid());
    }
    let before = match filter.cursor {
        Some(cursor) => {
            let (time, id) = cursor.split_once('.').ok_or_else(invalid)?;
            Some((
                time.parse().map_err(|_| invalid())?,
                id.parse().map_err(|_| invalid())?,
            ))
        }
        None => None,
    };
    Ok(match book.page(filter.kind, before, limit).await {
        Ok(page) => Json(page).into_response(),
        Err(_) => unavailable(&book),
    })
}

async fn clear(State(state): State<Controller>) -> Result<Response, ApiError> {
    let book = active(&state)?;
    Ok(match book.clear().await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => unavailable(&book),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BoxFuture, ConfigChange, ConfigRuntime, RawConfig, RunningConfig, Tunnel};
    use axum::body::{Body, to_bytes};
    use axum::http::{Method, Request, header};
    use mahoro_core::cache::CacheStore;
    use mahoro_core::cache::logbook::Settings;
    use serde_json::Value;
    use tower::ServiceExt;

    struct Runtime(RunningConfig);

    impl ConfigRuntime for Runtime {
        fn current(&self) -> RunningConfig {
            self.0.clone()
        }

        fn apply(&self, _: ConfigChange) -> BoxFuture<'_, Result<(), String>> {
            unreachable!()
        }
    }

    const SECRET: &str = "private-controller-credential";
    const PRIVATE: &[&str] = &[
        SECRET,
        "192.0.2.123",
        "private-destination.example",
        "private-script-source",
        "private-http-body",
        "https://subscription.example/private-token",
    ];

    fn controller(secret: &str, book: Option<Arc<Logbook>>) -> Router {
        let raw = RawConfig {
            secret: secret.to_owned(),
            ..Default::default()
        };
        let tunnel = Tunnel::from_raw_config(&raw, None).unwrap();
        tunnel.stats().set_logbook(book);
        Controller::new(Arc::new(Runtime(RunningConfig {
            raw: Arc::new(raw),
            tunnel,
        })))
        .router()
    }

    async fn request(
        router: &Router,
        method: Method,
        query: &str,
        auth: bool,
        expected: StatusCode,
    ) -> Value {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/mahoro/logbook{query}"));
        if auth {
            request = request.header(header::AUTHORIZATION, format!("Bearer {SECRET}"));
        }
        let response = router
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
        let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        assert_private_absent(&bytes);
        serde_json::from_slice(&bytes).unwrap_or_default()
    }

    fn assert_private_absent(bytes: &[u8]) {
        for text in PRIVATE {
            assert!(!bytes.windows(text.len()).any(|w| w == text.as_bytes()));
        }
    }

    fn open_book(path: &std::path::Path) -> Arc<Logbook> {
        Logbook::start(
            Arc::new(CacheStore::open(path).unwrap()),
            &Settings {
                enable: true,
                ..Default::default()
            },
        )
    }

    #[tokio::test]
    async fn auth_filtered_pagination_redaction_and_clear_are_independent_of_live_logs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.redb");
        let book = open_book(&path);
        let router = controller(SECRET, Some(book.clone()));
        for method in [Method::GET, Method::DELETE] {
            request(&router, method, "", false, StatusCode::UNAUTHORIZED).await;
        }
        let spoofed_upgrade = Request::builder()
            .method(Method::DELETE)
            .uri(format!("/mahoro/logbook?token={SECRET}"))
            .header(header::UPGRADE, "websocket")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            router
                .clone()
                .oneshot(spoofed_upgrade)
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        for kind in [
            Kind::DnsOutage,
            Kind::ScriptFailed,
            Kind::DnsRecovered,
            Kind::DnsOutage,
        ] {
            book.record(kind);
        }
        for private in PRIVATE {
            request(
                &router,
                Method::GET,
                &format!("?kind={private}"),
                true,
                StatusCode::BAD_REQUEST,
            )
            .await;
        }
        for invalid in ["?limit=0", "?limit=201", "?cursor=invalid", "?extra=1"] {
            request(&router, Method::GET, invalid, true, StatusCode::BAD_REQUEST).await;
        }
        let query = "?limit=1&kind=dns-outage";
        let first = request(&router, Method::GET, query, true, StatusCode::OK).await;
        let cursor = first["next_cursor"].as_str().unwrap();
        assert_eq!(first["events"].as_array().unwrap().len(), 1);
        assert_eq!(first["events"][0]["kind"], "dns-outage");
        book.record(Kind::GroupSwitch);
        let second = request(
            &router,
            Method::GET,
            &format!("{query}&cursor={cursor}"),
            true,
            StatusCode::OK,
        )
        .await;
        assert_eq!(second["events"][0]["kind"], "dns-outage");
        assert_ne!(first["events"][0]["id"], second["events"][0]["id"]);
        assert!(second["next_cursor"].is_null());
        let all = request(&router, Method::GET, "", true, StatusCode::OK).await;
        assert_eq!(all["events"][0]["kind"], "group-switch");

        // Windows enforces redb's file lock even for raw reads. Inspect before clearing.
        book.stop();
        assert_private_absent(&std::fs::read(&path).unwrap());

        let book = open_book(&path);
        let router = controller(SECRET, Some(book.clone()));
        let restored = request(&router, Method::GET, query, true, StatusCode::OK).await;
        assert_eq!(restored["events"], first["events"]);
        request(&router, Method::DELETE, "", true, StatusCode::NO_CONTENT).await;
        let empty = request(&router, Method::GET, "", true, StatusCode::OK).await;
        assert_eq!(empty["events"], json!([]));
        book.stop();
    }

    #[tokio::test]
    async fn unconfigured_secret_or_disabled_book_does_not_expose_history() {
        let dir = tempfile::tempdir().unwrap();
        let book = open_book(&dir.path().join("cache.redb"));
        for router in [controller("", Some(book.clone())), controller(SECRET, None)] {
            for method in [Method::GET, Method::DELETE] {
                request(&router, method, "", true, StatusCode::NOT_FOUND).await;
            }
        }
        assert_eq!(
            book.page(None, None, 10).await.unwrap().events[0].kind,
            Kind::Start
        );
        book.stop();
    }
}
