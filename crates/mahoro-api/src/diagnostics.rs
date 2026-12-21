//! Mahoro-only routes. Local IPC is authenticated at the transport layer.

use std::sync::Arc;

use axum::extract::{Path, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use mahoro_common::notes::{Index, Record};
use subtle::ConstantTimeEq;

use crate::{ApiError, Controller};

pub(super) fn routes() -> Router<Controller> {
    Router::new()
        .merge(crate::pressure::routes())
        .merge(crate::ledger::routes())
        .merge(crate::logbook::routes())
        .route(
            "/mahoro/route/test",
            post(predict).layer(axum::extract::DefaultBodyLimit::max(16 * 1024)),
        )
        .route("/mahoro/groups/{name}/health", get(health))
        .route("/mahoro/notes", get(list))
        .route("/mahoro/notes/{id}", get(get_notes))
}

async fn health(
    State(controller): State<Controller>,
    Path(name): Path<String>,
) -> Result<Json<mahoro_outbound::group::Health>, ApiError> {
    controller
        .tunnel()
        .get_proxy(&name)
        .and_then(|group| group.scheduler().map(|policy| Json(policy.health())))
        .ok_or_else(ApiError::not_found)
}

async fn predict(
    State(controller): State<Controller>,
    body: axum::body::Bytes,
) -> Result<Json<mahoro_core::tunnel::Prediction>, ApiError> {
    controller
        .tunnel()
        .predict(&body)
        .await
        .map(Json)
        .map_err(|error| ApiError::new(StatusCode::BAD_REQUEST, error))
}

pub(super) async fn authorize(
    State(secret): State<Arc<str>>,
    request: Request,
    next: Next,
) -> Response {
    if !secret.is_empty()
        && !request
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|h| h.as_bytes().strip_prefix(b"Bearer "))
            .is_some_and(|token| bool::from(token.ct_eq(secret.as_bytes())))
    {
        return ApiError::new(StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    let mut response = next.run(request).await;
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

async fn list(State(controller): State<Controller>) -> Result<Json<Index>, ApiError> {
    let tunnel = controller.tunnel();
    Ok(Json(
        tunnel.notes().ok_or_else(ApiError::not_found)?.index(),
    ))
}

async fn get_notes(
    State(controller): State<Controller>,
    Path(id): Path<String>,
) -> Result<Json<Record>, ApiError> {
    controller
        .tunnel()
        .notes()
        .and_then(|store| store.get(&id))
        .map(Json)
        .ok_or_else(ApiError::not_found)
}
