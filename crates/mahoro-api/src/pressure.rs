use axum::{Json, Router, extract::State, routing::get};
use mahoro_core::pressure::Snapshot;

use crate::{ApiError, Controller};

pub(super) fn routes() -> Router<Controller> {
    Router::new().route("/mahoro/memory-watchdog", get(snapshot))
}

async fn snapshot(State(state): State<Controller>) -> Result<Json<Snapshot>, ApiError> {
    state
        .tunnel()
        .watchdog()
        .and_then(|watchdog| watchdog.snapshot())
        .map(Json)
        .ok_or_else(ApiError::not_found)
}
