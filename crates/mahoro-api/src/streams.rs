use std::time::Duration;

use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, Request, State};
use axum::http::{StatusCode, Version, header};
use axum::response::{IntoResponse, Response};
use futures_util::{Stream, StreamExt, stream};
use mahoro_common::constant::LogLevel;
use mahoro_core::stats::TrackerInfo;
use serde_json::{Value, json};
use tokio::time::{Instant, MissedTickBehavior, interval_at};

use crate::{ApiError, Controller, is_websocket};

fn snapshot(state: &Controller) -> Result<Value, serde_json::Error> {
    let snapshot = state.tunnel().stats().snapshot();
    let connections = snapshot_connections(&snapshot.connections)?;
    Ok(
        json!({"downloadTotal": snapshot.download_total, "uploadTotal": snapshot.upload_total,
        "connections": connections, "memory": snapshot.memory}),
    )
}

fn snapshot_connections(connections: &[TrackerInfo]) -> Result<Value, serde_json::Error> {
    let mut encoded = serde_json::to_value((!connections.is_empty()).then_some(connections))?;
    if let Value::Array(rows) = &mut encoded {
        for (connection, row) in connections.iter().zip(rows) {
            if let Some(scope) = connection.metadata.scoped_destination() {
                row["metadata"]["destinationIP"] =
                    format!("{}%{}", scope.address, scope.zone).into();
            }
        }
    }
    Ok(encoded)
}

pub async fn connections(
    State(state): State<Controller>,
    Query(query): Query<Vec<(String, String)>>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
    request: Request,
) -> Result<Response, ApiError> {
    let ws = match websocket_upgrade(&request, ws) {
        Some(Ok(ws)) => ws,
        Some(Err(response)) => return Ok(response),
        None => return Ok(Json(snapshot(&state).map_err(ApiError::timestamp)?).into_response()),
    };
    let ms = param(&query, "interval")
        .filter(|s| !s.is_empty())
        .map_or(Ok(1000), str::parse::<u64>)
        .ok()
        .filter(|&ms| ms > 0 && ms <= i64::MAX as u64 / 1_000_000)
        .ok_or_else(ApiError::bad_request)?;
    let samples = periodic(Duration::from_millis(ms), true, move |_| snapshot(&state))
        .scan((), |_, sample| std::future::ready(sample.ok()));
    Ok(ws.on_upgrade(move |socket| send_ws(socket, samples)))
}

pub async fn close(State(state): State<Controller>, Path(id): Path<String>) -> StatusCode {
    state.tunnel().stats().close_connection(&id);
    StatusCode::NO_CONTENT
}

pub async fn close_all(State(state): State<Controller>) -> StatusCode {
    state.tunnel().stats().close_all();
    StatusCode::NO_CONTENT
}

pub async fn traffic(
    State(state): State<Controller>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
    request: Request,
) -> Response {
    stream_response(
        websocket_upgrade(&request, ws),
        periodic(Duration::from_secs(1), false, move |_| {
            let tunnel = state.tunnel();
            let stats = tunnel.stats();
            let rate = stats.now();
            let (up, down) = stats.total();
            json!({"up": rate.up, "down": rate.down, "upTotal": up, "downTotal": down})
        }),
    )
}

pub async fn memory(
    State(state): State<Controller>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
    request: Request,
) -> Response {
    stream_response(
        websocket_upgrade(&request, ws),
        periodic(Duration::from_secs(1), false, move |first| {
            let usage = state.tunnel().stats().memory_usage();
            json!({"inuse": if first { 0 } else { usage.inuse }, "oslimit": usage.oslimit})
        }),
    )
}

pub async fn logs(
    State(state): State<Controller>,
    Query(query): Query<Vec<(String, String)>>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
    request: Request,
) -> Result<Response, ApiError> {
    let level = match param(&query, "level").unwrap_or_default() {
        "" | "info" => LogLevel::Info,
        "debug" => LogLevel::Debug,
        "warning" => LogLevel::Warning,
        "error" => LogLevel::Error,
        "silent" => LogLevel::Silent,
        _ => return Err(ApiError::bad_request()),
    };
    let structured = param(&query, "format") == Some("structured");
    let stream = stream::unfold(state.logs.subscribe(), move |mut rx| async move {
        while let Some(event) = rx.recv().await {
            if (event.level as u8) < level as u8 {
                continue;
            }
            let text = if structured {
                let level = if event.level == LogLevel::Warning {
                    "warn"
                } else {
                    event.level.as_str()
                };
                json!({"time": mahoro_common::local_time::clock_now(), "level": level,
                    "message": event.message, "fields": []})
            } else {
                json!({"type": event.level, "payload": event.message})
            };
            return Some((text, rx));
        }
        None
    });
    Ok(stream_response(websocket_upgrade(&request, ws), stream))
}

fn param<'a>(query: &'a [(String, String)], key: &str) -> Option<&'a str> {
    query
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

fn periodic<T>(
    period: Duration,
    immediate: bool,
    sample: impl Fn(bool) -> T,
) -> impl Stream<Item = T> {
    let start = if immediate {
        Instant::now()
    } else {
        Instant::now() + period
    };
    let mut ticks = interval_at(start, period);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    stream::unfold(
        (ticks, sample, true),
        |(mut ticks, sample, first)| async move {
            ticks.tick().await;
            Some((sample(first), (ticks, sample, false)))
        },
    )
}

fn websocket_upgrade(
    request: &Request,
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Option<Result<WebSocketUpgrade, Response>> {
    if !is_websocket(request.headers()) {
        return None;
    }

    Some(match handshake_error(request) {
        Some(response) => Err(response),
        None => upgrade.map_err(IntoResponse::into_response),
    })
}

fn handshake_error(request: &Request) -> Option<Response> {
    let headers = request.headers();
    if request.version() < Version::HTTP_11 {
        return Some(
            (
                StatusCode::HTTP_VERSION_NOT_SUPPORTED,
                "handshake error: bad HTTP protocol version",
            )
                .into_response(),
        );
    }
    let host = request.uri().authority().is_some()
        || headers
            .get(header::HOST)
            .is_some_and(|host| !host.is_empty());
    let connection = headers.get(header::CONNECTION).is_some_and(|value| {
        std::str::from_utf8(value.as_bytes())
            .is_ok_and(|value| value.to_ascii_lowercase().contains("upgrade"))
    });
    let key = headers.get(header::SEC_WEBSOCKET_KEY);
    let version = headers.get(header::SEC_WEBSOCKET_VERSION);
    let message = if !host {
        "handshake error: bad Host header"
    } else if !connection {
        "handshake error: bad Connection header"
    } else if !key.is_some_and(|key| key.len() == 24) {
        "handshake error: bad Sec-WebSocket-Key header"
    } else if version.is_some_and(|version| version == "13") {
        return None;
    } else {
        let message = "handshake error: bad Sec-WebSocket-Version header";
        if version.is_some_and(|version| !version.is_empty()) {
            return Some(
                (
                    StatusCode::UPGRADE_REQUIRED,
                    [(header::SEC_WEBSOCKET_VERSION, "13")],
                    message,
                )
                    .into_response(),
            );
        }
        message
    };
    Some((StatusCode::BAD_REQUEST, message).into_response())
}

fn stream_response(
    ws: Option<Result<WebSocketUpgrade, Response>>,
    samples: impl Stream<Item = Value> + Send + 'static,
) -> Response {
    match ws {
        Some(Ok(ws)) => ws.on_upgrade(move |socket| send_ws(socket, samples)),
        Some(Err(response)) => response,
        None => {
            let samples = samples.map(|sample| {
                Ok::<_, std::convert::Infallible>(Bytes::from(format!("{sample}\n")))
            });
            (
                [(header::CONTENT_TYPE, "application/json")],
                Body::from_stream(samples),
            )
                .into_response()
        }
    }
}

async fn send_ws(mut socket: WebSocket, samples: impl Stream<Item = Value>) {
    let mut samples = std::pin::pin!(samples);
    loop {
        tokio::select! {
            msg = socket.recv() => {
                if matches!(msg, None | Some(Ok(Message::Close(_))) | Some(Err(_))) {
                    break;
                }
            }
            next = samples.next() => {
                let Some(sample) = next else { break };
                if socket.send(Message::Text(format!("{sample}\n").into())).await.is_err() {
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mahoro_common::metadata::{Metadata, ScopedIpv6};
    use mahoro_core::stats::{ConnectionManager, NewTrackerParams};

    #[test]
    fn connection_snapshots_include_only_the_current_destination_scope() {
        let address = "fe80::222".parse().unwrap();
        let scope = ScopedIpv6 {
            address,
            zone: "scope-src".to_owned(),
        };
        let manager = ConnectionManager::new();
        let connections = [
            (Some(address.into()), Some(scope.clone())),
            (Some("192.0.2.42".parse().unwrap()), Some(scope)),
            (Some(address.into()), None),
            (None, None),
        ]
        .map(|(dst_ip, dst_ip_scope)| {
            manager
                .track(NewTrackerParams {
                    metadata: Metadata {
                        src_ip: Some("127.0.0.1".parse().unwrap()),
                        dst_ip,
                        dst_ip_scope,
                        remote_dst: "example.test".to_owned(),
                        ..Default::default()
                    },
                    chains: vec!["DIRECT".to_owned()],
                    provider_chains: Vec::new(),
                    rule: "Match".to_owned(),
                    rule_payload: String::new(),
                    initial_upload: 0,
                    initial_download: 0,
                    push_to_manager: true,
                })
                .info()
                .unwrap()
        });

        let mut expected = serde_json::to_value(&connections).unwrap();
        expected[0]["metadata"]["destinationIP"] = "fe80::222%scope-src".into();
        assert_eq!(snapshot_connections(&connections).unwrap(), expected);
        assert_eq!(snapshot_connections(&[]).unwrap(), Value::Null);
        assert_eq!(manager.close_all(), connections.len());
    }
}
