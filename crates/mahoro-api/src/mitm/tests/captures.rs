use std::io::Write;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes, to_bytes};
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use flate2::Compression;
use flate2::write::GzEncoder;
use mahoro_core::mitm::{CaptureConfig, CaptureEntry, CaptureStatus, CaptureStore, CapturedBody};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

use super::{build_runtime, get_response, patch_response};
use crate::ConfigRuntime;

#[tokio::test]
async fn capture_endpoints_enforce_auth_filter_decode_toggle_and_delete() {
    let (runtime, router) = build_runtime("secret");
    let auth = Some("Bearer secret");

    // 1. Auth enforcement across all capture routes.
    for path in [
        "/mitm/capture/state",
        "/mitm/captures",
        "/mitm/captures/1",
        "/mitm/captures/1/request-body",
        "/mitm/captures/1/response-body",
    ] {
        let (status, _, _) = get_response(&router, path, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "missing auth on {path}");
    }
    let (status, _) = patch_response(
        &router,
        "/mitm/capture/state",
        None,
        json!({ "recording": false }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 2. Disabled state returns enabled:false and 404 on PATCH / detail.
    let (status, _, body) = get_response(&router, "/mitm/capture/state", auth).await;
    assert_eq!(status, StatusCode::OK);
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["enabled"], false);
    let (status, _) = patch_response(
        &router,
        "/mitm/capture/state",
        auth,
        json!({ "recording": false }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // 3. Attach CaptureStore with gzipped JSON entry and binary entry.
    let store = Arc::new(CaptureStore::new(CaptureConfig::default()));
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(br#"{"msg":"hello-capture"}"#).unwrap();
    let gz_bytes = gz.finish().unwrap();

    let id1 = store
        .insert(CaptureEntry {
            host: "api.example.com".to_owned(),
            port: 443,
            is_tls: true,
            method: "POST".to_owned(),
            original_url: "https://api.example.com/v1/chat".to_owned(),
            effective_url: "https://api.example.com/v1/chat".to_owned(),
            request_body: CapturedBody {
                data: Bytes::from_static(b"req-hello"),
                total_bytes: 9,
                truncated: false,
                content_type: Some("text/plain".to_owned()),
                content_encoding: None,
            },
            response_status: Some(200),
            response_body: CapturedBody {
                data: Bytes::from(gz_bytes.clone()),
                total_bytes: gz_bytes.len() as u64,
                truncated: false,
                content_type: Some("application/json".to_owned()),
                content_encoding: Some("gzip".to_owned()),
            },
            status: CaptureStatus::Completed,
            ..CaptureEntry::default()
        })
        .unwrap();

    let id2 = store
        .insert(CaptureEntry {
            host: "cdn.example.com".to_owned(),
            port: 443,
            is_tls: true,
            method: "GET".to_owned(),
            original_url: "https://cdn.example.com/img.bin".to_owned(),
            effective_url: "https://cdn.example.com/img.bin".to_owned(),
            response_status: Some(200),
            response_body: CapturedBody {
                data: Bytes::from_static(&[0x00, 0xFF, 0x42]),
                total_bytes: 3,
                truncated: false,
                content_type: Some("application/octet-stream".to_owned()),
                content_encoding: None,
            },
            short_circuited: true,
            status: CaptureStatus::ShortCircuited,
            ..CaptureEntry::default()
        })
        .unwrap();

    runtime
        .current()
        .tunnel
        .set_capture_store(Some(Arc::clone(&store)));

    // 4. Filter + full-text `q` search across gzipped response body omits raw body blobs.
    let (status, _, body) =
        get_response(&router, "/mitm/captures?q=hello-capture&status=2xx", auth).await;
    assert_eq!(status, StatusCode::OK);
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["total"], 1);
    assert_eq!(parsed["entries"][0]["id"], id1);
    assert!(parsed["entries"][0].get("response_body").is_none());

    // 5. Detail endpoint returns full metadata & body descriptors.
    let (status, _, body) = get_response(&router, &format!("/mitm/captures/{id1}"), auth).await;
    assert_eq!(status, StatusCode::OK);
    let detail: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(detail["id"], id1);
    assert_eq!(detail["response_body"]["content_encoding"], "gzip");

    // 6. Response body raw vs `?decode=true` vs `?format=base64`.
    let (status, headers, raw_body) = get_response(
        &router,
        &format!("/mitm/captures/{id1}/response-body"),
        auth,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_ENCODING], "gzip");
    assert_eq!(raw_body, gz_bytes);

    let (status, headers, decoded_body) = get_response(
        &router,
        &format!("/mitm/captures/{id1}/response-body?decode=true"),
        auth,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers.get(header::CONTENT_ENCODING).is_none());
    assert_eq!(decoded_body, br#"{"msg":"hello-capture"}"#);

    let (status, _, b64_json) = get_response(
        &router,
        &format!("/mitm/captures/{id2}/response-body?format=base64"),
        auth,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let parsed: Value = serde_json::from_slice(&b64_json).unwrap();
    assert_eq!(parsed["encoding"], "base64");
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(parsed["data"].as_str().unwrap())
            .unwrap(),
        vec![0x00, 0xFF, 0x42]
    );

    let (status, _, req_body) =
        get_response(&router, &format!("/mitm/captures/{id1}/request-body"), auth).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(req_body, b"req-hello");

    // 7. PATCH /mitm/capture/state toggles recording live.
    let (status, body) = patch_response(
        &router,
        "/mitm/capture/state",
        auth,
        json!({ "recording": false }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["recording"], false);
    assert!(!store.is_recording());

    // 8. DELETE single entry and DELETE all entries.
    let del_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/mitm/captures/{id1}"))
                .header(header::AUTHORIZATION, "Bearer secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);
    assert!(store.get(id1).is_none());

    let clear_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/mitm/captures")
                .header(header::AUTHORIZATION, "Bearer secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(clear_resp.status(), StatusCode::NO_CONTENT);
    assert_eq!(store.state().entry_count, 0);
}

#[tokio::test]
async fn capture_stream_websocket_delivers_filtered_live_events() {
    let (runtime, router) = build_runtime("ws-secret");
    let store = Arc::new(CaptureStore::new(CaptureConfig::default()));
    runtime
        .current()
        .tunnel
        .set_capture_store(Some(Arc::clone(&store)));

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let mut tcp = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET /mitm/captures/stream?host=api.live.test&token=ws-secret HTTP/1.1\r\n\
         Host: 127.0.0.1:{}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n",
        addr.port()
    );
    tcp.write_all(req.as_bytes()).await.unwrap();
    tcp.flush().await.unwrap();

    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        tokio::time::timeout(Duration::from_secs(2), tcp.read_exact(&mut b))
            .await
            .unwrap()
            .unwrap();
        head.push(b[0]);
    }
    let head_str = std::str::from_utf8(&head).unwrap();
    assert!(head_str.starts_with("HTTP/1.1 101"), "{head_str}");

    // Give the upgraded WS handler a brief moment to subscribe.
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Unmatched host should be filtered out; matched host should arrive as a WS text frame.
    store.insert(CaptureEntry {
        host: "other.test".to_owned(),
        original_url: "https://other.test/skip".to_owned(),
        status: CaptureStatus::Completed,
        ..CaptureEntry::default()
    });
    let matched_id = store
        .insert(CaptureEntry {
            host: "api.live.test".to_owned(),
            original_url: "https://api.live.test/live".to_owned(),
            status: CaptureStatus::Completed,
            ..CaptureEntry::default()
        })
        .unwrap();

    // Read single unmasked server->client WS text frame.
    let mut hdr = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(2), tcp.read_exact(&mut hdr))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(hdr[0] & 0x0F, 1, "expected text frame");
    let len_code = hdr[1] & 0x7F;
    let payload_len = match len_code {
        126 => {
            let mut ext = [0u8; 2];
            tcp.read_exact(&mut ext).await.unwrap();
            usize::from(u16::from_be_bytes(ext))
        }
        n => usize::from(n),
    };
    let mut payload = vec![0u8; payload_len];
    tcp.read_exact(&mut payload).await.unwrap();
    let msg: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(msg["type"], "completed");
    assert_eq!(msg["entry"]["id"], matched_id);
    assert_eq!(msg["entry"]["host"], "api.live.test");

    server.abort();
}

#[tokio::test]
async fn har_export_endpoints_enforce_auth_headers_selection_and_redaction() {
    let (runtime, router) = build_runtime("har-secret");
    let auth = Some("Bearer har-secret");

    // Auth enforcement.
    let (status, _, _) = get_response(&router, "/mitm/captures/har", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let store = Arc::new(CaptureStore::new(CaptureConfig::default()));
    let id1 = store
        .insert(CaptureEntry {
            host: "har.test".to_owned(),
            method: "GET".to_owned(),
            original_url: "https://har.test/one".to_owned(),
            effective_url: "https://har.test/one".to_owned(),
            request_headers: vec![
                ("authorization".to_owned(), "Bearer raw-jwt".to_owned()),
                ("cookie".to_owned(), "sid=cookie-secret".to_owned()),
                ("x-safe".to_owned(), "keep-me".to_owned()),
            ],
            response_status: Some(200),
            response_headers: vec![(
                "set-cookie".to_owned(),
                "tok=resp-secret; HttpOnly".to_owned(),
            )],
            response_body: CapturedBody {
                data: Bytes::from_static(b"entry-one"),
                total_bytes: 9,
                truncated: false,
                content_type: Some("text/plain".to_owned()),
                content_encoding: None,
            },
            status: CaptureStatus::Completed,
            ..CaptureEntry::default()
        })
        .unwrap();
    let id2 = store
        .insert(CaptureEntry {
            host: "har.test".to_owned(),
            method: "GET".to_owned(),
            original_url: "https://har.test/two".to_owned(),
            effective_url: "https://har.test/two".to_owned(),
            response_status: Some(200),
            response_body: CapturedBody {
                data: Bytes::from_static(b"entry-two"),
                total_bytes: 9,
                truncated: false,
                content_type: Some("text/plain".to_owned()),
                content_encoding: None,
            },
            status: CaptureStatus::Completed,
            ..CaptureEntry::default()
        })
        .unwrap();
    runtime.current().tunnel.set_capture_store(Some(store));

    // GET /mitm/captures/har?redact=true
    let (status, headers, body) =
        get_response(&router, "/mitm/captures/har?redact=true", auth).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers[header::CONTENT_DISPOSITION],
        "attachment; filename=\"mahoro-capture.har\""
    );
    let text = std::str::from_utf8(&body).unwrap();
    assert!(!text.contains("raw-jwt"));
    assert!(!text.contains("cookie-secret"));
    assert!(!text.contains("resp-secret"));
    assert!(text.contains("keep-me"));
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["log"]["version"], "1.2");
    assert_eq!(parsed["log"]["entries"].as_array().unwrap().len(), 2);

    // POST /mitm/captures/har with explicit ids[] selects only id2.
    let post_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mitm/captures/har")
                .header(header::AUTHORIZATION, "Bearer har-secret")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "ids": [id2], "redact": true }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_resp.status(), StatusCode::OK);
    let post_body = to_bytes(post_resp.into_body(), usize::MAX).await.unwrap();
    let post_har: Value = serde_json::from_slice(&post_body).unwrap();
    let entries = post_har["log"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["request"]["url"], "https://har.test/two");
    let _ = id1;
}
