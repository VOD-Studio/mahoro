use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use mahoro_common::metadata::Metadata;
use mahoro_core::config::{RawConfig, RawMitm};
use mahoro_core::mitm::{CaptureConfig, CaptureEntry, CaptureStatus, CaptureStore};
use mahoro_core::tunnel::Tunnel;
use mahoro_outbound::adapter::{
    BoxFuture, BoxedStream, DelayHistory, DialContext, ProxyAdapter, ProxyType,
};
use mahoro_tls::ca::build_server_config;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

use super::SwappableRuntime;
use crate::{Controller, RunningConfig};

#[tokio::test]
async fn replay_endpoints_enforce_auth_routing_overrides_timeout_and_size_caps() {
    struct RecordingReplayProxy {
        name: String,
        target: SocketAddr,
        dials: Arc<AtomicUsize>,
        all_skip_mitm: Arc<AtomicBool>,
    }

    impl ProxyAdapter for RecordingReplayProxy {
        fn name(&self) -> &str {
            &self.name
        }

        fn proxy_type(&self) -> ProxyType {
            ProxyType::Direct
        }

        fn support_udp(&self) -> bool {
            false
        }

        fn record_delay(&self, _: u16) {}

        fn delay_history(&self) -> Vec<DelayHistory> {
            Vec::new()
        }

        fn dial_tcp<'a>(
            &'a self,
            metadata: &'a Metadata,
            _ctx: &'a DialContext,
        ) -> BoxFuture<'a, io::Result<BoxedStream>> {
            self.dials.fetch_add(1, Ordering::SeqCst);
            if !metadata.skip_mitm {
                self.all_skip_mitm.store(false, Ordering::SeqCst);
            }
            let addr = self.target;
            Box::pin(async move {
                let s = TcpStream::connect(addr).await?;
                Ok(Box::new(s) as BoxedStream)
            })
        }
    }

    // Spawn loopback HTTPS origin supporting normal echo, oversized body, and stalled timeout.
    let cert = rcgen::generate_simple_self_signed(vec!["replay.test".to_owned()]).unwrap();
    let cert_pem = cert.cert.pem();
    let server_cfg = build_server_config(
        cert_pem.as_bytes(),
        cert.signing_key.serialize_pem().as_bytes(),
        vec![b"http/1.1".to_vec()],
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let origin_addr = listener.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = vec![0u8; 8192];
                let Ok(n) = tls.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let text = String::from_utf8_lossy(&buf[..n]);
                let first_line = text.lines().next().unwrap_or("");
                if first_line.contains("/slow") {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    return;
                }
                if first_line.contains("/huge") {
                    let payload = vec![b'H'; 4096];
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = tls.write_all(head.as_bytes()).await;
                    let _ = tls.write_all(&payload).await;
                    let _ = tls.shutdown().await;
                    return;
                }
                let hdr_tag = text
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("x-replay-tag").then(|| v.trim())
                    })
                    .unwrap_or("");
                let body_part = text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                let out = format!("{first_line}|tag={hdr_tag}|body={body_part}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    out.len(),
                    out
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });

    let mut raw = RawConfig {
        secret: "replay-secret".to_owned(),
        mitm: RawMitm {
            client_fingerprint: "none".to_owned(),
            ..RawMitm::default()
        },
        ..Default::default()
    };
    raw.tls.custom_certificates.push(cert_pem);
    let tunnel = Tunnel::from_raw_config(&raw, None).unwrap();

    let direct_dials = Arc::new(AtomicUsize::new(0));
    let all_skip = Arc::new(AtomicBool::new(true));
    let custom_dials = Arc::new(AtomicUsize::new(0));
    tunnel.insert_proxy(Arc::new(RecordingReplayProxy {
        name: "DIRECT".to_owned(),
        target: origin_addr,
        dials: Arc::clone(&direct_dials),
        all_skip_mitm: Arc::clone(&all_skip),
    }));
    tunnel.insert_proxy(Arc::new(RecordingReplayProxy {
        name: "CUSTOM_OUT".to_owned(),
        target: origin_addr,
        dials: Arc::clone(&custom_dials),
        all_skip_mitm: Arc::clone(&all_skip),
    }));

    let store = Arc::new(CaptureStore::new(CaptureConfig::default()));
    let orig_id = store
        .insert(CaptureEntry {
            host: "replay.test".to_owned(),
            port: origin_addr.port(),
            is_tls: true,
            method: "GET".to_owned(),
            original_url: format!("https://replay.test:{}/orig", origin_addr.port()),
            effective_url: format!("https://replay.test:{}/orig", origin_addr.port()),
            request_headers: vec![("x-replay-tag".to_owned(), "initial".to_owned())],
            status: CaptureStatus::Completed,
            ..CaptureEntry::default()
        })
        .unwrap();
    tunnel.set_capture_store(Some(Arc::clone(&store)));

    let runtime = Arc::new(SwappableRuntime(RwLock::new(RunningConfig {
        raw: Arc::new(raw),
        tunnel,
    })));
    let router = Controller::new(runtime).router();
    let auth = Some("Bearer replay-secret");

    async fn post_json(
        router: &axum::Router,
        uri: &str,
        auth: Option<&str>,
        body: Value,
    ) -> (StatusCode, Vec<u8>) {
        let mut req = Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(tok) = auth {
            req = req.header(header::AUTHORIZATION, tok);
        }
        let resp = router
            .clone()
            .oneshot(req.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        (status, bytes)
    }

    // 1. Auth required on both replay routes.
    for path in [
        format!("/mitm/captures/{orig_id}/replay"),
        "/mitm/replay".to_owned(),
    ] {
        let (status, _) = post_json(&router, &path, None, json!({})).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "missing auth on {path}");
    }

    // 2. Replay captured entry with overrides (`method`, `headers`, `body`, explicit `proxy`).
    let (status, body) = post_json(
        &router,
        &format!("/mitm/captures/{orig_id}/replay"),
        auth,
        json!({
            "method": "POST",
            "headers": { "X-Replay-Tag": "edited" },
            "body": "hello-replay",
            "proxy": "CUSTOM_OUT"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["status"], 200);
    assert_eq!(
        parsed["body"],
        "POST /orig HTTP/1.1|tag=edited|body=hello-replay"
    );
    let new_capture_id = parsed["capture_id"].as_u64().expect("recorded replay");
    assert_ne!(new_capture_id, orig_id);
    assert_eq!(
        store.get(new_capture_id).unwrap().replayed_from,
        Some(orig_id)
    );
    assert_eq!(custom_dials.load(Ordering::SeqCst), 1);
    assert!(all_skip.load(Ordering::SeqCst));

    // 3. Standalone replay enforces `max_body_size` truncation cleanly.
    let (status, body) = post_json(
        &router,
        "/mitm/replay",
        auth,
        json!({
            "method": "GET",
            "url": format!("https://replay.test:{}/huge", origin_addr.port()),
            "max_body_size": 128,
            "proxy": "DIRECT"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["truncated"], true);
    assert_eq!(parsed["body"].as_str().unwrap().len(), 128);
    assert_eq!(direct_dials.load(Ordering::SeqCst), 1);

    // 4. Stalled origin triggers 504 Gateway Timeout promptly under `timeout_ms`.
    let (status, _) = post_json(
        &router,
        "/mitm/replay",
        auth,
        json!({
            "method": "GET",
            "url": format!("https://replay.test:{}/slow", origin_addr.port()),
            "timeout_ms": 150,
            "proxy": "DIRECT"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);

    // 5. Missing capture ID returns 404; unknown proxy returns 400.
    let (status, _) = post_json(&router, "/mitm/captures/999999/replay", auth, json!({})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = post_json(
        &router,
        "/mitm/replay",
        auth,
        json!({
            "url": format!("https://replay.test:{}/orig", origin_addr.port()),
            "proxy": "NO_SUCH_PROXY"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    origin_task.abort();
}
