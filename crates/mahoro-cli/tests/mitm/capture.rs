use std::io::{self, Write as _};
use std::net::Ipv4Addr;
use std::time::Duration;

use flate2::Compression;
use flate2::write::GzEncoder;
use mahoro_mitm::ca::RootCa;
use mahoro_tls::ca::build_server_config;
use rustls::pki_types::ServerName;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

use crate::common::{
    build_tls_connector, ctrl_request, http_connect_tunnel, parse_http_response, reserve_tcp_port,
    spawn_daemon_with_logs, wait_ports_ready,
};

#[tokio::test]
async fn live_daemon_m3_capture_ws_stream_search_replay_har_and_hot_reload() {
    async fn https_via_connect(
        proxy_port: u16,
        host: &str,
        origin_port: u16,
        path: &str,
        extra_headers: &[(&str, &str)],
        trusted_ca_pem: &str,
    ) -> io::Result<(u16, Vec<u8>)> {
        let stream = http_connect_tunnel(proxy_port, host, origin_port).await?;
        let connector = build_tls_connector(trusted_ca_pem, true, true);
        let sni = ServerName::try_from(host.to_owned()).unwrap();
        let mut tls = connector.connect(sni, stream).await?;
        let mut req =
            format!("GET {path} HTTP/1.1\r\nHost: {host}:{origin_port}\r\nConnection: close\r\n");
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        tls.write_all(req.as_bytes()).await?;
        tls.flush().await?;
        let mut raw = Vec::new();
        let _ = tls.read_to_end(&mut raw).await?;
        let (status, _, body) = parse_http_response(&raw)?;
        Ok((status, body))
    }

    // Spawn HTTPS origin echoing X-Mode header inside a gzipped JSON response + Set-Cookie.
    let origin_cert = rcgen::generate_simple_self_signed(vec!["cap.m3.test".to_owned()]).unwrap();
    let server_cfg = build_server_config(
        origin_cert.cert.pem().as_bytes(),
        origin_cert.signing_key.serialize_pem().as_bytes(),
        vec![b"http/1.1".to_vec()],
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);
    let tls_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let tls_origin_port = tls_listener.local_addr().unwrap().port();
    let tls_origin_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = tls_listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let n = tls.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let text = String::from_utf8_lossy(&buf[..n]);
                let mode = text
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("x-mode").then(|| v.trim())
                    })
                    .unwrap_or("default");
                let json_body = format!(r#"{{"needle":"m3-magic","mode":"{mode}"}}"#);
                let mut gz = GzEncoder::new(Vec::new(), Compression::default());
                gz.write_all(json_body.as_bytes()).unwrap();
                let gz_bytes = gz.finish().unwrap();
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nSet-Cookie: sid=resp-cookie-secret; Path=/; HttpOnly\r\nX-Origin-Ok: yes\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    gz_bytes.len()
                );
                let _ = tls.write_all(head.as_bytes()).await;
                let _ = tls.write_all(&gz_bytes).await;
                let _ = tls.shutdown().await;
            });
        }
    });

    // Spawn plaintext HTTP origin.
    let plain_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let plain_origin_port = plain_listener.local_addr().unwrap().port();
    let plain_origin_task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = plain_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                if tcp.read(&mut buf).await.unwrap_or(0) == 0 {
                    return;
                }
                let body = "plaintext-captured";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = tcp.write_all(resp.as_bytes()).await;
                let _ = tcp.shutdown().await;
            });
        }
    });

    let work = tempfile::tempdir().unwrap();
    let home = work.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let ca = RootCa::generate().unwrap();
    let ca_cert = work.path().join("ca.crt");
    let ca_key = work.path().join("ca.key");
    ca.write_to_files(&ca_cert, &ca_key, false).unwrap();

    let ctrl_port = reserve_tcp_port();
    let proxy_port = reserve_tcp_port();

    let make_yaml = |capture_block: &str| {
        format!(
            concat!(
                "mixed-port: {proxy_port}\n",
                "mode: direct\n",
                "external-controller: 127.0.0.1:{ctrl_port}\n",
                "secret: m3-secret\n",
                "hosts:\n",
                "  'cap.m3.test': 127.0.0.1\n",
                "  'plain.m3.test': 127.0.0.1\n",
                "mitm:\n",
                "  enable: true\n",
                "  ca-cert: {ca_cert}\n",
                "  ca-key: {ca_key}\n",
                "  skip-cert-verify: true\n",
                "  client-fingerprint: none\n",
                "  hostname:\n",
                "    - 'cap.m3.test'\n",
                "  ports:\n",
                "    - {tls_origin_port}\n",
                "http-engine:\n",
                "  enable: true\n",
                "  hostname:\n",
                "    - 'plain.m3.test'\n",
                "  ports:\n",
                "    - {plain_origin_port}\n",
                "rewrite:\n",
                "  - id: ad-block\n",
                "    tag: ads\n",
                "    match: '^https://cap\\.m3\\.test(?::\\d+)?/ad$'\n",
                "    action: reject-dict\n",
                "{capture_block}",
            ),
            proxy_port = proxy_port,
            ctrl_port = ctrl_port,
            ca_cert = ca_cert.display(),
            ca_key = ca_key.display(),
            tls_origin_port = tls_origin_port,
            plain_origin_port = plain_origin_port,
            capture_block = capture_block,
        )
    };

    let cfg_path = work.path().join("config.yaml");
    std::fs::write(
        &cfg_path,
        make_yaml(concat!(
            "capture:\n",
            "  enable: true\n",
            "  max-entries: 100\n",
            "  max-memory: '16MB'\n",
            "  max-body-size: '256KB'\n",
            "  redact-headers:\n",
            "    - X-Custom-Secret\n",
        )),
    )
    .unwrap();

    let (_daemon, log_rx) = spawn_daemon_with_logs(&home, &cfg_path);
    wait_ports_ready(&[ctrl_port, proxy_port], &log_rx).await;

    let auth = Some("Bearer m3-secret");

    // 1. Connect live WebSocket stream to `/mitm/captures/stream`.
    let mut ws_tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, ctrl_port))
        .await
        .unwrap();
    let ws_req = format!(
        "GET /mitm/captures/stream?token=m3-secret HTTP/1.1\r\n\
         Host: 127.0.0.1:{ctrl_port}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    ws_tcp.write_all(ws_req.as_bytes()).await.unwrap();
    ws_tcp.flush().await.unwrap();
    let mut ws_head = Vec::new();
    let mut one = [0u8; 1];
    while !ws_head.ends_with(b"\r\n\r\n") {
        ws_tcp.read_exact(&mut one).await.unwrap();
        ws_head.push(one[0]);
    }
    assert!(ws_head.starts_with(b"HTTP/1.1 101"));
    tokio::time::sleep(Duration::from_millis(30)).await;

    // 2. Send HTTPS MITM request with credentials + gzipped response, short-circuited ad, and plaintext HTTP.
    let (status, _) = https_via_connect(
        proxy_port,
        "cap.m3.test",
        tls_origin_port,
        "/data?q=1",
        &[
            ("Authorization", "Bearer super-secret-jwt"),
            ("Cookie", "session=client-cookie-secret"),
            ("X-Custom-Secret", "custom-stored-secret"),
            ("X-Mode", "initial"),
        ],
        ca.cert_pem(),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);

    let (status, body) = https_via_connect(
        proxy_port,
        "cap.m3.test",
        tls_origin_port,
        "/ad",
        &[],
        ca.cert_pem(),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, b"{}");

    // Plaintext HTTP via proxy.
    let mut plain_stream = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy_port))
        .await
        .unwrap();
    let plain_req = format!(
        "GET http://plain.m3.test:{plain_origin_port}/plain HTTP/1.1\r\nHost: plain.m3.test:{plain_origin_port}\r\nConnection: close\r\n\r\n"
    );
    plain_stream.write_all(plain_req.as_bytes()).await.unwrap();
    let mut plain_raw = Vec::new();
    let _ = plain_stream.read_to_end(&mut plain_raw).await.unwrap();
    assert!(
        String::from_utf8_lossy(&plain_raw).ends_with("plaintext-captured"),
        "{}",
        String::from_utf8_lossy(&plain_raw)
    );

    // 3. Verify live WS stream received at least one valid JSON capture event frame.
    let mut ws_frame_hdr = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(3), ws_tcp.read_exact(&mut ws_frame_hdr))
        .await
        .expect("WS capture event arrived")
        .unwrap();
    assert_eq!(ws_frame_hdr[0] & 0x0F, 1);
    let len_code = ws_frame_hdr[1] & 0x7F;
    let payload_len = match len_code {
        126 => {
            let mut ext = [0u8; 2];
            ws_tcp.read_exact(&mut ext).await.unwrap();
            usize::from(u16::from_be_bytes(ext))
        }
        n => usize::from(n),
    };
    let mut ws_payload = vec![0u8; payload_len];
    ws_tcp.read_exact(&mut ws_payload).await.unwrap();
    let ws_json: Value = serde_json::from_slice(&ws_payload).unwrap();
    assert!(ws_json["type"].is_string());
    assert!(ws_json["entry"]["id"].is_u64());
    drop(ws_tcp);

    // 4. Full-text search across gzipped response body finds `/data?q=1`.
    let data_id = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let (status, _, body) =
                ctrl_request(ctrl_port, "GET", "/mitm/captures?q=m3-magic", auth, None).await;
            assert_eq!(status, 200);
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            if parsed["total"] == 1 {
                break parsed["entries"][0]["id"].as_u64().unwrap();
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .expect("gzipped entry indexed");

    // Storage-time redact-headers scrubbed X-Custom-Secret already in detail view.
    let (status, _, body) = ctrl_request(
        ctrl_port,
        "GET",
        &format!("/mitm/captures/{data_id}"),
        auth,
        None,
    )
    .await;
    assert_eq!(status, 200);
    let detail_str = std::str::from_utf8(&body).unwrap();
    assert!(!detail_str.contains("custom-stored-secret"));
    assert!(detail_str.contains("[REDACTED]"));

    // Short-circuited ad entry recorded with rule tag `ads`.
    let (status, _, body) = ctrl_request(
        ctrl_port,
        "GET",
        "/mitm/captures?short_circuited=true",
        auth,
        None,
    )
    .await;
    assert_eq!(status, 200);
    let sc: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(sc["total"], 1);
    assert_eq!(sc["entries"][0]["rule_tags"], json!(["ads"]));

    // 5. Replay `/data?q=1` with edited `X-Mode: replayed` header -> records `replayed_from`.
    let replay_payload = serde_json::to_vec(&json!({
        "headers": { "X-Mode": "replayed" }
    }))
    .unwrap();
    let (status, _, body) = ctrl_request(
        ctrl_port,
        "POST",
        &format!("/mitm/captures/{data_id}/replay"),
        auth,
        Some(&replay_payload),
    )
    .await;
    assert_eq!(
        status,
        200,
        "replay failed: {}",
        String::from_utf8_lossy(&body)
    );
    let replay_json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(replay_json["status"], 200);
    let replayed_id = replay_json["capture_id"].as_u64().unwrap();
    let (status, _, rep_body) = ctrl_request(
        ctrl_port,
        "GET",
        &format!("/mitm/captures/{replayed_id}/response-body?decode=true"),
        auth,
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert!(
        std::str::from_utf8(&rep_body)
            .unwrap()
            .contains(r#""mode":"replayed""#)
    );

    // 6. HAR 1.2 export with `?redact=true` validates structure, decoded text, and zero secret leaks.
    let (status, headers, har_bytes) = ctrl_request(
        ctrl_port,
        "GET",
        "/mitm/captures/har?redact=true",
        auth,
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        headers["content-disposition"],
        "attachment; filename=\"mahoro-capture.har\""
    );
    let har_str = std::str::from_utf8(&har_bytes).unwrap();
    for secret in [
        "super-secret-jwt",
        "client-cookie-secret",
        "resp-cookie-secret",
        "custom-stored-secret",
    ] {
        assert!(!har_str.contains(secret), "secret {secret} leaked in HAR");
    }
    assert!(
        har_str.contains("m3-magic"),
        "expected decoded gzip text in HAR"
    );
    assert!(
        har_str.contains("yes"),
        "non-sensitive X-Origin-Ok preserved"
    );
    let har_val: Value = serde_json::from_slice(&har_bytes).unwrap();
    assert_eq!(har_val["log"]["version"], "1.2");
    assert_eq!(har_val["log"]["creator"]["name"], "Mahoro");
    assert!(har_val["log"]["entries"].as_array().unwrap().len() >= 4);

    // 7. PUT /configs hot-reload disables capture cleanly and omits `capture` from GET /configs.
    let disable_reload = serde_json::to_vec(&json!({ "payload": make_yaml("") })).unwrap();
    let (status, _, body) = ctrl_request(
        ctrl_port,
        "PUT",
        "/configs?force=true",
        auth,
        Some(&disable_reload),
    )
    .await;
    assert_eq!(
        status,
        204,
        "disable capture reload failed: {}",
        String::from_utf8_lossy(&body)
    );
    let (status, _, body) = ctrl_request(ctrl_port, "GET", "/mitm/capture/state", auth, None).await;
    assert_eq!(status, 200);
    let state_json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(state_json["enabled"], false);

    let (status, _, body) = ctrl_request(ctrl_port, "GET", "/configs", auth, None).await;
    assert_eq!(status, 200);
    let configs: Value = serde_json::from_slice(&body).unwrap();
    assert!(configs.get("capture").is_none());

    tls_origin_task.abort();
    plain_origin_task.abort();
}
