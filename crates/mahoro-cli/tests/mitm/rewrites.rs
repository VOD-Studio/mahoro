use std::collections::HashMap;
use std::io::{self, Write as _};
use std::net::Ipv4Addr;
use std::process::Command;
use std::sync::Arc;

use flate2::Compression;
use flate2::write::GzEncoder;
use mahoro_mitm::ca::{DEFAULT_CA_CERT_FILENAME, RootCa};
use mahoro_mitm::rewrite::TINY_GIF_1X1;
use mahoro_tls::ca::build_server_config;
use rustls::pki_types::ServerName;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

use crate::common::{
    bin, build_tls_connector, ctrl_request, http_connect_tunnel, parse_http_response,
    reserve_tcp_port, spawn_daemon_with_logs, wait_ports_ready,
};

#[tokio::test]
async fn live_daemon_m2_https_plaintext_rewrites_map_local_controller_and_hot_reload() {
    async fn https_via_connect(
        proxy_port: u16,
        host: &str,
        origin_port: u16,
        path: &str,
        trusted_ca_pem: &str,
    ) -> io::Result<(u16, HashMap<String, String>, Vec<u8>)> {
        let stream = http_connect_tunnel(proxy_port, host, origin_port).await?;
        let connector = build_tls_connector(trusted_ca_pem, true, true);
        let sni = ServerName::try_from(host.to_owned()).unwrap();
        let mut tls = connector.connect(sni, stream).await?;
        let host_hdr = if origin_port == 443 {
            host.to_owned()
        } else {
            format!("{host}:{origin_port}")
        };
        let req = format!("GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n");
        tls.write_all(req.as_bytes()).await?;
        tls.flush().await?;
        let mut raw = Vec::new();
        let _ = tls.read_to_end(&mut raw).await?;
        parse_http_response(&raw)
    }

    async fn http_plain_via_proxy(
        proxy_port: u16,
        host: &str,
        origin_port: u16,
        path: &str,
    ) -> (u16, Vec<u8>) {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy_port))
            .await
            .expect("connect proxy");
        let req = format!(
            "GET http://{host}:{origin_port}{path} HTTP/1.1\r\nHost: {host}:{origin_port}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw).await.unwrap();
        let (status, _, body) = parse_http_response(&raw).expect("plain HTTP response delimiter");
        (status, body)
    }

    // Spawn HTTPS origin returning gzipped JSON body.
    let origin_cert = rcgen::generate_simple_self_signed(vec!["app.m2.test".to_owned()]).unwrap();
    let server_cfg = build_server_config(
        origin_cert.cert.pem().as_bytes(),
        origin_cert.signing_key.serialize_pem().as_bytes(),
        vec![b"http/1.1".to_vec()],
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);
    let tls_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let tls_origin_port = tls_listener.local_addr().unwrap().port();
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(br#"{"plan":"free","ads":true}"#).unwrap();
    let gz_body = Arc::new(gz.finish().unwrap());
    let gz_body_bg = Arc::clone(&gz_body);
    let tls_origin_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = tls_listener.accept().await {
            let acceptor = acceptor.clone();
            let gz_body = Arc::clone(&gz_body_bg);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                if tls.read(&mut buf).await.unwrap_or(0) == 0 {
                    return;
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nETag: \"v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    gz_body.len()
                );
                let _ = tls.write_all(head.as_bytes()).await;
                let _ = tls.write_all(&gz_body).await;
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
                let body = "plain-origin-value";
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

    // Local file fixture for Map Local.
    let mock_file = home.join("profile.json");
    std::fs::write(&mock_file, r#"{"mocked":true}"#).unwrap();

    // Prepare CA on disk outside `-d` so we can verify phase 1 (`mitm.enable: false`) writes zero CA files in `-d`.
    let ca = RootCa::generate().unwrap();
    let ca_cert = work.path().join("ca.crt");
    let ca_key = work.path().join("ca.key");
    ca.write_to_files(&ca_cert, &ca_key, false).unwrap();

    let ctrl_port = reserve_tcp_port();
    let proxy_port = reserve_tcp_port();

    // Phase 1: start with ONLY plaintext `http-engine:` (mitm.enable: false -> zero CA files in `-d`).
    let phase1_yaml = format!(
        concat!(
            "mixed-port: {proxy_port}\n",
            "mode: direct\n",
            "external-controller: 127.0.0.1:{ctrl_port}\n",
            "secret: m2-secret\n",
            "hosts:\n",
            "  'plain.m2.test': 127.0.0.1\n",
            "  'app.m2.test': 127.0.0.1\n",
            "http-engine:\n",
            "  enable: true\n",
            "  hostname:\n",
            "    - 'plain.m2.test'\n",
            "  ports:\n",
            "    - {plain_origin_port}\n",
            "rewrite:\n",
            "  - id: plain-body\n",
            "    name: Plain Rewrite\n",
            "    tag: plain\n",
            "    match: '^http://plain\\.m2\\.test(?::\\d+)?/hello$'\n",
            "    action: response-body\n",
            "    pattern: 'plain-origin-value'\n",
            "    replacement: 'plain-rewritten-value'\n",
        ),
        proxy_port = proxy_port,
        ctrl_port = ctrl_port,
        plain_origin_port = plain_origin_port,
    );
    let cfg_path = work.path().join("config.yaml");
    std::fs::write(&cfg_path, &phase1_yaml).unwrap();

    // `mahoro -t` succeeds with zero extra files in `-d`.
    let test_out = Command::new(bin())
        .args(["-t", "-d"])
        .arg(&home)
        .arg("-f")
        .arg(&cfg_path)
        .output()
        .unwrap();
    assert!(
        test_out.status.success(),
        "mahoro -t failed: {}",
        String::from_utf8_lossy(&test_out.stderr)
    );
    assert!(!home.join(DEFAULT_CA_CERT_FILENAME).exists());

    // Start live daemon.
    let (_daemon, log_rx) = spawn_daemon_with_logs(&home, &cfg_path);
    wait_ports_ready(&[ctrl_port, proxy_port], &log_rx).await;

    let auth = Some("Bearer m2-secret");

    // Verify no Root CA was created on disk when `mitm.enable: false`.
    assert!(!home.join(DEFAULT_CA_CERT_FILENAME).exists());

    // Verify GET /configs omits mitm / http-engine / rewrite / map-local (Mihomo parity).
    let (status, _, body) = ctrl_request(ctrl_port, "GET", "/configs", auth, None).await;
    assert_eq!(status, 200);
    let configs: Value = serde_json::from_slice(&body).unwrap();
    for key in ["mitm", "http-engine", "rewrite", "map-local"] {
        assert!(configs.get(key).is_none(), "unexpected {key} in /configs");
    }

    // Verify auth enforcement on /mitm/rewrites.
    let (status, _, _) = ctrl_request(ctrl_port, "GET", "/mitm/rewrites", None, None).await;
    assert_eq!(status, 401);

    // Phase 1 live traffic: plaintext HTTP rewrite works with `mitm.enable: false`.
    let (status, body) =
        http_plain_via_proxy(proxy_port, "plain.m2.test", plain_origin_port, "/hello").await;
    assert_eq!(status, 200);
    assert_eq!(body, b"plain-rewritten-value");

    // Verify live hit count incremented to 1, then disable via PATCH /mitm/rewrites.
    let (status, _, body) = ctrl_request(ctrl_port, "GET", "/mitm/rewrites", auth, None).await;
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["rules"][0]["id"], "plain-body");
    assert_eq!(parsed["rules"][0]["hits"], 1);

    let patch_body = serde_json::to_vec(&json!({ "id": "plain-body", "enabled": false })).unwrap();
    let (status, _, _) = ctrl_request(
        ctrl_port,
        "PATCH",
        "/mitm/rewrites",
        auth,
        Some(&patch_body),
    )
    .await;
    assert_eq!(status, 200);

    // Subsequent plaintext request sees unrewritten origin immediately.
    let (status, body) =
        http_plain_via_proxy(proxy_port, "plain.m2.test", plain_origin_port, "/hello").await;
    assert_eq!(status, 200);
    assert_eq!(body, b"plain-origin-value");

    // Phase 2: PUT /configs?force=true enabling HTTPS MITM + ad-block + gzipped body rewrite + Map Local file.
    let phase2_yaml = format!(
        concat!(
            "mixed-port: {proxy_port}\n",
            "mode: direct\n",
            "external-controller: 127.0.0.1:{ctrl_port}\n",
            "secret: m2-secret\n",
            "hosts:\n",
            "  'plain.m2.test': 127.0.0.1\n",
            "  'app.m2.test': 127.0.0.1\n",
            "mitm:\n",
            "  enable: true\n",
            "  ca-cert: {ca_cert}\n",
            "  ca-key: {ca_key}\n",
            "  skip-cert-verify: true\n",
            "  client-fingerprint: none\n",
            "  hostname:\n",
            "    - 'app.m2.test'\n",
            "  ports:\n",
            "    - {tls_origin_port}\n",
            "http-engine:\n",
            "  request-rules: ['URL-REGEX,/blocked$,REJECT']\n",
            "rewrite:\n",
            "  - id: ad-pixel\n",
            "    tag: ads\n",
            "    match: '^https://app\\.m2\\.test(?::\\d+)?/ad\\.gif$'\n",
            "    action: reject-img\n",
            "  - id: upgrade-plan\n",
            "    tag: patch\n",
            "    match: '^https://app\\.m2\\.test(?::\\d+)?/profile$'\n",
            "    action: response-body\n",
            "    pattern: '\"plan\":\"free\"'\n",
            "    replacement: '\"plan\":\"pro\"'\n",
            "map-local:\n",
            "  - id: mock-file\n",
            "    tag: mocks\n",
            "    match: '^https://app\\.m2\\.test(?::\\d+)?/local$'\n",
            "    path: profile.json\n",
        ),
        proxy_port = proxy_port,
        ctrl_port = ctrl_port,
        ca_cert = ca_cert.display(),
        ca_key = ca_key.display(),
        tls_origin_port = tls_origin_port,
    );
    let reload_body = serde_json::to_vec(&json!({ "payload": phase2_yaml })).unwrap();
    let (status, _, body) = ctrl_request(
        ctrl_port,
        "PUT",
        "/configs?force=true",
        auth,
        Some(&reload_body),
    )
    .await;
    assert_eq!(
        status,
        204,
        "phase2 reload failed: {}",
        String::from_utf8_lossy(&body)
    );

    // 2a. HTTPS MITM ad-block short-circuit (`reject-img` -> exact 43-byte GIF).
    let (status, headers, body) = https_via_connect(
        proxy_port,
        "app.m2.test",
        tls_origin_port,
        "/ad.gif",
        ca.cert_pem(),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert_eq!(headers["content-type"], "image/gif");
    assert_eq!(body.as_slice(), &TINY_GIF_1X1);

    // 2b. HTTPS MITM gzipped JSON response body rewrite with normalized framing headers.
    let (status, headers, body) = https_via_connect(
        proxy_port,
        "app.m2.test",
        tls_origin_port,
        "/profile",
        ca.cert_pem(),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert!(!headers.contains_key("content-encoding"));
    assert!(!headers.contains_key("etag"));
    assert_eq!(body, br#"{"plan":"pro","ads":true}"#);

    // 2c. HTTPS MITM Map Local file serving.
    let (status, headers, body) = https_via_connect(
        proxy_port,
        "app.m2.test",
        tls_origin_port,
        "/local",
        ca.cert_pem(),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert_eq!(headers["content-type"], "application/json");
    assert_eq!(body, br#"{"mocked":true}"#);

    // 2d. Invalid PUT /configs reload returns 400 and rolls back cleanly preserving Phase 2 rules.
    let bad_yaml = format!("{phase2_yaml}  - id: broken\n    match: '([unclosed'\n    body: bad\n");
    let bad_body = serde_json::to_vec(&json!({ "payload": bad_yaml })).unwrap();
    let (status, _, _) = ctrl_request(
        ctrl_port,
        "PUT",
        "/configs?force=true",
        auth,
        Some(&bad_body),
    )
    .await;
    assert_eq!(status, 400);

    // Active rules survived failed reload intact!
    let (status, _, body) = https_via_connect(
        proxy_port,
        "app.m2.test",
        tls_origin_port,
        "/local",
        ca.cert_pem(),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, br#"{"mocked":true}"#);

    let (status, _, body) = ctrl_request(ctrl_port, "GET", "/mitm/rewrites", auth, None).await;
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    let rules = parsed["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 3);
    assert_eq!(
        rules.iter().find(|r| r["id"] == "mock-file").unwrap()["hits"],
        2
    );
    assert_eq!(
        rules.iter().find(|r| r["id"] == "ad-pixel").unwrap()["hits"],
        1
    );
    assert_eq!(
        rules.iter().find(|r| r["id"] == "upgrade-plan").unwrap()["hits"],
        1
    );

    // Request rules can be attached to TLS-only MITM. An invalid candidate
    // cannot replace the current policy; a valid replacement takes effect.
    for (policy, expected_reload, expected_get) in
        [("missing-exit", 400, 403), ("DIRECT", 204, 200)]
    {
        let yaml = phase2_yaml.replace("/blocked$,REJECT", &format!("/blocked$,{policy}"));
        let payload = serde_json::to_vec(&json!({ "payload": yaml })).unwrap();
        let (status, _, _) = ctrl_request(
            ctrl_port,
            "PUT",
            "/configs?force=true",
            auth,
            Some(&payload),
        )
        .await;
        assert_eq!(status, expected_reload);
        let (status, _, _) = https_via_connect(
            proxy_port,
            "app.m2.test",
            tls_origin_port,
            "/blocked",
            ca.cert_pem(),
        )
        .await
        .unwrap();
        assert_eq!(status, expected_get);
    }

    tls_origin_task.abort();
    plain_origin_task.abort();
}
