use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;

use mahoro_mitm::ca::RootCa;
use mahoro_tls::ca::build_server_config;
use rustls::pki_types::ServerName;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::common::{
    build_tls_connector, ctrl_request, http_connect_tunnel, reserve_tcp_port,
    spawn_daemon_with_logs, wait_ports_ready,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_daemon_controller_mitm_api_and_hot_reload() {
    async fn http_connect_https(
        proxy_port: u16,
        host: &str,
        origin_port: u16,
        trusted_ca_pem: &str,
    ) -> io::Result<String> {
        let stream = http_connect_tunnel(proxy_port, host, origin_port).await?;
        let connector = build_tls_connector(trusted_ca_pem, true, true);
        let sni = ServerName::try_from(host.to_owned()).unwrap();
        let mut tls = connector.connect(sni, stream).await?;
        let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        tls.write_all(req.as_bytes()).await?;
        tls.flush().await?;
        let mut resp = Vec::new();
        let _ = tls.read_to_end(&mut resp).await?;
        Ok(String::from_utf8_lossy(&resp).into_owned())
    }

    let origin_cert = rcgen::generate_simple_self_signed(vec![
        "api.example.com".to_owned(),
        "pin.example.com".to_owned(),
    ])
    .unwrap();
    let origin_cert_pem = origin_cert.cert.pem();
    let server_cfg = build_server_config(
        origin_cert_pem.as_bytes(),
        origin_cert.signing_key.serialize_pem().as_bytes(),
        vec![b"http/1.1".to_vec()],
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);
    let origin_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let origin_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = origin_listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                if tls.read(&mut buf).await.unwrap_or(0) == 0 {
                    return;
                }
                let body = b"controller-origin-ok";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.write_all(body).await;
                let _ = tls.shutdown().await;
            });
        }
    });

    let proxy_port = reserve_tcp_port();
    let ctrl_port = reserve_tcp_port();

    let work = tempfile::tempdir().unwrap();
    let home = work.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let ca1 = RootCa::generate().unwrap();
    let ca1_cert = home.join("ca1.crt");
    let ca1_key = home.join("ca1.key");
    ca1.write_to_files(&ca1_cert, &ca1_key, false).unwrap();

    let ca2 = RootCa::generate().unwrap();
    let ca2_cert = home.join("ca2.crt");
    let ca2_key = home.join("ca2.key");
    ca2.write_to_files(&ca2_cert, &ca2_key, false).unwrap();

    let base_yaml = format!(
        concat!(
            "mixed-port: {proxy_port}\n",
            "external-controller: 127.0.0.1:{ctrl_port}\n",
            "secret: ctrl-secret\n",
            "mode: direct\n",
            "hosts:\n",
            "  api.example.com: 127.0.0.1\n",
            "  pin.example.com: 127.0.0.1\n",
        ),
        proxy_port = proxy_port,
        ctrl_port = ctrl_port,
    );
    let cfg_path = home.join("config.yaml");
    std::fs::write(&cfg_path, &base_yaml).unwrap();

    let (_daemon, log_rx) = spawn_daemon_with_logs(&home, &cfg_path);
    wait_ports_ready(&[ctrl_port, proxy_port], &log_rx).await;

    let auth = Some("Bearer ctrl-secret");

    // 1. Auth enforcement on both MITM routes.
    for path in ["/mitm/status", "/mitm/ca"] {
        let (status, _, _) = ctrl_request(ctrl_port, "GET", path, None, None).await;
        assert_eq!(status, 401, "missing auth on {path}");
        let (status, _, _) = ctrl_request(ctrl_port, "GET", path, Some("Bearer wrong"), None).await;
        assert_eq!(status, 401, "wrong auth on {path}");
    }

    // 2. GET /configs omits `mitm` when not configured.
    let (status, _, body) = ctrl_request(ctrl_port, "GET", "/configs", auth, None).await;
    assert_eq!(status, 200);
    let configs: Value = serde_json::from_slice(&body).unwrap();
    assert!(configs.as_object().unwrap().get("mitm").is_none());

    // 3. Initial disabled state.
    let (status, _, body) = ctrl_request(ctrl_port, "GET", "/mitm/status", auth, None).await;
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["enabled"], false);
    assert!(parsed["ca_fingerprint"].is_null());
    assert_eq!(parsed["leaf_cache_size"], 0);
    assert_eq!(parsed["auto_bypass_on_pinning"], false);
    assert_eq!(parsed["pinning_events"], json!([]));
    assert_eq!(parsed["pinning_bypasses"], json!([]));

    let (status, _, _) = ctrl_request(ctrl_port, "GET", "/mitm/ca", auth, None).await;
    assert_eq!(status, 404);

    // 4. PUT /configs?force=true enabling MITM with ca1 + auto-bypass-on-pinning.
    let mitm_yaml = |cert: &std::path::Path, key: &std::path::Path, auto_bypass: bool| {
        format!(
            concat!(
                "{base}",
                "mitm:\n",
                "  enable: true\n",
                "  ca-cert: {cert}\n",
                "  ca-key: {key}\n",
                "  skip-cert-verify: true\n",
                "  client-fingerprint: none\n",
                "  auto-bypass-on-pinning: {auto_bypass}\n",
                "  hostname:\n",
                "    - \"*.example.com\"\n",
                "  ports:\n",
                "    - {origin_port}\n",
            ),
            base = base_yaml,
            cert = cert.display(),
            key = key.display(),
            auto_bypass = auto_bypass,
            origin_port = origin_port,
        )
    };
    let reload_body =
        serde_json::to_vec(&json!({ "payload": mitm_yaml(&ca1_cert, &ca1_key, true) })).unwrap();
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
        "reload failed: {}",
        String::from_utf8_lossy(&body)
    );

    // 5. Verify GET /mitm/ca (PEM & DER) and reject unknown format.
    let (status, headers, body) = ctrl_request(ctrl_port, "GET", "/mitm/ca", auth, None).await;
    assert_eq!(status, 200);
    assert_eq!(headers["content-type"], "application/x-pem-file");
    assert_eq!(body, ca1.cert_pem().as_bytes());
    let pem_str = std::str::from_utf8(&body).unwrap();
    assert!(!pem_str.contains("PRIVATE KEY"));
    assert!(!pem_str.contains(ca1.key_pem()));

    let (status, headers, body) =
        ctrl_request(ctrl_port, "GET", "/mitm/ca?format=der", auth, None).await;
    assert_eq!(status, 200);
    assert_eq!(headers["content-type"], "application/pkix-cert");
    assert_eq!(body, ca1.cert_der());

    let (status, _, _) = ctrl_request(ctrl_port, "GET", "/mitm/ca?format=p12", auth, None).await;
    assert_eq!(status, 400);

    // 6. Trigger intercepted HTTPS traffic + two pinning rejections.
    let resp = tokio::time::timeout(
        Duration::from_secs(5),
        http_connect_https(proxy_port, "api.example.com", origin_port, ca1.cert_pem()),
    )
    .await
    .unwrap()
    .expect("intercepted HTTPS via ca1");
    assert!(resp.ends_with("controller-origin-ok"), "{resp}");

    for _ in 0..2 {
        let res = tokio::time::timeout(
            Duration::from_secs(5),
            http_connect_https(proxy_port, "pin.example.com", origin_port, &origin_cert_pem),
        )
        .await
        .unwrap();
        assert!(res.is_err(), "untrusted client must reject MITM leaf cert");
    }

    let status_json = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (status, _, body) =
                ctrl_request(ctrl_port, "GET", "/mitm/status", auth, None).await;
            assert_eq!(status, 200);
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            if parsed["pinning_events"].as_array().unwrap().len() >= 2
                && !parsed["pinning_bypasses"].as_array().unwrap().is_empty()
            {
                break parsed;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("pinning events and bypass recorded within 5s");
    assert_eq!(status_json["enabled"], true);
    assert_eq!(status_json["ca_fingerprint"], ca1.fingerprint_sha256());
    assert!(status_json["leaf_cache_size"].as_u64().unwrap() >= 1);
    assert_eq!(status_json["auto_bypass_on_pinning"], true);
    assert_eq!(
        status_json["pinning_bypasses"][0]["host"],
        "pin.example.com"
    );

    // 7. Reload with same CA path -> flushes leaf cache and pinning state.
    let reload_same =
        serde_json::to_vec(&json!({ "payload": mitm_yaml(&ca1_cert, &ca1_key, false) })).unwrap();
    let (status, _, _) = ctrl_request(
        ctrl_port,
        "PUT",
        "/configs?force=true",
        auth,
        Some(&reload_same),
    )
    .await;
    assert_eq!(status, 204);
    let (status, _, body) = ctrl_request(ctrl_port, "GET", "/mitm/status", auth, None).await;
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["enabled"], true);
    assert_eq!(parsed["ca_fingerprint"], ca1.fingerprint_sha256());
    assert_eq!(parsed["leaf_cache_size"], 0);
    assert_eq!(parsed["auto_bypass_on_pinning"], false);
    assert_eq!(parsed["pinning_events"], json!([]));
    assert_eq!(parsed["pinning_bypasses"], json!([]));

    // 8. Reload with invalid CA -> 400 and preserves previous MITM runtime.
    let bad_yaml = format!(
        "{base_yaml}mitm:\n  enable: true\n  ca-cert: {}\n  ca-key: {}\n",
        home.join("missing.crt").display(),
        home.join("missing.key").display(),
    );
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
    let (status, _, body) = ctrl_request(ctrl_port, "GET", "/mitm/status", auth, None).await;
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["enabled"], true);
    assert_eq!(parsed["ca_fingerprint"], ca1.fingerprint_sha256());

    // 9. Reload switching to ca2.
    let reload_ca2 =
        serde_json::to_vec(&json!({ "payload": mitm_yaml(&ca2_cert, &ca2_key, false) })).unwrap();
    let (status, _, _) = ctrl_request(
        ctrl_port,
        "PUT",
        "/configs?force=true",
        auth,
        Some(&reload_ca2),
    )
    .await;
    assert_eq!(status, 204);
    let (status, _, body) = ctrl_request(ctrl_port, "GET", "/mitm/status", auth, None).await;
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["ca_fingerprint"], ca2.fingerprint_sha256());
    let (status, _, body) = ctrl_request(ctrl_port, "GET", "/mitm/ca", auth, None).await;
    assert_eq!(status, 200);
    assert_eq!(body, ca2.cert_pem().as_bytes());

    // 10. Reload disabling MITM.
    let disable_body =
        serde_json::to_vec(&json!({ "payload": format!("{base_yaml}mitm:\n  enable: false\n") }))
            .unwrap();
    let (status, _, _) = ctrl_request(
        ctrl_port,
        "PUT",
        "/configs?force=true",
        auth,
        Some(&disable_body),
    )
    .await;
    assert_eq!(status, 204);
    let (status, _, body) = ctrl_request(ctrl_port, "GET", "/mitm/status", auth, None).await;
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["enabled"], false);
    assert!(parsed["ca_fingerprint"].is_null());
    assert_eq!(parsed["leaf_cache_size"], 0);
    let (status, _, _) = ctrl_request(ctrl_port, "GET", "/mitm/ca", auth, None).await;
    assert_eq!(status, 404);

    origin_task.abort();
}
