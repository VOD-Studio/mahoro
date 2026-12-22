use std::process::Command;

use crate::common::bin;

#[test]
fn module_inspect_cli_prints_native_yaml_warnings_and_exits_nonzero_on_malformed() {
    let dir = tempfile::tempdir().unwrap();
    let valid_path = dir.path().join("demo.sgmodule");
    std::fs::write(
        &valid_path,
        "#!name=InspectDemo\n#!arguments=env:dev\n[MITM]\nhostname = %APPEND% api.example.com, -skip.example.com\n[URL Rewrite]\n^https://ads\\.example\\.com _ reject-tinygif\n[Header Rewrite]\nhttp-request ^https://api\\.example\\.com header-replace X-Env {{{env}}}\n[Panel]\nstatus = title=Panel\n",
    )
    .unwrap();

    let out = Command::new(bin())
        .args([
            "module",
            "inspect",
            valid_path.to_str().unwrap(),
            "--arg",
            "env=prod",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("# module: InspectDemo"), "{stdout}");
    assert!(stdout.contains("\"-skip.example.com\""), "{stdout}");
    assert!(stdout.contains("\"reject-tinygif\""), "{stdout}");
    assert!(stdout.contains("\"prod\""), "{stdout}");
    assert!(stdout.contains("warnings:"), "{stdout}");
    assert!(stdout.contains("[Panel]"), "{stdout}");

    // Malformed regex exits non-zero cleanly.
    let bad_path = dir.path().join("bad.sgmodule");
    std::fs::write(&bad_path, "[URL Rewrite]\n([unclosed _ reject\n").unwrap();
    let bad_out = Command::new(bin())
        .args(["module", "inspect", bad_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!bad_out.status.success());
}

#[cfg(unix)]
#[tokio::test]
async fn live_daemon_m4_p12_scripts_httpclient_store_restart_modules_and_controller_api() {
    use std::io::Write as _;
    use std::net::Ipv4Addr;
    use std::process::Stdio;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use mahoro_mitm::ca::RootCa;
    use mahoro_tls::ca::build_server_config;
    use rustls::pki_types::ServerName;
    use serde_json::Value;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsAcceptor;

    use crate::common::{
        ChildGuard, build_tls_connector, ctrl_request, http_connect_tunnel, parse_http_response,
        reserve_tcp_port,
    };

    // 1. Spawn a real HTTPS origin serving gzipped JSON for /api/profile and plain JSON for /sub,
    //    counting total upstream hits so we verify pre-dial JS short-circuiting makes 0 hits.
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let origin_cert = rcgen::generate_simple_self_signed(vec![
        "api.m4.test".to_owned(),
        "mod-sg.m4.test".to_owned(),
    ])
    .unwrap();
    let origin_server_cfg = build_server_config(
        origin_cert.cert.pem().as_bytes(),
        origin_cert.signing_key.serialize_pem().as_bytes(),
        vec![b"http/1.1".to_vec()],
    )
    .unwrap();
    let origin_acceptor = TlsAcceptor::from(origin_server_cfg);
    let origin_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let origin_hits_srv = Arc::clone(&origin_hits);
    let origin_task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = origin_listener.accept().await else {
                break;
            };
            let acceptor = origin_acceptor.clone();
            let hits = Arc::clone(&origin_hits_srv);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut req_buf = [0u8; 4096];
                let n = tls.read(&mut req_buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                hits.fetch_add(1, Ordering::SeqCst);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let first = req.lines().next().unwrap_or("");
                if first.contains("/api/profile") {
                    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
                    enc.write_all(br#"{"user":"alice","vip":false}"#).unwrap();
                    let gz = enc.finish().unwrap();
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        gz.len()
                    );
                    let _ = tls.write_all(head.as_bytes()).await;
                    let _ = tls.write_all(&gz).await;
                } else {
                    let body = br#"{"sub":"origin-ok"}"#;
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = tls.write_all(head.as_bytes()).await;
                    let _ = tls.write_all(body).await;
                }
            });
        }
    });

    // 2. Prepare temp home with .p12 Root CA + all 3 module formats (.sgmodule, .plugin, Stash).
    let home_dir = tempfile::tempdir().unwrap();
    let home = home_dir.path().to_path_buf();
    let ca1 = RootCa::generate().unwrap();
    let p12_path = home.join("root-ca.p12");
    std::fs::write(&p12_path, ca1.export_p12("m4-pass").unwrap()).unwrap();

    // Surge .sgmodule
    std::fs::write(
        home.join("ads.sgmodule"),
        format!(
            "#!name=SGAds\n[MITM]\nhostname = %APPEND% mod-sg.m4.test\n[URL Rewrite]\n^https://mod-sg\\.m4\\.test:{origin_port}/ad _ reject-dict\n"
        ),
    )
    .unwrap();
    // Loon .plugin
    std::fs::write(
        home.join("loon.plugin"),
        format!(
            "#!name=LoonRule\n[MITM]\nhostname = loon.m4.test\n[Rewrite]\n^https://loon\\.m4\\.test:{origin_port}/block reject-200\n"
        ),
    )
    .unwrap();
    // Stash YAML override
    std::fs::write(
        home.join("stash.stoverride"),
        format!(
            "name: StashRule\nhttp:\n  mitm:\n    - stash.m4.test\n  rewrite:\n    - ^https://stash\\.m4\\.test:{origin_port}/block - reject-array\n"
        ),
    )
    .unwrap();

    let proxy_port = reserve_tcp_port();
    let ctrl_port = reserve_tcp_port();
    let cfg_path = home.join("config.yaml");
    let cfg_yaml = format!(
        r#"mixed-port: {proxy_port}
external-controller: 127.0.0.1:{ctrl_port}
secret: m4-secret
mode: direct
hosts:
  api.m4.test: 127.0.0.1
  mod-sg.m4.test: 127.0.0.1
  loon.m4.test: 127.0.0.1
  stash.m4.test: 127.0.0.1
mitm:
  enable: true
  ca-p12: root-ca.p12
  ca-passphrase: m4-pass
  skip-cert-verify: true
  hostname:
    - api.m4.test
  ports:
    - {origin_port}
http-engine:
  request-rules:
    - 'USER-AGENT,Scripted/*,REJECT'
    - 'URL-REGEX,/sub$,REJECT'
modules:
  - name: sg-ads
    path: ads.sgmodule
  - name: loon-rule
    path: loon.plugin
  - name: stash-rule
    path: stash.stoverride
scripts:
  - name: route-agent
    type: http-request
    match: '/script-route$'
    code: |
      $done({{ headers: {{ "User-Agent": "Scripted/2" }} }});
  - name: mock-req
    type: http-request
    match: "^https://api\\.m4\\.test:{origin_port}/short$"
    code: |
      $persistentStore.write("persisted-v1", "restart_check");
      $done({{
        response: {{
          status: 200,
          headers: {{ "Content-Type": "application/json", "X-Script": "short" }},
          body: JSON.stringify({{ mocked: true }})
        }}
      }});
  - name: patch-vip
    type: http-response
    match: "^https://api\\.m4\\.test:{origin_port}/api/profile$"
    requires-body: true
    code: |
      const data = JSON.parse($response.body);
      data.vip = true;
      $done({{ body: JSON.stringify(data) }});
  - name: subreq-cron
    type: cron
    cron: "0 0 1 1 *"
    code: |
      $httpClient.get({{ url: "https://api.m4.test:{origin_port}/sub", insecure: true }}, (err, resp, data) => {{
        console.log("subreq-status", resp && resp.status);
        $persistentStore.write(err ? "err:" + err : data, "subreq_body");
        $done();
      }});
"#
    );
    std::fs::write(&cfg_path, &cfg_yaml).unwrap();

    // Helper to spawn the daemon and wait until proxy + controller ports accept connections.
    let spawn_daemon = |home: &std::path::Path, cfg: &std::path::Path| -> ChildGuard {
        let child = Command::new(bin())
            .args(["-d"])
            .arg(home)
            .arg("-f")
            .arg(cfg)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mahoro daemon");
        ChildGuard(child)
    };
    let wait_ready = || async {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if TcpStream::connect((Ipv4Addr::LOCALHOST, ctrl_port))
                .await
                .is_ok()
                && TcpStream::connect((Ipv4Addr::LOCALHOST, proxy_port))
                    .await
                    .is_ok()
            {
                break;
            }
            assert!(Instant::now() < deadline, "mahoro M4 daemon did not start");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };

    let daemon1 = spawn_daemon(&home, &cfg_path);
    wait_ready().await;

    let auth = Some("Bearer m4-secret");

    // 3. Auth enforcement on /mitm/scripts and /mitm/modules (401 without token).
    let (unauth_s, _, _) = ctrl_request(ctrl_port, "GET", "/mitm/scripts", None, None).await;
    assert_eq!(unauth_s, 401);
    let (unauth_m, _, _) = ctrl_request(ctrl_port, "GET", "/mitm/modules", None, None).await;
    assert_eq!(unauth_m, 401);

    // 4. GET /mitm/ca returns public PEM matching .p12 CA and NEVER leaks private key bytes.
    let (ca_status, _, ca_pem_bytes) = ctrl_request(ctrl_port, "GET", "/mitm/ca", auth, None).await;
    assert_eq!(ca_status, 200);
    let ca_pem_str = String::from_utf8(ca_pem_bytes).unwrap();
    assert!(ca_pem_str.contains("BEGIN CERTIFICATE"));
    assert!(!ca_pem_str.contains("PRIVATE KEY"));
    let (st_code, _, st_body) = ctrl_request(ctrl_port, "GET", "/mitm/status", auth, None).await;
    assert_eq!(st_code, 200);
    let st_json: Value = serde_json::from_slice(&st_body).unwrap();
    assert_eq!(st_json["ca_fingerprint"], ca1.fingerprint_sha256());

    // Helper for HTTPS CONNECT requests through the live proxy trusting `ca_pem`.
    let https_get_via_proxy = |host: &str, path: &str, ca_pem: &str| {
        let host = host.to_owned();
        let path = path.to_owned();
        let ca_pem = ca_pem.to_owned();
        async move {
            let tcp = http_connect_tunnel(proxy_port, &host, origin_port)
                .await
                .unwrap();
            let connector = build_tls_connector(&ca_pem, false, false);
            let sni = ServerName::try_from(host.clone()).unwrap();
            let mut tls = connector.connect(sni, tcp).await.unwrap();
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: {host}:{origin_port}\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n"
            );
            tls.write_all(req.as_bytes()).await.unwrap();
            tls.flush().await.unwrap();
            let mut raw = Vec::new();
            let _ = tls.read_to_end(&mut raw).await;
            parse_http_response(&raw).expect("HTTP response separator")
        }
    };

    // 5. JS `http-request` pre-dial short-circuit makes ZERO upstream origin hits.
    let (short_status, short_hdrs, short_body) =
        https_get_via_proxy("api.m4.test", "/short", ca1.cert_pem()).await;
    assert_eq!(short_status, 200);
    assert_eq!(
        short_hdrs.get("x-script").map(String::as_str),
        Some("short")
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&short_body).unwrap()["mocked"],
        true
    );
    assert_eq!(
        origin_hits.load(Ordering::SeqCst),
        0,
        "pre-dial JS short-circuit must not dial upstream"
    );

    // The routing hook sees script mutations. The /sub rule must not apply to
    // the internal $httpClient invocation below.
    let (route_status, _, _) =
        https_get_via_proxy("api.m4.test", "/script-route", ca1.cert_pem()).await;
    assert_eq!(route_status, 403);
    assert_eq!(origin_hits.load(Ordering::SeqCst), 0);

    // 6. JS `http-response` mutates gzipped JSON response cleanly (Content-Encoding stripped).
    let (vip_status, vip_hdrs, vip_body) =
        https_get_via_proxy("api.m4.test", "/api/profile", ca1.cert_pem()).await;
    assert_eq!(vip_status, 200);
    assert!(!vip_hdrs.contains_key("content-encoding"));
    let vip_json: Value = serde_json::from_slice(&vip_body).unwrap();
    assert_eq!(vip_json["user"], "alice");
    assert_eq!(vip_json["vip"], true);
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

    // 7. All 3 module formats (.sgmodule, .plugin, Stash override) are loaded and active.
    let (mods_st, _, mods_body) = ctrl_request(ctrl_port, "GET", "/mitm/modules", auth, None).await;
    assert_eq!(mods_st, 200);
    let mods_json: Value = serde_json::from_slice(&mods_body).unwrap();
    assert_eq!(mods_json["modules"].as_array().unwrap().len(), 3);

    let (sg_st, _, sg_body) = https_get_via_proxy("mod-sg.m4.test", "/ad", ca1.cert_pem()).await;
    assert_eq!(sg_st, 200);
    assert_eq!(sg_body, b"{}");
    let (loon_st, _, _) = https_get_via_proxy("loon.m4.test", "/block", ca1.cert_pem()).await;
    assert_eq!(loon_st, 200);
    let (stash_st, _, stash_body) =
        https_get_via_proxy("stash.m4.test", "/block", ca1.cert_pem()).await;
    assert_eq!(stash_st, 200);
    assert_eq!(stash_body, b"[]");

    // 8. Manual cron run via POST /mitm/scripts/subreq-cron/run invokes $httpClient with
    //    skip_mitm = true against the MITM-matched host `api.m4.test` without recursion.
    let (run_st, _, run_body) = ctrl_request(
        ctrl_port,
        "POST",
        "/mitm/scripts/subreq-cron/run",
        auth,
        None,
    )
    .await;
    assert_eq!(run_st, 200);
    let run_json: Value = serde_json::from_slice(&run_body).unwrap();
    assert_eq!(run_json["ok"], true, "cron run failed: {run_json}");
    assert_eq!(run_json["logs"][0]["message"], "subreq-status 200");

    let (sub_k_st, _, sub_k_body) = ctrl_request(
        ctrl_port,
        "GET",
        "/mitm/scripts/store/subreq_body",
        auth,
        None,
    )
    .await;
    assert_eq!(sub_k_st, 200);
    let sub_k_json: Value = serde_json::from_slice(&sub_k_body).unwrap();
    assert_eq!(sub_k_json["value"], r#"{"sub":"origin-ok"}"#);

    // 9. PATCH /mitm/modules/sg-ads disables the module at runtime cleanly.
    let (mod_off_st, _, mod_off_body) = ctrl_request(
        ctrl_port,
        "PATCH",
        "/mitm/modules/sg-ads",
        auth,
        Some(br#"{"enabled":false}"#),
    )
    .await;
    assert_eq!(mod_off_st, 200);
    let mod_off_json: Value = serde_json::from_slice(&mod_off_body).unwrap();
    assert_eq!(mod_off_json["enabled"], false);

    // 10. .p12 Root CA hot-reload rotates CA fingerprint on disk without daemon restart.
    let ca2 = RootCa::generate().unwrap();
    let p12_tmp = home.join("root-ca.p12.new");
    std::fs::write(&p12_tmp, ca2.export_p12("m4-pass").unwrap()).unwrap();
    std::fs::rename(&p12_tmp, &p12_path).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (code, _, body) = ctrl_request(ctrl_port, "GET", "/mitm/status", auth, None).await;
            if code == 200 {
                let parsed: Value = serde_json::from_slice(&body).unwrap();
                if parsed["ca_fingerprint"] == ca2.fingerprint_sha256() {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
    })
    .await
    .expect(".p12 Root CA hot-reloaded on disk rotation");

    // 11. Restart daemon completely and verify $persistentStore survived restart in redb!
    drop(daemon1);
    tokio::time::sleep(Duration::from_millis(250)).await;
    let daemon2 = spawn_daemon(&home, &cfg_path);
    wait_ready().await;

    let (persisted_st, _, persisted_body) = ctrl_request(
        ctrl_port,
        "GET",
        "/mitm/scripts/store/restart_check",
        auth,
        None,
    )
    .await;
    assert_eq!(persisted_st, 200);
    let persisted_json: Value = serde_json::from_slice(&persisted_body).unwrap();
    assert_eq!(persisted_json["value"], "persisted-v1");

    drop(daemon2);
    origin_task.abort();
}
