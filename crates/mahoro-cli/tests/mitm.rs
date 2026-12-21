use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_mahoro")
}

#[cfg(feature = "mitm")]
#[test]
fn generate_mitm_ca_outputs_valid_root_ca_and_respects_force() {
    use mahoro_tls::ca::parse_pem_keypair;
    use x509_parser::prelude::{BasicConstraints, ParsedExtension};

    let dir = tempfile::tempdir().unwrap();
    let out = Command::new(bin())
        .args(["generate", "mitm-ca", "-d"])
        .arg(dir.path())
        .output()
        .expect("run mahoro generate mitm-ca");
    assert!(
        out.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("Certificate:"), "{stdout}");
    assert!(stdout.contains("PrivateKey:"), "{stdout}");
    assert!(
        stdout.contains("CommonName: Mahoro MITM Root CA"),
        "{stdout}"
    );
    let first_sha = stdout
        .lines()
        .find_map(|line| line.strip_prefix("SHA256: "))
        .expect("SHA256 line")
        .to_owned();
    assert_eq!(first_sha.len(), 64);

    let cert_path = dir.path().join("mitm-ca.crt");
    let key_path = dir.path().join("mitm-ca.key");
    let cert_pem = std::fs::read(&cert_path).unwrap();
    let key_pem = std::fs::read(&key_path).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "expected 0600 key mode, got {mode:o}");
    }

    let (certs, _) = parse_pem_keypair(&cert_pem, &key_pem).expect("valid PEM pair");
    let (_, cert) = x509_parser::parse_x509_certificate(certs[0].as_ref()).expect("parse X.509");
    assert_eq!(
        cert.signature_algorithm.algorithm.to_id_string(),
        "1.2.840.10045.4.3.2"
    );
    let bc = cert.basic_constraints().unwrap().unwrap();
    assert_eq!(
        bc.value,
        &BasicConstraints {
            ca: true,
            path_len_constraint: Some(0),
        }
    );
    let ku = cert.key_usage().unwrap().unwrap();
    assert!(ku.value.key_cert_sign());
    assert!(ku.value.crl_sign());
    assert!(cert.extensions().iter().any(|ext| matches!(
        ext.parsed_extension(),
        ParsedExtension::SubjectKeyIdentifier(_)
    )));

    // Refuses overwrite without --force.
    let again = Command::new(bin())
        .args(["generate", "mitm-ca", "-d"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(!again.status.success());

    // Overwrites with --force and yields a fresh CA.
    let forced = Command::new(bin())
        .args(["generate", "mitm-ca", "-d"])
        .arg(dir.path())
        .arg("--force")
        .output()
        .unwrap();
    assert!(forced.status.success());
    let forced_stdout = String::from_utf8(forced.stdout).unwrap();
    let second_sha = forced_stdout
        .lines()
        .find_map(|line| line.strip_prefix("SHA256: "))
        .expect("second SHA256 line");
    assert_ne!(first_sha, second_sha);
}

#[test]
fn config_test_validates_http_request_rules_without_enabling_interception() {
    let work = tempfile::tempdir().unwrap();
    let cfg = work.path().join("config.yaml");
    let check = |yaml: &str, expected: Option<&str>| {
        std::fs::write(&cfg, yaml).unwrap();
        let out = Command::new(bin())
            .args(["-t", "-d"])
            .arg(work.path())
            .arg("-f")
            .arg(&cfg)
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.status.success(), expected.is_none(), "{text}");
        if let Some(expected) = expected {
            assert!(text.contains(expected), "{text}");
        }
    };
    check("http-engine:\n  request-rules: []\n", None);
    let rules = "http-engine:\n  request-rules:\n    - 'USER-AGENT,Player/*,DIRECT'\n";
    #[cfg(not(feature = "mitm"))]
    check(rules, Some("http-engine is disabled"));
    #[cfg(feature = "mitm")]
    {
        check(rules, Some("requires http-engine.enable or mitm.enable"));
        check(
            &format!("mitm:\n  enable: true\n  hostname: [route.test]\n{rules}"),
            None,
        );
        check(
            "http-engine:\n  enable: true\n  request-rules:\n    - 'URL-REGEX,/key/[a-z]{1,3}$,REJECT-DROP'\n",
            None,
        );
        for line in [
            "DOMAIN,route.test,DIRECT",
            "URL-REGEX,[,DIRECT",
            "USER-AGENT,,DIRECT",
            "USER-AGENT,app",
            "URL-REGEX,.*,missing",
            "URL-REGEX,.*,PASS",
        ] {
            check(
                &format!("http-engine:\n  enable: true\n  request-rules:\n    - '{line}'\n"),
                Some("http-engine.request-rules[0]"),
            );
        }
        assert!(
            !work
                .path()
                .join(mahoro_mitm::ca::DEFAULT_CA_CERT_FILENAME)
                .exists()
        );
    }
}

#[cfg(feature = "mitm")]
#[test]
fn config_test_is_side_effect_free_and_rejects_invalid_ca() {
    let work = tempfile::tempdir().unwrap();
    let home = work.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let cfg = work.path().join("config.yaml");
    std::fs::write(
        &cfg,
        "mixed-port: 0\nmitm:\n  enable: true\n  hostname:\n    - \"*.example.com\"\n",
    )
    .unwrap();

    let out = Command::new(bin())
        .args(["-t", "-d"])
        .arg(&home)
        .arg("-f")
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read_dir(&home).unwrap().count(),
        0,
        "mahoro -t must not create CA files in -d"
    );

    // Explicit invalid PEM fails -t cleanly.
    let bad_cert = work.path().join("bad.crt");
    let bad_key = work.path().join("bad.key");
    std::fs::write(&bad_cert, "not a pem").unwrap();
    std::fs::write(&bad_key, "not a key").unwrap();
    std::fs::write(
        &cfg,
        format!(
            "mixed-port: 0\nmitm:\n  enable: true\n  ca-cert: {}\n  ca-key: {}\n",
            bad_cert.display(),
            bad_key.display()
        ),
    )
    .unwrap();
    let bad = Command::new(bin())
        .args(["-t", "-d"])
        .arg(&home)
        .arg("-f")
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(!bad.status.success());
}

#[cfg(all(feature = "mitm", unix))]
#[test]
fn live_daemon_auto_generates_once_and_reloads_on_restart() {
    use std::io::Read;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let work = tempfile::tempdir().unwrap();
    let home = work.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let cfg = work.path().join("config.yaml");
    std::fs::write(&cfg, "mixed-port: 0\nmitm:\n  enable: true\n").unwrap();

    let cert_path = home.join("mitm-ca.crt");
    let key_path = home.join("mitm-ca.key");

    let run_once = |wait_for: &str| -> String {
        let mut child = Command::new(bin())
            .args(["-d"])
            .arg(&home)
            .arg("-f")
            .arg(&cfg)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn mahoro");
        let mut stdout = child.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut buf = String::new();
            let mut chunk = [0u8; 4096];
            while let Ok(n) = stdout.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                buf.push_str(&String::from_utf8_lossy(&chunk[..n]));
                let _ = tx.send(buf.clone());
            }
            buf
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut seen = String::new();
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(remaining.min(Duration::from_millis(100))) {
                Ok(text) => {
                    seen = text;
                    if seen.contains(wait_for) {
                        break;
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        let final_out = reader.join().unwrap_or(seen);
        let mut stderr = String::new();
        if let Some(mut err) = child.stderr.take() {
            let _ = err.read_to_string(&mut stderr);
        }
        assert!(
            final_out.contains(wait_for),
            "expected {wait_for:?} in stdout:\n{final_out}\nstderr:\n{stderr}"
        );
        final_out
    };

    let first_log = run_once("MITM Root CA generated:");
    assert!(cert_path.is_file());
    assert!(key_path.is_file());
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let first_sha = first_log
        .split("sha256=")
        .nth(1)
        .and_then(|s| s.split(|c: char| !c.is_ascii_hexdigit()).next())
        .expect("sha256 in generated log")
        .to_owned();
    assert_eq!(first_sha.len(), 64);

    let second_log = run_once("MITM Root CA loaded:");
    assert!(
        second_log.contains(&format!("sha256={first_sha}")),
        "expected same sha256 on restart:\n{second_log}"
    );
}

#[cfg(all(feature = "mitm", unix))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_daemon_intercepts_http_connect_socks5_and_reloads_ca() {
    use std::io::{self, Read};
    use std::net::Ipv4Addr;
    use std::process::Stdio;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use mahoro_mitm::ca::RootCa;
    use mahoro_tls::ca::{
        build_root_store, build_server_config, calculate_fingerprint, default_crypto_provider,
    };
    use rustls::ClientConfig;
    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    // 1. Spawn loopback HTTPS origin with its own self-signed cert.
    let origin_cert = rcgen::generate_simple_self_signed(vec![
        "api.example.com".to_owned(),
        "excluded.example.com".to_owned(),
    ])
    .unwrap();
    let origin_cert_pem = origin_cert.cert.pem();
    let origin_fp = calculate_fingerprint(origin_cert.cert.der().as_ref());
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
                let body = b"live-origin-ok";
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

    // 2. Reserve an ephemeral local port for mixed-port.
    let proxy_port = {
        let probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        probe.local_addr().unwrap().port()
    };

    let work = tempfile::tempdir().unwrap();
    let home = work.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let ca_cert_path = work.path().join("ca.crt");
    let ca_key_path = work.path().join("ca.key");
    let ca1 = RootCa::generate().unwrap();
    ca1.write_to_files(&ca_cert_path, &ca_key_path, false)
        .unwrap();

    let cfg_path = work.path().join("config.yaml");
    std::fs::write(
        &cfg_path,
        format!(
            concat!(
                "mixed-port: {proxy_port}\n",
                "mode: direct\n",
                "hosts:\n",
                "  api.example.com: 127.0.0.1\n",
                "  excluded.example.com: 127.0.0.1\n",
                "mitm:\n",
                "  enable: true\n",
                "  ca-cert: {ca_cert}\n",
                "  ca-key: {ca_key}\n",
                "  skip-cert-verify: true\n",
                "  client-fingerprint: none\n",
                "  hostname:\n",
                "    - \"*.example.com\"\n",
                "    - \"-excluded.example.com\"\n",
                "  ports:\n",
                "    - {origin_port}\n",
            ),
            proxy_port = proxy_port,
            origin_port = origin_port,
            ca_cert = ca_cert_path.display(),
            ca_key = ca_key_path.display(),
        ),
    )
    .unwrap();

    let mut child = Command::new(bin())
        .args(["-d"])
        .arg(&home)
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mahoro daemon");
    let mut stdout = child.stdout.take().unwrap();
    let (log_tx, mut log_rx) = tokio::sync::watch::channel(String::new());
    std::thread::spawn(move || {
        let mut buf = String::new();
        let mut chunk = [0u8; 4096];
        while let Ok(n) = stdout.read(&mut chunk) {
            if n == 0 {
                break;
            }
            buf.push_str(&String::from_utf8_lossy(&chunk[..n]));
            let _ = log_tx.send(buf.clone());
        }
    });
    let _daemon = ChildGuard(child);

    // Wait for mixed-port to accept connections.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if TcpStream::connect((Ipv4Addr::LOCALHOST, proxy_port))
            .await
            .is_ok()
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "mahoro mixed-port {proxy_port} did not become ready; logs:\n{}",
            *log_rx.borrow()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    async fn http_connect(proxy_port: u16, host: &str, port: u16) -> io::Result<TcpStream> {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy_port)).await?;
        let req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
        stream.write_all(req.as_bytes()).await?;
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if stream.read_exact(&mut byte).await.is_err() {
                break;
            }
            head.push(byte[0]);
            assert!(head.len() < 4096, "CONNECT response header too large");
        }
        let head_str = String::from_utf8_lossy(&head);
        assert!(
            head_str.starts_with("HTTP/1.1 200"),
            "unexpected CONNECT response: {head_str:?}"
        );
        Ok(stream)
    }

    async fn socks5_connect(proxy_port: u16, host: &str, port: u16) -> io::Result<TcpStream> {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy_port)).await?;
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut method = [0u8; 2];
        stream.read_exact(&mut method).await?;
        assert_eq!(method, [0x05, 0x00]);

        let mut req = Vec::with_capacity(7 + host.len());
        req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host.len() as u8]);
        req.extend_from_slice(host.as_bytes());
        req.extend_from_slice(&port.to_be_bytes());
        stream.write_all(&req).await?;

        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).await?;
        assert_eq!(&hdr[..2], &[0x05, 0x00], "unexpected SOCKS5 reply: {hdr:?}");
        let tail_len = match hdr[3] {
            0x01 => 6,
            0x04 => 18,
            0x03 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                len[0] as usize + 2
            }
            other => panic!("unexpected SOCKS5 atyp: {other}"),
        };
        let mut tail = vec![0u8; tail_len];
        stream.read_exact(&mut tail).await?;
        Ok(stream)
    }

    async fn https_get(
        stream: TcpStream,
        host: &str,
        trusted_ca_pem: &str,
    ) -> io::Result<(String, String)> {
        let roots = build_root_store(true, &[trusted_ca_pem.to_owned()]).unwrap();
        let mut cfg = ClientConfig::builder_with_provider(default_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(cfg));
        let sni = ServerName::try_from(host.to_owned()).unwrap();
        let mut tls = connector.connect(sni, stream).await?;
        let peer_fp = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(|cert| calculate_fingerprint(cert.as_ref()))
            .unwrap();
        let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        tls.write_all(req.as_bytes()).await?;
        tls.flush().await?;
        let mut resp = Vec::new();
        let _ = tls.read_to_end(&mut resp).await?;
        Ok((peer_fp, String::from_utf8_lossy(&resp).into_owned()))
    }

    // 3. HTTP CONNECT to matched host -> intercepted with Leaf Certificate signed by ca1.
    let s = http_connect(proxy_port, "api.example.com", origin_port)
        .await
        .unwrap();
    let (fp_connect, resp) = tokio::time::timeout(
        Duration::from_secs(5),
        https_get(s, "api.example.com", ca1.cert_pem()),
    )
    .await
    .unwrap()
    .expect("HTTP CONNECT TLS trusted ca1");
    assert_ne!(fp_connect, origin_fp);
    assert!(resp.ends_with("live-origin-ok"), "{resp}");

    // 4. SOCKS5 to matched host -> intercepted with Leaf Certificate signed by ca1.
    let s = socks5_connect(proxy_port, "api.example.com", origin_port)
        .await
        .unwrap();
    let (fp_socks, resp) = tokio::time::timeout(
        Duration::from_secs(5),
        https_get(s, "api.example.com", ca1.cert_pem()),
    )
    .await
    .unwrap()
    .expect("SOCKS5 TLS trusted ca1");
    assert_ne!(fp_socks, origin_fp);
    assert!(resp.ends_with("live-origin-ok"), "{resp}");

    // 5. Excluded host -> untouched Passthrough presenting origin's real certificate.
    let s = http_connect(proxy_port, "excluded.example.com", origin_port)
        .await
        .unwrap();
    let (fp_excluded, resp) = tokio::time::timeout(
        Duration::from_secs(5),
        https_get(s, "excluded.example.com", &origin_cert_pem),
    )
    .await
    .unwrap()
    .expect("excluded host TLS trusted origin cert directly");
    assert_eq!(fp_excluded, origin_fp);
    assert!(resp.ends_with("live-origin-ok"), "{resp}");

    // 6. Replace path-backed Root CA on disk -> subsequent handshake uses Leaf Cert signed by ca2.
    let ca2 = RootCa::generate().unwrap();
    let ca2_sha = ca2.fingerprint_sha256().to_owned();
    ca2.write_to_files(&ca_cert_path, &ca_key_path, true)
        .unwrap();

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if log_rx
                .borrow()
                .contains(&format!("MITM Root CA reloaded: sha256={ca2_sha}"))
            {
                break;
            }
            if log_rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await
    .expect("daemon logged Root CA hot-reload within 10s");

    let s = http_connect(proxy_port, "api.example.com", origin_port)
        .await
        .unwrap();
    let old_res = tokio::time::timeout(
        Duration::from_secs(5),
        https_get(s, "api.example.com", ca1.cert_pem()),
    )
    .await
    .unwrap();
    assert!(
        old_res.is_err(),
        "old CA must no longer verify after hot-reload"
    );

    let s = http_connect(proxy_port, "api.example.com", origin_port)
        .await
        .unwrap();
    let (fp_reloaded, resp) = tokio::time::timeout(
        Duration::from_secs(5),
        https_get(s, "api.example.com", ca2.cert_pem()),
    )
    .await
    .unwrap()
    .expect("reloaded TLS trusted ca2");
    assert_ne!(fp_reloaded, fp_connect);
    assert_ne!(fp_reloaded, origin_fp);
    assert!(resp.ends_with("live-origin-ok"), "{resp}");

    origin_task.abort();
}

#[cfg(all(feature = "mitm", unix))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_daemon_controller_mitm_api_and_hot_reload() {
    use std::collections::HashMap;
    use std::io::{self, Read};
    use std::net::Ipv4Addr;
    use std::process::Stdio;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use mahoro_mitm::ca::RootCa;
    use mahoro_tls::ca::{build_root_store, build_server_config, default_crypto_provider};
    use rustls::ClientConfig;
    use rustls::pki_types::ServerName;
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    async fn ctrl_request(
        port: u16,
        method: &str,
        path: &str,
        auth: Option<&str>,
        body: Option<&[u8]>,
    ) -> (u16, HashMap<String, String>, Vec<u8>) {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .expect("connect controller");
        let mut req =
            format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
        if let Some(auth) = auth {
            req.push_str(&format!("Authorization: {auth}\r\n"));
        }
        if let Some(body) = body {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        if let Some(body) = body {
            stream.write_all(body).await.unwrap();
        }
        stream.flush().await.unwrap();

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP response header delimiter");
        let head = std::str::from_utf8(&raw[..split]).unwrap();
        let body = raw[split + 4..].to_vec();
        let mut lines = head.lines();
        let status_line = lines.next().unwrap();
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        (status, headers, body)
    }

    async fn http_connect_https(
        proxy_port: u16,
        host: &str,
        origin_port: u16,
        trusted_ca_pem: &str,
    ) -> io::Result<String> {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy_port)).await?;
        let req =
            format!("CONNECT {host}:{origin_port} HTTP/1.1\r\nHost: {host}:{origin_port}\r\n\r\n");
        stream.write_all(req.as_bytes()).await?;
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).await?;
            head.push(byte[0]);
            assert!(head.len() < 4096);
        }
        assert!(head.starts_with(b"HTTP/1.1 200"));

        let roots = build_root_store(true, &[trusted_ca_pem.to_owned()]).unwrap();
        let mut cfg = ClientConfig::builder_with_provider(default_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(cfg));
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

    let reserve_port = || {
        let probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        probe.local_addr().unwrap().port()
    };
    let proxy_port = reserve_port();
    let ctrl_port = reserve_port();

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

    let mut child = Command::new(bin())
        .args(["-d"])
        .arg(&home)
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mahoro daemon");
    let mut stdout = child.stdout.take().unwrap();
    let (log_tx, log_rx) = tokio::sync::watch::channel(String::new());
    std::thread::spawn(move || {
        let mut buf = String::new();
        let mut chunk = [0u8; 4096];
        while let Ok(n) = stdout.read(&mut chunk) {
            if n == 0 {
                break;
            }
            buf.push_str(&String::from_utf8_lossy(&chunk[..n]));
            let _ = log_tx.send(buf.clone());
        }
    });
    let _daemon = ChildGuard(child);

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
        assert!(
            Instant::now() < deadline,
            "mahoro ports did not become ready; logs:\n{}",
            *log_rx.borrow()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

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

#[cfg(all(feature = "mitm", unix))]
#[tokio::test]
async fn live_daemon_m2_https_plaintext_rewrites_map_local_controller_and_hot_reload() {
    use std::collections::HashMap;
    use std::io::{self, Read as _, Write as _};
    use std::net::Ipv4Addr;
    use std::process::Stdio;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use mahoro_mitm::ca::{DEFAULT_CA_CERT_FILENAME, RootCa};
    use mahoro_mitm::rewrite::TINY_GIF_1X1;
    use mahoro_tls::ca::{build_root_store, build_server_config, default_crypto_provider};
    use rustls::ClientConfig;
    use rustls::pki_types::ServerName;
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    async fn ctrl_req(
        port: u16,
        method: &str,
        path: &str,
        auth: Option<&str>,
        body: Option<&[u8]>,
    ) -> (u16, HashMap<String, String>, Vec<u8>) {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .expect("connect controller");
        let mut req =
            format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
        if let Some(auth) = auth {
            req.push_str(&format!("Authorization: {auth}\r\n"));
        }
        if let Some(body) = body {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        if let Some(body) = body {
            stream.write_all(body).await.unwrap();
        }
        stream.flush().await.unwrap();

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP response header delimiter");
        let head = std::str::from_utf8(&raw[..split]).unwrap();
        let body = raw[split + 4..].to_vec();
        let mut lines = head.lines();
        let status: u16 = lines
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        (status, headers, body)
    }

    async fn https_via_connect(
        proxy_port: u16,
        host: &str,
        origin_port: u16,
        path: &str,
        trusted_ca_pem: &str,
    ) -> io::Result<(u16, HashMap<String, String>, Vec<u8>)> {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy_port)).await?;
        let connect_req =
            format!("CONNECT {host}:{origin_port} HTTP/1.1\r\nHost: {host}:{origin_port}\r\n\r\n");
        stream.write_all(connect_req.as_bytes()).await?;
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).await?;
            head.push(byte[0]);
            assert!(head.len() < 4096);
        }
        assert!(head.starts_with(b"HTTP/1.1 200"));

        let roots = build_root_store(true, &[trusted_ca_pem.to_owned()]).unwrap();
        let mut cfg = ClientConfig::builder_with_provider(default_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(cfg));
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
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| io::Error::other("missing response headers"))?;
        let head = std::str::from_utf8(&raw[..split]).map_err(io::Error::other)?;
        let body = raw[split + 4..].to_vec();
        let mut lines = head.lines();
        let status: u16 = lines
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        Ok((status, headers, body))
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
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("plain HTTP response delimiter");
        let head = std::str::from_utf8(&raw[..split]).unwrap();
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (status, raw[split + 4..].to_vec())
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

    let ctrl_port = {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        l.local_addr().unwrap().port()
    };
    let proxy_port = {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        l.local_addr().unwrap().port()
    };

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
    let mut child = Command::new(bin())
        .args(["-d"])
        .arg(&home)
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mahoro");
    let mut stdout = child.stdout.take().unwrap();
    let (log_tx, log_rx) = tokio::sync::watch::channel(String::new());
    std::thread::spawn(move || {
        let mut buf = String::new();
        let mut chunk = [0u8; 4096];
        while let Ok(n) = stdout.read(&mut chunk) {
            if n == 0 {
                break;
            }
            buf.push_str(&String::from_utf8_lossy(&chunk[..n]));
            let _ = log_tx.send(buf.clone());
        }
    });
    let _daemon = ChildGuard(child);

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
        assert!(
            Instant::now() < deadline,
            "mahoro ports did not become ready; logs:\n{}",
            *log_rx.borrow()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let auth = Some("Bearer m2-secret");

    // Verify no Root CA was created on disk when `mitm.enable: false`.
    assert!(!home.join(DEFAULT_CA_CERT_FILENAME).exists());

    // Verify GET /configs omits mitm / http-engine / rewrite / map-local (Mihomo parity).
    let (status, _, body) = ctrl_req(ctrl_port, "GET", "/configs", auth, None).await;
    assert_eq!(status, 200);
    let configs: Value = serde_json::from_slice(&body).unwrap();
    for key in ["mitm", "http-engine", "rewrite", "map-local"] {
        assert!(configs.get(key).is_none(), "unexpected {key} in /configs");
    }

    // Verify auth enforcement on /mitm/rewrites.
    let (status, _, _) = ctrl_req(ctrl_port, "GET", "/mitm/rewrites", None, None).await;
    assert_eq!(status, 401);

    // Phase 1 live traffic: plaintext HTTP rewrite works with `mitm.enable: false`.
    let (status, body) =
        http_plain_via_proxy(proxy_port, "plain.m2.test", plain_origin_port, "/hello").await;
    assert_eq!(status, 200);
    assert_eq!(body, b"plain-rewritten-value");

    // Verify live hit count incremented to 1, then disable via PATCH /mitm/rewrites.
    let (status, _, body) = ctrl_req(ctrl_port, "GET", "/mitm/rewrites", auth, None).await;
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["rules"][0]["id"], "plain-body");
    assert_eq!(parsed["rules"][0]["hits"], 1);

    let patch_body = serde_json::to_vec(&json!({ "id": "plain-body", "enabled": false })).unwrap();
    let (status, _, _) = ctrl_req(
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
    let (status, _, body) = ctrl_req(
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
    let (status, _, _) = ctrl_req(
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

    let (status, _, body) = ctrl_req(ctrl_port, "GET", "/mitm/rewrites", auth, None).await;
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
    for (policy, expected_reload, expected_get) in [
        ("missing-exit", 400, 403),
        ("DIRECT", 204, 200),
    ] {
        let yaml = phase2_yaml.replace("/blocked$,REJECT", &format!("/blocked$,{policy}"));
        let payload = serde_json::to_vec(&json!({ "payload": yaml })).unwrap();
        let (status, _, _) = ctrl_req(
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

#[cfg(all(feature = "mitm", unix))]
#[tokio::test]
async fn live_daemon_m3_capture_ws_stream_search_replay_har_and_hot_reload() {
    use std::collections::HashMap;
    use std::io::{self, Read as _, Write as _};
    use std::net::Ipv4Addr;
    use std::process::Stdio;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use mahoro_mitm::ca::RootCa;
    use mahoro_tls::ca::{build_root_store, build_server_config, default_crypto_provider};
    use rustls::ClientConfig;
    use rustls::pki_types::ServerName;
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    async fn ctrl_req(
        port: u16,
        method: &str,
        path: &str,
        auth: Option<&str>,
        body: Option<&[u8]>,
    ) -> (u16, HashMap<String, String>, Vec<u8>) {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .expect("connect controller");
        let mut req =
            format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
        if let Some(auth) = auth {
            req.push_str(&format!("Authorization: {auth}\r\n"));
        }
        if let Some(body) = body {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        if let Some(body) = body {
            stream.write_all(body).await.unwrap();
        }
        stream.flush().await.unwrap();

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP response header delimiter");
        let head = std::str::from_utf8(&raw[..split]).unwrap();
        let body = raw[split + 4..].to_vec();
        let mut lines = head.lines();
        let status: u16 = lines
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        (status, headers, body)
    }

    async fn https_via_connect(
        proxy_port: u16,
        host: &str,
        origin_port: u16,
        path: &str,
        extra_headers: &[(&str, &str)],
        trusted_ca_pem: &str,
    ) -> io::Result<(u16, Vec<u8>)> {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy_port)).await?;
        let connect_req =
            format!("CONNECT {host}:{origin_port} HTTP/1.1\r\nHost: {host}:{origin_port}\r\n\r\n");
        stream.write_all(connect_req.as_bytes()).await?;
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).await?;
            head.push(byte[0]);
            assert!(head.len() < 4096);
        }
        assert!(head.starts_with(b"HTTP/1.1 200"));

        let roots = build_root_store(true, &[trusted_ca_pem.to_owned()]).unwrap();
        let mut cfg = ClientConfig::builder_with_provider(default_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(cfg));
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
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| io::Error::other("missing response headers"))?;
        let head = std::str::from_utf8(&raw[..split]).map_err(io::Error::other)?;
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        Ok((status, raw[split + 4..].to_vec()))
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

    let ctrl_port = {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        l.local_addr().unwrap().port()
    };
    let proxy_port = {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        l.local_addr().unwrap().port()
    };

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

    let mut child = Command::new(bin())
        .args(["-d"])
        .arg(&home)
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mahoro");
    let mut stdout = child.stdout.take().unwrap();
    let (log_tx, log_rx) = tokio::sync::watch::channel(String::new());
    std::thread::spawn(move || {
        let mut buf = String::new();
        let mut chunk = [0u8; 4096];
        while let Ok(n) = stdout.read(&mut chunk) {
            if n == 0 {
                break;
            }
            buf.push_str(&String::from_utf8_lossy(&chunk[..n]));
            let _ = log_tx.send(buf.clone());
        }
    });
    let _daemon = ChildGuard(child);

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
        assert!(
            Instant::now() < deadline,
            "mahoro ports not ready; logs:\n{}",
            *log_rx.borrow()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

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
                ctrl_req(ctrl_port, "GET", "/mitm/captures?q=m3-magic", auth, None).await;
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
    let (status, _, body) = ctrl_req(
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
    let (status, _, body) = ctrl_req(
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
    let (status, _, body) = ctrl_req(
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
    let (status, _, rep_body) = ctrl_req(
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
    let (status, headers, har_bytes) = ctrl_req(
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
    let (status, _, body) = ctrl_req(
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
    let (status, _, body) = ctrl_req(ctrl_port, "GET", "/mitm/capture/state", auth, None).await;
    assert_eq!(status, 200);
    let state_json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(state_json["enabled"], false);

    let (status, _, body) = ctrl_req(ctrl_port, "GET", "/configs", auth, None).await;
    assert_eq!(status, 200);
    let configs: Value = serde_json::from_slice(&body).unwrap();
    assert!(configs.get("capture").is_none());

    tls_origin_task.abort();
    plain_origin_task.abort();
}

#[cfg(not(feature = "mitm"))]
#[test]
fn non_mitm_build_rejects_mitm_enable_and_generate() {
    let work = tempfile::tempdir().unwrap();
    let home = work.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let cfg = work.path().join("config.yaml");
    std::fs::write(&cfg, "mixed-port: 0\nmitm:\n  enable: true\n").unwrap();

    let test_out = Command::new(bin())
        .args(["-t", "-d"])
        .arg(&home)
        .arg("-f")
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(!test_out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr)
    );
    assert!(combined.contains("mitm is disabled"), "{combined}");

    let run_out = Command::new(bin())
        .args(["-d"])
        .arg(&home)
        .arg("-f")
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(!run_out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
    assert!(combined.contains("mitm is disabled"), "{combined}");

    let gen_out = Command::new(bin())
        .args(["generate", "mitm-ca"])
        .output()
        .unwrap();
    assert!(!gen_out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&gen_out.stdout),
        String::from_utf8_lossy(&gen_out.stderr)
    );
    assert!(combined.contains("mitm is disabled"), "{combined}");

    // M2 blocks (`http-engine`, `rewrite`, `map-local`) are also rejected in low-memory builds.
    for (yaml, expected) in [
        (
            "mixed-port: 0\nhttp-engine:\n  enable: true\n",
            "http-engine is disabled",
        ),
        (
            "mixed-port: 0\nrewrite:\n  - match: \"^https://a\\\\.test/\"\n    action: reject\n",
            "rewrite is disabled",
        ),
        (
            "mixed-port: 0\nmap-local:\n  - match: \"^https://a\\\\.test/\"\n    body: ok\n",
            "map-local is disabled",
        ),
        (
            "mixed-port: 0\ncapture:\n  enable: true\n",
            "capture is disabled",
        ),
        (
            "mixed-port: 0\nscripts:\n  - name: s1\n    type: http-request\n    match: \"^https://a\"\n    code: \"$done();\"\n",
            "scripts are disabled",
        ),
        (
            "mixed-port: 0\nmodules:\n  - name: m1\n    url: https://example.invalid/a.sgmodule\n",
            "modules are disabled",
        ),
    ] {
        std::fs::write(&cfg, yaml).unwrap();
        let out = Command::new(bin())
            .args(["-t", "-d"])
            .arg(&home)
            .arg("-f")
            .arg(&cfg)
            .output()
            .unwrap();
        assert!(!out.status.success(), "expected failure for {yaml}");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(combined.contains(expected), "{combined}");
    }
}

#[cfg(feature = "mitm-script")]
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

#[cfg(all(feature = "mitm-script", unix))]
#[tokio::test]
async fn live_daemon_m4_p12_scripts_httpclient_store_restart_modules_and_controller_api() {
    use std::collections::HashMap;
    use std::io::Write as _;
    use std::net::{Ipv4Addr, TcpListener as StdTcpListener};
    use std::process::{Child, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use mahoro_mitm::ca::RootCa;
    use mahoro_tls::ca::{build_root_store, build_server_config, default_crypto_provider};
    use rustls::ClientConfig;
    use rustls::pki_types::ServerName;
    use serde_json::Value;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn reserve_tcp_port() -> u16 {
        let listener = StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    }

    async fn ctrl_request(
        port: u16,
        method: &str,
        path: &str,
        auth: Option<&str>,
        body: Option<&[u8]>,
    ) -> (u16, HashMap<String, String>, Vec<u8>) {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .expect("connect controller");
        let mut req =
            format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
        if let Some(auth) = auth {
            req.push_str(&format!("Authorization: {auth}\r\n"));
        }
        if let Some(body) = body {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        if let Some(body) = body {
            stream.write_all(body).await.unwrap();
        }
        stream.flush().await.unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("controller response separator");
        let head = String::from_utf8_lossy(&raw[..split]).into_owned();
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let mut headers = HashMap::new();
        for line in head.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        let body_bytes = raw[split + 4..].to_vec();
        // Handle chunked transfer encoding if controller uses chunked framing.
        let decoded = if headers
            .get("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        {
            let mut out = Vec::new();
            let mut rest = body_bytes.as_slice();
            while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
                let len_str = std::str::from_utf8(&rest[..pos]).unwrap().trim();
                let len = usize::from_str_radix(len_str.split(';').next().unwrap(), 16).unwrap();
                rest = &rest[pos + 2..];
                if len == 0 {
                    break;
                }
                out.extend_from_slice(&rest[..len]);
                rest = &rest[len + 2..];
            }
            out
        } else {
            body_bytes
        };
        (status, headers, decoded)
    }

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
            let mut tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy_port))
                .await
                .unwrap();
            let connect_req = format!(
                "CONNECT {host}:{origin_port} HTTP/1.1\r\nHost: {host}:{origin_port}\r\n\r\n"
            );
            tcp.write_all(connect_req.as_bytes()).await.unwrap();
            let mut hdr = Vec::new();
            let mut b = [0u8; 1];
            while !hdr.ends_with(b"\r\n\r\n") {
                tcp.read_exact(&mut b).await.unwrap();
                hdr.push(b[0]);
            }
            assert!(
                String::from_utf8_lossy(&hdr).starts_with("HTTP/1.1 200"),
                "CONNECT failed: {}",
                String::from_utf8_lossy(&hdr)
            );
            let roots = build_root_store(false, &[ca_pem]).unwrap();
            let client_cfg = ClientConfig::builder_with_provider(default_crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(client_cfg));
            let sni = ServerName::try_from(host.clone()).unwrap();
            let mut tls = connector.connect(sni, tcp).await.unwrap();
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: {host}:{origin_port}\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n"
            );
            tls.write_all(req.as_bytes()).await.unwrap();
            tls.flush().await.unwrap();
            let mut raw = Vec::new();
            let _ = tls.read_to_end(&mut raw).await;
            let split = raw
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("HTTP response separator");
            let head = String::from_utf8_lossy(&raw[..split]).into_owned();
            let status: u16 = head
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            let mut headers = HashMap::new();
            for line in head.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':') {
                    headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                }
            }
            let body = raw[split + 4..].to_vec();
            (status, headers, body)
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
