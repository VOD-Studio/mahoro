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
}
