use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;

use mahoro_mitm::ca::RootCa;
use mahoro_tls::ca::{build_server_config, calculate_fingerprint};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

use crate::common::{
    build_tls_connector, http_connect_tunnel, reserve_tcp_port, spawn_daemon_with_logs,
    wait_ports_ready,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_daemon_intercepts_http_connect_socks5_and_reloads_ca() {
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
    let proxy_port = reserve_tcp_port();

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

    let (_daemon, mut log_rx) = spawn_daemon_with_logs(&home, &cfg_path);
    wait_ports_ready(&[proxy_port], &log_rx).await;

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
        let connector = build_tls_connector(trusted_ca_pem, true, true);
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
    let s = http_connect_tunnel(proxy_port, "api.example.com", origin_port)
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
    let s = http_connect_tunnel(proxy_port, "excluded.example.com", origin_port)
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

    let s = http_connect_tunnel(proxy_port, "api.example.com", origin_port)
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

    let s = http_connect_tunnel(proxy_port, "api.example.com", origin_port)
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
