use std::collections::HashMap;
use std::future::poll_fn;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rustls_shaped::crypto::SupportedKxGroup;
use rustls_shaped::crypto::ring::cipher_suite::{
    TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
};
use rustls_shaped::crypto::ring::kx_group::X25519;
use rustls_shaped::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use x25519_dalek::{PublicKey, StaticSecret};

use super::*;
use crate::client::{TlsClient, TlsClientOptions};

fn parse_kv_line(line: &str) -> (&str, HashMap<&str, &str>) {
    let mut parts = line.split('\t');
    let kind = parts.next().unwrap();
    let mut map = HashMap::new();
    for part in parts {
        if let Some((k, v)) = part.split_once('=') {
            map.insert(k, v);
        }
    }
    (kind, map)
}

#[test]
fn pinned_go_reality_wire_and_config_vectors_match_byte_for_byte() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../rust/app-cases/fixtures/reality-wire-vectors.txt");
    let content = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));

    let mut checked = 0usize;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (kind, kv) = parse_kv_line(line);
        match kind {
            "HANDSHAKE" => {
                let server_priv: [u8; 32] =
                    hex::decode(kv["server_priv"]).unwrap().try_into().unwrap();
                let server_pub: [u8; 32] =
                    hex::decode(kv["server_pub"]).unwrap().try_into().unwrap();
                let client_priv: [u8; 32] =
                    hex::decode(kv["client_priv"]).unwrap().try_into().unwrap();
                let client_pub: [u8; 32] =
                    hex::decode(kv["client_pub"]).unwrap().try_into().unwrap();
                let hello_aad = hex::decode(kv["hello_aad"]).unwrap();
                let short_id: [u8; 8] = hex::decode(kv["short_id"]).unwrap().try_into().unwrap();
                let unix: u64 = kv["unix"].parse().unwrap();
                let expected_pt = hex::decode(kv["plaintext"]).unwrap();
                let expected_shared = hex::decode(kv["shared"]).unwrap();
                let expected_auth_key = hex::decode(kv["auth_key"]).unwrap();
                let expected_session_id = hex::decode(kv["session_id"]).unwrap();

                let server_secret = StaticSecret::from(server_priv);
                let client_secret = StaticSecret::from(client_priv);
                assert_eq!(PublicKey::from(&server_secret).as_bytes(), &server_pub);
                assert_eq!(PublicKey::from(&client_secret).as_bytes(), &client_pub);

                let shared_c = client_secret.diffie_hellman(&PublicKey::from(server_pub));
                let shared_s = server_secret.diffie_hellman(&PublicKey::from(client_pub));
                assert_eq!(shared_c.as_bytes(), expected_shared.as_slice());
                assert_eq!(shared_s.as_bytes(), expected_shared.as_slice());

                let salt: [u8; 20] = hello_aad[6..26].try_into().unwrap();
                let nonce: [u8; 12] = hello_aad[26..38].try_into().unwrap();
                let auth_key = derive_auth_key(shared_c.as_bytes(), &salt);
                assert_eq!(auth_key.as_slice(), expected_auth_key.as_slice());

                let pt = build_client_plaintext(unix, short_id);
                assert_eq!(pt.as_slice(), expected_pt.as_slice());

                let sid = seal_session_id(&auth_key, &nonce, &pt, &hello_aad).unwrap();
                assert_eq!(sid.as_slice(), expected_session_id.as_slice());

                let opened = open_session_id(&auth_key, &nonce, &sid, &hello_aad).unwrap();
                assert_eq!(opened, pt);
                checked += 1;
            }
            "CERT_PROOF" => {
                let auth_key: [u8; 32] = hex::decode(kv["auth_key"]).unwrap().try_into().unwrap();
                let ed_pub: [u8; 32] = hex::decode(kv["ed_pub"]).unwrap().try_into().unwrap();
                let expected_sig: [u8; 64] =
                    hex::decode(kv["hmac_sig"]).unwrap().try_into().unwrap();
                let expected_cert = hex::decode(kv["forged_cert"]).unwrap();

                let sig = compute_cert_hmac(&auth_key, &ed_pub);
                assert_eq!(sig, expected_sig);

                let built = build_minimal_ed25519_cert_bytes(&ed_pub, &sig);
                assert_eq!(
                    built, expected_cert,
                    "minimal Ed25519 cert must match Go byte-for-byte"
                );
                assert!(verify_cert_hmac(&auth_key, &built));

                let mut tampered = built.clone();
                tampered[built.len() - 1] ^= 0x01;
                assert!(!verify_cert_hmac(&auth_key, &tampered));
                checked += 1;
            }
            "CLIENT_OPT" => {
                let mlkem = kv["mlkem"] == "true";
                let res = RealityClientConfig::parse(kv["public_key"], kv["short_id"], mlkem);
                match kv["status"] {
                    "NONE" => assert_eq!(res.unwrap(), None, "case {}", kv["name"]),
                    "OK" => {
                        let cfg = res.unwrap().expect("expected Some");
                        assert_eq!(
                            hex::encode(cfg.public_key),
                            kv["pub_hex"],
                            "case {}",
                            kv["name"]
                        );
                        assert_eq!(
                            hex::encode(cfg.short_id),
                            kv["sid_hex"],
                            "case {}",
                            kv["name"]
                        );
                        assert_eq!(cfg.support_x25519mlkem768, mlkem);
                    }
                    "ERR" => {
                        let err = res.unwrap_err();
                        assert_eq!(err, kv["err"], "case {}", kv["name"]);
                    }
                    other => panic!("unexpected status {other}"),
                }
                checked += 1;
            }
            "SERVER_CFG" => {
                let max_diff: i64 = kv["max_diff"].parse().unwrap();
                let sids: Vec<String> = match kv["name"] {
                    "valid_basic" => vec!["".into(), "aabb".into(), "10f897e26c4b9478".into()],
                    "bad_sid_len" => vec!["010203040506070809".into()],
                    "bad_sid_hex" => vec!["zz".into()],
                    "bad_sid_odd" => vec!["abc".into()],
                    _ => vec!["".into()],
                };
                let res = RealityServerConfig::build(
                    kv["private_key"],
                    &sids,
                    &["example.com".into()],
                    max_diff,
                    RealityLimitFallback::default(),
                    RealityLimitFallback::default(),
                );
                match kv["status"] {
                    "OK" => {
                        let cfg = res.unwrap();
                        let expected_ns: i64 = kv["max_diff_ns"].parse().unwrap();
                        assert_eq!(cfg.max_time_diff_micros * 1000, expected_ns);
                        assert_eq!(
                            cfg.short_ids.len(),
                            kv["short_id_count"].parse::<usize>().unwrap()
                        );
                    }
                    "ERR" => {
                        let err = res.unwrap_err();
                        assert!(!err.is_empty(), "case {}", kv["name"]);
                        if kv["name"] == "bad_priv_len" || kv["name"] == "bad_sid_len" {
                            assert_eq!(err, kv["err"], "case {}", kv["name"]);
                        }
                    }
                    other => panic!("unexpected status {other}"),
                }
                checked += 1;
            }
            other => panic!("unexpected vector kind {other}"),
        }
    }
    assert!(
        checked >= 17,
        "expected >= 17 pinned vectors, checked {checked}"
    );
}

struct CoverServer {
    addr: SocketAddr,
    ca_pem: String,
    _task: tokio::task::JoinHandle<()>,
}

async fn spawn_cover_tls_server(
    host: &str,
    suite: Option<rustls_shaped::SupportedCipherSuite>,
    kx_groups: Vec<&'static dyn SupportedKxGroup>,
    alpn: Vec<Vec<u8>>,
    http_body: &'static [u8],
    captured_req: Option<oneshot::Sender<Vec<u8>>>,
) -> CoverServer {
    let cert = rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
    let ca_pem = cert.cert.pem();
    let mut provider = rustls_shaped::crypto::ring::default_provider();
    if let Some(suite) = suite {
        provider.cipher_suites = vec![suite];
    }
    provider.kx_groups = kx_groups;
    let mut server_cfg = rustls_shaped::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls_shaped::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())),
        )
        .unwrap();
    server_cfg.alpn_protocols = alpn;
    let server_cfg = Arc::new(server_cfg);
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(std::sync::Mutex::new(captured_req));
    let task = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let cfg = server_cfg.clone();
            let captured = captured.clone();
            tokio::spawn(async move {
                let conn = rustls_shaped::ServerConnection::new(cfg).unwrap();
                let mut stream = match accept_shaped_server(socket, conn).await {
                    Ok(s) => s,
                    Err(_) => return,
                };
                let mut buf = vec![0u8; 4096];
                if let Ok(n) = stream.read(&mut buf).await
                    && n > 0
                {
                    if let Some(tx) = captured.lock().unwrap().take() {
                        let _ = tx.send(buf[..n].to_vec());
                    }
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        http_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(http_body).await;
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    });
    CoverServer {
        addr,
        ca_pem,
        _task: task,
    }
}

struct ShapedServerStream {
    io: TcpStream,
    conn: rustls_shaped::ServerConnection,
}

async fn accept_shaped_server(
    mut io: TcpStream,
    mut conn: rustls_shaped::ServerConnection,
) -> std::io::Result<ShapedServerStream> {
    let mut rbuf = [0u8; 8192];
    while conn.is_handshaking() {
        while conn.wants_write() {
            let mut out = Vec::new();
            conn.write_tls(&mut out)?;
            io.write_all(&out).await?;
        }
        io.flush().await?;
        if !conn.is_handshaking() {
            break;
        }
        let n = io.read(&mut rbuf).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof",
            ));
        }
        let mut slice = &rbuf[..n];
        while !slice.is_empty() {
            conn.read_tls(&mut slice)?;
            conn.process_new_packets()
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        }
    }
    while conn.wants_write() {
        let mut out = Vec::new();
        conn.write_tls(&mut out)?;
        io.write_all(&out).await?;
    }
    io.flush().await?;
    Ok(ShapedServerStream { io, conn })
}

impl ShapedServerStream {
    async fn read(&mut self, dst: &mut [u8]) -> std::io::Result<usize> {
        use std::io::Read as _;
        loop {
            match self.conn.reader().read(dst) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    let mut buf = [0u8; 4096];
                    let n = self.io.read(&mut buf).await?;
                    if n == 0 {
                        return Ok(0);
                    }
                    let mut slice = &buf[..n];
                    while !slice.is_empty() {
                        self.conn.read_tls(&mut slice)?;
                        self.conn
                            .process_new_packets()
                            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    async fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
        use std::io::Write as _;
        self.conn.writer().write_all(data)?;
        self.flush().await
    }

    async fn flush(&mut self) -> std::io::Result<()> {
        while self.conn.wants_write() {
            let mut out = Vec::new();
            self.conn.write_tls(&mut out)?;
            self.io.write_all(&out).await?;
        }
        self.io.flush().await
    }

    async fn shutdown(&mut self) -> std::io::Result<()> {
        self.conn.send_close_notify();
        let _ = self.flush().await;
        self.io.shutdown().await
    }
}

fn gen_reality_keypair() -> (String, String) {
    let mut priv_bytes = [0u8; 32];
    getrandom::fill(&mut priv_bytes).unwrap();
    let secret = StaticSecret::from(priv_bytes);
    let pub_bytes = PublicKey::from(&secret).to_bytes();
    (
        URL_SAFE_NO_PAD.encode(priv_bytes),
        URL_SAFE_NO_PAD.encode(pub_bytes),
    )
}

#[tokio::test]
async fn reality_client_and_server_interop_across_suites_groups_and_fingerprints() {
    let (priv_b64, pub_b64) = gen_reality_keypair();
    let short_id = "10f897e26c4b9478";

    for (suite, mlkem, fp) in [
        (Some(TLS13_AES_128_GCM_SHA256), false, "chrome"),
        (Some(TLS13_AES_256_GCM_SHA384), false, "firefox"),
        (Some(TLS13_CHACHA20_POLY1305_SHA256), false, "safari"),
        (Some(TLS13_AES_128_GCM_SHA256), false, "ios"),
        (Some(TLS13_AES_128_GCM_SHA256), false, "edge"),
        (Some(TLS13_AES_128_GCM_SHA256), false, "qq"),
        // A randomized ClientHello can omit individual TLS 1.3 cipher suites.
        (None, false, "randomized"),
        (Some(TLS13_AES_128_GCM_SHA256), true, "chrome"),
        (Some(TLS13_AES_256_GCM_SHA384), true, "firefox"),
        (Some(TLS13_CHACHA20_POLY1305_SHA256), true, "safari"),
    ] {
        let kx_groups: Vec<&'static dyn SupportedKxGroup> = if mlkem {
            vec![crate::kem::X25519_MLKEM768, X25519]
        } else {
            vec![X25519]
        };
        let cover = spawn_cover_tls_server(
            "cover.example",
            suite,
            kx_groups,
            vec![b"http/1.1".to_vec()],
            b"cover-ok",
            None,
        )
        .await;

        let server_cfg = RealityServerConfig::build(
            &priv_b64,
            &[short_id.to_owned()],
            &["cover.example".to_owned()],
            5_000_000,
            RealityLimitFallback::default(),
            RealityLimitFallback::default(),
        )
        .unwrap();
        let server = Arc::new(RealityServer::new(server_cfg));

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let cover_addr = cover.addr;
        let server_task = tokio::spawn(async move {
            let (conn, _) = listener.accept().await.unwrap();
            let dest = TcpStream::connect(cover_addr).await.unwrap();
            let mut stream = server
                .accept(conn, dest)
                .await
                .unwrap()
                .expect("authenticated");
            let mut buf = vec![0u8; 64 * 1024];
            stream.read_exact(&mut buf).await.unwrap();
            stream.write_all(&buf).await.unwrap();
            stream.flush().await.unwrap();
            stream.shutdown().await.unwrap();
        });

        let client_cfg = RealityClientConfig::parse(&pub_b64, short_id, mlkem)
            .unwrap()
            .unwrap();
        let client = RealityClient::new(client_cfg);
        let tcp = TcpStream::connect(server_addr).await.unwrap();
        let mut stream = client
            .connect(
                tcp,
                "cover.example",
                Some(fp),
                std::slice::from_ref(&cover.ca_pem),
            )
            .await
            .unwrap_or_else(|e| panic!("failed for suite={suite:?} mlkem={mlkem} fp={fp}: {e}"));

        let payload: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
        stream.write_all(&payload).await.unwrap();
        stream.flush().await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(
            echoed, payload,
            "mismatch for suite={suite:?} mlkem={mlkem} fp={fp}"
        );
        server_task.await.unwrap();
    }
}

#[tokio::test]
async fn reality_record_tls_and_server_stream_support_vision_direct_copy() {
    let (priv_b64, pub_b64) = gen_reality_keypair();
    let cover = spawn_cover_tls_server(
        "vision.example",
        Some(TLS13_AES_128_GCM_SHA256),
        vec![crate::kem::X25519_MLKEM768, X25519],
        vec![b"http/1.1".to_vec()],
        b"cover",
        None,
    )
    .await;
    let server = Arc::new(RealityServer::new(
        RealityServerConfig::build(
            &priv_b64,
            &["aabb".into()],
            &["vision.example".into()],
            0,
            RealityLimitFallback::default(),
            RealityLimitFallback::default(),
        )
        .unwrap(),
    ));
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let cover_addr = cover.addr;

    let server_task = tokio::spawn(async move {
        let (conn, _) = listener.accept().await.unwrap();
        let dest = TcpStream::connect(cover_addr).await.unwrap();
        let mut s = server.accept(conn, dest).await.unwrap().expect("authed");
        assert!(s.is_tls13());
        // Encrypted prelude
        let mut hello = [0u8; 8];
        s.read_exact(&mut hello).await.unwrap();
        assert_eq!(&hello, b"PRELUDE!");
        s.write_all(b"ACK-OK!!").await.unwrap();
        s.flush().await.unwrap();
        // Switch both halves to direct raw TCP copy (no close_notify!)
        poll_fn(|cx| s.poll_enable_direct_write(cx)).await.unwrap();
        s.enable_direct_read();
        let mut raw = vec![0u8; 128 * 1024];
        s.read_exact(&mut raw).await.unwrap();
        s.write_all(&raw).await.unwrap();
        s.flush().await.unwrap();
    });

    let client = RealityClient::new(
        RealityClientConfig::parse(&pub_b64, "aabb", true)
            .unwrap()
            .unwrap(),
    );
    let tcp = TcpStream::connect(server_addr).await.unwrap();
    let mut c = client
        .connect_record_tls(tcp, "vision.example", Some("chrome"), &[])
        .await
        .unwrap();
    assert!(c.is_tls13());
    c.write_all(b"PRELUDE!").await.unwrap();
    c.flush().await.unwrap();
    let mut ack = [0u8; 8];
    c.read_exact(&mut ack).await.unwrap();
    assert_eq!(&ack, b"ACK-OK!!");
    poll_fn(|cx| c.poll_enable_direct_write(cx)).await.unwrap();
    c.enable_direct_read();

    let raw_payload: Vec<u8> = (0..128 * 1024).map(|i| ((i * 13) % 256) as u8).collect();
    c.write_all(&raw_payload).await.unwrap();
    c.flush().await.unwrap();
    let mut echoed = vec![0u8; raw_payload.len()];
    c.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, raw_payload);
    server_task.await.unwrap();
}

#[tokio::test]
async fn reality_fallback_forwards_unauthenticated_clients_and_rate_limits() {
    let (priv_b64, pub_b64) = gen_reality_keypair();
    let (req_tx, req_rx) = oneshot::channel();
    let cover = spawn_cover_tls_server(
        "fallback.example",
        Some(TLS13_AES_128_GCM_SHA256),
        vec![X25519],
        vec![b"http/1.1".to_vec()],
        b"REAL-COVER-BODY",
        Some(req_tx),
    )
    .await;

    let server = Arc::new(RealityServer::new(
        RealityServerConfig::build(
            &priv_b64,
            &["deadbeef".into()],
            &["fallback.example".into()],
            0,
            RealityLimitFallback::default(),
            RealityLimitFallback::default(),
        )
        .unwrap(),
    ));
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let cover_addr = cover.addr;

    // 1. REALITY client with wrong short-id -> server falls back to cover, client triggers active-probe fallback and fails auth!
    let srv = server.clone();
    let fallback_task = tokio::spawn(async move {
        let (conn, _) = listener.accept().await.unwrap();
        let dest = TcpStream::connect(cover_addr).await.unwrap();
        assert!(srv.accept(conn, dest).await.unwrap().is_none());
    });
    let wrong_client = RealityClient::new(
        RealityClientConfig::parse(&pub_b64, "00112233", false)
            .unwrap()
            .unwrap(),
    );
    let tcp = TcpStream::connect(server_addr).await.unwrap();
    let err = wrong_client
        .connect(
            tcp,
            "fallback.example",
            Some("chrome"),
            std::slice::from_ref(&cover.ca_pem),
        )
        .await
        .err()
        .expect("expected auth failure");
    assert_eq!(err.to_string(), "REALITY authentication failed");
    let captured = tokio::time::timeout(Duration::from_secs(3), req_rx)
        .await
        .unwrap()
        .unwrap();
    let req_text = String::from_utf8_lossy(&captured);
    assert!(req_text.contains("User-Agent: Chrome"), "got: {req_text}");
    assert!(
        req_text.contains("Cookie: padding=00000"),
        "got: {req_text}"
    );
    drop(fallback_task);

    // 2. Ordinary TLS client -> server transparently proxies real cover site AND applies download rate limit!
    let body_48k: &'static [u8] = Box::leak(vec![b'X'; 48 * 1024].into_boxed_slice());
    let cover2 = spawn_cover_tls_server(
        "fallback.example",
        Some(TLS13_AES_128_GCM_SHA256),
        vec![X25519],
        vec![b"http/1.1".to_vec()],
        body_48k,
        None,
    )
    .await;
    let limited_server = Arc::new(RealityServer::new(
        RealityServerConfig::build(
            &priv_b64,
            &["deadbeef".into()],
            &["fallback.example".into()],
            0,
            RealityLimitFallback::default(),
            RealityLimitFallback {
                after_bytes: 4096,
                bytes_per_sec: 32 * 1024,
                burst_bytes_per_sec: 16 * 1024,
            },
        )
        .unwrap(),
    ));
    let listener2 = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let cover2_addr = cover2.addr;
    let srv2 = tokio::spawn(async move {
        let (conn, _) = listener2.accept().await.unwrap();
        let dest = TcpStream::connect(cover2_addr).await.unwrap();
        assert!(limited_server.accept(conn, dest).await.unwrap().is_none());
    });

    let tls_opts = TlsClientOptions {
        server_name: Some("fallback.example".into()),
        custom_ca_pems: vec![cover2.ca_pem.clone()],
        disable_embed_ca: true,
        ..Default::default()
    };
    let tls_client = TlsClient::new(&tls_opts).unwrap();
    let start = Instant::now();
    let tcp = TcpStream::connect(addr2).await.unwrap();
    let mut stream = tls_client.connect(tcp, "fallback.example").await.unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: fallback.example\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    drop(stream);
    let elapsed = start.elapsed();
    assert!(resp.ends_with(body_48k));
    // 48 KiB after 4 KiB exempt + 32 KiB effective burst => ~12 KiB throttled at 32 KiB/s (~375ms).
    assert!(
        elapsed >= Duration::from_millis(250),
        "expected rate-limited fallback >= 250ms, took {elapsed:?}"
    );
    srv2.await.unwrap();
}

#[tokio::test]
async fn reality_server_enforces_max_time_difference_and_server_names() {
    let (priv_b64, pub_b64) = gen_reality_keypair();
    let cover = spawn_cover_tls_server(
        "allowed.example",
        Some(TLS13_AES_128_GCM_SHA256),
        vec![X25519],
        vec![b"http/1.1".to_vec()],
        b"cover",
        None,
    )
    .await;

    // Negative max-time-difference rejects every client (matches Go Duration.Abs() <= neg == false).
    let strict_server = Arc::new(RealityServer::new(
        RealityServerConfig::build(
            &priv_b64,
            &["".into()],
            &["allowed.example".into()],
            -1,
            RealityLimitFallback::default(),
            RealityLimitFallback::default(),
        )
        .unwrap(),
    ));
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cover_addr = cover.addr;
    let srv_task = tokio::spawn(async move {
        let (conn, _) = listener.accept().await.unwrap();
        let dest = TcpStream::connect(cover_addr).await.unwrap();
        assert!(strict_server.accept(conn, dest).await.unwrap().is_none());
    });
    let client = RealityClient::new(
        RealityClientConfig::parse(&pub_b64, "", false)
            .unwrap()
            .unwrap(),
    );
    let tcp = TcpStream::connect(addr).await.unwrap();
    let err = client
        .connect(
            tcp,
            "allowed.example",
            Some("chrome"),
            std::slice::from_ref(&cover.ca_pem),
        )
        .await
        .err()
        .expect("expected auth rejection");
    assert_eq!(err.to_string(), "REALITY authentication failed");
    drop(srv_task);
}

#[tokio::test]
async fn reality_client_rejects_missing_fingerprint() {
    let (_, pub_b64) = gen_reality_keypair();
    let client = RealityClient::new(
        RealityClientConfig::parse(&pub_b64, "", false)
            .unwrap()
            .unwrap(),
    );
    let (a, _b) = tokio::io::duplex(1024);
    let err = client
        .connect(a, "example.com", None, &[])
        .await
        .err()
        .expect("expected fingerprint error");
    assert_eq!(
        err.to_string(),
        "REALITY is based on uTLS, please set a client-fingerprint"
    );
}
