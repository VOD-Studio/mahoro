use std::sync::Arc;
use std::time::Duration;

use mahoro_mitm::upstream::{UpstreamTlsConfig, UpstreamTlsConnector, resolve_client_fingerprint};
use mahoro_tls::ca::build_server_config;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

fn generate_self_signed_localhost() -> (String, String) {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("self-signed");
    (certified.cert.pem(), certified.signing_key.serialize_pem())
}

async fn spawn_echo_tls_server(
    cert_pem: &str,
    key_pem: &str,
    alpn: Vec<Vec<u8>>,
) -> std::net::SocketAddr {
    let cfg =
        build_server_config(cert_pem.as_bytes(), key_pem.as_bytes(), alpn).expect("server config");
    let acceptor = TlsAcceptor::from(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let mut buf = [0u8; 4];
                    if tls.read_exact(&mut buf).await.is_ok() {
                        let _ = tls.write_all(b"pong").await;
                        let _ = tls.shutdown().await;
                    }
                }
            });
        }
    });
    addr
}

async fn capture_client_hello(connector: &UpstreamTlsConnector) -> Vec<u8> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connector = connector.clone();

    let server = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let mut header = [0u8; 5];
        tcp.read_exact(&mut header).await.unwrap();
        assert_eq!(header[0], 0x16, "expected TLS handshake record");
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let mut body = vec![0u8; len];
        tcp.read_exact(&mut body).await.unwrap();
        let mut record = header.to_vec();
        record.extend_from_slice(&body);
        record
    });

    let tcp = TcpStream::connect(addr).await.unwrap();
    // Connection fails because the dummy listener closes after capturing ClientHello.
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        connector.connect(tcp, "example.com"),
    )
    .await;

    server.await.unwrap()
}

fn parse_client_hello_cipher_suites(record: &[u8]) -> Vec<u16> {
    // TLS record header (5) + handshake header (4) + legacy_version (2) + random (32) = 43
    assert!(record.len() > 44);
    assert_eq!(record[5], 0x01, "expected ClientHello handshake message");
    let mut pos = 43;
    let sid_len = usize::from(record[pos]);
    pos += 1 + sid_len;
    let cs_len = usize::from(u16::from_be_bytes([record[pos], record[pos + 1]]));
    pos += 2;
    let mut suites = Vec::with_capacity(cs_len / 2);
    for &chunk in record[pos..pos + cs_len].as_chunks::<2>().0 {
        suites.push(u16::from_be_bytes(chunk));
    }
    suites
}

fn is_grease(value: u16) -> bool {
    let [hi, lo] = value.to_be_bytes();
    hi == lo && (hi & 0x0f) == 0x0a
}

#[test]
fn fingerprint_resolution_follows_priority_and_normalizes_case() {
    assert_eq!(resolve_client_fingerprint(None, None), "chrome");
    assert_eq!(resolve_client_fingerprint(Some(""), Some("  ")), "chrome");
    assert_eq!(resolve_client_fingerprint(None, Some("Firefox")), "firefox");
    assert_eq!(
        resolve_client_fingerprint(Some("Safari"), Some("firefox")),
        "safari"
    );
    assert_eq!(
        resolve_client_fingerprint(Some("NONE"), Some("chrome")),
        "none"
    );
}

#[test]
fn unknown_fingerprint_is_rejected() {
    let err = UpstreamTlsConnector::new(UpstreamTlsConfig {
        client_fingerprint: Some("not-a-browser".to_owned()),
        ..Default::default()
    })
    .unwrap_err();
    assert!(err.to_string().contains("not-a-browser"));
}

#[tokio::test]
async fn strict_verification_rejects_untrusted_and_accepts_custom_ca_or_skip_verify() {
    let (cert_pem, key_pem) = generate_self_signed_localhost();
    let addr = spawn_echo_tls_server(
        &cert_pem,
        &key_pem,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    )
    .await;

    for fp in [None, Some("none".to_owned())] {
        // 1. Default strict verification rejects self-signed origin.
        let strict = UpstreamTlsConnector::new(UpstreamTlsConfig {
            client_fingerprint: fp.clone(),
            ..Default::default()
        })
        .unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        assert!(
            strict.connect(tcp, "localhost").await.is_err(),
            "strict should reject self-signed cert for fp={fp:?}"
        );

        // 2. skip-cert-verify accepts self-signed origin.
        let insecure = UpstreamTlsConnector::new(UpstreamTlsConfig {
            client_fingerprint: fp.clone(),
            skip_cert_verify: true,
            ..Default::default()
        })
        .unwrap();
        let mut tls = insecure
            .connect(TcpStream::connect(addr).await.unwrap(), "localhost")
            .await
            .expect("skip_cert_verify handshake");
        // Default ALPN is http/1.1 even though server supports h2 + http/1.1.
        assert_eq!(tls.alpn_protocol(), Some(&b"http/1.1"[..]));
        tls.write_all(b"ping").await.unwrap();
        let mut resp = [0u8; 4];
        tls.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"pong");

        // 3. Custom CA root accepts self-signed origin strictly.
        let trusted = UpstreamTlsConnector::new(UpstreamTlsConfig {
            client_fingerprint: fp,
            custom_ca_pems: vec![cert_pem.clone()],
            ..Default::default()
        })
        .unwrap();
        let mut tls = trusted
            .connect_with_alpn(
                TcpStream::connect(addr).await.unwrap(),
                "localhost",
                &["h2".to_owned(), "http/1.1".to_owned()],
            )
            .await
            .expect("custom CA handshake");
        assert_eq!(tls.alpn_protocol(), Some(&b"h2"[..]));
        tls.write_all(b"ping").await.unwrap();
        tls.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"pong");
    }
}

#[tokio::test]
async fn default_chrome_emits_grease_and_none_emits_standard_rustls() {
    let default_chrome = Arc::new(UpstreamTlsConnector::new(UpstreamTlsConfig::default()).unwrap());
    assert_eq!(default_chrome.fingerprint(), "chrome");
    let chrome_hello = capture_client_hello(&default_chrome).await;
    let chrome_suites = parse_client_hello_cipher_suites(&chrome_hello);
    assert!(
        is_grease(chrome_suites[0]),
        "expected GREASE cipher suite first in default chrome ClientHello, got {:#06x}",
        chrome_suites[0]
    );

    let global_firefox = UpstreamTlsConnector::new(UpstreamTlsConfig {
        global_client_fingerprint: Some("firefox".to_owned()),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(global_firefox.fingerprint(), "firefox");
    let firefox_hello = capture_client_hello(&global_firefox).await;
    let firefox_suites = parse_client_hello_cipher_suites(&firefox_hello);
    // Firefox does not send a GREASE cipher suite at index 0.
    assert!(!is_grease(firefox_suites[0]));
    // Firefox prefers 0x1301, 0x1303, 0x1302 (ChaCha20 before AES-256).
    assert_eq!(&firefox_suites[..3], &[0x1301, 0x1303, 0x1302]);

    let standard = UpstreamTlsConnector::new(UpstreamTlsConfig {
        client_fingerprint: Some("none".to_owned()),
        ..Default::default()
    })
    .unwrap();
    let rustls_hello = capture_client_hello(&standard).await;
    let rustls_suites = parse_client_hello_cipher_suites(&rustls_hello);
    assert!(
        !rustls_suites.iter().copied().any(is_grease),
        "standard rustls ClientHello must not include GREASE"
    );
    assert_ne!(chrome_suites, rustls_suites);
    assert_ne!(firefox_suites, rustls_suites);
}
