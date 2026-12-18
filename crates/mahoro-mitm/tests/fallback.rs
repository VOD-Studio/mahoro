use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http2 as client_http2;
use hyper::server::conn::{http1 as server_http1, http2 as server_http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use mahoro_mitm::ca::{RootCa, RootCaStore};
use mahoro_mitm::cert::LazyCertIssuer;
use mahoro_mitm::engine::{MitmEngine, MitmEngineConfig};
use mahoro_mitm::http_engine::{ConnectionContext, HttpEngine};
use mahoro_mitm::interceptor::NoopInterceptor;
use mahoro_mitm::upstream::{
    BoxedStream, UpstreamDialer, UpstreamTarget, UpstreamTlsConfig, UpstreamTlsConnector,
};
use mahoro_mitm::{BoxFuture, MitmError};
use mahoro_tls::ca::{build_server_config, default_crypto_provider};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const TEST_TIMEOUT: Duration = Duration::from_secs(10);

struct CountingDialer {
    origin_addr: SocketAddr,
    calls: AtomicUsize,
    seen_targets: Mutex<Vec<UpstreamTarget>>,
}

impl CountingDialer {
    fn new(origin_addr: SocketAddr) -> Self {
        Self {
            origin_addr,
            calls: AtomicUsize::new(0),
            seen_targets: Mutex::new(Vec::new()),
        }
    }

    fn count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn targets(&self) -> Vec<UpstreamTarget> {
        self.seen_targets.lock().unwrap().clone()
    }
}

impl UpstreamDialer for CountingDialer {
    fn dial<'a>(
        &'a self,
        target: &'a UpstreamTarget,
    ) -> BoxFuture<'a, Result<BoxedStream, MitmError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.seen_targets.lock().unwrap().push(target.clone());
        let addr = self.origin_addr;
        Box::pin(async move {
            let stream = TcpStream::connect(addr)
                .await
                .map_err(|error| MitmError::Upstream(format!("connect {addr}: {error}")))?;
            Ok(Box::new(stream) as BoxedStream)
        })
    }
}

fn generate_origin_cert(san: &str) -> (String, String) {
    let certified = rcgen::generate_simple_self_signed(vec![san.to_owned()]).unwrap();
    (certified.cert.pem(), certified.signing_key.serialize_pem())
}

fn client_connector_trusting(ca: &RootCa, alpn: Vec<Vec<u8>>) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.add(ca.cert_der().to_vec().into()).unwrap();
    let mut cfg = ClientConfig::builder_with_provider(default_crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    TlsConnector::from(Arc::new(cfg))
}

fn build_engine(
    ca: &Arc<RootCa>,
    origin_cert_pem: &str,
    dialer: Arc<CountingDialer>,
    h2_enabled: bool,
) -> Arc<MitmEngine> {
    let ca_store = Arc::new(RootCaStore::new(Arc::clone(ca)));
    let cert_issuer = Arc::new(LazyCertIssuer::new(ca_store));
    let upstream_tls = UpstreamTlsConnector::new(
        UpstreamTlsConfig {
            skip_cert_verify: false,
            client_fingerprint: Some("none".to_owned()),
            custom_ca_pems: vec![origin_cert_pem.to_owned()],
            ..UpstreamTlsConfig::default()
        }
        .with_h2(h2_enabled),
    )
    .unwrap();
    let interceptor = Arc::new(NoopInterceptor);
    let http_engine = Arc::new(HttpEngine::new(
        dialer,
        Arc::new(upstream_tls),
        Arc::clone(&interceptor) as Arc<dyn mahoro_mitm::interceptor::Interceptor>,
    ));
    Arc::new(MitmEngine::new(
        cert_issuer,
        http_engine,
        interceptor,
        MitmEngineConfig { h2_enabled },
    ))
}

async fn spawn_tls_echo_origin(
    cert_pem: &str,
    key_pem: &str,
    alpn: Vec<Vec<u8>>,
) -> (SocketAddr, Arc<Mutex<Vec<Option<Vec<u8>>>>>) {
    let server_cfg = build_server_config(cert_pem.as_bytes(), key_pem.as_bytes(), alpn).unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let negotiated = Arc::new(Mutex::new(Vec::new()));
    let negotiated_bg = Arc::clone(&negotiated);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let negotiated_bg = Arc::clone(&negotiated_bg);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let proto = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
                negotiated_bg.lock().unwrap().push(proto);
                let mut buf = [0u8; 4096];
                loop {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tls.write_all(&buf[..n]).await.is_err() || tls.flush().await.is_err()
                            {
                                break;
                            }
                        }
                    }
                }
                let _ = tls.shutdown().await;
            });
        }
    });

    (addr, negotiated)
}

async fn spawn_https_origin(cert_pem: &str, key_pem: &str, h2: bool) -> SocketAddr {
    let alpn = if h2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    let server_cfg = build_server_config(cert_pem.as_bytes(), key_pem.as_bytes(), alpn).unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = service_fn(|req: Request<Incoming>| async move {
                    let method = req.method().to_string();
                    let path = req.uri().path().to_owned();
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let reply = format!("{method} {path}:{}", String::from_utf8_lossy(&body));
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from(reply)))
                            .unwrap(),
                    )
                });
                if h2 {
                    let _ = server_http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                } else {
                    let _ = server_http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                }
            });
        }
    });

    addr
}

fn conn_ctx(host: &str, port: u16) -> ConnectionContext {
    ConnectionContext {
        connection_id: 0,
        client_addr: None,
        target_host: host.to_owned(),
        dst_ip: None,
        target_port: port,
        is_tls: true,
        sni: None,
        routing_context: None,
    }
}

/// Limits each `poll_write` call to at most `max_chunk` bytes for the first `remaining`
/// bytes written, forcing multi-read prefix accumulation on the receiver.
struct SplitWriteStream<IO> {
    inner: IO,
    max_chunk: usize,
    remaining: usize,
}

impl<IO> SplitWriteStream<IO> {
    fn new(inner: IO, max_chunk: usize, remaining: usize) -> Self {
        Self {
            inner,
            max_chunk,
            remaining,
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for SplitWriteStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for SplitWriteStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let limit = if this.remaining > 0 {
            buf.len().min(this.max_chunk).min(this.remaining)
        } else {
            buf.len()
        };
        match Pin::new(&mut this.inner).poll_write(cx, &buf[..limit]) {
            Poll::Ready(Ok(n)) => {
                this.remaining = this.remaining.saturating_sub(n);
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn mqtt_and_binary_tls_degrade_to_raw_tls_fallback_with_byte_fidelity() {
    let host = "mqtt.example.com";
    let (origin_cert, origin_key) = generate_origin_cert(host);
    let (origin_addr, negotiated_alpns) =
        spawn_tls_echo_origin(&origin_cert, &origin_key, vec![b"h2".to_vec()]).await;

    let ca = Arc::new(RootCa::generate().unwrap());
    let dialer = Arc::new(CountingDialer::new(origin_addr));
    let engine = build_engine(&ca, &origin_cert, Arc::clone(&dialer), true);

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let handle = tokio::spawn({
        let engine = Arc::clone(&engine);
        async move {
            engine
                .handle_tls(server_io, conn_ctx(host, origin_addr.port()))
                .await
        }
    });

    // Client offers no ALPN (typical for MQTT over TLS / custom binary TLS).
    let connector = client_connector_trusting(&ca, vec![]);
    let server_name = ServerName::try_from(host.to_owned()).unwrap();
    let mut tls = timeout(TEST_TIMEOUT, connector.connect(server_name, client_io))
        .await
        .unwrap()
        .unwrap();

    // MQTT 3.1.1 CONNECT packet starting with 0x10.
    let mqtt_connect: &[u8] = &[
        0x10, 0x10, 0x00, 0x04, b'M', b'Q', b'T', b'T', 0x04, 0x02, 0x00, 0x3c, 0x00, 0x04, b't',
        b'e', b's', b't',
    ];
    tls.write_all(mqtt_connect).await.unwrap();
    tls.flush().await.unwrap();
    let mut echoed = vec![0u8; mqtt_connect.len()];
    timeout(TEST_TIMEOUT, tls.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, mqtt_connect);

    // Follow-up binary frame containing arbitrary bytes including NUL and 0xff.
    let binary_frame: Vec<u8> = (0u8..=255).collect();
    tls.write_all(&binary_frame).await.unwrap();
    tls.flush().await.unwrap();
    let mut echoed_frame = vec![0u8; binary_frame.len()];
    timeout(TEST_TIMEOUT, tls.read_exact(&mut echoed_frame))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed_frame, binary_frame);

    tls.shutdown().await.unwrap();
    let mut trailing = Vec::new();
    timeout(TEST_TIMEOUT, tls.read_to_end(&mut trailing))
        .await
        .unwrap()
        .unwrap();
    assert!(trailing.is_empty());

    let result = timeout(TEST_TIMEOUT, handle).await.unwrap().unwrap();
    assert!(result.is_ok(), "unexpected fallback error: {result:?}");
    assert_eq!(dialer.count(), 1);
    assert!(
        dialer.targets()[0].alpn.is_empty(),
        "raw TLS fallback without downstream ALPN must not advertise h2 upstream"
    );
    assert_eq!(*negotiated_alpns.lock().unwrap(), vec![None]);
}

#[tokio::test]
async fn non_h2_payload_over_h2_alpn_degrades_to_raw_tls_fallback() {
    let host = "custom-h2.example.com";
    let (origin_cert, origin_key) = generate_origin_cert(host);
    let (origin_addr, negotiated_alpns) =
        spawn_tls_echo_origin(&origin_cert, &origin_key, vec![b"h2".to_vec()]).await;

    let ca = Arc::new(RootCa::generate().unwrap());
    let dialer = Arc::new(CountingDialer::new(origin_addr));
    let engine = build_engine(&ca, &origin_cert, Arc::clone(&dialer), true);

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let handle = tokio::spawn({
        let engine = Arc::clone(&engine);
        async move {
            engine
                .handle_tls(server_io, conn_ctx(host, origin_addr.port()))
                .await
        }
    });

    let connector = client_connector_trusting(&ca, vec![b"h2".to_vec()]);
    let server_name = ServerName::try_from(host.to_owned()).unwrap();
    let mut tls = timeout(TEST_TIMEOUT, connector.connect(server_name, client_io))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));

    // Starts with valid H2 preface bytes "PRI " then diverges -> must fall back without losing bytes.
    let payload = b"PRI NOT-HTTP2-AT-ALL\x00\x01\x02";
    tls.write_all(&payload[..4]).await.unwrap();
    tls.flush().await.unwrap();
    tls.write_all(&payload[4..]).await.unwrap();
    tls.flush().await.unwrap();

    let mut echoed = vec![0u8; payload.len()];
    timeout(TEST_TIMEOUT, tls.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, payload);

    tls.shutdown().await.unwrap();
    let result = timeout(TEST_TIMEOUT, handle).await.unwrap().unwrap();
    assert!(result.is_ok(), "unexpected fallback error: {result:?}");
    assert_eq!(dialer.count(), 1);
    assert_eq!(
        *negotiated_alpns.lock().unwrap(),
        vec![Some(b"h2".to_vec())]
    );
}

#[tokio::test]
async fn short_ambiguous_prefix_followed_by_half_close_forwards_via_fallback() {
    let host = "short.example.com";
    let (origin_cert, origin_key) = generate_origin_cert(host);
    let (origin_addr, _) = spawn_tls_echo_origin(&origin_cert, &origin_key, vec![]).await;

    let ca = Arc::new(RootCa::generate().unwrap());
    let dialer = Arc::new(CountingDialer::new(origin_addr));
    let engine = build_engine(&ca, &origin_cert, Arc::clone(&dialer), false);

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let handle = tokio::spawn({
        let engine = Arc::clone(&engine);
        async move {
            engine
                .handle_tls(server_io, conn_ctx(host, origin_addr.port()))
                .await
        }
    });

    let connector = client_connector_trusting(&ca, vec![]);
    let server_name = ServerName::try_from(host.to_owned()).unwrap();
    let mut tls = timeout(TEST_TIMEOUT, connector.connect(server_name, client_io))
        .await
        .unwrap()
        .unwrap();

    tls.write_all(b"GE").await.unwrap();
    tls.shutdown().await.unwrap();

    let mut echoed = Vec::new();
    timeout(TEST_TIMEOUT, tls.read_to_end(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, b"GE");

    let result = timeout(TEST_TIMEOUT, handle).await.unwrap().unwrap();
    assert!(result.is_ok(), "unexpected fallback error: {result:?}");
    assert_eq!(dialer.count(), 1);
}

#[tokio::test]
async fn split_prefix_http1_routes_into_http_engine_without_loss() {
    let host = "h1.example.com";
    let (origin_cert, origin_key) = generate_origin_cert(host);
    let origin_addr = spawn_https_origin(&origin_cert, &origin_key, false).await;

    let ca = Arc::new(RootCa::generate().unwrap());
    let dialer = Arc::new(CountingDialer::new(origin_addr));
    let engine = build_engine(&ca, &origin_cert, Arc::clone(&dialer), false);

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let handle = tokio::spawn({
        let engine = Arc::clone(&engine);
        async move {
            engine
                .handle_tls(server_io, conn_ctx(host, origin_addr.port()))
                .await
        }
    });

    let connector = client_connector_trusting(&ca, vec![b"http/1.1".to_vec()]);
    let server_name = ServerName::try_from(host.to_owned()).unwrap();
    let mut tls = timeout(TEST_TIMEOUT, connector.connect(server_name, client_io))
        .await
        .unwrap()
        .unwrap();

    // Drip-feed the HTTP/1.1 method prefix 1 byte per TLS record to exercise multi-read peek.
    for byte in b"POST /echo" {
        tls.write_all(&[*byte]).await.unwrap();
        tls.flush().await.unwrap();
    }
    let rest =
        format!(" HTTP/1.1\r\nHost: {host}\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello");
    tls.write_all(rest.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();

    let mut resp = Vec::new();
    timeout(TEST_TIMEOUT, tls.read_to_end(&mut resp))
        .await
        .unwrap()
        .unwrap();
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(
        resp_str.contains("200 OK"),
        "unexpected response: {resp_str}"
    );
    assert!(
        resp_str.ends_with("POST /echo:hello"),
        "unexpected body: {resp_str}"
    );

    let _ = timeout(TEST_TIMEOUT, handle).await;
    assert_eq!(dialer.count(), 1);
}

#[tokio::test]
async fn split_prefix_http2_routes_into_http_engine_without_loss() {
    let host = "h2.example.com";
    let (origin_cert, origin_key) = generate_origin_cert(host);
    let origin_addr = spawn_https_origin(&origin_cert, &origin_key, true).await;

    let ca = Arc::new(RootCa::generate().unwrap());
    let dialer = Arc::new(CountingDialer::new(origin_addr));
    let engine = build_engine(&ca, &origin_cert, Arc::clone(&dialer), true);

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let handle = tokio::spawn({
        let engine = Arc::clone(&engine);
        async move {
            engine
                .handle_tls(server_io, conn_ctx(host, origin_addr.port()))
                .await
        }
    });

    let connector = client_connector_trusting(&ca, vec![b"h2".to_vec()]);
    let server_name = ServerName::try_from(host.to_owned()).unwrap();
    let tls = timeout(TEST_TIMEOUT, connector.connect(server_name, client_io))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));

    // Split the first 32 plaintext bytes into 3-byte writes so the 24-byte H2 preface spans many reads.
    let split = SplitWriteStream::new(tls, 3, 32);
    let (mut sender, conn) = timeout(
        TEST_TIMEOUT,
        client_http2::handshake(TokioExecutor::new(), TokioIo::new(split)),
    )
    .await
    .unwrap()
    .unwrap();
    let conn_task = tokio::spawn(conn);

    let req = Request::builder()
        .method("POST")
        .uri(format!("https://{host}/h2-check"))
        .body(Full::new(Bytes::from_static(b"payload")))
        .unwrap();
    let resp = timeout(TEST_TIMEOUT, sender.send_request(req))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, Bytes::from_static(b"POST /h2-check:payload"));

    drop(sender);
    let _ = timeout(TEST_TIMEOUT, conn_task).await;
    let _ = timeout(TEST_TIMEOUT, handle).await;
    assert_eq!(dialer.count(), 1);
}

#[tokio::test]
async fn immediate_eof_after_tls_handshake_returns_ok_with_zero_dials() {
    let host = "eof.example.com";
    let (origin_cert, _origin_key) = generate_origin_cert(host);
    let dummy_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();

    let ca = Arc::new(RootCa::generate().unwrap());
    let dialer = Arc::new(CountingDialer::new(dummy_addr));
    let engine = build_engine(&ca, &origin_cert, Arc::clone(&dialer), true);

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let handle = tokio::spawn({
        let engine = Arc::clone(&engine);
        async move { engine.handle_tls(server_io, conn_ctx(host, 443)).await }
    });

    let connector = client_connector_trusting(&ca, vec![b"http/1.1".to_vec()]);
    let server_name = ServerName::try_from(host.to_owned()).unwrap();
    let mut tls = timeout(TEST_TIMEOUT, connector.connect(server_name, client_io))
        .await
        .unwrap()
        .unwrap();
    tls.shutdown().await.unwrap();

    let result = timeout(TEST_TIMEOUT, handle).await.unwrap().unwrap();
    assert!(result.is_ok(), "expected clean Ok(()), got: {result:?}");
    assert_eq!(dialer.count(), 0);
}
