use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream;
use http::header::{HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::client::conn::http1 as client_http1;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use mahoro_mitm::ca::{RootCa, RootCaStore};
use mahoro_mitm::cert::LazyCertIssuer;
use mahoro_mitm::engine::{MitmEngine, MitmEngineConfig, PrefixedStream};
use mahoro_mitm::http_engine::{ConnectionContext, HttpEngine};
use mahoro_mitm::interceptor::{
    Interceptor, MitmEvent, NoopInterceptor, RequestAction, RequestContext, ResponseAction,
    full_body,
};
use mahoro_mitm::upstream::{
    BoxedStream, UpstreamDialer, UpstreamTarget, UpstreamTlsConfig, UpstreamTlsConnector,
};
use mahoro_mitm::{BoxFuture, MitmError};
use mahoro_tls::ca::{build_server_config, default_crypto_provider};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::{TlsAcceptor, TlsConnector};

struct CountingDialer {
    origin_addr: SocketAddr,
    calls: AtomicUsize,
}

impl CountingDialer {
    fn new(origin_addr: SocketAddr) -> Self {
        Self {
            origin_addr,
            calls: AtomicUsize::new(0),
        }
    }

    fn count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl UpstreamDialer for CountingDialer {
    fn dial<'a>(
        &'a self,
        _target: &'a UpstreamTarget,
    ) -> BoxFuture<'a, Result<BoxedStream, MitmError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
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

fn client_connector_trusting(ca: &RootCa) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.add(ca.cert_der().to_vec().into()).unwrap();
    let mut cfg = ClientConfig::builder_with_provider(default_crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(cfg))
}

fn client_connector_untrusted() -> TlsConnector {
    let mut cfg = ClientConfig::builder_with_provider(default_crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(cfg))
}

async fn spawn_https_origin(
    cert_pem: &str,
    key_pem: &str,
    stream_gate: Option<Arc<Semaphore>>,
    stream_chunks: usize,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let server_cfg = build_server_config(
        cert_pem.as_bytes(),
        key_pem.as_bytes(),
        vec![b"http/1.1".to_vec()],
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conn_count = Arc::new(AtomicUsize::new(0));
    let conn_count_bg = Arc::clone(&conn_count);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            conn_count_bg.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let stream_gate = stream_gate.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = service_fn(move |req: Request<Incoming>| {
                    let stream_gate = stream_gate.clone();
                    async move {
                        let path = req.uri().path().to_owned();
                        let method = req.method().clone();
                        let req_tag = req
                            .headers()
                            .get("x-mitm-req")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let resp = match (method, path.as_str()) {
                            (Method::GET, "/hello") => {
                                let body = format!("hello:{req_tag}");
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(
                                        Full::new(Bytes::from(body))
                                            .map_err(|never| match never {})
                                            .boxed(),
                                    )
                                    .unwrap()
                            }
                            (Method::POST, "/echo") => {
                                let collected = req.into_body().collect().await.unwrap().to_bytes();
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(
                                        Full::new(collected)
                                            .map_err(|never| match never {})
                                            .boxed(),
                                    )
                                    .unwrap()
                            }
                            (Method::GET, "/stream") => {
                                let gate = stream_gate.clone();
                                let s = stream::unfold(0usize, move |idx| {
                                    let gate = gate.clone();
                                    async move {
                                        if idx >= stream_chunks {
                                            return None;
                                        }
                                        if let Some(ref sem) = gate {
                                            let permit = sem.acquire().await.unwrap();
                                            permit.forget();
                                        }
                                        let chunk =
                                            Bytes::from(vec![(idx & 0xff) as u8; 64 * 1024]);
                                        Some((Ok::<_, Infallible>(Frame::data(chunk)), idx + 1))
                                    }
                                });
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(StreamBody::new(s).boxed())
                                    .unwrap()
                            }
                            _ => Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Empty::new().map_err(|never| match never {}).boxed())
                                .unwrap(),
                        };
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = server_http1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });

    (addr, conn_count)
}

async fn spawn_mitm_listener(
    engine: Arc<MitmEngine>,
    target_host: String,
    dst_ip: Option<IpAddr>,
    target_port: u16,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, peer)) = listener.accept().await {
            let engine = Arc::clone(&engine);
            let ctx = ConnectionContext {
                connection_id: engine.next_connection_id(),
                client_addr: Some(peer),
                target_host: target_host.clone(),
                dst_ip,
                target_port,
                is_tls: true,
                sni: None,
                routing_context: None,
            };
            tokio::spawn(async move {
                let _ = engine.handle_tls(tcp, ctx).await;
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn end_to_end_http1_get_post_keep_alive_and_header_mutation() {
    let root_ca = Arc::new(RootCa::generate().unwrap());
    let ca_store = Arc::new(RootCaStore::new(Arc::clone(&root_ca)));
    let (origin_cert, origin_key) = generate_origin_cert("origin.test");
    let (origin_addr, origin_conns) = spawn_https_origin(&origin_cert, &origin_key, None, 0).await;

    struct HeaderMutator;
    impl Interceptor for HeaderMutator {
        fn on_request<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            req: &'a mut Request<()>,
        ) -> BoxFuture<'a, RequestAction> {
            req.headers_mut().insert(
                HeaderName::from_static("x-mitm-req"),
                HeaderValue::from_static("injected"),
            );
            Box::pin(std::future::ready(RequestAction::Continue))
        }

        fn on_response<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            resp: &'a mut Response<()>,
        ) -> BoxFuture<'a, ResponseAction> {
            resp.headers_mut().insert(
                HeaderName::from_static("x-mitm-resp"),
                HeaderValue::from_static("tagged"),
            );
            Box::pin(std::future::ready(ResponseAction::Continue))
        }
    }

    let dialer = Arc::new(CountingDialer::new(origin_addr));
    let upstream_tls = Arc::new(
        UpstreamTlsConnector::new(UpstreamTlsConfig {
            custom_ca_pems: vec![origin_cert],
            ..Default::default()
        })
        .unwrap(),
    );
    let interceptor: Arc<dyn Interceptor> = Arc::new(HeaderMutator);
    let http_engine = Arc::new(HttpEngine::new(
        dialer.clone(),
        upstream_tls,
        Arc::clone(&interceptor),
    ));
    let cert_issuer = Arc::new(LazyCertIssuer::new(ca_store));
    let engine = Arc::new(MitmEngine::new(
        cert_issuer,
        http_engine,
        interceptor,
        MitmEngineConfig::default(),
    ));

    let proxy_addr = spawn_mitm_listener(engine, "origin.test".to_owned(), None, 443).await;
    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let tls = client_connector_trusting(&root_ca)
        .connect(ServerName::try_from("origin.test").unwrap(), tcp)
        .await
        .expect("client TLS handshake");
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));

    let (mut sender, conn) = client_http1::handshake(TokioIo::new(tls)).await.unwrap();
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });

    // Request 1: GET /hello
    let resp1 = sender
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("/hello")
                .header("host", "origin.test")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    assert_eq!(resp1.headers().get("x-mitm-resp").unwrap(), "tagged");
    let body1 = resp1.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body1[..], b"hello:injected");

    // Request 2 (same keep-alive connection): POST /echo
    let payload = Bytes::from_static(b"payload-from-client");
    sender.ready().await.unwrap();
    let resp2 = sender
        .send_request(
            Request::builder()
                .method(Method::POST)
                .uri("/echo")
                .header("host", "origin.test")
                .body(Full::new(payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let body2 = resp2.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body2, payload);

    // Keep-alive reused a single upstream dial and TLS connection.
    assert_eq!(dialer.count(), 1);
    assert_eq!(origin_conns.load(Ordering::SeqCst), 1);

    drop(sender);
    let _ = driver.await;
}

#[tokio::test]
async fn short_circuit_interceptor_replies_with_zero_upstream_dials() {
    let root_ca = Arc::new(RootCa::generate().unwrap());
    let ca_store = Arc::new(RootCaStore::new(Arc::clone(&root_ca)));

    struct BlockInterceptor;
    impl Interceptor for BlockInterceptor {
        fn on_request<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _req: &'a mut Request<()>,
        ) -> BoxFuture<'a, RequestAction> {
            let resp = Response::builder()
                .status(StatusCode::OK)
                .header("x-blocked", "1")
                .body(full_body("blocked"))
                .unwrap();
            Box::pin(std::future::ready(RequestAction::ShortCircuit(resp)))
        }
    }

    // Unreachable port; must never be dialed.
    let dialer = Arc::new(CountingDialer::new(SocketAddr::from(([127, 0, 0, 1], 1))));
    let upstream_tls = Arc::new(UpstreamTlsConnector::new(UpstreamTlsConfig::default()).unwrap());
    let interceptor: Arc<dyn Interceptor> = Arc::new(BlockInterceptor);
    let http_engine = Arc::new(HttpEngine::new(
        dialer.clone(),
        upstream_tls,
        Arc::clone(&interceptor),
    ));
    let engine = Arc::new(MitmEngine::new(
        Arc::new(LazyCertIssuer::new(ca_store)),
        http_engine,
        interceptor,
        MitmEngineConfig::default(),
    ));

    let proxy_addr = spawn_mitm_listener(engine, "ads.example".to_owned(), None, 443).await;
    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let tls = client_connector_trusting(&root_ca)
        .connect(ServerName::try_from("ads.example").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = client_http1::handshake(TokioIo::new(tls)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let resp = sender
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("/track")
                .header("host", "ads.example")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-blocked").unwrap(), "1");
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"blocked");
    assert_eq!(dialer.count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn streaming_response_passes_through_without_buffering_full_body() {
    let root_ca = Arc::new(RootCa::generate().unwrap());
    let ca_store = Arc::new(RootCaStore::new(Arc::clone(&root_ca)));
    let (origin_cert, origin_key) = generate_origin_cert("stream.test");

    // 48 chunks * 64 KiB = 3 MiB total. Only 2 permits released initially; if the engine
    // buffered the full response before sending headers/chunks, this test would deadlock.
    let total_chunks = 48usize;
    let gate = Arc::new(Semaphore::new(2));
    let (origin_addr, _) = spawn_https_origin(
        &origin_cert,
        &origin_key,
        Some(Arc::clone(&gate)),
        total_chunks,
    )
    .await;

    let dialer = Arc::new(CountingDialer::new(origin_addr));
    let upstream_tls = Arc::new(
        UpstreamTlsConnector::new(UpstreamTlsConfig {
            custom_ca_pems: vec![origin_cert],
            ..Default::default()
        })
        .unwrap(),
    );
    let interceptor: Arc<dyn Interceptor> = Arc::new(NoopInterceptor);
    let http_engine = Arc::new(HttpEngine::new(
        dialer,
        upstream_tls,
        Arc::clone(&interceptor),
    ));
    let engine = Arc::new(MitmEngine::new(
        Arc::new(LazyCertIssuer::new(ca_store)),
        http_engine,
        interceptor,
        MitmEngineConfig::default(),
    ));

    let proxy_addr = spawn_mitm_listener(engine, "stream.test".to_owned(), None, 443).await;
    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let tls = client_connector_trusting(&root_ca)
        .connect(ServerName::try_from("stream.test").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = client_http1::handshake(TokioIo::new(tls)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut resp = tokio::time::timeout(
        Duration::from_secs(5),
        sender.send_request(
            Request::builder()
                .method(Method::GET)
                .uri("/stream")
                .header("host", "stream.test")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        ),
    )
    .await
    .expect("response headers arrived without waiting for full body")
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let mut received_bytes = 0usize;
    let mut released_chunks = 2usize;
    let expected_bytes = total_chunks * 64 * 1024;

    while let Some(frame) = tokio::time::timeout(Duration::from_secs(5), resp.body_mut().frame())
        .await
        .expect("next body frame arrived promptly")
    {
        let data = frame.unwrap().into_data().unwrap();
        received_bytes += data.len();
        while released_chunks < total_chunks
            && released_chunks * 64 * 1024 <= received_bytes + 64 * 1024
        {
            gate.add_permits(1);
            released_chunks += 1;
        }
    }

    assert_eq!(received_bytes, expected_bytes);
}

#[tokio::test]
async fn ip_san_handshake_succeeds_without_sni_and_untrusted_client_emits_alert() {
    let root_ca = Arc::new(RootCa::generate().unwrap());
    let ca_store = Arc::new(RootCaStore::new(Arc::clone(&root_ca)));
    let (origin_cert, origin_key) = generate_origin_cert("127.0.0.1");
    let (origin_addr, _) = spawn_https_origin(&origin_cert, &origin_key, None, 0).await;

    struct EventRecorder(Mutex<Vec<MitmEvent>>);
    impl Interceptor for EventRecorder {
        fn on_event(&self, event: MitmEvent) {
            self.0.lock().unwrap().push(event);
        }
    }

    let recorder = Arc::new(EventRecorder(Mutex::new(Vec::new())));
    let dialer = Arc::new(CountingDialer::new(origin_addr));
    let upstream_tls = Arc::new(
        UpstreamTlsConnector::new(UpstreamTlsConfig {
            custom_ca_pems: vec![origin_cert],
            ..Default::default()
        })
        .unwrap(),
    );
    let interceptor: Arc<dyn Interceptor> = recorder.clone();
    let http_engine = Arc::new(HttpEngine::new(
        dialer,
        upstream_tls,
        Arc::clone(&interceptor),
    ));
    let engine = Arc::new(MitmEngine::new(
        Arc::new(LazyCertIssuer::new(ca_store)),
        http_engine,
        interceptor,
        MitmEngineConfig::default(),
    ));

    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let proxy_addr = spawn_mitm_listener(engine, String::new(), Some(ip), 443).await;

    // 1. Trusted client connecting by IP literal (no TLS SNI) succeeds.
    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let tls = client_connector_trusting(&root_ca)
        .connect(ServerName::IpAddress(ip.into()), tcp)
        .await
        .expect("IP SAN handshake succeeds");
    let (mut sender, conn) = client_http1::handshake(TokioIo::new(tls)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("/hello")
                .header("host", "127.0.0.1")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 2. Untrusted client rejects Leaf Certificate and triggers HandshakeFailed with alert.
    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    assert!(
        client_connector_untrusted()
            .connect(ServerName::IpAddress(ip.into()), tcp)
            .await
            .is_err()
    );
    // Allow server task a brief moment to record the failure event.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let events = recorder.0.lock().unwrap();
    assert!(
        events
            .iter()
            .any(|event| matches!(event, MitmEvent::HandshakeSucceeded { .. })),
        "expected HandshakeSucceeded event, got {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, MitmEvent::HandshakeFailed { alert: Some(_), .. })),
        "expected HandshakeFailed with TLS alert, got {events:?}"
    );
}

#[tokio::test]
async fn prefixed_stream_replays_prefix_before_inner_bytes() {
    let (mut writer, reader) = duplex(64);
    writer.write_all(b"world").await.unwrap();
    writer.shutdown().await.unwrap();

    let mut prefixed = PrefixedStream::new(b"hello ".to_vec(), reader);
    let mut out = String::new();
    prefixed.read_to_string(&mut out).await.unwrap();
    assert_eq!(out, "hello world");
}
