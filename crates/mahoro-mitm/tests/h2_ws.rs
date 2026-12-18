use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream;
use http::header::{COOKIE, HOST, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::client::conn::{http1 as client_http1, http2 as client_http2};
use hyper::server::conn::{http1 as server_http1, http2 as server_http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use mahoro_mitm::ca::{RootCa, RootCaStore};
use mahoro_mitm::cert::LazyCertIssuer;
use mahoro_mitm::engine::{MitmEngine, MitmEngineConfig};
use mahoro_mitm::http_engine::{ConnectionContext, HttpEngine};
use mahoro_mitm::interceptor::{
    Interceptor, NoopInterceptor, RequestAction, RequestContext, ResponseAction, full_body,
};
use mahoro_mitm::upstream::{
    BoxedStream, UpstreamDialer, UpstreamTarget, UpstreamTlsConfig, UpstreamTlsConnector,
};
use mahoro_mitm::{BoxFuture, MitmError};
use mahoro_tls::ca::{build_server_config, default_crypto_provider};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify, Semaphore, mpsc};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const TEST_TIMEOUT: Duration = Duration::from_secs(10);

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

type TestBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

fn ok_text(text: impl Into<Bytes>) -> Response<TestBody> {
    Response::builder()
        .status(StatusCode::OK)
        .body(Full::new(text.into()).map_err(|n| match n {}).boxed())
        .unwrap()
}

fn empty_resp(status: StatusCode) -> Response<TestBody> {
    Response::builder()
        .status(status)
        .body(Empty::new().map_err(|n| match n {}).boxed())
        .unwrap()
}

async fn spawn_mitm_listener(
    engine: Arc<MitmEngine>,
    target_host: &str,
    target_port: u16,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let target_host = target_host.to_owned();
    tokio::spawn(async move {
        while let Ok((tcp, peer)) = listener.accept().await {
            let engine = Arc::clone(&engine);
            let ctx = ConnectionContext {
                connection_id: engine.next_connection_id(),
                client_addr: Some(peer),
                target_host: target_host.clone(),
                dst_ip: None,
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

async fn spawn_tls_origin<F, Fut>(
    cert_pem: &str,
    key_pem: &str,
    alpn: Vec<Vec<u8>>,
    handler: F,
) -> (
    SocketAddr,
    Arc<AtomicUsize>,
    Arc<Mutex<Vec<Option<Vec<u8>>>>>,
)
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<TestBody>> + Send + 'static,
{
    let server_cfg = build_server_config(cert_pem.as_bytes(), key_pem.as_bytes(), alpn).unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conn_count = Arc::new(AtomicUsize::new(0));
    let conn_count_bg = Arc::clone(&conn_count);
    let alpns = Arc::new(Mutex::new(Vec::new()));
    let alpns_bg = Arc::clone(&alpns);
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            conn_count_bg.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let alpns_bg = Arc::clone(&alpns_bg);
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let negotiated = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
                alpns_bg.lock().await.push(negotiated.clone());
                let service = service_fn(move |req: Request<Incoming>| {
                    let handler = Arc::clone(&handler);
                    async move { Ok::<_, Infallible>(handler(req).await) }
                });
                if negotiated.as_deref() == Some(b"h2") {
                    let _ = server_http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                } else {
                    let _ = server_http1::Builder::new()
                        .keep_alive(true)
                        .serve_connection(TokioIo::new(tls), service)
                        .with_upgrades()
                        .await;
                }
            });
        }
    });

    (addr, conn_count, alpns)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_to_h2_multiplexed_concurrent_streams_share_one_upstream_connection() {
    let root_ca = Arc::new(RootCa::generate().unwrap());
    let ca_store = Arc::new(RootCaStore::new(Arc::clone(&root_ca)));
    let (origin_cert, origin_key) = generate_origin_cert("h2.test");

    let slow_started = Arc::new(Notify::new());
    let slow_release = Arc::new(Notify::new());
    let slow_started_srv = Arc::clone(&slow_started);
    let slow_release_srv = Arc::clone(&slow_release);

    let (origin_addr, origin_conns, origin_alpns) = spawn_tls_origin(
        &origin_cert,
        &origin_key,
        vec![b"h2".to_vec()],
        move |req| {
            let slow_started = Arc::clone(&slow_started_srv);
            let slow_release = Arc::clone(&slow_release_srv);
            async move {
                let path = req.uri().path().to_owned();
                if path == "/slow" {
                    slow_started.notify_one();
                    slow_release.notified().await;
                    ok_text("slow-done")
                } else if let Some(id) = path.strip_prefix("/fast/") {
                    ok_text(format!("fast-{id}"))
                } else {
                    empty_resp(StatusCode::NOT_FOUND)
                }
            }
        },
    )
    .await;

    let dialer = Arc::new(CountingDialer::new(origin_addr));
    // Default UpstreamTlsConfig (http/1.1) — MitmEngineConfig { h2_enabled: true }
    // enables upstream H2 negotiation automatically.
    let upstream_tls = Arc::new(
        UpstreamTlsConnector::new(UpstreamTlsConfig {
            custom_ca_pems: vec![origin_cert],
            ..Default::default()
        })
        .unwrap(),
    );
    let interceptor: Arc<dyn Interceptor> = Arc::new(NoopInterceptor);
    let http_engine = Arc::new(HttpEngine::new(
        dialer.clone(),
        upstream_tls,
        Arc::clone(&interceptor),
    ));
    let engine = Arc::new(MitmEngine::new(
        Arc::new(LazyCertIssuer::new(ca_store)),
        http_engine,
        interceptor,
        MitmEngineConfig { h2_enabled: true },
    ));

    let proxy_addr = spawn_mitm_listener(engine, "h2.test", 443).await;
    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let tls = client_connector_trusting(&root_ca, vec![b"h2".to_vec()])
        .connect(ServerName::try_from("h2.test").unwrap(), tcp)
        .await
        .expect("client H2 TLS handshake");
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));

    let (sender, conn) = client_http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
        .await
        .unwrap();
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });

    // Launch slow stream first; it stays open until all 7 fast streams finish.
    let mut slow_tx = sender.clone();
    let slow_task = tokio::spawn(async move {
        slow_tx.ready().await.unwrap();
        let resp = slow_tx
            .send_request(
                Request::builder()
                    .uri("https://h2.test/slow")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.into_body().collect().await.unwrap().to_bytes()
    });

    tokio::time::timeout(TEST_TIMEOUT, slow_started.notified())
        .await
        .expect("slow request reached origin");

    // Launch 7 fast streams concurrently while slow stream is still blocked.
    let mut fast_tasks = Vec::new();
    for id in 1..=7 {
        let mut tx = sender.clone();
        fast_tasks.push(tokio::spawn(async move {
            tx.ready().await.unwrap();
            let resp = tx
                .send_request(
                    Request::builder()
                        .uri(format!("https://h2.test/fast/{id}"))
                        .body(Empty::<Bytes>::new())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            (id, body)
        }));
    }

    for task in fast_tasks {
        let (id, body) = tokio::time::timeout(TEST_TIMEOUT, task)
            .await
            .expect("fast stream completed while slow stream blocked")
            .unwrap();
        assert_eq!(&body[..], format!("fast-{id}").as_bytes());
    }

    // Release slow stream and verify its response.
    slow_release.notify_one();
    let slow_body = tokio::time::timeout(TEST_TIMEOUT, slow_task)
        .await
        .expect("slow stream finished after release")
        .unwrap();
    assert_eq!(&slow_body[..], b"slow-done");

    // All 8 concurrent streams shared a single upstream dial and H2 connection.
    assert_eq!(dialer.count(), 1);
    assert_eq!(origin_conns.load(Ordering::SeqCst), 1);
    assert_eq!(*origin_alpns.lock().await, vec![Some(b"h2".to_vec())]);

    drop(sender);
    let _ = driver.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_to_h1_bridging_multiplexes_and_normalizes_host_and_cookies() {
    let root_ca = Arc::new(RootCa::generate().unwrap());
    let ca_store = Arc::new(RootCaStore::new(Arc::clone(&root_ca)));
    let (origin_cert, origin_key) = generate_origin_cert("h1origin.test");

    let slow_started = Arc::new(Notify::new());
    let slow_release = Arc::new(Notify::new());
    let slow_started_srv = Arc::clone(&slow_started);
    let slow_release_srv = Arc::clone(&slow_release);

    let (origin_addr, _origin_conns, origin_alpns) = spawn_tls_origin(
        &origin_cert,
        &origin_key,
        vec![b"http/1.1".to_vec()],
        move |req| {
            let slow_started = Arc::clone(&slow_started_srv);
            let slow_release = Arc::clone(&slow_release_srv);
            async move {
                assert_eq!(req.version(), http::Version::HTTP_11);
                let host = req
                    .headers()
                    .get(HOST)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                let path = req.uri().path().to_owned();
                if path == "/slow" {
                    slow_started.notify_one();
                    slow_release.notified().await;
                    let mut resp = ok_text(format!("slow:{host}"));
                    resp.headers_mut()
                        .insert("connection", HeaderValue::from_static("keep-alive"));
                    resp
                } else if path == "/cookies" {
                    let cookies: Vec<String> = req
                        .headers()
                        .get_all(COOKIE)
                        .iter()
                        .map(|v| v.to_str().unwrap().to_owned())
                        .collect();
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let text = String::from_utf8(body.to_vec()).unwrap();
                    ok_text(format!("host={host}|cookies={cookies:?}|body={text}"))
                } else {
                    ok_text(format!("ok:{path}:{host}"))
                }
            }
        },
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
        MitmEngineConfig { h2_enabled: true },
    ));

    let proxy_addr = spawn_mitm_listener(engine, "h1origin.test", 443).await;
    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let tls = client_connector_trusting(&root_ca, vec![b"h2".to_vec()])
        .connect(ServerName::try_from("h1origin.test").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));

    let (sender, conn) = client_http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Start slow stream first.
    let mut slow_tx = sender.clone();
    let slow_task = tokio::spawn(async move {
        slow_tx.ready().await.unwrap();
        let resp = slow_tx
            .send_request(
                Request::builder()
                    .uri("https://h1origin.test/slow")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.into_body().collect().await.unwrap().to_bytes()
    });

    tokio::time::timeout(TEST_TIMEOUT, slow_started.notified())
        .await
        .expect("slow request reached H1 origin");

    // Send concurrent request with split H2 `cookie` headers and POST body.
    let mut cookie_tx = sender.clone();
    cookie_tx.ready().await.unwrap();
    let cookie_resp = tokio::time::timeout(
        TEST_TIMEOUT,
        cookie_tx.send_request(
            Request::builder()
                .method(Method::POST)
                .uri("https://h1origin.test/cookies")
                .header(COOKIE, "a=1")
                .header(COOKIE, "b=2")
                .body(Full::new(Bytes::from_static(b"hello-h1")))
                .unwrap(),
        ),
    )
    .await
    .expect("cookie request completed while slow H1 request was open")
    .unwrap();
    assert_eq!(cookie_resp.status(), StatusCode::OK);
    let cookie_body = cookie_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        &cookie_body[..],
        b"host=h1origin.test|cookies=[\"a=1; b=2\"]|body=hello-h1"
    );

    // Send a few more concurrent GETs.
    let mut tasks = Vec::new();
    for idx in 0..4 {
        let mut tx = sender.clone();
        tasks.push(tokio::spawn(async move {
            tx.ready().await.unwrap();
            let resp = tx
                .send_request(
                    Request::builder()
                        .uri(format!("https://h1origin.test/item/{idx}"))
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(
                &body[..],
                format!("ok:/item/{idx}:h1origin.test").as_bytes()
            );
        }));
    }
    for task in tasks {
        tokio::time::timeout(TEST_TIMEOUT, task)
            .await
            .unwrap()
            .unwrap();
    }

    slow_release.notify_one();
    let slow_body = tokio::time::timeout(TEST_TIMEOUT, slow_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&slow_body[..], b"slow:h1origin.test");

    let alpns = origin_alpns.lock().await;
    assert!(!alpns.is_empty());
    assert!(
        alpns
            .iter()
            .all(|alpn| alpn.as_deref() == Some(b"http/1.1"))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h1_to_h2_bridging_strips_hop_by_hop_headers_and_preserves_te_trailers() {
    let root_ca = Arc::new(RootCa::generate().unwrap());
    let ca_store = Arc::new(RootCaStore::new(Arc::clone(&root_ca)));
    let (origin_cert, origin_key) = generate_origin_cert("h2only.test");

    let (origin_addr, _origin_conns, origin_alpns) = spawn_tls_origin(
        &origin_cert,
        &origin_key,
        vec![b"h2".to_vec()],
        move |req| async move {
            assert_eq!(req.version(), http::Version::HTTP_2);
            let auth = req
                .uri()
                .authority()
                .map(|a| a.as_str().to_owned())
                .unwrap_or_default();
            let has_hop = [
                "connection",
                "keep-alive",
                "proxy-connection",
                "transfer-encoding",
                "upgrade",
                "x-drop-me",
            ]
            .iter()
            .any(|name| req.headers().contains_key(*name));
            let te = req
                .headers()
                .get("te")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let custom = req
                .headers()
                .get("x-keep")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let body = req.into_body().collect().await.unwrap().to_bytes();
            let text = String::from_utf8(body.to_vec()).unwrap();
            ok_text(format!(
                "auth={auth}|hop={has_hop}|te={te}|keep={custom}|body={text}"
            ))
        },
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
        MitmEngineConfig { h2_enabled: true },
    ));

    let proxy_addr = spawn_mitm_listener(engine, "h2only.test", 443).await;
    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    // Client offers only HTTP/1.1 while MITM has h2_enabled: true.
    let tls = client_connector_trusting(&root_ca, vec![b"http/1.1".to_vec()])
        .connect(ServerName::try_from("h2only.test").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));

    let (mut sender, conn) = client_http1::handshake(TokioIo::new(tls)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Request 1: hop-by-hop headers and non-trailers `TE: gzip` are stripped.
    let resp1 = sender
        .send_request(
            Request::builder()
                .method(Method::POST)
                .uri("/bridge")
                .header("host", "h2only.test")
                .header("connection", "keep-alive, x-drop-me")
                .header("x-drop-me", "secret")
                .header("keep-alive", "timeout=5")
                .header("proxy-connection", "keep-alive")
                .header("te", "gzip")
                .header("x-keep", "yes")
                .body(Full::new(Bytes::from_static(b"from-h1")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let body1 = resp1.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        &body1[..],
        b"auth=h2only.test|hop=false|te=|keep=yes|body=from-h1"
    );

    // Request 2: `TE: trailers` (even alongside `gzip`) is normalized to `te: trailers`.
    sender.ready().await.unwrap();
    let resp2 = sender
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("/grpc-like")
                .header("host", "h2only.test")
                .header("te", "gzip, trailers")
                .header("x-keep", "still")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let body2 = resp2.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        &body2[..],
        b"auth=h2only.test|hop=false|te=trailers|keep=still|body="
    );

    assert_eq!(*origin_alpns.lock().await, vec![Some(b"h2".to_vec())]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_disabled_restricts_downstream_alpn_to_http1() {
    let root_ca = Arc::new(RootCa::generate().unwrap());
    let ca_store = Arc::new(RootCaStore::new(Arc::clone(&root_ca)));
    let (origin_cert, origin_key) = generate_origin_cert("noh2.test");

    let (origin_addr, _conns, origin_alpns) = spawn_tls_origin(
        &origin_cert,
        &origin_key,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        move |_req| async move { ok_text("h1-ok") },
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
        MitmEngineConfig { h2_enabled: false },
    ));

    let proxy_addr = spawn_mitm_listener(engine, "noh2.test", 443).await;
    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    // Client offers both h2 and http/1.1; MITM must select http/1.1.
    let tls = client_connector_trusting(&root_ca, vec![b"h2".to_vec(), b"http/1.1".to_vec()])
        .connect(ServerName::try_from("noh2.test").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));

    let (mut sender, conn) = client_http1::handshake(TokioIo::new(tls)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let resp = sender
        .send_request(
            Request::builder()
                .uri("/check")
                .header("host", "noh2.test")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"h1-ok");
    assert_eq!(*origin_alpns.lock().await, vec![Some(b"http/1.1".to_vec())]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_streaming_body_trailers_and_interceptor_short_circuit() {
    let root_ca = Arc::new(RootCa::generate().unwrap());
    let ca_store = Arc::new(RootCaStore::new(Arc::clone(&root_ca)));
    let (origin_cert, origin_key) = generate_origin_cert("stream-h2.test");

    let req_first_chunk_seen = Arc::new(Notify::new());
    let resp_gate = Arc::new(Semaphore::new(1));
    let req_seen_srv = Arc::clone(&req_first_chunk_seen);
    let resp_gate_srv = Arc::clone(&resp_gate);

    let (origin_addr, _conns, _alpns) = spawn_tls_origin(
        &origin_cert,
        &origin_key,
        vec![b"h2".to_vec()],
        move |mut req| {
            let req_seen = Arc::clone(&req_seen_srv);
            let resp_gate = Arc::clone(&resp_gate_srv);
            async move {
                let tag = req
                    .headers()
                    .get("x-mitm-req")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                // Wait for the first request chunk before sending response headers,
                // proving request streaming works without waiting for EOF.
                let first = req
                    .body_mut()
                    .frame()
                    .await
                    .unwrap()
                    .unwrap()
                    .into_data()
                    .unwrap();
                assert_eq!(&first[..], b"req-1");
                req_seen.notify_one();

                // Read second chunk asynchronously while streaming response.
                let mut rest_body = req.into_body();
                tokio::spawn(async move {
                    let second = rest_body
                        .frame()
                        .await
                        .unwrap()
                        .unwrap()
                        .into_data()
                        .unwrap();
                    assert_eq!(&second[..], b"req-2");
                });

                let s = stream::unfold(0u8, move |step| {
                    let resp_gate = Arc::clone(&resp_gate);
                    let tag = tag.clone();
                    async move {
                        match step {
                            0 | 1 => {
                                let permit = resp_gate.acquire().await.unwrap();
                                permit.forget();
                                let payload = format!("chunk-{step}-{tag}");
                                Some((
                                    Ok::<_, Infallible>(Frame::data(Bytes::from(payload))),
                                    step + 1,
                                ))
                            }
                            2 => {
                                let mut trailers = HeaderMap::new();
                                trailers.insert("grpc-status", HeaderValue::from_static("0"));
                                trailers.insert("x-trailer", HeaderValue::from_static("done"));
                                Some((Ok::<_, Infallible>(Frame::trailers(trailers)), 3))
                            }
                            _ => None,
                        }
                    }
                });
                Response::builder()
                    .status(StatusCode::OK)
                    .body(StreamBody::new(s).boxed())
                    .unwrap()
            }
        },
    )
    .await;

    struct H2Interceptor;
    impl Interceptor for H2Interceptor {
        fn on_request<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            req: &'a mut Request<()>,
        ) -> BoxFuture<'a, RequestAction> {
            if req.uri().path() == "/blocked" {
                let resp = Response::builder()
                    .status(StatusCode::FORBIDDEN)
                    .header("connection", "close") // must be stripped on H2
                    .body(full_body("denied"))
                    .unwrap();
                return Box::pin(std::future::ready(RequestAction::ShortCircuit(resp)));
            }
            req.headers_mut().insert(
                HeaderName::from_static("x-mitm-req"),
                HeaderValue::from_static("h2tag"),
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
                HeaderValue::from_static("ok"),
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
    let interceptor: Arc<dyn Interceptor> = Arc::new(H2Interceptor);
    let http_engine = Arc::new(HttpEngine::new(
        dialer.clone(),
        upstream_tls,
        Arc::clone(&interceptor),
    ));
    let engine = Arc::new(MitmEngine::new(
        Arc::new(LazyCertIssuer::new(ca_store)),
        http_engine,
        interceptor,
        MitmEngineConfig { h2_enabled: true },
    ));

    let proxy_addr = spawn_mitm_listener(engine, "stream-h2.test", 443).await;
    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let tls = client_connector_trusting(&root_ca, vec![b"h2".to_vec()])
        .connect(ServerName::try_from("stream-h2.test").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = client_http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // 1. ShortCircuit on H2 produces zero upstream dials.
    sender.ready().await.unwrap();
    let (blocked_tx, blocked_rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(1);
    drop(blocked_tx);
    let blocked_body = StreamBody::new(stream::unfold(blocked_rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    }))
    .boxed();
    let blocked_resp = sender
        .send_request(
            Request::builder()
                .uri("https://stream-h2.test/blocked")
                .body(blocked_body)
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        &blocked_resp.into_body().collect().await.unwrap().to_bytes()[..],
        b"denied"
    );
    assert_eq!(dialer.count(), 0);

    // 2. Bidirectional streaming request/response + H2 trailers.
    sender.ready().await.unwrap();
    let (req_tx, req_rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(4);
    let req_body = StreamBody::new(stream::unfold(req_rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    }))
    .boxed();
    let resp_fut = sender.send_request(
        Request::builder()
            .method(Method::POST)
            .uri("https://stream-h2.test/stream-trailers")
            .body(req_body)
            .unwrap(),
    );

    // Send first chunk; origin must receive it before we send chunk 2.
    req_tx
        .send(Ok(Frame::data(Bytes::from_static(b"req-1"))))
        .await
        .unwrap();
    tokio::time::timeout(TEST_TIMEOUT, req_first_chunk_seen.notified())
        .await
        .expect("origin observed first request chunk before EOF");

    let mut resp = tokio::time::timeout(TEST_TIMEOUT, resp_fut)
        .await
        .expect("response headers arrived promptly")
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-mitm-resp").unwrap(), "ok");

    // Read chunk 0 before releasing permit for chunk 1.
    let frame0 = tokio::time::timeout(TEST_TIMEOUT, resp.body_mut().frame())
        .await
        .expect("chunk 0 arrived without waiting for chunk 1")
        .unwrap()
        .unwrap();
    assert_eq!(&frame0.into_data().unwrap()[..], b"chunk-0-h2tag");

    // Finish request body and release response chunk 1 + trailers.
    req_tx
        .send(Ok(Frame::data(Bytes::from_static(b"req-2"))))
        .await
        .unwrap();
    drop(req_tx);
    resp_gate.add_permits(1);

    let frame1 = tokio::time::timeout(TEST_TIMEOUT, resp.body_mut().frame())
        .await
        .expect("chunk 1 arrived")
        .unwrap()
        .unwrap();
    assert_eq!(&frame1.into_data().unwrap()[..], b"chunk-1-h2tag");

    let frame_trailers = tokio::time::timeout(TEST_TIMEOUT, resp.body_mut().frame())
        .await
        .expect("trailers frame arrived")
        .unwrap()
        .unwrap();
    let trailers = frame_trailers
        .into_trailers()
        .expect("expected H2 trailers frame");
    assert_eq!(trailers.get("grpc-status").unwrap(), "0");
    assert_eq!(trailers.get("x-trailer").unwrap(), "done");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wss_websocket_upgrade_forces_http1_upstream_and_bridges_bidirectionally() {
    let root_ca = Arc::new(RootCa::generate().unwrap());
    let ca_store = Arc::new(RootCaStore::new(Arc::clone(&root_ca)));
    let (origin_cert, origin_key) = generate_origin_cert("ws.test");

    let (origin_addr, _conns, origin_alpns) = spawn_tls_origin(
        &origin_cert,
        &origin_key,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        move |req| async move {
            assert_eq!(req.version(), http::Version::HTTP_11);
            assert_eq!(req.uri().path(), "/ws");
            assert_eq!(
                req.headers().get("sec-websocket-key").unwrap(),
                "dGhlIHNhbXBsZSBub25jZQ=="
            );
            assert_eq!(req.headers().get("sec-websocket-version").unwrap(), "13");
            assert_eq!(req.headers().get("x-ws-req").unwrap(), "seen");

            let upgrade = hyper::upgrade::on(req);
            tokio::spawn(async move {
                let upgraded = upgrade.await.expect("origin upgrade");
                let mut io = TokioIo::new(upgraded);
                let mut buf = [0u8; 64];
                loop {
                    let n = io.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    let mut reply = b"echo:".to_vec();
                    reply.extend_from_slice(&buf[..n]);
                    io.write_all(&reply).await.unwrap();
                    io.flush().await.unwrap();
                }
                let _ = io.shutdown().await;
            });

            Response::builder()
                .status(StatusCode::SWITCHING_PROTOCOLS)
                .header("connection", "Upgrade")
                .header("upgrade", "websocket")
                .header("sec-websocket-accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
                .header("sec-websocket-protocol", "chat")
                .body(Empty::new().map_err(|n| match n {}).boxed())
                .unwrap()
        },
    )
    .await;

    struct WsInterceptor;
    impl Interceptor for WsInterceptor {
        fn on_request<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            req: &'a mut Request<()>,
        ) -> BoxFuture<'a, RequestAction> {
            req.headers_mut().insert(
                HeaderName::from_static("x-ws-req"),
                HeaderValue::from_static("seen"),
            );
            Box::pin(std::future::ready(RequestAction::Continue))
        }

        fn on_response<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            resp: &'a mut Response<()>,
        ) -> BoxFuture<'a, ResponseAction> {
            resp.headers_mut().insert(
                HeaderName::from_static("x-ws-resp"),
                HeaderValue::from_static("upgraded"),
            );
            Box::pin(std::future::ready(ResponseAction::Continue))
        }
    }

    let dialer = Arc::new(CountingDialer::new(origin_addr));
    let upstream_tls = Arc::new(
        UpstreamTlsConnector::new(
            UpstreamTlsConfig {
                custom_ca_pems: vec![origin_cert],
                ..Default::default()
            }
            .with_h2(true),
        )
        .unwrap(),
    );
    let interceptor: Arc<dyn Interceptor> = Arc::new(WsInterceptor);
    let http_engine = Arc::new(HttpEngine::new(
        dialer,
        upstream_tls,
        Arc::clone(&interceptor),
    ));
    let engine = Arc::new(MitmEngine::new(
        Arc::new(LazyCertIssuer::new(ca_store)),
        http_engine,
        interceptor,
        MitmEngineConfig { h2_enabled: true },
    ));

    let proxy_addr = spawn_mitm_listener(engine, "ws.test", 443).await;
    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let tls = client_connector_trusting(&root_ca, vec![b"http/1.1".to_vec()])
        .connect(ServerName::try_from("ws.test").unwrap(), tcp)
        .await
        .unwrap();

    let (mut sender, conn) = client_http1::handshake(TokioIo::new(tls)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });

    let resp = tokio::time::timeout(
        TEST_TIMEOUT,
        sender.send_request(
            Request::builder()
                .method(Method::GET)
                .uri("/ws")
                .header("host", "ws.test")
                .header("connection", "keep-alive, Upgrade")
                .header("upgrade", "websocket")
                .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
                .header("sec-websocket-version", "13")
                .header("sec-websocket-protocol", "chat")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        ),
    )
    .await
    .expect("101 response arrived")
    .unwrap();

    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(
        resp.headers().get("sec-websocket-accept").unwrap(),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
    assert_eq!(
        resp.headers().get("sec-websocket-protocol").unwrap(),
        "chat"
    );
    assert_eq!(resp.headers().get("x-ws-resp").unwrap(), "upgraded");
    // Even with h2_enabled: true and an h2-capable origin, upstream ALPN MUST be http/1.1.
    assert_eq!(*origin_alpns.lock().await, vec![Some(b"http/1.1".to_vec())]);

    let upgraded = tokio::time::timeout(TEST_TIMEOUT, hyper::upgrade::on(resp))
        .await
        .expect("client upgrade completed")
        .unwrap();
    let mut ws = TokioIo::new(upgraded);

    for msg in [
        b"hello".as_slice(),
        b"world".as_slice(),
        b"frame-3".as_slice(),
    ] {
        ws.write_all(msg).await.unwrap();
        ws.flush().await.unwrap();
        let expected_len = b"echo:".len() + msg.len();
        let mut buf = vec![0u8; expected_len];
        tokio::time::timeout(TEST_TIMEOUT, ws.read_exact(&mut buf))
            .await
            .expect("echoed message arrived")
            .unwrap();
        let mut expected = b"echo:".to_vec();
        expected.extend_from_slice(msg);
        assert_eq!(buf, expected);
    }

    // Clean close propagation.
    ws.shutdown().await.unwrap();
    let mut eof = [0u8; 8];
    let n = tokio::time::timeout(TEST_TIMEOUT, ws.read(&mut eof))
        .await
        .expect("EOF arrived after shutdown")
        .unwrap();
    assert_eq!(n, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wss_non_101_rejection_and_short_circuit() {
    let root_ca = Arc::new(RootCa::generate().unwrap());
    let ca_store = Arc::new(RootCaStore::new(Arc::clone(&root_ca)));
    let (origin_cert, origin_key) = generate_origin_cert("ws-deny.test");

    let (origin_addr, _conns, _alpns) = spawn_tls_origin(
        &origin_cert,
        &origin_key,
        vec![b"http/1.1".to_vec()],
        move |_req| async move {
            Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(
                    Full::new(Bytes::from_static(b"forbidden"))
                        .map_err(|n| match n {})
                        .boxed(),
                )
                .unwrap()
        },
    )
    .await;

    struct BlockWs;
    impl Interceptor for BlockWs {
        fn on_request<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            req: &'a mut Request<()>,
        ) -> BoxFuture<'a, RequestAction> {
            if req.uri().path() == "/ws-block" {
                let resp = Response::builder()
                    .status(StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS)
                    .body(full_body("blocked-ws"))
                    .unwrap();
                return Box::pin(std::future::ready(RequestAction::ShortCircuit(resp)));
            }
            Box::pin(std::future::ready(RequestAction::Continue))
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
    let interceptor: Arc<dyn Interceptor> = Arc::new(BlockWs);
    let http_engine = Arc::new(HttpEngine::new(
        dialer.clone(),
        upstream_tls,
        Arc::clone(&interceptor),
    ));
    let engine = Arc::new(MitmEngine::new(
        Arc::new(LazyCertIssuer::new(ca_store)),
        http_engine,
        interceptor,
        MitmEngineConfig { h2_enabled: true },
    ));

    let proxy_addr = spawn_mitm_listener(engine, "ws-deny.test", 443).await;
    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let tls = client_connector_trusting(&root_ca, vec![b"http/1.1".to_vec()])
        .connect(ServerName::try_from("ws-deny.test").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = client_http1::handshake(TokioIo::new(tls)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });

    // 1. Short-circuit WebSocket upgrade with zero upstream dials.
    let resp_block = sender
        .send_request(
            Request::builder()
                .uri("/ws-block")
                .header("host", "ws-deny.test")
                .header("connection", "Upgrade")
                .header("upgrade", "websocket")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp_block.status(),
        StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS
    );
    assert_eq!(
        &resp_block.into_body().collect().await.unwrap().to_bytes()[..],
        b"blocked-ws"
    );
    assert_eq!(dialer.count(), 0);

    // 2. Non-101 upstream rejection forwards status and body cleanly.
    sender.ready().await.unwrap();
    let resp_deny = sender
        .send_request(
            Request::builder()
                .uri("/ws-deny")
                .header("host", "ws-deny.test")
                .header("connection", "Upgrade")
                .header("upgrade", "websocket")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_deny.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        &resp_deny.into_body().collect().await.unwrap().to_bytes()[..],
        b"forbidden"
    );
    assert_eq!(dialer.count(), 1);
}

#[tokio::test]
async fn upstream_tls_with_h2_falls_back_to_http1_for_shaped_and_standard() {
    let (cert_pem, key_pem) = generate_origin_cert("localhost");
    let (h2_addr, _, _) = spawn_tls_origin(
        &cert_pem,
        &key_pem,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        |_req| async { ok_text("ok") },
    )
    .await;
    let (h1_addr, _, _) = spawn_tls_origin(
        &cert_pem,
        &key_pem,
        vec![b"http/1.1".to_vec()],
        |_req| async { ok_text("ok") },
    )
    .await;

    for fp in [None, Some("none".to_owned())] {
        let with_h2 = UpstreamTlsConnector::new(
            UpstreamTlsConfig {
                client_fingerprint: fp.clone(),
                custom_ca_pems: vec![cert_pem.clone()],
                ..Default::default()
            }
            .with_h2(true),
        )
        .unwrap();

        let tls_h2 = with_h2
            .connect(TcpStream::connect(h2_addr).await.unwrap(), "localhost")
            .await
            .expect("h2 handshake");
        assert_eq!(tls_h2.alpn_protocol(), Some(&b"h2"[..]), "fp={fp:?}");

        let tls_h1 = with_h2
            .connect(TcpStream::connect(h1_addr).await.unwrap(), "localhost")
            .await
            .expect("h1 fallback handshake");
        assert_eq!(tls_h1.alpn_protocol(), Some(&b"http/1.1"[..]), "fp={fp:?}");

        let h1_only = UpstreamTlsConnector::new(
            UpstreamTlsConfig {
                client_fingerprint: fp.clone(),
                custom_ca_pems: vec![cert_pem.clone()],
                ..Default::default()
            }
            .with_h2(false),
        )
        .unwrap();
        let tls_forced_h1 = h1_only
            .connect(TcpStream::connect(h2_addr).await.unwrap(), "localhost")
            .await
            .expect("forced h1 handshake");
        assert_eq!(
            tls_forced_h1.alpn_protocol(),
            Some(&b"http/1.1"[..]),
            "fp={fp:?}"
        );
    }
}
