use std::collections::HashMap;
use std::convert::Infallible;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use flate2::Compression;
use flate2::write::{GzEncoder, ZlibEncoder};
use futures_util::stream;
use http::header::{
    CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, ETAG, HOST, HeaderName, HeaderValue,
};
use http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::client::conn::{http1 as client_http1, http2 as client_http2};
use hyper::server::conn::{http1 as server_http1, http2 as server_http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use mahoro_mitm::http_engine::{ConnectionContext, HttpEngine};
use mahoro_mitm::interceptor::{
    BoxBody, Interceptor, InterceptorChain, NoopInterceptor, RequestAction, RequestBodyAction,
    RequestContext, ResponseAction, ResponseBodyAction, full_body,
};
use mahoro_mitm::upstream::{
    BoxedStream, UpstreamDialer, UpstreamTarget, UpstreamTlsConfig, UpstreamTlsConnector,
};
use mahoro_mitm::{BoxFuture, MitmError};
use mahoro_tls::ca::build_server_config;
use tokio::io::duplex;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

struct RoutingDialer {
    routes: HashMap<(String, u16), SocketAddr>,
    default_addr: SocketAddr,
    recorded: Mutex<Vec<UpstreamTarget>>,
}

impl RoutingDialer {
    fn single(addr: SocketAddr) -> Self {
        Self {
            routes: HashMap::new(),
            default_addr: addr,
            recorded: Mutex::new(Vec::new()),
        }
    }

    fn with_routes(default_addr: SocketAddr, routes: HashMap<(String, u16), SocketAddr>) -> Self {
        Self {
            routes,
            default_addr,
            recorded: Mutex::new(Vec::new()),
        }
    }

    fn recorded_targets(&self) -> Vec<UpstreamTarget> {
        self.recorded.lock().unwrap().clone()
    }

    fn dial_count(&self) -> usize {
        self.recorded.lock().unwrap().len()
    }
}

impl UpstreamDialer for RoutingDialer {
    fn dial<'a>(
        &'a self,
        target: &'a UpstreamTarget,
    ) -> BoxFuture<'a, Result<BoxedStream, MitmError>> {
        self.recorded.lock().unwrap().push(target.clone());
        let addr = self
            .routes
            .get(&(target.host.to_ascii_lowercase(), target.port))
            .copied()
            .unwrap_or(self.default_addr);
        Box::pin(async move {
            let stream = TcpStream::connect(addr)
                .await
                .map_err(|e| MitmError::Upstream(format!("connect {addr}: {e}")))?;
            Ok(Box::new(stream) as BoxedStream)
        })
    }
}

fn generate_cert(san: &str) -> (String, String) {
    let certified = rcgen::generate_simple_self_signed(vec![san.to_owned()]).unwrap();
    (certified.cert.pem(), certified.signing_key.serialize_pem())
}

fn build_tls_connector(custom_ca_pems: Vec<String>, h2: bool) -> Arc<UpstreamTlsConnector> {
    Arc::new(
        UpstreamTlsConnector::new(
            UpstreamTlsConfig {
                skip_cert_verify: false,
                client_fingerprint: Some("none".to_owned()),
                custom_ca_pems,
                ..UpstreamTlsConfig::default()
            }
            .with_h2(h2),
        )
        .unwrap(),
    )
}

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn zlib_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn brotli_bytes(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut writer = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
        writer.write_all(data).unwrap();
    }
    out
}

fn zstd_raw_frame(data: &[u8]) -> Vec<u8> {
    assert!(data.len() <= 255);
    let mut frame = Vec::with_capacity(9 + data.len());
    frame.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd, 0x20, data.len() as u8]);
    let header: u32 = 1 | ((data.len() as u32) << 3);
    frame.extend_from_slice(&header.to_le_bytes()[..3]);
    frame.extend_from_slice(data);
    frame
}

fn zstd_rle_bomb_frame(byte: u8, repeat: usize) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd, 0xA0]);
    frame.extend_from_slice(&(repeat as u32).to_le_bytes());
    let header: u32 = 1 | (1 << 1) | ((repeat as u32) << 3);
    frame.extend_from_slice(&header.to_le_bytes()[..3]);
    frame.push(byte);
    frame
}

async fn spawn_plain_http1_origin<F, Fut>(handler: F) -> SocketAddr
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<BoxBody>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    let handler = Arc::clone(&handler);
                    async move { Ok::<_, Infallible>(handler(req).await) }
                });
                let _ = server_http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });
    addr
}

async fn spawn_tls_origin<F, Fut>(cert_pem: &str, key_pem: &str, h2: bool, handler: F) -> SocketAddr
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<BoxBody>> + Send + 'static,
{
    let alpn = if h2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    let server_cfg = build_server_config(cert_pem.as_bytes(), key_pem.as_bytes(), alpn).unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let is_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
                let svc = service_fn(move |req| {
                    let handler = Arc::clone(&handler);
                    async move { Ok::<_, Infallible>(handler(req).await) }
                });
                if is_h2 {
                    let _ = server_http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                } else {
                    let _ = server_http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                }
            });
        }
    });
    addr
}

async fn send_h1_through_engine(
    engine: Arc<HttpEngine>,
    ctx: ConnectionContext,
    req: Request<BoxBody>,
) -> Response<Incoming> {
    let (client_io, server_io) = duplex(128 * 1024);
    tokio::spawn(async move {
        let _ = engine.serve_http1(server_io, ctx).await;
    });
    let (mut sender, conn) = client_http1::Builder::new()
        .handshake(TokioIo::new(client_io))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender.send_request(req).await.unwrap()
}

#[tokio::test]
async fn interceptor_chain_orders_mutations_halts_on_short_circuit_and_notifies_observers() {
    let origin = spawn_plain_http1_origin(|req| async move {
        let hdr = req
            .headers()
            .get("x-order")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let body = req.into_body().collect().await.unwrap().to_bytes();
        let text = format!("origin:{hdr}:{}", String::from_utf8_lossy(&body));
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_LENGTH, text.len().to_string())
            .body(full_body(text))
            .unwrap()
    })
    .await;

    struct StepInterceptor {
        label: &'static str,
        short_circuit_path: Option<&'static str>,
        calls: Arc<AtomicUsize>,
    }

    impl Interceptor for StepInterceptor {
        fn on_request<'a>(
            &'a self,
            ctx: &'a RequestContext,
            req: &'a mut Request<()>,
        ) -> BoxFuture<'a, RequestAction> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            ctx.annotations.record_rule_tag(self.label);
            if self.short_circuit_path == Some(req.uri().path()) {
                ctx.annotations.mark_short_circuited(self.label);
                let resp = Response::builder()
                    .status(StatusCode::IM_A_TEAPOT)
                    .header("x-short-by", self.label)
                    .body(full_body("local-short"))
                    .unwrap();
                return Box::pin(std::future::ready(RequestAction::ShortCircuit(resp)));
            }
            let prev = req
                .headers()
                .get("x-order")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let next = if prev.is_empty() {
                self.label.to_owned()
            } else {
                format!("{prev},{}", self.label)
            };
            req.headers_mut()
                .insert("x-order", HeaderValue::from_str(&next).unwrap());
            Box::pin(std::future::ready(RequestAction::BufferBody {
                max_bytes: 1024,
            }))
        }

        fn on_request_body<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _req: &'a mut Request<()>,
            body: &'a mut Bytes,
        ) -> BoxFuture<'a, RequestBodyAction> {
            let mut s = String::from_utf8_lossy(body).into_owned();
            s.push_str(&format!("[req:{}]", self.label));
            *body = Bytes::from(s);
            Box::pin(std::future::ready(RequestBodyAction::Mutated))
        }

        fn on_response<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _resp: &'a mut Response<()>,
        ) -> BoxFuture<'a, ResponseAction> {
            Box::pin(std::future::ready(ResponseAction::BufferBody {
                max_bytes: 1024,
            }))
        }

        fn on_response_body<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _resp: &'a mut Response<()>,
            body: &'a mut Bytes,
        ) -> BoxFuture<'a, ResponseBodyAction> {
            let mut s = String::from_utf8_lossy(body).into_owned();
            s.push_str(&format!("[resp:{}]", self.label));
            *body = Bytes::from(s);
            Box::pin(std::future::ready(ResponseBodyAction::Mutated))
        }
    }

    struct RecordingObserver {
        observed_requests: Mutex<Vec<String>>,
        observed_short_circuits: Mutex<Vec<(String, StatusCode, Vec<String>)>>,
    }

    impl Interceptor for RecordingObserver {
        fn on_request<'a>(
            &'a self,
            ctx: &'a RequestContext,
            req: &'a mut Request<()>,
        ) -> BoxFuture<'a, RequestAction> {
            self.observed_requests
                .lock()
                .unwrap()
                .push(ctx.original_url.clone());
            // Passive observers must not affect forwarded traffic even if they try to mutate/short-circuit.
            req.headers_mut()
                .insert("x-observer-should-not-leak", HeaderValue::from_static("1"));
            Box::pin(std::future::ready(RequestAction::ShortCircuit(
                Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .body(full_body("must-be-ignored"))
                    .unwrap(),
            )))
        }

        fn on_short_circuit(
            &self,
            ctx: &RequestContext,
            _req: &Request<()>,
            resp: &mut Response<BoxBody>,
        ) {
            self.observed_short_circuits.lock().unwrap().push((
                ctx.original_url.clone(),
                resp.status(),
                ctx.annotations.rule_tags(),
            ));
        }
    }

    let first_calls = Arc::new(AtomicUsize::new(0));
    let second_calls = Arc::new(AtomicUsize::new(0));
    let observer = Arc::new(RecordingObserver {
        observed_requests: Mutex::new(Vec::new()),
        observed_short_circuits: Mutex::new(Vec::new()),
    });

    let chain = InterceptorChain::new()
        .with_interceptor(Arc::new(StepInterceptor {
            label: "first",
            short_circuit_path: Some("/blocked"),
            calls: Arc::clone(&first_calls),
        }))
        .with_interceptor(Arc::new(StepInterceptor {
            label: "second",
            short_circuit_path: None,
            calls: Arc::clone(&second_calls),
        }))
        .with_observer(Arc::clone(&observer) as Arc<dyn Interceptor>);

    let dialer = Arc::new(RoutingDialer::single(origin));
    let engine = Arc::new(HttpEngine::new(
        Arc::clone(&dialer) as Arc<dyn UpstreamDialer>,
        build_tls_connector(vec![], false),
        Arc::new(chain),
    ));

    let ctx = ConnectionContext {
        connection_id: 1,
        client_addr: None,
        target_host: "chain.test".to_owned(),
        dst_ip: None,
        target_port: 80,
        is_tls: false,
        sni: None,
        routing_context: None,
    };

    // 1. Short-circuit request: stops `second`, makes 0 upstream dials, notifies observer.
    let blocked_req = Request::builder()
        .method(Method::GET)
        .uri("/blocked")
        .header(HOST, "chain.test")
        .body(full_body(""))
        .unwrap();
    let resp = send_h1_through_engine(Arc::clone(&engine), ctx.clone(), blocked_req).await;
    assert_eq!(resp.status(), StatusCode::IM_A_TEAPOT);
    assert_eq!(resp.headers().get("x-short-by").unwrap(), "first");
    assert_eq!(
        resp.into_body().collect().await.unwrap().to_bytes(),
        "local-short"
    );
    assert_eq!(dialer.dial_count(), 0);
    assert_eq!(first_calls.load(Ordering::SeqCst), 1);
    assert_eq!(second_calls.load(Ordering::SeqCst), 0);
    let shorts = observer.observed_short_circuits.lock().unwrap().clone();
    assert_eq!(shorts.len(), 1);
    assert_eq!(shorts[0].0, "http://chain.test/blocked");
    assert_eq!(shorts[0].1, StatusCode::IM_A_TEAPOT);
    assert_eq!(shorts[0].2, vec!["first".to_owned()]);

    // 2. Normal request: chains header + request body + response body mutations in order; observer cannot mutate.
    let pass_req = Request::builder()
        .method(Method::POST)
        .uri("/echo")
        .header(HOST, "chain.test")
        .body(full_body("hi"))
        .unwrap();
    let resp = send_h1_through_engine(Arc::clone(&engine), ctx, pass_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        body,
        "origin:first,second:hi[req:first][req:second][resp:first][resp:second]"
    );
    assert_eq!(dialer.dial_count(), 1);
    assert_eq!(second_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        observer.observed_requests.lock().unwrap().as_slice(),
        &["http://chain.test/echo".to_owned()]
    );
}

#[tokio::test]
async fn streaming_without_buffer_body_forwards_chunks_incrementally() {
    let gate = Arc::new(Semaphore::new(0));
    let gate_bg = Arc::clone(&gate);
    let origin = spawn_plain_http1_origin(move |_req| {
        let gate = Arc::clone(&gate_bg);
        async move {
            let chunk_stream = stream::unfold((0usize, gate), |(idx, gate)| async move {
                match idx {
                    0 => Some((
                        Ok::<_, MitmError>(Frame::data(Bytes::from_static(b"chunk-one:"))),
                        (1, gate),
                    )),
                    1 => {
                        let _ = gate.acquire().await;
                        Some((
                            Ok::<_, MitmError>(Frame::data(Bytes::from_static(b"chunk-two"))),
                            (2, gate),
                        ))
                    }
                    _ => None,
                }
            });
            Response::builder()
                .status(StatusCode::OK)
                .body(StreamBody::new(chunk_stream).boxed())
                .unwrap()
        }
    })
    .await;

    let engine = Arc::new(HttpEngine::new(
        Arc::new(RoutingDialer::single(origin)),
        build_tls_connector(vec![], false),
        Arc::new(NoopInterceptor),
    ));

    let ctx = ConnectionContext {
        connection_id: 2,
        client_addr: None,
        target_host: "stream.test".to_owned(),
        dst_ip: None,
        target_port: 80,
        is_tls: false,
        sni: None,
        routing_context: None,
    };

    let req = Request::builder()
        .method(Method::GET)
        .uri("/sse")
        .header(HOST, "stream.test")
        .body(full_body(""))
        .unwrap();
    let resp = send_h1_through_engine(engine, ctx, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let mut body = resp.into_body();
    // Chunk 1 must arrive while chunk 2 is still blocked on the semaphore.
    let first = tokio::time::timeout(Duration::from_secs(2), body.frame())
        .await
        .expect("first chunk must arrive without waiting for full body")
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert_eq!(first, Bytes::from_static(b"chunk-one:"));

    gate.add_permits(1);
    let rest = body.collect().await.unwrap().to_bytes();
    assert_eq!(rest, Bytes::from_static(b"chunk-two"));
}

#[tokio::test]
async fn bounded_buffer_body_mutates_within_limit_and_fails_open_on_overflow() {
    let origin = spawn_plain_http1_origin(|req| async move {
        let path = req.uri().path().to_owned();
        let req_bytes = req.into_body().collect().await.unwrap().to_bytes();
        match path.as_str() {
            "/small" => {
                let text = format!("echo:{}", String::from_utf8_lossy(&req_bytes));
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_LENGTH, text.len().to_string())
                    .body(full_body(text))
                    .unwrap()
            }
            "/big-known" => {
                let payload = vec![b'X'; 4096];
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_LENGTH, payload.len().to_string())
                    .body(full_body(payload))
                    .unwrap()
            }
            "/big-chunked" => {
                // Multi-chunk streaming body with no Content-Length exceeding max_bytes (128).
                let chunks: Vec<Result<Frame<Bytes>, MitmError>> = (0..16u8)
                    .map(|i| Ok(Frame::data(Bytes::from(vec![b'a' + i; 32]))))
                    .collect();
                Response::builder()
                    .status(StatusCode::OK)
                    .body(StreamBody::new(stream::iter(chunks)).boxed())
                    .unwrap()
            }
            "/echo-req" => Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_LENGTH, req_bytes.len().to_string())
                .body(full_body(req_bytes))
                .unwrap(),
            _ => Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(full_body("nf"))
                .unwrap(),
        }
    })
    .await;

    struct UppercaseBounded {
        max_bytes: usize,
        req_body_hooks: Arc<AtomicUsize>,
        resp_body_hooks: Arc<AtomicUsize>,
    }

    impl Interceptor for UppercaseBounded {
        fn on_request<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _req: &'a mut Request<()>,
        ) -> BoxFuture<'a, RequestAction> {
            Box::pin(std::future::ready(RequestAction::BufferBody {
                max_bytes: self.max_bytes,
            }))
        }

        fn on_request_body<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _req: &'a mut Request<()>,
            body: &'a mut Bytes,
        ) -> BoxFuture<'a, RequestBodyAction> {
            self.req_body_hooks.fetch_add(1, Ordering::SeqCst);
            if body.is_empty() {
                return Box::pin(std::future::ready(RequestBodyAction::Continue));
            }
            let up = String::from_utf8_lossy(body).to_uppercase();
            *body = Bytes::from(format!("{up}-REQ"));
            Box::pin(std::future::ready(RequestBodyAction::Mutated))
        }

        fn on_response<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _resp: &'a mut Response<()>,
        ) -> BoxFuture<'a, ResponseAction> {
            Box::pin(std::future::ready(ResponseAction::BufferBody {
                max_bytes: self.max_bytes,
            }))
        }

        fn on_response_body<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _resp: &'a mut Response<()>,
            body: &'a mut Bytes,
        ) -> BoxFuture<'a, ResponseBodyAction> {
            self.resp_body_hooks.fetch_add(1, Ordering::SeqCst);
            let up = String::from_utf8_lossy(body).to_uppercase();
            *body = Bytes::from(format!("{up}-RESP"));
            Box::pin(std::future::ready(ResponseBodyAction::Mutated))
        }
    }

    let req_hooks = Arc::new(AtomicUsize::new(0));
    let resp_hooks = Arc::new(AtomicUsize::new(0));
    let engine = Arc::new(HttpEngine::new(
        Arc::new(RoutingDialer::single(origin)),
        build_tls_connector(vec![], false),
        Arc::new(UppercaseBounded {
            max_bytes: 128,
            req_body_hooks: Arc::clone(&req_hooks),
            resp_body_hooks: Arc::clone(&resp_hooks),
        }),
    ));
    let ctx = ConnectionContext {
        connection_id: 3,
        client_addr: None,
        target_host: "bounds.test".to_owned(),
        dst_ip: None,
        target_port: 80,
        is_tls: false,
        sni: None,
        routing_context: None,
    };

    // 1. Small body within 128 bytes: both request and response bodies mutate and Content-Length updates.
    let small_req = Request::builder()
        .method(Method::POST)
        .uri("/small")
        .header(HOST, "bounds.test")
        .body(full_body("hello"))
        .unwrap();
    let resp = send_h1_through_engine(Arc::clone(&engine), ctx.clone(), small_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let expected = "ECHO:HELLO-REQ-RESP";
    assert_eq!(
        resp.headers().get(CONTENT_LENGTH).unwrap(),
        &expected.len().to_string()
    );
    assert_eq!(
        resp.into_body().collect().await.unwrap().to_bytes(),
        expected
    );
    assert_eq!(req_hooks.load(Ordering::SeqCst), 1);
    assert_eq!(resp_hooks.load(Ordering::SeqCst), 1);

    // 2. Response with Content-Length > 128: fails open with 100% byte fidelity, on_response_body skipped.
    let big_known_req = Request::builder()
        .method(Method::GET)
        .uri("/big-known")
        .header(HOST, "bounds.test")
        .body(full_body(""))
        .unwrap();
    let resp = send_h1_through_engine(Arc::clone(&engine), ctx.clone(), big_known_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.len(), 4096);
    assert!(body.iter().all(|&b| b == b'X'));
    assert_eq!(resp_hooks.load(Ordering::SeqCst), 1);

    // 3. Chunked response without Content-Length exceeding 128 bytes: fails open, exact byte fidelity.
    let big_chunked_req = Request::builder()
        .method(Method::GET)
        .uri("/big-chunked")
        .header(HOST, "bounds.test")
        .body(full_body(""))
        .unwrap();
    let resp = send_h1_through_engine(Arc::clone(&engine), ctx.clone(), big_chunked_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let expected_chunked: Vec<u8> = (0..16u8).flat_map(|i| vec![b'a' + i; 32]).collect();
    assert_eq!(body.as_ref(), expected_chunked.as_slice());
    assert_eq!(resp_hooks.load(Ordering::SeqCst), 1);

    // 4. Chunked request body exceeding 128 bytes: fails open to upstream with exact byte fidelity.
    let req_chunks: Vec<Result<Frame<Bytes>, MitmError>> = (0..10u8)
        .map(|i| Ok(Frame::data(Bytes::from(vec![b'0' + i; 30]))))
        .collect();
    let expected_req: Vec<u8> = (0..10u8).flat_map(|i| vec![b'0' + i; 30]).collect();
    let big_req = Request::builder()
        .method(Method::POST)
        .uri("/echo-req")
        .header(HOST, "bounds.test")
        .body(StreamBody::new(stream::iter(req_chunks)).boxed())
        .unwrap();
    let before_req_hooks = req_hooks.load(Ordering::SeqCst);
    let resp = send_h1_through_engine(engine, ctx, big_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let echoed = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(echoed.as_ref(), expected_req.as_slice());
    assert_eq!(req_hooks.load(Ordering::SeqCst), before_req_hooks);
}

#[tokio::test]
async fn compressed_bodies_decode_mutate_normalize_and_bombs_fail_open() {
    let gzip_bomb = Arc::new(gzip_bytes(&vec![b'Z'; 32 * 1024]));
    let zstd_bomb = Arc::new(zstd_rle_bomb_frame(b'Q', 32 * 1024));
    let gzip_bomb_bg = Arc::clone(&gzip_bomb);
    let zstd_bomb_bg = Arc::clone(&zstd_bomb);

    let origin = spawn_plain_http1_origin(move |req| {
        let gzip_bomb = Arc::clone(&gzip_bomb_bg);
        let zstd_bomb = Arc::clone(&zstd_bomb_bg);
        async move {
            let path = req.uri().path().to_owned();
            if path == "/upload-gz" {
                let has_ce = req.headers().contains_key(CONTENT_ENCODING);
                let body = req.into_body().collect().await.unwrap().to_bytes();
                let out = format!("ce={has_ce}:{}", String::from_utf8_lossy(&body));
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_LENGTH, out.len().to_string())
                    .body(full_body(out))
                    .unwrap();
            }

            let plain = b"hello old-token world";
            let (encoding, wire): (&str, Vec<u8>) = match path.as_str() {
                "/gzip" => ("gzip", gzip_bytes(plain)),
                "/deflate" => ("deflate", zlib_bytes(plain)),
                "/br" => ("br", brotli_bytes(plain)),
                "/zstd" => ("zstd", zstd_raw_frame(plain)),
                "/gzip-bomb" => ("gzip", (*gzip_bomb).clone()),
                "/zstd-bomb" => ("zstd", (*zstd_bomb).clone()),
                _ => ("identity", plain.to_vec()),
            };
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_ENCODING, encoding)
                .header(CONTENT_TYPE, "text/plain")
                .header(ETAG, "\"strong-etag-v1\"")
                .header(HeaderName::from_static("content-md5"), "deadbeef")
                .header(CONTENT_LENGTH, wire.len().to_string())
                .body(full_body(wire))
                .unwrap()
        }
    })
    .await;

    struct ReplaceToken;
    impl Interceptor for ReplaceToken {
        fn on_request<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            req: &'a mut Request<()>,
        ) -> BoxFuture<'a, RequestAction> {
            if req.uri().path() == "/upload-gz" {
                Box::pin(std::future::ready(RequestAction::BufferBody {
                    max_bytes: 2048,
                }))
            } else {
                Box::pin(std::future::ready(RequestAction::Continue))
            }
        }

        fn on_request_body<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _req: &'a mut Request<()>,
            body: &'a mut Bytes,
        ) -> BoxFuture<'a, RequestBodyAction> {
            let text = String::from_utf8_lossy(body);
            if text.contains("old-token") {
                *body = Bytes::from(text.replace("old-token", "new-token"));
                Box::pin(std::future::ready(RequestBodyAction::Mutated))
            } else {
                Box::pin(std::future::ready(RequestBodyAction::Continue))
            }
        }

        fn on_response<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _resp: &'a mut Response<()>,
        ) -> BoxFuture<'a, ResponseAction> {
            Box::pin(std::future::ready(ResponseAction::BufferBody {
                max_bytes: 2048,
            }))
        }

        fn on_response_body<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _resp: &'a mut Response<()>,
            body: &'a mut Bytes,
        ) -> BoxFuture<'a, ResponseBodyAction> {
            let text = String::from_utf8_lossy(body);
            if text.contains("old-token") {
                *body = Bytes::from(text.replace("old-token", "new-token"));
                Box::pin(std::future::ready(ResponseBodyAction::Mutated))
            } else {
                Box::pin(std::future::ready(ResponseBodyAction::Continue))
            }
        }
    }

    let engine = Arc::new(HttpEngine::new(
        Arc::new(RoutingDialer::single(origin)),
        build_tls_connector(vec![], false),
        Arc::new(ReplaceToken),
    ));
    let ctx = ConnectionContext {
        connection_id: 4,
        client_addr: None,
        target_host: "codec.test".to_owned(),
        dst_ip: None,
        target_port: 80,
        is_tls: false,
        sni: None,
        routing_context: None,
    };

    for path in ["/gzip", "/deflate", "/br", "/zstd"] {
        let req = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header(HOST, "codec.test")
            .body(full_body(""))
            .unwrap();
        let resp = send_h1_through_engine(Arc::clone(&engine), ctx.clone(), req).await;
        assert_eq!(resp.status(), StatusCode::OK, "failed on {path}");
        assert!(
            resp.headers().get(CONTENT_ENCODING).is_none(),
            "stale Content-Encoding on {path}"
        );
        assert!(resp.headers().get(ETAG).is_none(), "stale ETag on {path}");
        assert!(
            resp.headers().get("content-md5").is_none(),
            "stale Content-MD5 on {path}"
        );
        let expected = "hello new-token world";
        assert_eq!(
            resp.headers().get(CONTENT_LENGTH).unwrap(),
            &expected.len().to_string(),
            "Content-Length mismatch on {path}"
        );
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, expected, "body mismatch on {path}");
    }

    // Decompression bombs (wire size < 2048, decoded size = 32768 > 2048) must fail open intact.
    for (path, expected_enc, expected_wire) in [
        ("/gzip-bomb", "gzip", gzip_bomb.as_slice()),
        ("/zstd-bomb", "zstd", zstd_bomb.as_slice()),
    ] {
        let req = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header(HOST, "codec.test")
            .body(full_body(""))
            .unwrap();
        let resp = send_h1_through_engine(Arc::clone(&engine), ctx.clone(), req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get(CONTENT_ENCODING).unwrap(), expected_enc);
        let wire = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(wire.as_ref(), expected_wire);
    }

    // Compressed request body rewritten transparently before upstream.
    let gz_req = gzip_bytes(b"req old-token payload");
    let req = Request::builder()
        .method(Method::POST)
        .uri("/upload-gz")
        .header(HOST, "codec.test")
        .header(CONTENT_ENCODING, "gzip")
        .header(CONTENT_LENGTH, gz_req.len().to_string())
        .body(full_body(gz_req))
        .unwrap();
    let resp = send_h1_through_engine(engine, ctx, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, "ce=false:req new-token payload");
}

#[tokio::test]
async fn uri_rewrite_reresolves_host_port_scheme_sni_and_preserves_explicit_host() {
    let (cert_a, key_a) = generate_cert("origin-a.test");
    let (cert_b, key_b) = generate_cert("origin-b.test");

    let handler = |tag: &'static str| {
        move |req: Request<Incoming>| async move {
            let host_or_auth = req
                .headers()
                .get(HOST)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
                .or_else(|| req.uri().authority().map(|a| a.as_str().to_owned()))
                .unwrap_or_default();
            let pq = req
                .uri()
                .path_and_query()
                .map_or("/", http::uri::PathAndQuery::as_str);
            let out = format!("{tag}|host={host_or_auth}|pq={pq}|ver={:?}", req.version());
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_LENGTH, out.len().to_string())
                .body(full_body(out))
                .unwrap()
        }
    };

    let addr_a = spawn_tls_origin(&cert_a, &key_a, false, handler("tls-a")).await;
    let addr_b_h1 = spawn_tls_origin(&cert_b, &key_b, false, handler("tls-b-h1")).await;
    let addr_b_h2 = spawn_tls_origin(&cert_b, &key_b, true, handler("tls-b-h2")).await;
    let addr_c_plain = spawn_plain_http1_origin(handler("plain-c")).await;

    let mut routes = HashMap::new();
    routes.insert(("origin-a.test".to_owned(), 443), addr_a);
    routes.insert(("origin-b.test".to_owned(), 8443), addr_b_h1);
    routes.insert(("origin-b.test".to_owned(), 9443), addr_b_h2);
    routes.insert(("origin-c.test".to_owned(), 8080), addr_c_plain);

    struct UriRewriter;
    impl Interceptor for UriRewriter {
        fn on_request<'a>(
            &'a self,
            ctx: &'a RequestContext,
            req: &'a mut Request<()>,
        ) -> BoxFuture<'a, RequestAction> {
            match req.uri().path() {
                "/to-b-h1" => {
                    *req.uri_mut() = Uri::from_static("https://origin-b.test:8443/rewritten?k=1");
                }
                "/to-c-plain" => {
                    *req.uri_mut() = Uri::from_static("http://origin-c.test:8080/plain-path?ok=1");
                }
                "/to-b-explicit-host" => {
                    *req.uri_mut() = Uri::from_static("https://origin-b.test:8443/vhost");
                    req.headers_mut()
                        .insert(HOST, HeaderValue::from_static("custom.vhost.test"));
                    ctx.annotations.mark_host_header_overridden();
                }
                "/to-b-h2-explicit-host" => {
                    *req.uri_mut() = Uri::from_static("https://origin-b.test:9443/h2-vhost");
                    req.headers_mut()
                        .insert(HOST, HeaderValue::from_static("custom-h2.vhost.test"));
                    ctx.annotations.mark_host_header_overridden();
                }
                "/plain-to-tls" => {
                    *req.uri_mut() = Uri::from_static("https://origin-b.test:8443/upgraded");
                }
                _ => {}
            }
            Box::pin(std::future::ready(RequestAction::Continue))
        }
    }

    let dialer = Arc::new(RoutingDialer::with_routes(addr_a, routes));
    let tls_connector = build_tls_connector(vec![cert_a, cert_b], true);
    let engine = Arc::new(HttpEngine::new(
        Arc::clone(&dialer) as Arc<dyn UpstreamDialer>,
        tls_connector,
        Arc::new(UriRewriter),
    ));

    let tls_ctx = ConnectionContext {
        connection_id: 5,
        client_addr: None,
        target_host: "origin-a.test".to_owned(),
        dst_ip: None,
        target_port: 443,
        is_tls: true,
        sni: Some("origin-a.test".to_owned()),
        routing_context: None,
    };

    // 1. HTTPS origin-a -> HTTPS origin-b:8443 (SNI & Host synced).
    let req = Request::builder()
        .uri("/to-b-h1")
        .header(HOST, "origin-a.test")
        .body(full_body(""))
        .unwrap();
    let resp = send_h1_through_engine(Arc::clone(&engine), tls_ctx.clone(), req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        body,
        "tls-b-h1|host=origin-b.test:8443|pq=/rewritten?k=1|ver=HTTP/1.1"
    );

    // 2. HTTPS origin-a -> HTTP origin-c:8080 (TLS -> plaintext).
    let req = Request::builder()
        .uri("/to-c-plain")
        .header(HOST, "origin-a.test")
        .body(full_body(""))
        .unwrap();
    let resp = send_h1_through_engine(Arc::clone(&engine), tls_ctx.clone(), req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        body,
        "plain-c|host=origin-c.test:8080|pq=/plain-path?ok=1|ver=HTTP/1.1"
    );

    // 3. Cross-host rewrite + explicit Host override on H1 upstream.
    let req = Request::builder()
        .uri("/to-b-explicit-host")
        .header(HOST, "origin-a.test")
        .body(full_body(""))
        .unwrap();
    let resp = send_h1_through_engine(Arc::clone(&engine), tls_ctx.clone(), req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        body,
        "tls-b-h1|host=custom.vhost.test|pq=/vhost|ver=HTTP/1.1"
    );

    // 4. Cross-host rewrite + explicit Host override on H2 upstream.
    let req = Request::builder()
        .uri("/to-b-h2-explicit-host")
        .header(HOST, "origin-a.test")
        .body(full_body(""))
        .unwrap();
    let resp = send_h1_through_engine(Arc::clone(&engine), tls_ctx, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        body,
        "tls-b-h2|host=custom-h2.vhost.test|pq=/h2-vhost|ver=HTTP/2.0"
    );

    // 5. Plaintext HTTP origin-c -> HTTPS origin-b:8443 (http -> https).
    let plain_ctx = ConnectionContext {
        connection_id: 6,
        client_addr: None,
        target_host: "origin-c.test".to_owned(),
        dst_ip: None,
        target_port: 8080,
        is_tls: false,
        sni: None,
        routing_context: None,
    };
    let req = Request::builder()
        .uri("/plain-to-tls")
        .header(HOST, "origin-c.test:8080")
        .body(full_body(""))
        .unwrap();
    let resp = send_h1_through_engine(Arc::clone(&engine), plain_ctx, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        body,
        "tls-b-h1|host=origin-b.test:8443|pq=/upgraded|ver=HTTP/1.1"
    );

    // Verify exact UpstreamTarget fields recorded on every dial.
    let targets = dialer.recorded_targets();
    assert_eq!(targets.len(), 5);
    assert_eq!(targets[0].host, "origin-b.test");
    assert_eq!(targets[0].port, 8443);
    assert!(targets[0].is_tls);
    assert_eq!(targets[0].sni.as_deref(), Some("origin-b.test"));

    assert_eq!(targets[1].host, "origin-c.test");
    assert_eq!(targets[1].port, 8080);
    assert!(!targets[1].is_tls);
    assert_eq!(targets[1].sni, None);

    assert_eq!(targets[4].host, "origin-b.test");
    assert_eq!(targets[4].port, 8443);
    assert!(targets[4].is_tls);
    assert_eq!(targets[4].sni.as_deref(), Some("origin-b.test"));
}

#[tokio::test]
async fn absolute_rewrite_to_same_host_without_port_uses_scheme_default_port() {
    let origin_443 = spawn_plain_http1_origin(|req| async move {
        let host = req
            .headers()
            .get(HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        Response::builder()
            .status(StatusCode::OK)
            .body(full_body(format!(
                "default-port|host={host}|path={}",
                req.uri()
            )))
            .unwrap()
    })
    .await;

    struct RewriteToDefaultPort;
    impl Interceptor for RewriteToDefaultPort {
        fn on_request<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            req: &'a mut Request<()>,
        ) -> BoxFuture<'a, RequestAction> {
            *req.uri_mut() = "http://same-host.test/rewritten".parse().unwrap();
            Box::pin(std::future::ready(RequestAction::Continue))
        }
    }

    let mut routes = HashMap::new();
    routes.insert(("same-host.test".to_owned(), 80), origin_443);
    let dialer = Arc::new(RoutingDialer::with_routes(origin_443, routes));
    let upstream_tls = Arc::new(UpstreamTlsConnector::new(UpstreamTlsConfig::default()).unwrap());
    let engine = Arc::new(HttpEngine::new(
        Arc::clone(&dialer) as Arc<dyn UpstreamDialer>,
        upstream_tls,
        Arc::new(RewriteToDefaultPort),
    ));

    // Original connection targeted nonstandard port 8080; rewriting to `http://same-host.test/rewritten`
    // omits the port and must resolve to scheme default port 80 (not inherit 8080).
    let ctx = ConnectionContext {
        connection_id: 99,
        client_addr: None,
        target_host: "same-host.test".to_owned(),
        dst_ip: None,
        target_port: 8080,
        is_tls: false,
        sni: None,
        routing_context: None,
    };
    let req = Request::builder()
        .uri("/original")
        .header(HOST, "same-host.test:8080")
        .body(full_body(""))
        .unwrap();
    let resp = send_h1_through_engine(engine, ctx, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, "default-port|host=same-host.test|path=/rewritten");

    let targets = dialer.recorded_targets();
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].host, "same-host.test");
    assert_eq!(targets[0].port, 80);

    // ReplayEngine with rewrites enabled must also resolve the rewritten default port (80, not 8080)
    // via `current_request_url`.
    let replay_dialer = Arc::new(RoutingDialer::with_routes(origin_443, {
        let mut r = HashMap::new();
        r.insert(("same-host.test".to_owned(), 80), origin_443);
        r
    }));
    let replay_tls = Arc::new(UpstreamTlsConnector::new(UpstreamTlsConfig::default()).unwrap());
    let replay = mahoro_mitm::replay::ReplayEngine::new(
        Arc::clone(&replay_dialer) as Arc<dyn UpstreamDialer>,
        replay_tls,
        None,
        Some(Arc::new(RewriteToDefaultPort)),
    );
    let mut replay_req = mahoro_mitm::replay::ReplayRequest::standalone(
        Method::GET,
        "http://same-host.test:8080/original".to_owned(),
    );
    replay_req.skip_rewrites = false;
    let replay_resp = replay.execute(replay_req).await.unwrap();
    assert_eq!(replay_resp.status, 200);
    assert_eq!(replay_resp.effective_url, "http://same-host.test/rewritten");
    let replay_targets = replay_dialer.recorded_targets();
    assert_eq!(replay_targets.len(), 1);
    assert_eq!(replay_targets[0].port, 80);

    // ReplayEngine with rewrites + relative redirect resolves `Location` against the rewritten
    // effective URL (`http://b.test/base/index` + `Location: next` -> `http://b.test/base/next`).
    let origin_b = spawn_plain_http1_origin(|req| async move {
        if req.uri().path() == "/base/index" {
            Response::builder()
                .status(StatusCode::FOUND)
                .header(http::header::LOCATION, "next")
                .body(full_body(""))
                .unwrap()
        } else {
            Response::builder()
                .status(StatusCode::OK)
                .body(full_body(format!("final:{}", req.uri().path())))
                .unwrap()
        }
    })
    .await;

    struct RewriteAToB;
    impl Interceptor for RewriteAToB {
        fn on_request<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            req: &'a mut Request<()>,
        ) -> BoxFuture<'a, RequestAction> {
            if req.uri().path() == "/old" {
                *req.uri_mut() = "http://b.test/base/index".parse().unwrap();
            }
            Box::pin(std::future::ready(RequestAction::Continue))
        }
    }

    let mut redir_routes = HashMap::new();
    redir_routes.insert(("b.test".to_owned(), 80), origin_b);
    let redir_dialer = Arc::new(RoutingDialer::with_routes(origin_b, redir_routes));
    let redir_tls = Arc::new(UpstreamTlsConnector::new(UpstreamTlsConfig::default()).unwrap());
    let redir_replay = mahoro_mitm::replay::ReplayEngine::new(
        Arc::clone(&redir_dialer) as Arc<dyn UpstreamDialer>,
        redir_tls,
        None,
        Some(Arc::new(RewriteAToB)),
    );
    let mut redir_req =
        mahoro_mitm::replay::ReplayRequest::standalone(Method::GET, "http://a.test/old".to_owned());
    redir_req.skip_rewrites = false;
    redir_req.follow_redirects = true;
    let redir_resp = redir_replay.execute(redir_req).await.unwrap();
    assert_eq!(redir_resp.status, 200);
    assert_eq!(redir_resp.effective_url, "http://b.test/base/next");
    assert_eq!(redir_resp.body, Bytes::from_static(b"final:/base/next"));
}

#[tokio::test]
async fn request_action_drop_aborts_h1_and_resets_h2_stream_with_zero_dials() {
    let origin = spawn_plain_http1_origin(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .body(full_body("ok"))
            .unwrap()
    })
    .await;

    struct DropAd;
    impl Interceptor for DropAd {
        fn on_request<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            req: &'a mut Request<()>,
        ) -> BoxFuture<'a, RequestAction> {
            if req.uri().path() == "/drop" {
                Box::pin(std::future::ready(RequestAction::Drop))
            } else {
                Box::pin(std::future::ready(RequestAction::Continue))
            }
        }
    }

    let dialer = Arc::new(RoutingDialer::single(origin));
    let engine = Arc::new(HttpEngine::new(
        Arc::clone(&dialer) as Arc<dyn UpstreamDialer>,
        build_tls_connector(vec![], false),
        Arc::new(DropAd),
    ));

    let ctx = ConnectionContext {
        connection_id: 7,
        client_addr: None,
        target_host: "drop.test".to_owned(),
        dst_ip: None,
        target_port: 80,
        is_tls: false,
        sni: None,
        routing_context: None,
    };

    // 1. HTTP/1.1 drop closes connection without HTTP response and returns Ok(()) on server.
    let (client_io, server_io) = duplex(64 * 1024);
    let server_task = tokio::spawn({
        let engine = Arc::clone(&engine);
        let ctx = ctx.clone();
        async move { engine.serve_http1(server_io, ctx).await }
    });
    let (mut sender, conn) = client_http1::Builder::new()
        .handshake(TokioIo::new(client_io))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .uri("/drop")
        .header(HOST, "drop.test")
        .body(full_body(""))
        .unwrap();
    assert!(sender.send_request(req).await.is_err());
    assert!(server_task.await.unwrap().is_ok());
    assert_eq!(dialer.dial_count(), 0);

    // 2. HTTP/2 drop resets ONLY the dropped stream; a subsequent stream on the same connection succeeds.
    let (client_io, server_io) = duplex(64 * 1024);
    tokio::spawn({
        let engine = Arc::clone(&engine);
        async move {
            let _ = engine.serve_http2(server_io, ctx).await;
        }
    });
    let (mut h2_sender, h2_conn) = client_http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(client_io))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let dropped_req = Request::builder()
        .uri("http://drop.test/drop")
        .body(full_body(""))
        .unwrap();
    assert!(h2_sender.send_request(dropped_req).await.is_err());
    assert_eq!(dialer.dial_count(), 0);

    let ok_req = Request::builder()
        .uri("http://drop.test/ok")
        .body(full_body(""))
        .unwrap();
    let ok_resp = h2_sender.send_request(ok_req).await.unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    assert_eq!(
        ok_resp.into_body().collect().await.unwrap().to_bytes(),
        "ok"
    );
    assert_eq!(dialer.dial_count(), 1);
}
