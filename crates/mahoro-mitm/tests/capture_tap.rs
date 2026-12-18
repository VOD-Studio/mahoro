use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream;
use http::header::{CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, UPGRADE};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::client::conn::{http1 as client_http1, http2 as client_http2};
use hyper::server::conn::{http1 as server_http1, http2 as server_http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use mahoro_mitm::capture::{
    CaptureConfig, CaptureFilter, CaptureInterceptor, CaptureStatus, CaptureStore, WsDirection,
};
use mahoro_mitm::http_engine::{ConnectionContext, HttpEngine};
use mahoro_mitm::interceptor::{BoxBody, Interceptor, InterceptorChain, full_body};
use mahoro_mitm::map_local::{MapLocalInterceptor, MapLocalRuleSpec, MapLocalSource};
use mahoro_mitm::matcher::HostPortMatcher;
use mahoro_mitm::rewrite::{
    RedirectStatus, RejectKind, RewriteActionSpec, RewriteInterceptor, RewriteRuleSpec,
};
use mahoro_mitm::upstream::{
    BoxedStream, UpstreamDialer, UpstreamTarget, UpstreamTlsConfig, UpstreamTlsConnector,
};
use mahoro_mitm::{BoxFuture, MitmError};
use mahoro_tls::ca::build_server_config;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

struct RoutingDialer {
    routes: HashMap<(String, u16), SocketAddr>,
    default_addr: SocketAddr,
}

impl RoutingDialer {
    fn single(addr: SocketAddr) -> Self {
        Self {
            routes: HashMap::new(),
            default_addr: addr,
        }
    }

    fn with_routes(default_addr: SocketAddr, routes: HashMap<(String, u16), SocketAddr>) -> Self {
        Self {
            routes,
            default_addr,
        }
    }
}

impl UpstreamDialer for RoutingDialer {
    fn dial<'a>(
        &'a self,
        target: &'a UpstreamTarget,
    ) -> BoxFuture<'a, Result<BoxedStream, MitmError>> {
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

struct FailingDialer;
impl UpstreamDialer for FailingDialer {
    fn dial<'a>(
        &'a self,
        _target: &'a UpstreamTarget,
    ) -> BoxFuture<'a, Result<BoxedStream, MitmError>> {
        Box::pin(std::future::ready(Err(MitmError::Upstream(
            "simulated dial refused".to_owned(),
        ))))
    }
}

fn plain_tls_connector(custom_ca_pems: Vec<String>, h2: bool) -> Arc<UpstreamTlsConnector> {
    Arc::new(
        UpstreamTlsConnector::new(
            UpstreamTlsConfig {
                client_fingerprint: Some("none".to_owned()),
                custom_ca_pems,
                ..UpstreamTlsConfig::default()
            }
            .with_h2(h2),
        )
        .unwrap(),
    )
}

async fn spawn_plain_origin<F, Fut>(handler: F) -> SocketAddr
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
                    .with_upgrades()
                    .await;
            });
        }
    });
    addr
}

async fn spawn_h2_tls_origin<F, Fut>(cert_pem: &str, key_pem: &str, handler: F) -> SocketAddr
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<BoxBody>> + Send + 'static,
{
    let server_cfg = build_server_config(
        cert_pem.as_bytes(),
        key_pem.as_bytes(),
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    )
    .unwrap();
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
                let svc = service_fn(move |req| {
                    let handler = Arc::clone(&handler);
                    async move { Ok::<_, Infallible>(handler(req).await) }
                });
                let _ = server_http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    addr
}

async fn send_h1(
    engine: Arc<HttpEngine>,
    ctx: ConnectionContext,
    req: Request<BoxBody>,
) -> Response<Incoming> {
    let (client_io, server_io) = duplex(256 * 1024);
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
async fn streaming_multi_megabyte_tap_does_not_buffer_and_truncates_at_max_body_size() {
    let gate = Arc::new(Semaphore::new(0));
    let gate_bg = Arc::clone(&gate);
    // 64 chunks * 32 KiB = 2 MiB total wire payload.
    const CHUNK_SIZE: usize = 32 * 1024;
    const CHUNKS: usize = 64;
    const TOTAL_BYTES: usize = CHUNK_SIZE * CHUNKS;

    let origin = spawn_plain_origin(move |_req| {
        let gate = Arc::clone(&gate_bg);
        async move {
            let s = stream::unfold((0usize, gate), |(idx, gate)| async move {
                if idx >= CHUNKS {
                    return None;
                }
                if idx == 1 {
                    let _ = gate.acquire().await;
                }
                let fill = b'A' + (idx % 26) as u8;
                Some((
                    Ok::<_, MitmError>(Frame::data(Bytes::from(vec![fill; CHUNK_SIZE]))),
                    (idx + 1, gate),
                ))
            });
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/octet-stream")
                .body(StreamBody::new(s).boxed())
                .unwrap()
        }
    })
    .await;

    let store = Arc::new(CaptureStore::new(CaptureConfig {
        max_body_size: 4096,
        ..CaptureConfig::default()
    }));
    let chain = InterceptorChain::new()
        .with_observer(Arc::new(CaptureInterceptor::new(Arc::clone(&store))));

    let engine = Arc::new(HttpEngine::new(
        Arc::new(RoutingDialer::single(origin)),
        plain_tls_connector(vec![], false),
        Arc::new(chain),
    ));
    let ctx = ConnectionContext {
        connection_id: 1,
        client_addr: None,
        target_host: "dl.test".to_owned(),
        dst_ip: None,
        target_port: 80,
        is_tls: false,
        sni: None,
        routing_context: None,
    };

    let resp = send_h1(
        engine,
        ctx,
        Request::builder()
            .uri("/big.bin")
            .header(HOST, "dl.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Chunk 0 must arrive immediately while chunk 1 is still gated — proving TapBody never buffers.
    let mut body = resp.into_body();
    let mut received = 0usize;
    while received < CHUNK_SIZE {
        let frame = tokio::time::timeout(Duration::from_secs(2), body.frame())
            .await
            .expect("chunk 0 bytes must stream immediately before chunk 1 unlocks")
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        assert!(frame.iter().all(|&b| b == b'A'));
        received += frame.len();
    }
    assert_eq!(received, CHUNK_SIZE);

    gate.add_permits(1);
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame.unwrap().into_data() {
            received += data.len();
        }
    }
    assert_eq!(received, TOTAL_BYTES);

    // Wait briefly for TapBody EOF callback to finalize the capture entry.
    let entry = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let summaries = store.query(&CaptureFilter::default());
            if let Some(s) = summaries.first()
                && s.status == CaptureStatus::Completed
            {
                return store.get(s.id).unwrap();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("capture finalized");

    assert_eq!(entry.response_body.data.len(), 4096);
    assert!(entry.response_body.data.iter().all(|&b| b == b'A'));
    assert!(entry.response_body.truncated);
    assert_eq!(entry.response_body.total_bytes, TOTAL_BYTES as u64);
    assert!(entry.timings.ttfb_ms.is_some());
    assert!(entry.timings.total_ms.is_some());
}

#[tokio::test]
async fn captures_short_circuits_rewrites_h2_plaintext_filters_and_upstream_errors() {
    let cert = rcgen::generate_simple_self_signed(vec![
        "api.cap.test".to_owned(),
        "mirror.cap.test".to_owned(),
    ])
    .unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.signing_key.serialize_pem();
    let h2_origin = spawn_h2_tls_origin(&cert_pem, &key_pem, |req| async move {
        let pq = req
            .uri()
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str)
            .to_owned();
        let req_body = req.into_body().collect().await.unwrap().to_bytes();
        let out = format!("h2:{pq}:{}", String::from_utf8_lossy(&req_body));
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain")
            .header(CONTENT_LENGTH, out.len().to_string())
            .body(full_body(out))
            .unwrap()
    })
    .await;

    let mut routes = HashMap::new();
    routes.insert(("api.cap.test".to_owned(), 443), h2_origin);
    routes.insert(("mirror.cap.test".to_owned(), 443), h2_origin);

    let store = Arc::new(CaptureStore::new(CaptureConfig {
        hostname_matcher: Some(Arc::new(
            HostPortMatcher::new(&["*.cap.test", "-skip.cap.test"], &["*"]).unwrap(),
        )),
        ..CaptureConfig::default()
    }));

    let map_local = Arc::new(
        MapLocalInterceptor::new(vec![
            MapLocalRuleSpec::new(
                r"^https://api\.cap\.test/mock$",
                MapLocalSource::InlineText("mocked-local".to_owned()),
            )
            .with_tag("local-mock"),
        ])
        .unwrap(),
    );
    let rewrite = Arc::new(
        RewriteInterceptor::new(vec![
            RewriteRuleSpec::new(
                r"^https://api\.cap\.test/ad$",
                RewriteActionSpec::Reject(RejectKind::Dict),
            )
            .with_tag("adblock"),
            RewriteRuleSpec::new(
                r"^https://api\.cap\.test/redir$",
                RewriteActionSpec::Redirect {
                    status: RedirectStatus::Found,
                    target: "https://target.cap.test/dest".to_owned(),
                },
            )
            .with_tag("redir-tag"),
            RewriteRuleSpec::new(
                r"^https://api\.cap\.test/proxy/(.*)$",
                RewriteActionSpec::UrlHeader {
                    target: "https://mirror.cap.test/v2/$1".to_owned(),
                },
            )
            .with_tag("mirror-rewrite"),
        ])
        .unwrap(),
    );

    let chain = InterceptorChain::new()
        .with_interceptor(map_local as Arc<dyn Interceptor>)
        .with_interceptor(rewrite as Arc<dyn Interceptor>)
        .with_observer(Arc::new(CaptureInterceptor::new(Arc::clone(&store))));

    let engine = Arc::new(HttpEngine::new(
        Arc::new(RoutingDialer::with_routes(h2_origin, routes)),
        plain_tls_connector(vec![cert_pem], true),
        Arc::new(chain),
    ));

    let h2_ctx = ConnectionContext {
        connection_id: 10,
        client_addr: None,
        target_host: "api.cap.test".to_owned(),
        dst_ip: None,
        target_port: 443,
        is_tls: true,
        sni: Some("api.cap.test".to_owned()),
        routing_context: None,
    };

    // Drive multiplexed HTTP/2 requests across one connection.
    let (client_io, server_io) = duplex(128 * 1024);
    tokio::spawn({
        let engine = Arc::clone(&engine);
        async move {
            let _ = engine.serve_http2(server_io, h2_ctx).await;
        }
    });
    let (mut h2_sender, h2_conn) = client_http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(client_io))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    for (method, uri, body) in [
        (Method::GET, "https://api.cap.test/ad", ""),
        (Method::GET, "https://api.cap.test/redir", ""),
        (Method::GET, "https://api.cap.test/mock", ""),
        (
            Method::POST,
            "https://api.cap.test/proxy/items?a=1",
            "req-payload",
        ),
    ] {
        let resp = h2_sender
            .send_request(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .body(full_body(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let _ = resp.into_body().collect().await.unwrap().to_bytes();
    }

    // Excluded host `-skip.cap.test` must NOT be recorded in CaptureStore.
    let skip_ctx = ConnectionContext {
        connection_id: 11,
        client_addr: None,
        target_host: "skip.cap.test".to_owned(),
        dst_ip: None,
        target_port: 443,
        is_tls: true,
        sni: Some("skip.cap.test".to_owned()),
        routing_context: None,
    };
    let resp = send_h1(
        Arc::clone(&engine),
        skip_ctx,
        Request::builder()
            .uri("/ignored")
            .header(HOST, "skip.cap.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await;
    let _ = resp.into_body().collect().await.unwrap().to_bytes();

    // Upstream failure records `CaptureStatus::Failed`.
    let fail_chain = InterceptorChain::new()
        .with_observer(Arc::new(CaptureInterceptor::new(Arc::clone(&store))));
    let fail_engine = Arc::new(HttpEngine::new(
        Arc::new(FailingDialer),
        plain_tls_connector(vec![], false),
        Arc::new(fail_chain),
    ));
    let fail_ctx = ConnectionContext {
        connection_id: 12,
        client_addr: None,
        target_host: "fail.cap.test".to_owned(),
        dst_ip: None,
        target_port: 80,
        is_tls: false,
        sni: None,
        routing_context: None,
    };
    let fail_resp = send_h1(
        fail_engine,
        fail_ctx,
        Request::builder()
            .uri("/boom")
            .header(HOST, "fail.cap.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await;
    assert_eq!(fail_resp.status(), StatusCode::BAD_GATEWAY);
    let _ = fail_resp.into_body().collect().await.unwrap().to_bytes();

    // Wait briefly until all 5 captured entries leave Pending.
    let entries = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let all = store.query_entries(&CaptureFilter::default());
            if all.len() == 5 && all.iter().all(|e| e.status != CaptureStatus::Pending) {
                return all;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("5 finalized capture entries");

    // 1. reject-dict short-circuit
    let ad = entries
        .iter()
        .find(|e| e.original_url == "https://api.cap.test/ad")
        .unwrap();
    assert!(ad.short_circuited);
    assert_eq!(ad.status, CaptureStatus::ShortCircuited);
    assert_eq!(ad.rule_tags, vec!["adblock"]);
    assert_eq!(ad.response_body.data.as_ref(), b"{}");

    // 2. 302 redirect short-circuit
    let redir = entries
        .iter()
        .find(|e| e.original_url == "https://api.cap.test/redir")
        .unwrap();
    assert!(redir.short_circuited);
    assert_eq!(redir.response_status, Some(302));
    assert_eq!(redir.rule_tags, vec!["redir-tag"]);

    // 3. map-local short-circuit
    let mock = entries
        .iter()
        .find(|e| e.original_url == "https://api.cap.test/mock")
        .unwrap();
    assert!(mock.short_circuited);
    assert_eq!(mock.rule_tags, vec!["local-mock"]);
    assert_eq!(mock.response_body.data.as_ref(), b"mocked-local");

    // 4. H2 rewritten URL records both original_url and effective_url + request/response bodies + timings.
    let rewritten = entries
        .iter()
        .find(|e| e.original_url == "https://api.cap.test/proxy/items?a=1")
        .unwrap();
    assert!(!rewritten.short_circuited);
    assert_eq!(
        rewritten.effective_url,
        "https://mirror.cap.test/v2/items?a=1"
    );
    assert_eq!(rewritten.rule_tags, vec!["mirror-rewrite"]);
    assert_eq!(rewritten.http_version, "HTTP/2.0");
    assert_eq!(rewritten.request_body.data.as_ref(), b"req-payload");
    assert_eq!(
        rewritten.response_body.data.as_ref(),
        b"h2:/v2/items?a=1:req-payload"
    );
    assert!(rewritten.timings.ttfb_ms.is_some());
    assert!(rewritten.timings.total_ms.is_some());

    // 5. Upstream dial error recorded as Failed.
    let failed = entries
        .iter()
        .find(|e| e.original_url == "http://fail.cap.test/boom")
        .unwrap();
    assert_eq!(failed.response_status, Some(502));
    assert!(
        matches!(&failed.status, CaptureStatus::Failed(msg) if msg.contains("simulated dial refused"))
    );
}

fn encode_ws_frame(fin: bool, opcode: u8, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let mut out = Vec::new();
    out.push((if fin { 0x80 } else { 0 }) | (opcode & 0x0F));
    let mask_bit = if mask.is_some() { 0x80 } else { 0 };
    if payload.len() <= 125 {
        out.push(mask_bit | (payload.len() as u8));
    } else {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    if let Some(m) = mask {
        out.extend_from_slice(&m);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ m[i & 3]);
        }
    } else {
        out.extend_from_slice(payload);
    }
    out
}

#[tokio::test]
async fn captures_websocket_upgrade_and_directional_frames_with_byte_identical_relay() {
    let origin = spawn_plain_origin(|mut req| async move {
        let on_upgrade = hyper::upgrade::on(&mut req);
        tokio::spawn(async move {
            let Ok(upgraded) = on_upgrade.await else {
                return;
            };
            let mut io = TokioIo::new(upgraded);
            let mut buf = [0u8; 256];
            // Read masked client text frame and reply with an unmasked server text frame.
            let n = io.read(&mut buf).await.unwrap();
            assert!(n > 0);
            let reply = encode_ws_frame(true, 1, b"pong-from-server", None);
            io.write_all(&reply).await.unwrap();
            io.flush().await.unwrap();
            // Read client binary frame, echo back binary reply, then close.
            let n2 = io.read(&mut buf).await.unwrap();
            assert!(n2 > 0);
            let bin_reply = encode_ws_frame(true, 2, &[1, 2, 3, 4], None);
            io.write_all(&bin_reply).await.unwrap();
            let _ = io.shutdown().await;
        });
        Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .body(mahoro_mitm::interceptor::empty_body())
            .unwrap()
    })
    .await;

    let store = Arc::new(CaptureStore::new(CaptureConfig {
        max_ws_frames: 3, // Capture 3 of 4 frames to verify `ws_frames_dropped`.
        ..CaptureConfig::default()
    }));
    let chain = InterceptorChain::new()
        .with_observer(Arc::new(CaptureInterceptor::new(Arc::clone(&store))));
    let engine = Arc::new(HttpEngine::new(
        Arc::new(RoutingDialer::single(origin)),
        plain_tls_connector(vec![], false),
        Arc::new(chain),
    ));

    let (client_io, server_io) = duplex(64 * 1024);
    let ctx = ConnectionContext {
        connection_id: 20,
        client_addr: None,
        target_host: "ws.cap.test".to_owned(),
        dst_ip: None,
        target_port: 80,
        is_tls: false,
        sni: None,
        routing_context: None,
    };
    tokio::spawn(async move {
        let _ = engine.serve_http1(server_io, ctx).await;
    });

    let (mut sender, conn) = client_http1::Builder::new()
        .handshake(TokioIo::new(client_io))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });

    let mut resp = sender
        .send_request(
            Request::builder()
                .uri("/chat")
                .header(HOST, "ws.cap.test")
                .header(CONNECTION, "Upgrade")
                .header(UPGRADE, "websocket")
                .body(full_body(""))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);

    let upgraded = hyper::upgrade::on(&mut resp).await.unwrap();
    let mut ws = TokioIo::new(upgraded);

    let c_text = encode_ws_frame(true, 1, b"ping-from-client", Some([0x11, 0x22, 0x33, 0x44]));
    ws.write_all(&c_text).await.unwrap();
    ws.flush().await.unwrap();

    let expected_s_text = encode_ws_frame(true, 1, b"pong-from-server", None);
    let mut got_s_text = vec![0u8; expected_s_text.len()];
    ws.read_exact(&mut got_s_text).await.unwrap();
    assert_eq!(got_s_text, expected_s_text);

    let c_bin = encode_ws_frame(true, 2, &[9, 8, 7], Some([0xAA, 0xBB, 0xCC, 0xDD]));
    ws.write_all(&c_bin).await.unwrap();
    ws.flush().await.unwrap();

    let expected_s_bin = encode_ws_frame(true, 2, &[1, 2, 3, 4], None);
    let mut got_s_bin = vec![0u8; expected_s_bin.len()];
    ws.read_exact(&mut got_s_bin).await.unwrap();
    assert_eq!(got_s_bin, expected_s_bin);
    let _ = ws.shutdown().await;

    let entry = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let all = store.query_entries(&CaptureFilter::default());
            if let Some(e) = all.first()
                && e.timings.total_ms.is_some()
            {
                return e.clone();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("ws capture completed");

    assert_eq!(entry.status, CaptureStatus::WebSocket);
    assert_eq!(entry.response_status, Some(101));
    assert_eq!(entry.ws_frames.len(), 3);
    assert_eq!(entry.ws_frames_dropped, 1);
    assert!(
        entry
            .ws_frames
            .iter()
            .any(|f| f.direction == WsDirection::Send
                && f.opcode == 1
                && f.payload.as_ref() == b"ping-from-client")
    );
    assert!(
        entry
            .ws_frames
            .iter()
            .any(|f| f.direction == WsDirection::Receive
                && f.opcode == 1
                && f.payload.as_ref() == b"pong-from-server")
    );
}

#[tokio::test]
async fn lagging_broadcast_subscriber_never_blocks_http_forwarding() {
    let origin = spawn_plain_origin(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_LENGTH, "2")
            .body(full_body("ok"))
            .unwrap()
    })
    .await;

    let store = Arc::new(CaptureStore::new(CaptureConfig::default()));
    // Subscribe and NEVER read from `stalled_rx` — exceeds channel capacity (256).
    let mut stalled_rx = store.subscribe();

    let chain = InterceptorChain::new()
        .with_observer(Arc::new(CaptureInterceptor::new(Arc::clone(&store))));
    let engine = Arc::new(HttpEngine::new(
        Arc::new(RoutingDialer::single(origin)),
        plain_tls_connector(vec![], false),
        Arc::new(chain),
    ));

    let (client_io, server_io) = duplex(128 * 1024);
    let ctx = ConnectionContext {
        connection_id: 30,
        client_addr: None,
        target_host: "lag.test".to_owned(),
        dst_ip: None,
        target_port: 80,
        is_tls: false,
        sni: None,
        routing_context: None,
    };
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

    // Send 150 keep-alive requests (~450 broadcast events > 256 buffer) without reading `stalled_rx`.
    tokio::time::timeout(Duration::from_secs(10), async {
        for i in 0..150 {
            let resp = sender
                .send_request(
                    Request::builder()
                        .uri(format!("/req/{i}"))
                        .header(HOST, "lag.test")
                        .body(full_body(""))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let b = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(b.as_ref(), b"ok");
        }
    })
    .await
    .expect("forwarding must never stall on a lagging broadcast subscriber");

    // Stalled subscriber cleanly receives `Lagged` error instead of blocking traffic.
    assert!(matches!(
        stalled_rx.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_))
    ));
}
