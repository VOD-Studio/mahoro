use std::convert::Infallible;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use futures_util::stream;
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, ETAG, HOST};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::client::conn::http1 as client_http1;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use mahoro_mitm::http_engine::{ConnectionContext, HttpEngine};
use mahoro_mitm::interceptor::{BoxBody, Interceptor, InterceptorChain, full_body};
use mahoro_mitm::upstream::{
    BoxedStream, UpstreamDialer, UpstreamTarget, UpstreamTlsConfig, UpstreamTlsConnector,
};
use mahoro_mitm::{BoxFuture, MitmError};
use mahoro_script::interceptor::{HttpScriptSpec, ScriptInterceptor};
use mahoro_script::{QuickJsRuntime, ScriptHostServices, ScriptRuntimeConfig};
use tokio::io::duplex;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

struct CountingDialer {
    origin: SocketAddr,
    calls: AtomicUsize,
}

impl CountingDialer {
    fn new(origin: SocketAddr) -> Self {
        Self {
            origin,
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
        let addr = self.origin;
        Box::pin(async move {
            let s = TcpStream::connect(addr)
                .await
                .map_err(|e| MitmError::Upstream(format!("connect {addr}: {e}")))?;
            Ok(Box::new(s) as BoxedStream)
        })
    }
}

async fn spawn_origin<F, Fut>(handler: F) -> SocketAddr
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

async fn send_h1(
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
async fn script_interceptor_short_circuits_rewrites_gzip_binary_fails_open_and_streams() {
    let stream_gate = Arc::new(Semaphore::new(0));
    let stream_gate_bg = Arc::clone(&stream_gate);

    let origin = spawn_origin(move |req| {
        let gate = Arc::clone(&stream_gate_bg);
        async move {
            let path = req.uri().path().to_owned();
            match path.as_str() {
                "/json" => {
                    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
                    gz.write_all(br#"{"vip":false,"tag":"orig"}"#).unwrap();
                    let gz_bytes = gz.finish().unwrap();
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "application/json")
                        .header(CONTENT_ENCODING, "gzip")
                        .header(ETAG, "\"etag-orig\"")
                        .header(CONTENT_LENGTH, gz_bytes.len().to_string())
                        .body(full_body(gz_bytes))
                        .unwrap()
                }
                "/binary" => {
                    let raw = vec![0x00u8, 0x11, 0x80, 0xFF];
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "application/octet-stream")
                        .header(CONTENT_LENGTH, raw.len().to_string())
                        .body(full_body(raw))
                        .unwrap()
                }
                "/fail-open" => Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "text/plain")
                    .header(CONTENT_LENGTH, "intact-origin".len().to_string())
                    .body(full_body("intact-origin"))
                    .unwrap(),
                "/stream" => {
                    let s = stream::unfold((0usize, gate), |(idx, gate)| async move {
                        match idx {
                            0 => Some((
                                Ok::<_, MitmError>(Frame::data(Bytes::from_static(b"part1:"))),
                                (1, gate),
                            )),
                            1 => {
                                let _ = gate.acquire().await;
                                Some((
                                    Ok::<_, MitmError>(Frame::data(Bytes::from_static(b"part2"))),
                                    (2, gate),
                                ))
                            }
                            _ => None,
                        }
                    });
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("x-origin-header", "1")
                        .body(StreamBody::new(s).boxed())
                        .unwrap()
                }
                _ => Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(full_body("nf"))
                    .unwrap(),
            }
        }
    })
    .await;

    let runtime = Arc::new(QuickJsRuntime::new(
        ScriptRuntimeConfig {
            default_timeout: Duration::from_millis(120),
            max_memory_bytes: 4 * 1024 * 1024,
            ..ScriptRuntimeConfig::default()
        },
        ScriptHostServices::default(),
    ));

    let mut json_script = HttpScriptSpec::http_response(
        "json-vip",
        r"^http://app\.js\.test/json$",
        r#"
        const obj = JSON.parse($response.body);
        obj.vip = true;
        obj.fromUrl = $request.url;
        $done({ body: JSON.stringify(obj) });
        "#,
    );
    json_script.requires_body = true;

    let mut bin_script = HttpScriptSpec::http_response(
        "bin-xor",
        r"^http://app\.js\.test/binary$",
        r#"
        const src = $response.bodyBytes;
        const dst = new Uint8Array(src.length);
        for (let i = 0; i < src.length; i++) dst[i] = src[i] ^ 0xFF;
        $done({ bodyBytes: dst });
        "#,
    );
    bin_script.requires_body = true;
    bin_script.binary_body_mode = true;

    let mut bad_throw = HttpScriptSpec::http_response(
        "throws-err",
        r"^http://app\.js\.test/fail-open$",
        "throw new Error('intentional crash');",
    );
    bad_throw.requires_body = true;

    let mut bad_loop = HttpScriptSpec::http_response(
        "loops-forever",
        r"^http://app\.js\.test/fail-open$",
        "while (true) {}",
    );
    bad_loop.requires_body = true;
    bad_loop.timeout = Duration::from_millis(100);

    // requires_body = false script mutating response headers only: must NOT buffer streaming body.
    let head_only = HttpScriptSpec::http_response(
        "header-only",
        r"^http://app\.js\.test/stream$",
        r#"
        const h = Object.assign({}, $response.headers);
        h["x-script-header"] = "injected";
        $done({ headers: h });
        "#,
    );

    let short_circuit = HttpScriptSpec::http_request(
        "mock-short",
        r"^http://app\.js\.test/mock$",
        r#"
        $done({
            response: {
                status: 200,
                headers: { "Content-Type": "text/plain", "X-Mock": "js" },
                body: "mocked-by-js"
            }
        });
        "#,
    );

    let script_interceptor = Arc::new(
        ScriptInterceptor::new(
            runtime,
            vec![
                short_circuit,
                json_script,
                bin_script,
                bad_throw,
                bad_loop,
                head_only,
            ],
        )
        .unwrap(),
    );

    let dialer = Arc::new(CountingDialer::new(origin));
    let tls = Arc::new(
        UpstreamTlsConnector::new(UpstreamTlsConfig {
            client_fingerprint: Some("none".to_owned()),
            ..UpstreamTlsConfig::default()
        })
        .unwrap(),
    );
    let chain = InterceptorChain::new()
        .with_interceptor(Arc::clone(&script_interceptor) as Arc<dyn Interceptor>);
    let engine = Arc::new(HttpEngine::new(
        Arc::clone(&dialer) as Arc<dyn UpstreamDialer>,
        tls,
        Arc::new(chain),
    ));
    let ctx = ConnectionContext {
        connection_id: 1,
        client_addr: None,
        target_host: "app.js.test".to_owned(),
        dst_ip: None,
        target_port: 80,
        is_tls: false,
        sni: None,
        routing_context: None,
    };

    // 1. Pre-dial short-circuit makes exact 0 upstream dials.
    let resp = send_h1(
        Arc::clone(&engine),
        ctx.clone(),
        Request::builder()
            .uri("/mock")
            .header(HOST, "app.js.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-mock").unwrap(), "js");
    assert_eq!(
        resp.into_body().collect().await.unwrap().to_bytes(),
        "mocked-by-js"
    );
    assert_eq!(dialer.count(), 0);

    // 2. Gzipped JSON response rewritten cleanly with updated Content-Length & stripped ETag/Content-Encoding.
    let resp = send_h1(
        Arc::clone(&engine),
        ctx.clone(),
        Request::builder()
            .uri("/json")
            .header(HOST, "app.js.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get(CONTENT_ENCODING).is_none());
    assert!(resp.headers().get(ETAG).is_none());
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["vip"], true);
    assert_eq!(parsed["fromUrl"], "http://app.js.test/json");

    // 3. `binary-body-mode: true` passes exact bytes via Uint8Array without UTF-8 corruption.
    let resp = send_h1(
        Arc::clone(&engine),
        ctx.clone(),
        Request::builder()
            .uri("/binary")
            .header(HOST, "app.js.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), &[0xFF, 0xEE, 0x7F, 0x00]);

    // 4. Throwing + infinite-loop scripts record error metrics and fail open cleanly.
    let resp = send_h1(
        Arc::clone(&engine),
        ctx.clone(),
        Request::builder()
            .uri("/fail-open")
            .header(HOST, "app.js.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.into_body().collect().await.unwrap().to_bytes(),
        "intact-origin"
    );
    let summaries = script_interceptor.summaries();
    assert_eq!(
        summaries
            .iter()
            .find(|s| s.name == "throws-err")
            .unwrap()
            .error_count,
        1
    );
    assert_eq!(
        summaries
            .iter()
            .find(|s| s.name == "loops-forever")
            .unwrap()
            .error_count,
        1
    );

    // 5. `requires-body: false` script injects header without buffering streaming body.
    let resp = send_h1(
        engine,
        ctx,
        Request::builder()
            .uri("/stream")
            .header(HOST, "app.js.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.headers().get("x-script-header").unwrap(), "injected");
    let mut s_body = resp.into_body();
    let chunk1 = tokio::time::timeout(Duration::from_secs(2), s_body.frame())
        .await
        .expect("chunk 1 must arrive without buffering")
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert_eq!(chunk1, Bytes::from_static(b"part1:"));
    stream_gate.add_permits(1);
    let chunk2 = s_body.collect().await.unwrap().to_bytes();
    assert_eq!(chunk2, Bytes::from_static(b"part2"));
}

#[tokio::test]
async fn non_buffering_http_request_script_applies_body_replacement_with_normalized_framing() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = listener.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let service = service_fn(move |req: Request<Incoming>| async move {
            let cl = req
                .headers()
                .get(CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let ce = req.headers().contains_key(CONTENT_ENCODING);
            let body = req.into_body().collect().await.unwrap().to_bytes();
            let reply = format!("cl={cl}|ce={ce}|body={}", String::from_utf8_lossy(&body));
            Ok::<_, Infallible>(
                Response::builder()
                    .status(StatusCode::OK)
                    .body(full_body(reply))
                    .unwrap(),
            )
        });
        let _ = server_http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .await;
    });

    let runtime = Arc::new(QuickJsRuntime::new(
        ScriptRuntimeConfig::default(),
        ScriptHostServices::default(),
    ));
    let mut replace_spec = HttpScriptSpec::http_request(
        "replace-req-body",
        r"^http://app\.js\.test/replace$",
        r#"
        $done({
            headers: { "Content-Type": "text/plain" },
            body: "replaced-without-buffering"
        });
        "#,
    );
    replace_spec.requires_body = false;

    let interceptor = Arc::new(ScriptInterceptor::new(runtime, vec![replace_spec]).unwrap());
    let dialer = Arc::new(CountingDialer {
        origin: origin_addr,
        calls: AtomicUsize::new(0),
    });
    let tls = Arc::new(UpstreamTlsConnector::new(UpstreamTlsConfig::default()).unwrap());
    let engine = Arc::new(HttpEngine::new(dialer, tls, interceptor));

    let ctx = ConnectionContext {
        connection_id: 2,
        client_addr: None,
        target_host: "app.js.test".to_owned(),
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
            .method("POST")
            .uri("/replace")
            .header(HOST, "app.js.test")
            .header(CONTENT_ENCODING, "gzip")
            .body(full_body("ignored-original-body"))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, "cl=26|ce=false|body=replaced-without-buffering");
    origin_task.abort();
}

#[tokio::test]
async fn chain_with_body_rewrite_and_script_replacement_runs_body_script_only_once() {
    use mahoro_mitm::interceptor::InterceptorChain;
    use mahoro_mitm::rewrite::{RewriteActionSpec, RewriteInterceptor, RewriteRuleSpec};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = listener.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let service = service_fn(move |req: Request<Incoming>| async move {
            let body = req.into_body().collect().await.unwrap().to_bytes();
            Ok::<_, Infallible>(
                Response::builder()
                    .status(StatusCode::OK)
                    .body(full_body(body))
                    .unwrap(),
            )
        });
        let _ = server_http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .await;
    });

    // Rewrite rule requests `BufferBody` on the same URL.
    let rw_rule = RewriteRuleSpec::new(
        r"^http://chain\.js\.test/combo$",
        RewriteActionSpec::RequestBody {
            pattern: "seed".to_owned(),
            replacement: "rewritten".to_owned(),
            max_body_size: None,
        },
    );
    let rewriter = Arc::new(RewriteInterceptor::new(vec![rw_rule]).unwrap());

    let runtime = Arc::new(QuickJsRuntime::new(
        ScriptRuntimeConfig::default(),
        ScriptHostServices::default(),
    ));
    let mut non_buf = HttpScriptSpec::http_request(
        "replace-seed",
        r"^http://chain\.js\.test/combo$",
        r#"$done({ body: "seed" });"#,
    );
    non_buf.requires_body = false;

    let mut append_once = HttpScriptSpec::http_request(
        "append-once",
        r"^http://chain\.js\.test/combo$",
        r#"$done({ body: $request.body.toUpperCase() + "+ONCE" });"#,
    );
    append_once.requires_body = true;

    let script_ic = Arc::new(ScriptInterceptor::new(runtime, vec![non_buf, append_once]).unwrap());
    let chain = Arc::new(
        InterceptorChain::new()
            .with_interceptor(rewriter)
            .with_interceptor(
                Arc::clone(&script_ic) as Arc<dyn mahoro_mitm::interceptor::Interceptor>
            ),
    );

    let dialer = Arc::new(CountingDialer {
        origin: origin_addr,
        calls: AtomicUsize::new(0),
    });
    let tls = Arc::new(UpstreamTlsConnector::new(UpstreamTlsConfig::default()).unwrap());
    let engine = Arc::new(HttpEngine::new(dialer, tls, chain));

    let ctx = ConnectionContext {
        connection_id: 3,
        client_addr: None,
        target_host: "chain.js.test".to_owned(),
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
            .method("POST")
            .uri("/combo")
            .header(HOST, "chain.js.test")
            .header("content-type", "text/plain")
            .body(full_body("original-ignored"))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, "REWRITTEN+ONCE");

    let summaries = script_ic.summaries();
    assert_eq!(
        summaries
            .iter()
            .find(|s| s.name == "append-once")
            .unwrap()
            .run_count,
        1,
        "requires-body script must run exactly once even when combined with a body rewrite rule"
    );
    origin_task.abort();
}

#[tokio::test]
async fn response_script_body_mutation_composes_with_later_header_body_scripts_and_rewrites() {
    use mahoro_mitm::interceptor::InterceptorChain;
    use mahoro_mitm::rewrite::{RewriteActionSpec, RewriteInterceptor, RewriteRuleSpec};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = listener.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let service = service_fn(move |_req: Request<Incoming>| async move {
            Ok::<_, Infallible>(
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/plain")
                    .body(full_body("upstream-ignored"))
                    .unwrap(),
            )
        });
        let _ = server_http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .await;
    });

    let rw_rule = RewriteRuleSpec::new(
        r"^http://resp-chain\.js\.test/data$",
        RewriteActionSpec::ResponseBody {
            pattern: "seed".to_owned(),
            replacement: "rewritten".to_owned(),
            max_body_size: None,
        },
    );
    let rewriter = Arc::new(RewriteInterceptor::new(vec![rw_rule]).unwrap());

    let runtime = Arc::new(QuickJsRuntime::new(
        ScriptRuntimeConfig::default(),
        ScriptHostServices::default(),
    ));
    let mut s1_replace = HttpScriptSpec::http_response(
        "resp-replace",
        r"^http://resp-chain\.js\.test/data$",
        r#"$done({ body: "seed" });"#,
    );
    s1_replace.requires_body = false;

    let mut s2_header = HttpScriptSpec::http_response(
        "resp-header",
        r"^http://resp-chain\.js\.test/data$",
        r#"const h = $response.headers; h["X-After-Replace"] = "yes"; $done({ headers: h });"#,
    );
    s2_header.requires_body = false;

    let mut s3_body = HttpScriptSpec::http_response(
        "resp-body-append",
        r"^http://resp-chain\.js\.test/data$",
        r#"$done({ body: $response.body.toUpperCase() + "+TAIL" });"#,
    );
    s3_body.requires_body = true;

    let script_ic =
        Arc::new(ScriptInterceptor::new(runtime, vec![s1_replace, s2_header, s3_body]).unwrap());
    let chain = Arc::new(
        InterceptorChain::new()
            .with_interceptor(rewriter)
            .with_interceptor(
                Arc::clone(&script_ic) as Arc<dyn mahoro_mitm::interceptor::Interceptor>
            ),
    );

    let dialer = Arc::new(CountingDialer {
        origin: origin_addr,
        calls: AtomicUsize::new(0),
    });
    let tls = Arc::new(UpstreamTlsConnector::new(UpstreamTlsConfig::default()).unwrap());
    let engine = Arc::new(HttpEngine::new(dialer, tls, chain));

    let ctx = ConnectionContext {
        connection_id: 4,
        client_addr: None,
        target_host: "resp-chain.js.test".to_owned(),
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
            .uri("/data")
            .header(HOST, "resp-chain.js.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("x-after-replace")
            .and_then(|v| v.to_str().ok()),
        Some("yes"),
        "later header-only response script must still run after body mutation"
    );
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, "REWRITTEN+TAIL");

    let summaries = script_ic.summaries();
    assert_eq!(
        summaries
            .iter()
            .find(|s| s.name == "resp-body-append")
            .unwrap()
            .run_count,
        1
    );
    origin_task.abort();
}
