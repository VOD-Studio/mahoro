use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use base64::Engine as _;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, HOST};
use http::{Method, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::client::conn::http1 as client_http1;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use mahoro_mitm::http_engine::{ConnectionContext, HttpEngine};
use mahoro_mitm::interceptor::{BoxBody, Interceptor, InterceptorChain, full_body};
use mahoro_mitm::map_local::{MapLocalInterceptor, MapLocalRuleSpec, MapLocalSource};
use mahoro_mitm::rewrite::{RejectKind, RewriteActionSpec, RewriteInterceptor, RewriteRuleSpec};
use mahoro_mitm::upstream::{
    BoxedStream, UpstreamDialer, UpstreamTarget, UpstreamTlsConfig, UpstreamTlsConnector,
};
use mahoro_mitm::{BoxFuture, MitmError};
use tokio::io::duplex;
use tokio::net::{TcpListener, TcpStream};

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
            let stream = TcpStream::connect(addr)
                .await
                .map_err(|e| MitmError::Upstream(format!("connect {addr}: {e}")))?;
            Ok(Box::new(stream) as BoxedStream)
        })
    }
}

async fn spawn_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(full_body("upstream-origin"))
                            .unwrap(),
                    )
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
async fn inline_text_and_base64_mocks_respond_locally_with_zero_dials() {
    let origin = spawn_origin().await;
    let dialer = Arc::new(CountingDialer::new(origin));
    let tls = Arc::new(
        UpstreamTlsConnector::new(UpstreamTlsConfig {
            client_fingerprint: Some("none".to_owned()),
            ..UpstreamTlsConfig::default()
        })
        .unwrap(),
    );

    let binary_payload: Vec<u8> = (0u8..=255).collect();
    let encoded_b64 = base64::engine::general_purpose::STANDARD.encode(&binary_payload);

    let rules = vec![
        MapLocalRuleSpec::new(
            r"^https://api\.mock\.test/v1/user$",
            MapLocalSource::InlineText(r#"{"name":"mahoro","pro":true}"#.to_owned()),
        )
        .with_id("mock-user")
        .with_name("User API mock")
        .with_tag("dev")
        .with_status(StatusCode::CREATED)
        .with_content_type("application/json; charset=utf-8")
        .with_header("Access-Control-Allow-Origin", "*")
        .with_header("X-Mock-Source", "inline"),
        MapLocalRuleSpec::new(
            r"^https://api\.mock\.test/v1/blob$",
            MapLocalSource::InlineBase64(encoded_b64),
        )
        .with_id("mock-blob")
        .with_tag("dev"),
    ];

    let map_local = Arc::new(MapLocalInterceptor::new(rules).unwrap());
    let engine = Arc::new(HttpEngine::new(
        Arc::clone(&dialer) as Arc<dyn UpstreamDialer>,
        tls,
        Arc::clone(&map_local) as Arc<dyn Interceptor>,
    ));
    let ctx = ConnectionContext {
        connection_id: 1,
        client_addr: None,
        target_host: "api.mock.test".to_owned(),
        dst_ip: None,
        target_port: 443,
        is_tls: true,
        sni: Some("api.mock.test".to_owned()),
        routing_context: None,
    };

    // 1. Inline UTF-8 mock with custom status, content-type, and CORS header.
    let resp = send_h1(
        Arc::clone(&engine),
        ctx.clone(),
        Request::builder()
            .uri("/v1/user")
            .header(HOST, "api.mock.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    assert_eq!(
        resp.headers().get(CONTENT_TYPE).unwrap(),
        "application/json; charset=utf-8"
    );
    assert_eq!(
        resp.headers().get("access-control-allow-origin").unwrap(),
        "*"
    );
    assert_eq!(resp.headers().get("x-mock-source").unwrap(), "inline");
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, r#"{"name":"mahoro","pro":true}"#);

    // 2. Inline base64 binary mock.
    let resp = send_h1(
        Arc::clone(&engine),
        ctx.clone(),
        Request::builder()
            .uri("/v1/blob")
            .header(HOST, "api.mock.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(CONTENT_TYPE).unwrap(),
        "application/octet-stream"
    );
    assert_eq!(resp.headers().get(CONTENT_LENGTH).unwrap(), "256");
    assert_eq!(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        binary_payload.as_slice()
    );

    assert_eq!(dialer.count(), 0);
    let summaries = map_local.summaries();
    assert_eq!(summaries[0].hits, 1);
    assert_eq!(summaries[1].hits, 1);

    // 3. Disabling rule at runtime lets request pass through to upstream.
    let toggled = map_local.set_enabled_by_id("mock-user", false).unwrap();
    assert!(!toggled.enabled);
    let plain_ctx = ConnectionContext {
        is_tls: false,
        target_port: 80,
        sni: None,
        ..ctx
    };
    let resp = send_h1(
        engine,
        plain_ctx,
        Request::builder()
            .uri("/v1/user")
            .header(HOST, "api.mock.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.into_body().collect().await.unwrap().to_bytes(),
        "upstream-origin"
    );
    assert_eq!(dialer.count(), 1);
}

#[tokio::test]
async fn streaming_file_and_directory_mocks_enforce_mime_and_traversal_protection() {
    let tmp = tempfile::tempdir().unwrap();
    let root_dir = tmp.path().join("static_root");
    let nested = root_dir.join("js");
    std::fs::create_dir_all(&nested).unwrap();

    // Outside file that traversal / symlink attacks must never read.
    let secret_file = tmp.path().join("secret.txt");
    std::fs::write(&secret_file, b"TOP-SECRET-OUTSIDE").unwrap();

    // Single large file (> 16 KiB streaming chunk size to verify multi-chunk FileStreamBody).
    let large_payload: Vec<u8> = (0..100_000).map(|i| (i % 251) as u8).collect();
    let single_file = tmp.path().join("fixture.json");
    std::fs::write(&single_file, &large_payload).unwrap();

    // Directory assets.
    std::fs::write(nested.join("app.js"), b"console.log('mocked');").unwrap();
    std::fs::write(root_dir.join("index.html"), b"<h1>hello</h1>").unwrap();

    // Symlink inside root_dir pointing outside to secret_file.
    #[cfg(unix)]
    std::os::unix::fs::symlink(&secret_file, root_dir.join("escape_link.txt")).unwrap();

    // Symlink inside root_dir pointing to a valid file inside root_dir (allowed!).
    #[cfg(unix)]
    std::os::unix::fs::symlink(nested.join("app.js"), root_dir.join("safe_link.js")).unwrap();

    let missing_file = tmp.path().join("does-not-exist.json");

    let origin = spawn_origin().await;
    let dialer = Arc::new(CountingDialer::new(origin));
    let tls = Arc::new(
        UpstreamTlsConnector::new(UpstreamTlsConfig {
            client_fingerprint: Some("none".to_owned()),
            ..UpstreamTlsConfig::default()
        })
        .unwrap(),
    );

    let map_local = Arc::new(
        MapLocalInterceptor::new(vec![
            MapLocalRuleSpec::new(
                r"^https://cdn\.test/single$",
                MapLocalSource::File(single_file.clone()),
            )
            .with_id("single-file"),
            MapLocalRuleSpec::new(
                r"^https://cdn\.test/missing$",
                MapLocalSource::File(missing_file),
            )
            .with_id("missing-file"),
            MapLocalRuleSpec::new(
                r"^https://cdn\.test/assets/(.*)$",
                MapLocalSource::Directory {
                    root: root_dir.clone(),
                    url_prefix: Some("/assets".to_owned()),
                },
            )
            .with_id("dir-assets"),
        ])
        .unwrap(),
    );

    // Verify MapLocal integrates ahead of RewriteInterceptor in InterceptorChain.
    let rewrite = Arc::new(
        RewriteInterceptor::new(vec![RewriteRuleSpec::new(
            r"^https://cdn\.test/single$",
            RewriteActionSpec::Reject(RejectKind::Forbidden),
        )])
        .unwrap(),
    );
    let chain = InterceptorChain::new()
        .with_interceptor(Arc::clone(&map_local) as Arc<dyn Interceptor>)
        .with_interceptor(rewrite);

    let engine = Arc::new(HttpEngine::new(
        Arc::clone(&dialer) as Arc<dyn UpstreamDialer>,
        tls,
        Arc::new(chain),
    ));
    let ctx = ConnectionContext {
        connection_id: 2,
        client_addr: None,
        target_host: "cdn.test".to_owned(),
        dst_ip: None,
        target_port: 443,
        is_tls: true,
        sni: Some("cdn.test".to_owned()),
        routing_context: None,
    };

    // 1. Single-file streaming mock beats later RewriteInterceptor, streams 100 KB accurately.
    let resp = send_h1(
        Arc::clone(&engine),
        ctx.clone(),
        Request::builder()
            .uri("/single")
            .header(HOST, "cdn.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(CONTENT_TYPE).unwrap(),
        "application/json"
    );
    assert_eq!(
        resp.headers().get(CONTENT_LENGTH).unwrap(),
        &large_payload.len().to_string()
    );
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), large_payload.as_slice());

    // 2. HEAD on single-file returns Content-Length and empty body.
    let resp = send_h1(
        Arc::clone(&engine),
        ctx.clone(),
        Request::builder()
            .method(Method::HEAD)
            .uri("/single")
            .header(HOST, "cdn.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(CONTENT_LENGTH).unwrap(),
        &large_payload.len().to_string()
    );
    assert!(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );

    // 3. Missing file returns clean 404 without leaking host filesystem paths.
    let resp = send_h1(
        Arc::clone(&engine),
        ctx.clone(),
        Request::builder()
            .uri("/missing")
            .header(HOST, "cdn.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let err_body = resp.into_body().collect().await.unwrap().to_bytes();
    let err_text = std::str::from_utf8(&err_body).unwrap();
    assert!(!err_text.contains("does-not-exist"));
    assert!(!err_text.contains(tmp.path().to_str().unwrap()));

    // 4. Directory file with query string and inferred JS MIME type.
    let resp = send_h1(
        Arc::clone(&engine),
        ctx.clone(),
        Request::builder()
            .uri("/assets/js/app.js?v=42")
            .header(HOST, "cdn.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        resp.headers()
            .get(CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("javascript")
    );
    assert_eq!(
        resp.into_body().collect().await.unwrap().to_bytes(),
        "console.log('mocked');"
    );

    // 5. Directory root index.html.
    let resp = send_h1(
        Arc::clone(&engine),
        ctx.clone(),
        Request::builder()
            .uri("/assets/")
            .header(HOST, "cdn.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get(CONTENT_TYPE).unwrap(), "text/html");
    assert_eq!(
        resp.into_body().collect().await.unwrap().to_bytes(),
        "<h1>hello</h1>"
    );

    // 6. Path traversal attacks (../, %2e%2e/, backslash, null byte) strictly blocked.
    for attack_uri in [
        "/assets/../secret.txt",
        "/assets/js/../../secret.txt",
        "/assets/%2e%2e/secret.txt",
        "/assets/%2E%2E%2Fsecret.txt",
        "/assets/js%5c..%5c..%5csecret.txt",
        "/assets/index.html%00.js",
    ] {
        let resp = send_h1(
            Arc::clone(&engine),
            ctx.clone(),
            Request::builder()
                .uri(attack_uri)
                .header(HOST, "cdn.test")
                .body(full_body(""))
                .unwrap(),
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "traversal attack was not rejected with 403: {attack_uri}"
        );
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(!body.windows(10).any(|w| w == b"TOP-SECRET"));
    }

    // 7. Symlink escaping root is strictly rejected with 403; intra-root symlink succeeds.
    #[cfg(unix)]
    {
        let resp = send_h1(
            Arc::clone(&engine),
            ctx.clone(),
            Request::builder()
                .uri("/assets/escape_link.txt")
                .header(HOST, "cdn.test")
                .body(full_body(""))
                .unwrap(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(!body.windows(10).any(|w| w == b"TOP-SECRET"));

        let resp = send_h1(
            Arc::clone(&engine),
            ctx,
            Request::builder()
                .uri("/assets/safe_link.js")
                .header(HOST, "cdn.test")
                .body(full_body(""))
                .unwrap(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.into_body().collect().await.unwrap().to_bytes(),
            "console.log('mocked');"
        );
    }

    assert_eq!(dialer.count(), 0);
}
