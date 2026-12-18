use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use http::header::{CONTENT_LENGTH, CONTENT_TYPE, HOST, LOCATION};
use http::{Method, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::client::conn::{http1 as client_http1, http2 as client_http2};
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use mahoro_mitm::http_engine::{ConnectionContext, HttpEngine};
use mahoro_mitm::interceptor::{BoxBody, full_body};
use mahoro_mitm::rewrite::{
    RedirectStatus, RejectKind, RewriteActionSpec, RewriteInterceptor, RewriteRuleSpec,
    TINY_GIF_1X1,
};
use mahoro_mitm::upstream::{
    BoxedStream, UpstreamDialer, UpstreamTarget, UpstreamTlsConfig, UpstreamTlsConnector,
};
use mahoro_mitm::{BoxFuture, MitmError};
use mahoro_tls::ca::build_server_config;
use tokio::io::duplex;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

struct RoutingDialer {
    routes: HashMap<(String, u16), SocketAddr>,
    default_addr: SocketAddr,
    recorded: Mutex<Vec<UpstreamTarget>>,
}

impl RoutingDialer {
    fn with_routes(default_addr: SocketAddr, routes: HashMap<(String, u16), SocketAddr>) -> Self {
        Self {
            routes,
            default_addr,
            recorded: Mutex::new(Vec::new()),
        }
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

async fn spawn_tls_origin(cert_pem: &str, key_pem: &str, label: &'static str) -> SocketAddr {
    let server_cfg = build_server_config(
        cert_pem.as_bytes(),
        key_pem.as_bytes(),
        vec![b"http/1.1".to_vec()],
    )
    .unwrap();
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
                let svc = service_fn(move |req: Request<Incoming>| async move {
                    let host = req
                        .headers()
                        .get(HOST)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let pq = req
                        .uri()
                        .path_and_query()
                        .map_or("/", http::uri::PathAndQuery::as_str);
                    let body = format!("{label}|{host}|{pq}");
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_LENGTH, body.len().to_string())
                            .body(full_body(body))
                            .unwrap(),
                    )
                });
                let _ = server_http1::Builder::new()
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
) -> Result<Response<Incoming>, hyper::Error> {
    let (client_io, server_io) = duplex(64 * 1024);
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
    sender.send_request(req).await
}

#[tokio::test]
async fn redirects_expand_captures_with_zero_upstream_dials() {
    let (cert_a, key_a) = generate_cert("old.test");
    let addr_a = spawn_tls_origin(&cert_a, &key_a, "origin-a").await;
    let dialer = Arc::new(RoutingDialer::with_routes(addr_a, HashMap::new()));
    let tls = Arc::new(
        UpstreamTlsConnector::new(UpstreamTlsConfig {
            client_fingerprint: Some("none".to_owned()),
            custom_ca_pems: vec![cert_a],
            ..UpstreamTlsConfig::default()
        })
        .unwrap(),
    );

    let rules = vec![
        RewriteRuleSpec::new(
            r"^https://old\.test/r301/(\d+)$",
            RewriteActionSpec::Redirect {
                status: RedirectStatus::MovedPermanently,
                target: "https://new.test/v1/$1".to_owned(),
            },
        )
        .with_id("r301"),
        RewriteRuleSpec::new(
            r"^https://old\.test/r302/(?P<slug>[a-z-]+)\?utm=.*$",
            RewriteActionSpec::Redirect {
                status: RedirectStatus::Found,
                target: "https://clean.test/articles/${slug}".to_owned(),
            },
        )
        .with_id("r302"),
        RewriteRuleSpec::new(
            r"^https://old\.test/r307/(.*)$",
            RewriteActionSpec::Redirect {
                status: RedirectStatus::TemporaryRedirect,
                target: "https://tmp.test/$1".to_owned(),
            },
        )
        .with_id("r307"),
        RewriteRuleSpec::new(
            r"^https://old\.test/r308/(?!skip/)(?P<tail>.+)$",
            RewriteActionSpec::Redirect {
                status: RedirectStatus::PermanentRedirect,
                target: "https://perm.test/${tail}".to_owned(),
            },
        )
        .with_id("r308"),
    ];

    let interceptor = Arc::new(RewriteInterceptor::new(rules).unwrap());
    let engine = Arc::new(HttpEngine::new(
        Arc::clone(&dialer) as Arc<dyn UpstreamDialer>,
        tls,
        Arc::clone(&interceptor) as Arc<dyn mahoro_mitm::interceptor::Interceptor>,
    ));
    let ctx = ConnectionContext {
        connection_id: 1,
        client_addr: None,
        target_host: "old.test".to_owned(),
        dst_ip: None,
        target_port: 443,
        is_tls: true,
        sni: Some("old.test".to_owned()),
        routing_context: None,
    };

    let cases = [
        (
            "/r301/99",
            StatusCode::MOVED_PERMANENTLY,
            "https://new.test/v1/99",
        ),
        (
            "/r302/hello-world?utm=tracker",
            StatusCode::FOUND,
            "https://clean.test/articles/hello-world",
        ),
        (
            "/r307/alpha/beta?x=1",
            StatusCode::TEMPORARY_REDIRECT,
            "https://tmp.test/alpha/beta?x=1",
        ),
        (
            "/r308/docs/intro",
            StatusCode::PERMANENT_REDIRECT,
            "https://perm.test/docs/intro",
        ),
    ];

    for (path, expected_status, expected_location) in cases {
        let req = Request::builder()
            .uri(path)
            .header(HOST, "old.test")
            .body(full_body(""))
            .unwrap();
        let resp = send_h1(Arc::clone(&engine), ctx.clone(), req)
            .await
            .unwrap();
        assert_eq!(resp.status(), expected_status, "status for {path}");
        assert_eq!(
            resp.headers().get(LOCATION).unwrap(),
            expected_location,
            "location for {path}"
        );
        assert!(
            resp.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );
    }

    assert_eq!(dialer.dial_count(), 0);

    // Negative lookahead excluded `/r308/skip/me` -> must reach origin.
    let req = Request::builder()
        .uri("/r308/skip/me")
        .header(HOST, "old.test")
        .body(full_body(""))
        .unwrap();
    let resp = send_h1(Arc::clone(&engine), ctx, req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(dialer.dial_count(), 1);

    let summaries = interceptor.summaries();
    assert!(summaries.iter().all(|s| s.hits == 1));
}

#[tokio::test]
async fn reject_actions_return_canonical_responses_with_zero_upstream_dials() {
    let (cert, key) = generate_cert("ads.test");
    let addr = spawn_tls_origin(&cert, &key, "ads-origin").await;
    let dialer = Arc::new(RoutingDialer::with_routes(addr, HashMap::new()));
    let tls = Arc::new(
        UpstreamTlsConnector::new(UpstreamTlsConfig {
            client_fingerprint: Some("none".to_owned()),
            custom_ca_pems: vec![cert],
            ..UpstreamTlsConfig::default()
        })
        .unwrap(),
    );

    let rules = vec![
        RewriteRuleSpec::new(
            r"^https://ads\.test/reject$",
            RewriteActionSpec::Reject(RejectKind::Forbidden),
        ),
        RewriteRuleSpec::new(
            r"^https://ads\.test/reject-200$",
            RewriteActionSpec::Reject(RejectKind::Ok200),
        ),
        RewriteRuleSpec::new(
            r"^https://ads\.test/reject-img$",
            RewriteActionSpec::Reject(RejectKind::Img),
        ),
        RewriteRuleSpec::new(
            r"^https://ads\.test/reject-dict$",
            RewriteActionSpec::Reject(RejectKind::Dict),
        ),
        RewriteRuleSpec::new(
            r"^https://ads\.test/reject-array$",
            RewriteActionSpec::Reject(RejectKind::Array),
        ),
        RewriteRuleSpec::new(
            r"^https://ads\.test/reject-no-drop$",
            RewriteActionSpec::Reject(RejectKind::NoDrop),
        ),
        RewriteRuleSpec::new(
            r"^https://ads\.test/reject-drop$",
            RewriteActionSpec::Reject(RejectKind::Drop),
        ),
    ];

    let interceptor = Arc::new(RewriteInterceptor::new(rules).unwrap());
    let engine = Arc::new(HttpEngine::new(
        Arc::clone(&dialer) as Arc<dyn UpstreamDialer>,
        tls,
        Arc::clone(&interceptor) as Arc<dyn mahoro_mitm::interceptor::Interceptor>,
    ));
    let ctx = ConnectionContext {
        connection_id: 2,
        client_addr: None,
        target_host: "ads.test".to_owned(),
        dst_ip: None,
        target_port: 443,
        is_tls: true,
        sni: Some("ads.test".to_owned()),
        routing_context: None,
    };

    // reject -> 403 empty
    let resp = send_h1(
        Arc::clone(&engine),
        ctx.clone(),
        Request::builder()
            .uri("/reject")
            .header(HOST, "ads.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );

    // reject-200 -> 200 text/plain empty
    let resp = send_h1(
        Arc::clone(&engine),
        ctx.clone(),
        Request::builder()
            .uri("/reject-200")
            .header(HOST, "ads.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        resp.headers()
            .get(CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("text/plain")
    );
    assert!(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );

    // reject-img -> 200 image/gif exact 43-byte transparent GIF
    let resp = send_h1(
        Arc::clone(&engine),
        ctx.clone(),
        Request::builder()
            .uri("/reject-img")
            .header(HOST, "ads.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get(CONTENT_TYPE).unwrap(), "image/gif");
    assert_eq!(resp.headers().get(CONTENT_LENGTH).unwrap(), "43");
    let gif = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(gif.as_ref(), &TINY_GIF_1X1);

    // reject-dict -> 200 application/json {}
    let resp = send_h1(
        Arc::clone(&engine),
        ctx.clone(),
        Request::builder()
            .uri("/reject-dict")
            .header(HOST, "ads.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(CONTENT_TYPE).unwrap(),
        "application/json"
    );
    assert_eq!(resp.into_body().collect().await.unwrap().to_bytes(), "{}");

    // reject-array -> 200 application/json []
    let resp = send_h1(
        Arc::clone(&engine),
        ctx.clone(),
        Request::builder()
            .uri("/reject-array")
            .header(HOST, "ads.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(CONTENT_TYPE).unwrap(),
        "application/json"
    );
    assert_eq!(resp.into_body().collect().await.unwrap().to_bytes(), "[]");

    // reject-no-drop -> 404 empty
    let resp = send_h1(
        Arc::clone(&engine),
        ctx.clone(),
        Request::builder()
            .uri("/reject-no-drop")
            .header(HOST, "ads.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert!(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );

    // reject-drop on HTTP/1.1 -> clean abort
    assert!(
        send_h1(
            Arc::clone(&engine),
            ctx.clone(),
            Request::builder()
                .uri("/reject-drop")
                .header(HOST, "ads.test")
                .body(full_body(""))
                .unwrap(),
        )
        .await
        .is_err()
    );

    // reject-drop on HTTP/2 -> stream reset without killing other streams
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
    assert!(
        h2_sender
            .send_request(
                Request::builder()
                    .uri("https://ads.test/reject-drop")
                    .body(full_body(""))
                    .unwrap(),
            )
            .await
            .is_err()
    );
    let sibling = h2_sender
        .send_request(
            Request::builder()
                .uri("https://ads.test/reject-dict")
                .body(full_body(""))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sibling.status(), StatusCode::OK);
    assert_eq!(
        sibling.into_body().collect().await.unwrap().to_bytes(),
        "{}"
    );

    assert_eq!(dialer.dial_count(), 0);
}

#[tokio::test]
async fn header_url_rewrite_proxies_cross_host_and_respects_enabled_and_method_filters() {
    let (cert_a, key_a) = generate_cert("origin-a.test");
    let (cert_b, key_b) = generate_cert("origin-b.test");
    let addr_a = spawn_tls_origin(&cert_a, &key_a, "origin-a").await;
    let addr_b = spawn_tls_origin(&cert_b, &key_b, "origin-b").await;

    let mut routes = HashMap::new();
    routes.insert(("origin-a.test".to_owned(), 443), addr_a);
    routes.insert(("origin-b.test".to_owned(), 8443), addr_b);

    let dialer = Arc::new(RoutingDialer::with_routes(addr_a, routes));
    let tls = Arc::new(
        UpstreamTlsConnector::new(UpstreamTlsConfig {
            client_fingerprint: Some("none".to_owned()),
            custom_ca_pems: vec![cert_a, cert_b],
            ..UpstreamTlsConfig::default()
        })
        .unwrap(),
    );

    let rules = vec![
        RewriteRuleSpec::new(
            r"^https://origin-a\.test/api/(?P<ver>v\d+)/(.*)$",
            RewriteActionSpec::UrlHeader {
                target: "https://origin-b.test:8443/mirror/${ver}/$2&proxied=1".to_owned(),
            },
        )
        .with_id("proxy-mirror")
        .with_name("API mirror")
        .with_tag("staging")
        .with_methods(vec![Method::GET]),
        RewriteRuleSpec::new(
            r"^https://origin-a\.test/disabled$",
            RewriteActionSpec::Reject(RejectKind::Forbidden),
        )
        .with_id("disabled-rule")
        .with_enabled(false),
    ];

    let interceptor = Arc::new(RewriteInterceptor::new(rules).unwrap());
    let engine = Arc::new(HttpEngine::new(
        Arc::clone(&dialer) as Arc<dyn UpstreamDialer>,
        tls,
        Arc::clone(&interceptor) as Arc<dyn mahoro_mitm::interceptor::Interceptor>,
    ));
    let ctx = ConnectionContext {
        connection_id: 3,
        client_addr: None,
        target_host: "origin-a.test".to_owned(),
        dst_ip: None,
        target_port: 443,
        is_tls: true,
        sni: Some("origin-a.test".to_owned()),
        routing_context: None,
    };

    // 1. Matching GET proxies transparently to origin-b:8443 without issuing a client redirect.
    let resp = send_h1(
        Arc::clone(&engine),
        ctx.clone(),
        Request::builder()
            .method(Method::GET)
            .uri("/api/v2/users?active=true")
            .header(HOST, "origin-a.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get(LOCATION).is_none());
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        body,
        "origin-b|origin-b.test:8443|/mirror/v2/users?active=true&proxied=1"
    );

    // 2. Method filter: POST does not match GET-only rule -> hits origin-a untouched.
    let resp = send_h1(
        Arc::clone(&engine),
        ctx.clone(),
        Request::builder()
            .method(Method::POST)
            .uri("/api/v2/users?active=true")
            .header(HOST, "origin-a.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, "origin-a|origin-a.test|/api/v2/users?active=true");

    // 3. Initially disabled rule is skipped -> reaches origin-a.
    let resp = send_h1(
        Arc::clone(&engine),
        ctx.clone(),
        Request::builder()
            .uri("/disabled")
            .header(HOST, "origin-a.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.into_body().collect().await.unwrap().to_bytes(),
        "origin-a|origin-a.test|/disabled"
    );

    // 4. Runtime toggle via id/tag takes immediate effect and tracks hits accurately.
    let updated = interceptor.set_enabled_by_tag("staging", false);
    assert_eq!(updated.len(), 1);
    assert!(!updated[0].enabled);
    assert_eq!(updated[0].hits, 1);

    let resp = send_h1(
        Arc::clone(&engine),
        ctx.clone(),
        Request::builder()
            .method(Method::GET)
            .uri("/api/v2/users?active=true")
            .header(HOST, "origin-a.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        resp.into_body().collect().await.unwrap().to_bytes(),
        "origin-a|origin-a.test|/api/v2/users?active=true"
    );

    let toggled = interceptor
        .set_enabled_by_id("disabled-rule", true)
        .unwrap();
    assert!(toggled.enabled);
    let resp = send_h1(
        engine,
        ctx,
        Request::builder()
            .uri("/disabled")
            .header(HOST, "origin-a.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        interceptor
            .summaries()
            .iter()
            .find(|s| s.id == "disabled-rule")
            .unwrap()
            .hits,
        1
    );
}
