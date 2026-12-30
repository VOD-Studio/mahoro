use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream;
use http::header::{
    CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, ETAG, HOST, HeaderName, HeaderValue, SET_COOKIE,
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::client::conn::http2 as client_http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use mahoro_mitm::http_engine::{ConnectionContext, HttpEngine};
use mahoro_mitm::interceptor::{BoxBody, Interceptor, full_body};
use mahoro_mitm::rewrite::{
    HeaderOp, RewriteActionSpec, RewriteInterceptor, RewriteRuleSpec, StatusFilter,
};
use mahoro_mitm::upstream::{
    BoxedStream, UpstreamDialer, UpstreamTarget, UpstreamTlsConfig, UpstreamTlsConnector,
};
use mahoro_mitm::{BoxFuture, MitmError};
use tokio::io::duplex;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

#[path = "common/compression.rs"]
mod compression;
#[path = "common/http1.rs"]
mod http1;
#[path = "common/origin_cert.rs"]
mod origin_cert;
#[path = "common/tls_origin.rs"]
mod tls_origin;

use compression::{brotli_bytes, gzip_bytes, zlib_bytes, zstd_raw_frame, zstd_rle_bomb_frame};
use http1::send_h1;
use origin_cert::generate_cert;
use tls_origin::spawn_tls_origin;

struct FixedDialer(SocketAddr);

impl UpstreamDialer for FixedDialer {
    fn dial<'a>(
        &'a self,
        _target: &'a UpstreamTarget,
    ) -> BoxFuture<'a, Result<BoxedStream, MitmError>> {
        let addr = self.0;
        Box::pin(async move {
            let stream = TcpStream::connect(addr)
                .await
                .map_err(|e| MitmError::Upstream(format!("connect {addr}: {e}")))?;
            Ok(Box::new(stream) as BoxedStream)
        })
    }
}

async fn send_h2(
    engine: Arc<HttpEngine>,
    ctx: ConnectionContext,
    req: Request<BoxBody>,
) -> Response<Incoming> {
    let (client_io, server_io) = duplex(128 * 1024);
    tokio::spawn(async move {
        let _ = engine.serve_http2(server_io, ctx).await;
    });
    let (mut sender, conn) = client_http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(client_io))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender.send_request(req).await.unwrap()
}

#[tokio::test]
async fn header_rewrites_work_over_h1_and_h2_preserving_multivalue_set_cookie() {
    let (cert, key) = generate_cert("hdr.test");
    let origin = spawn_tls_origin(&cert, &key, true, |req| async move {
        let set_val = req
            .headers()
            .get("x-set")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let added: Vec<String> = req
            .headers()
            .get_all("x-add")
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect();
        let has_del = req.headers().contains_key("x-drop");
        let rep_val = req
            .headers()
            .get("x-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();

        let body = format!(
            "set={set_val}|add={}|del={has_del}|rep={rep_val}",
            added.join(",")
        );
        let mut resp = Response::builder()
            .status(StatusCode::OK)
            .header("x-resp-set", "old")
            .header("x-resp-del", "secret")
            .header(CONTENT_LENGTH, body.len().to_string())
            .body(full_body(body))
            .unwrap();
        resp.headers_mut()
            .append(SET_COOKIE, HeaderValue::from_static("a=1; Domain=old.test"));
        resp.headers_mut().append(
            SET_COOKIE,
            HeaderValue::from_static("b=2; Path=/; HttpOnly"),
        );
        resp.headers_mut()
            .append(SET_COOKIE, HeaderValue::from_static("c=3; Domain=old.test"));
        resp
    })
    .await;

    let rules = vec![
        RewriteRuleSpec::new(
            r"^https://hdr\.test/check$",
            RewriteActionSpec::RequestHeader(HeaderOp::Set {
                name: "X-Set".to_owned(),
                value: "rewritten".to_owned(),
            }),
        )
        .with_id("req-set"),
        RewriteRuleSpec::new(
            r"^https://hdr\.test/check$",
            RewriteActionSpec::RequestHeader(HeaderOp::Add {
                name: "X-Add".to_owned(),
                value: "second".to_owned(),
            }),
        )
        .with_id("req-add"),
        RewriteRuleSpec::new(
            r"^https://hdr\.test/check$",
            RewriteActionSpec::RequestHeader(HeaderOp::Del {
                name: "X-Drop".to_owned(),
            }),
        )
        .with_id("req-del"),
        RewriteRuleSpec::new(
            r"^https://hdr\.test/check$",
            RewriteActionSpec::RequestHeader(HeaderOp::Replace {
                name: "X-Token".to_owned(),
                pattern: r"Bearer old-(\d+)".to_owned(),
                replacement: "Bearer new-$1".to_owned(),
            }),
        )
        .with_id("req-rep"),
        RewriteRuleSpec::new(
            r"^https://hdr\.test/check$",
            RewriteActionSpec::ResponseHeader(HeaderOp::Set {
                name: "X-Resp-Set".to_owned(),
                value: "fresh".to_owned(),
            }),
        )
        .with_id("resp-set"),
        RewriteRuleSpec::new(
            r"^https://hdr\.test/check$",
            RewriteActionSpec::ResponseHeader(HeaderOp::Del {
                name: "X-Resp-Del".to_owned(),
            }),
        )
        .with_id("resp-del"),
        RewriteRuleSpec::new(
            r"^https://hdr\.test/check$",
            RewriteActionSpec::ResponseHeader(HeaderOp::Replace {
                name: "Set-Cookie".to_owned(),
                pattern: r"Domain=old\.test".to_owned(),
                replacement: "Domain=new.test".to_owned(),
            }),
        )
        .with_id("resp-cookie-rep"),
        RewriteRuleSpec::new(
            r"^https://hdr\.test/check$",
            RewriteActionSpec::ResponseHeader(HeaderOp::Add {
                name: "Set-Cookie".to_owned(),
                value: "d=4; Secure".to_owned(),
            }),
        )
        .with_id("resp-cookie-add"),
    ];

    let interceptor = Arc::new(RewriteInterceptor::new(rules).unwrap());
    let tls = Arc::new(
        UpstreamTlsConnector::new(
            UpstreamTlsConfig {
                client_fingerprint: Some("none".to_owned()),
                custom_ca_pems: vec![cert],
                ..UpstreamTlsConfig::default()
            }
            .with_h2(true),
        )
        .unwrap(),
    );
    let engine = Arc::new(HttpEngine::new(
        Arc::new(FixedDialer(origin)),
        tls,
        Arc::clone(&interceptor) as Arc<dyn Interceptor>,
    ));
    let ctx = ConnectionContext {
        connection_id: 1,
        client_addr: None,
        target_host: "hdr.test".to_owned(),
        dst_ip: None,
        target_port: 443,
        is_tls: true,
        sni: Some("hdr.test".to_owned()),
        routing_context: None,
    };

    // Exercise both HTTP/1.1 and HTTP/2 downstream.
    for is_h2 in [false, true] {
        let mut builder = Request::builder()
            .method(Method::GET)
            .header("x-set", "initial")
            .header("x-add", "first")
            .header("x-drop", "remove-me")
            .header("x-token", "Bearer old-777");
        builder = if is_h2 {
            builder.uri("https://hdr.test/check")
        } else {
            builder.uri("/check").header(HOST, "hdr.test")
        };
        let req = builder.body(full_body("")).unwrap();

        let resp = if is_h2 {
            send_h2(Arc::clone(&engine), ctx.clone(), req).await
        } else {
            send_h1(Arc::clone(&engine), ctx.clone(), req).await
        };

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get("x-resp-set").unwrap(), "fresh");
        assert!(resp.headers().get("x-resp-del").is_none());
        let cookies: Vec<&str> = resp
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(
            cookies,
            vec![
                "a=1; Domain=new.test",
                "b=2; Path=/; HttpOnly",
                "c=3; Domain=new.test",
                "d=4; Secure",
            ],
            "Set-Cookie preservation failed (h2={is_h2})"
        );
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            body,
            "set=rewritten|add=first,second|del=false|rep=Bearer new-777"
        );
    }

    // All 8 rules hit twice (once over H1, once over H2).
    for summary in interceptor.summaries() {
        assert_eq!(summary.hits, 2, "expected 2 hits for {}", summary.id);
    }
}

#[tokio::test]
async fn body_rewrites_decompress_chain_and_respect_filters_and_fail_open() {
    let (cert, key) = generate_cert("body.test");
    let binary_gate = Arc::new(Semaphore::new(0));
    let binary_gate_bg = Arc::clone(&binary_gate);
    let bomb = Arc::new(zstd_rle_bomb_frame(b'B', 32 * 1024));
    let bomb_bg = Arc::clone(&bomb);

    let origin = spawn_tls_origin(&cert, &key, false, move |req| {
        let binary_gate = Arc::clone(&binary_gate_bg);
        let bomb = Arc::clone(&bomb_bg);
        async move {
            let path = req.uri().path().to_owned();
            let req_body = req.into_body().collect().await.unwrap().to_bytes();
            match path.as_str() {
                "/api/post" => {
                    let resp_text =
                        format!(r#"{{"received":"{}"}}"#, String::from_utf8_lossy(&req_body));
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "application/json; charset=utf-8")
                        .header(CONTENT_LENGTH, resp_text.len().to_string())
                        .body(full_body(resp_text))
                        .unwrap()
                }
                "/api/plain" | "/api/gzip" | "/api/deflate" | "/api/br" | "/api/zstd" => {
                    let payload = br#"{"vip":false,"ads":true}"#;
                    let (enc, wire): (Option<&str>, Vec<u8>) = match path.as_str() {
                        "/api/plain" => (None, payload.to_vec()),
                        "/api/gzip" => (Some("gzip"), gzip_bytes(payload)),
                        "/api/deflate" => (Some("deflate"), zlib_bytes(payload)),
                        "/api/br" => (Some("br"), brotli_bytes(payload)),
                        "/api/zstd" => (Some("zstd"), zstd_raw_frame(payload)),
                        _ => unreachable!(),
                    };
                    let mut builder = Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "application/json")
                        .header(ETAG, "\"etag-1\"")
                        .header(HeaderName::from_static("content-md5"), "md5val")
                        .header(CONTENT_LENGTH, wire.len().to_string());
                    if let Some(enc) = enc {
                        builder = builder.header(CONTENT_ENCODING, enc);
                    }
                    builder.body(full_body(wire)).unwrap()
                }
                "/api/error-status" => {
                    let payload = r#"{"vip":false}"#;
                    Response::builder()
                        .status(StatusCode::INTERNAL_SERVER_ERROR)
                        .header(CONTENT_TYPE, "application/json")
                        .header(CONTENT_LENGTH, payload.len().to_string())
                        .body(full_body(payload))
                        .unwrap()
                }
                "/api/binary-stream" => {
                    // Streams chunk 1 immediately, blocks chunk 2 until test releases gate.
                    // If RewriteInterceptor tried to buffer binary media, chunk 1 would stall.
                    let s = stream::unfold((0usize, binary_gate), |(idx, gate)| async move {
                        match idx {
                            0 => Some((
                                Ok::<_, MitmError>(Frame::data(Bytes::from_static(
                                    b"\x89PNG-part1",
                                ))),
                                (1, gate),
                            )),
                            1 => {
                                let _ = gate.acquire().await;
                                Some((
                                    Ok::<_, MitmError>(Frame::data(Bytes::from_static(b"-part2"))),
                                    (2, gate),
                                ))
                            }
                            _ => None,
                        }
                    });
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "image/png")
                        .body(StreamBody::new(s).boxed())
                        .unwrap()
                }
                "/api/too-large" => {
                    // Exceeds rule's max_body_size (256 bytes) -> must fail open untouched.
                    let large = format!(r#"{{"vip":false,"pad":"{}"}}"#, "x".repeat(512));
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "application/json")
                        .header(CONTENT_LENGTH, large.len().to_string())
                        .body(full_body(large))
                        .unwrap()
                }
                "/api/bomb" => Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .header(CONTENT_ENCODING, "zstd")
                    .header(CONTENT_LENGTH, bomb.len().to_string())
                    .body(full_body((*bomb).clone()))
                    .unwrap(),
                _ => Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(full_body("nf"))
                    .unwrap(),
            }
        }
    })
    .await;

    let rules = vec![
        RewriteRuleSpec::new(
            r"^https://body\.test/api/post$",
            RewriteActionSpec::RequestBody {
                pattern: r"plan=free".to_owned(),
                replacement: "plan=pro".to_owned(),
                max_body_size: Some(256),
            },
        )
        .with_id("req-plan"),
        RewriteRuleSpec::new(
            r"^https://body\.test/api/",
            RewriteActionSpec::ResponseBody {
                pattern: r#""vip":false"#.to_owned(),
                replacement: r#""vip":true"#.to_owned(),
                max_body_size: Some(256),
            },
        )
        .with_id("resp-vip")
        .with_statuses(vec![StatusFilter::parse("2xx").unwrap()]),
        // Second sequential response-body rule builds on the first rule's output.
        RewriteRuleSpec::new(
            r"^https://body\.test/api/",
            RewriteActionSpec::ResponseBody {
                pattern: r#""ads":true"#.to_owned(),
                replacement: r#""ads":false"#.to_owned(),
                max_body_size: Some(256),
            },
        )
        .with_id("resp-ads")
        .with_statuses(vec![StatusFilter::parse("2xx").unwrap()]),
    ];

    let interceptor = Arc::new(RewriteInterceptor::new(rules).unwrap());
    let tls = Arc::new(
        UpstreamTlsConnector::new(UpstreamTlsConfig {
            client_fingerprint: Some("none".to_owned()),
            custom_ca_pems: vec![cert],
            ..UpstreamTlsConfig::default()
        })
        .unwrap(),
    );
    let engine = Arc::new(HttpEngine::new(
        Arc::new(FixedDialer(origin)),
        tls,
        Arc::clone(&interceptor) as Arc<dyn Interceptor>,
    ));
    let ctx = ConnectionContext {
        connection_id: 2,
        client_addr: None,
        target_host: "body.test".to_owned(),
        dst_ip: None,
        target_port: 443,
        is_tls: true,
        sni: Some("body.test".to_owned()),
        routing_context: None,
    };

    // 1. Compressed request body rewrite (`gzip` POST form payload).
    let gz_req = gzip_bytes(b"user=alice&plan=free");
    let resp = send_h1(
        Arc::clone(&engine),
        ctx.clone(),
        Request::builder()
            .method(Method::POST)
            .uri("/api/post")
            .header(HOST, "body.test")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(CONTENT_ENCODING, "gzip")
            .header(CONTENT_LENGTH, gz_req.len().to_string())
            .body(full_body(gz_req))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.into_body().collect().await.unwrap().to_bytes(),
        r#"{"received":"user=alice&plan=pro"}"#
    );

    // 2. Plain + gzip + deflate + br + zstd response bodies all rewrite sequentially with valid framing.
    let expected = r#"{"vip":true,"ads":false}"#;
    for path in [
        "/api/plain",
        "/api/gzip",
        "/api/deflate",
        "/api/br",
        "/api/zstd",
    ] {
        let resp = send_h1(
            Arc::clone(&engine),
            ctx.clone(),
            Request::builder()
                .uri(path)
                .header(HOST, "body.test")
                .body(full_body(""))
                .unwrap(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "path {path}");
        assert!(resp.headers().get(CONTENT_ENCODING).is_none());
        assert!(resp.headers().get(ETAG).is_none());
        assert!(resp.headers().get("content-md5").is_none());
        assert_eq!(
            resp.headers().get(CONTENT_LENGTH).unwrap(),
            &expected.len().to_string()
        );
        assert_eq!(
            resp.into_body().collect().await.unwrap().to_bytes(),
            expected,
            "path {path}"
        );
    }

    // 3. Status filter (`2xx`): 500 response is skipped untouched.
    let resp = send_h1(
        Arc::clone(&engine),
        ctx.clone(),
        Request::builder()
            .uri("/api/error-status")
            .header(HOST, "body.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        resp.into_body().collect().await.unwrap().to_bytes(),
        r#"{"vip":false}"#
    );

    // 4. Binary response (`image/png`) is NOT buffered: first chunk arrives before gate unlocks.
    let resp = send_h1(
        Arc::clone(&engine),
        ctx.clone(),
        Request::builder()
            .uri("/api/binary-stream")
            .header(HOST, "body.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await;
    let mut stream_body = resp.into_body();
    let first = tokio::time::timeout(Duration::from_secs(2), stream_body.frame())
        .await
        .expect("binary image/png must stream without buffering")
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert_eq!(first, Bytes::from_static(b"\x89PNG-part1"));
    binary_gate.add_permits(1);
    let second = stream_body.collect().await.unwrap().to_bytes();
    assert_eq!(second, Bytes::from_static(b"-part2"));

    // 5. Response exceeding `max_body_size` (256) fails open untouched.
    let resp = send_h1(
        Arc::clone(&engine),
        ctx.clone(),
        Request::builder()
            .uri("/api/too-large")
            .header(HOST, "body.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await;
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(
        std::str::from_utf8(&body)
            .unwrap()
            .contains(r#""vip":false"#)
    );

    // 6. Decompression bomb fails open with original compressed wire bytes intact.
    let resp = send_h1(
        engine,
        ctx,
        Request::builder()
            .uri("/api/bomb")
            .header(HOST, "body.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.headers().get(CONTENT_ENCODING).unwrap(), "zstd");
    let wire = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(wire.as_ref(), bomb.as_slice());

    // Verify exact hit counts across sequential rules.
    let summaries = interceptor.summaries();
    assert_eq!(
        summaries.iter().find(|s| s.id == "req-plan").unwrap().hits,
        1
    );
    assert_eq!(
        summaries.iter().find(|s| s.id == "resp-vip").unwrap().hits,
        5
    );
    assert_eq!(
        summaries.iter().find(|s| s.id == "resp-ads").unwrap().hits,
        5
    );
}

#[tokio::test]
async fn jq_body_rewrites_mutate_json_and_skip_non_json_over_h1() {
    let (cert, key) = generate_cert("jq.test");
    let origin = spawn_tls_origin(&cert, &key, false, |req| async move {
        let path = req.uri().path().to_owned();
        let req_bytes = req.into_body().collect().await.unwrap().to_bytes();
        match path.as_str() {
            "/api/feed" => Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(full_body(format!(
                    r#"{{"echo":{},"items":[{{"id":1,"ad":true}},{{"id":2,"ad":false}}]}}"#,
                    String::from_utf8_lossy(&req_bytes)
                )))
                .unwrap(),
            "/api/plain" => Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "text/plain")
                .body(full_body("plain-not-json"))
                .unwrap(),
            _ => Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(full_body("not found"))
                .unwrap(),
        }
    })
    .await;

    let interceptor = Arc::new(
        RewriteInterceptor::new(vec![
            RewriteRuleSpec::new(
                r"^https://jq\.test/api/feed$",
                RewriteActionSpec::RequestBodyJq {
                    expression: ".track = false".to_owned(),
                    max_body_size: Some(4096),
                },
            )
            .with_id("req-jq"),
            RewriteRuleSpec::new(
                r"^https://jq\.test/api/",
                RewriteActionSpec::ResponseBodyJq {
                    expression: ".items |= map(select(.ad | not))".to_owned(),
                    max_body_size: Some(4096),
                },
            )
            .with_id("resp-jq"),
        ])
        .unwrap(),
    );
    let tls = Arc::new(
        UpstreamTlsConnector::new(UpstreamTlsConfig {
            client_fingerprint: Some("none".to_owned()),
            custom_ca_pems: vec![cert],
            ..UpstreamTlsConfig::default()
        })
        .unwrap(),
    );
    let engine = Arc::new(HttpEngine::new(
        Arc::new(FixedDialer(origin)),
        tls,
        Arc::clone(&interceptor) as Arc<dyn Interceptor>,
    ));
    let ctx = ConnectionContext {
        connection_id: 3,
        client_addr: None,
        target_host: "jq.test".to_owned(),
        dst_ip: None,
        target_port: 443,
        is_tls: true,
        sni: Some("jq.test".to_owned()),
        routing_context: None,
    };

    let req_body = r#"{"track":true,"q":"hi"}"#;
    let resp = send_h1(
        Arc::clone(&engine),
        ctx.clone(),
        Request::builder()
            .method(Method::POST)
            .uri("/api/feed")
            .header(HOST, "jq.test")
            .header(CONTENT_TYPE, "application/json")
            .header(CONTENT_LENGTH, req_body.len().to_string())
            .body(full_body(req_body))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["echo"]["track"], serde_json::json!(false));
    assert_eq!(parsed["echo"]["q"], serde_json::json!("hi"));
    assert_eq!(parsed["items"], serde_json::json!([{"id": 2, "ad": false}]));

    let plain_resp = send_h1(
        engine,
        ctx,
        Request::builder()
            .uri("/api/plain")
            .header(HOST, "jq.test")
            .body(full_body(""))
            .unwrap(),
    )
    .await;
    assert_eq!(plain_resp.status(), StatusCode::OK);
    assert_eq!(
        plain_resp.into_body().collect().await.unwrap().to_bytes(),
        "plain-not-json"
    );

    let summaries = interceptor.summaries();
    assert_eq!(summaries.iter().find(|s| s.id == "req-jq").unwrap().hits, 1);
    assert_eq!(
        summaries.iter().find(|s| s.id == "resp-jq").unwrap().hits,
        1
    );
}
