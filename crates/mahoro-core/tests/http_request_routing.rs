#![cfg(feature = "mitm")]

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::client::conn::{http1, http2};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_core::config::{RawConfig, parse_and_validate};
use mahoro_core::mitm::{HttpEngineRuntime, MitmRuntime};
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;
use mahoro_mitm::ca::{RootCa, RootCaStore};
use mahoro_mitm::interceptor::NoopInterceptor;
use mahoro_tls::ca::{build_server_config, default_crypto_provider};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::TcpListener;
use tokio::sync::{Barrier, Notify};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

// Real HTTP CONNECT exits. Each serves the origin inside its tunnel, reporting
// what arrived over the wire, not the engine's predicted adapter or URL.
struct Exit {
    port: u16,
    connects: Arc<AtomicUsize>,
    first_chunk: Arc<Notify>,
}

async fn exit(name: &'static str, tls: TlsAcceptor, both: Arc<Barrier>) -> Exit {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connects = Arc::new(AtomicUsize::new(0));
    let count = connects.clone();
    let first_chunk = Arc::new(Notify::new());
    let received = first_chunk.clone();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            let tls = tls.clone();
            let both = both.clone();
            let received = received.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(tcp.read_u8().await.unwrap());
                }
                let secure = head.starts_with(b"CONNECT route.test:443 ");
                assert!(secure || head.starts_with(b"CONNECT route.test:80 "));
                tcp.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                let service = service_fn(move |req: Request<Incoming>| {
                    let both = both.clone();
                    let received = received.clone();
                    async move {
                        let path = req.uri().path();
                        if path == "/stream" {
                            let mut body = req.into_body();
                            let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
                            received.notify_one();
                            let rest = body.collect().await.unwrap().to_bytes();
                            let mut data = first.to_vec();
                            data.extend_from_slice(&rest);
                            return Ok(Response::new(Full::new(Bytes::from(data))));
                        }
                        if path == "/socket" {
                            let upgrade = hyper::upgrade::on(req);
                            tokio::spawn(async move {
                                let mut io = TokioIo::new(upgrade.await.unwrap());
                                let byte = io.read_u8().await.unwrap();
                                io.write_all(&[name.as_bytes()[0], byte]).await.unwrap();
                            });
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::SWITCHING_PROTOCOLS)
                                    .header("connection", "upgrade")
                                    .header("upgrade", "websocket")
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            );
                        }
                        if secure && matches!(path, "/picked" | "/agent") {
                            both.wait().await;
                        }
                        let ua = req.headers()["user-agent"].to_str().unwrap();
                        let observed = format!("{name}:{path}:{ua}:");
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        Ok(Response::new(Full::new(Bytes::from(format!(
                            "{observed}{}",
                            String::from_utf8_lossy(&body)
                        )))))
                    }
                });
                if secure {
                    if let Ok(io) = tls.accept(tcp).await {
                        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(io), service)
                            .await;
                    }
                } else {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tcp), service)
                        .with_upgrades()
                        .await;
                }
            });
        }
    });
    Exit {
        port,
        connects,
        first_chunk,
    }
}

struct Fixture {
    tunnel: Arc<Tunnel>,
    stats: Arc<ConnectionManager>,
    ca: Arc<RootCa>,
    a: Exit,
    b: Exit,
}

impl Fixture {
    async fn new(trust_origin: bool) -> Self {
        let cert = rcgen::generate_simple_self_signed(vec!["route.test".into()]).unwrap();
        let tls = TlsAcceptor::from(
            build_server_config(
                cert.cert.pem().as_bytes(),
                cert.signing_key.serialize_pem().as_bytes(),
                vec![b"h2".to_vec()],
            )
            .unwrap(),
        );
        let both = Arc::new(Barrier::new(2));
        let a = exit("A", tls.clone(), both.clone()).await;
        let b = exit("B", tls, both).await;
        let yaml = format!(
            r#"mode: rule
proxies:
  - {{name: A, type: http, server: 127.0.0.1, port: {}}}
  - {{name: B, type: http, server: 127.0.0.1, port: {}}}
proxy-groups:
  - {{name: switch, type: select, proxies: [A, B]}}
rules:
  - SRC-IP-CIDR,192.0.2.5/32,A
  - MATCH,REJECT
mitm:
  enable: true
  client-fingerprint: none
  hostname: [route.test]
http-engine:
  enable: true
  hostname: [route.test]
  request-rules:
    - 'URL-REGEX,^https?://route\.test/picked$,A'
    - 'URL-REGEX,/(local|blocked)$,REJECT'
    - 'URL-REGEX,/drop$,REJECT-DROP'
    - 'URL-REGEX,/(switch|socket)$,switch'
    - 'USER-AGENT,player/?.*,B'
rewrite:
  - match: '^(https?://route\.test)/old$'
    action: header
    target: '$1/picked'
  - match: '/agent$'
    action: request-header
    op: set
    header: User-Agent
    value: Player/2.0
  - match: '/picked$'
    action: request-body
    pattern: x
    replacement: xx
map-local:
  - match: '/local$'
    body: local
"#,
            a.port, b.port
        );
        let mut config = parse_and_validate(yaml.as_bytes()).unwrap();
        if trust_origin {
            config.raw.tls.custom_certificates.push(cert.cert.pem());
        }
        let stats = ConnectionManager::new();
        let tunnel = Tunnel::from_validated_config(&config, None, stats.clone()).unwrap();
        let ca = Arc::new(RootCa::generate().unwrap());
        let mitm = MitmRuntime::from_config(
            &config.raw,
            config.mitm.unwrap().matcher,
            Arc::new(RootCaStore::new(ca.clone())),
            &tunnel,
            config.mitm_rules.unwrap().build_interceptor(),
        )
        .unwrap();
        let he = config.http_engine.unwrap();
        tunnel.set_http_engine_runtime(Some(Arc::new(HttpEngineRuntime::with_shared_engine(
            he.matcher,
            mitm.engine.http_engine().clone(),
            he.max_body_size,
        ))));
        tunnel.set_mitm_runtime(Some(Arc::new(mitm)));
        Self {
            tunnel,
            stats,
            ca,
            a,
            b,
        }
    }

    fn connect(&self, port: u16, forced: &str) -> DuplexStream {
        let (client, server) = tokio::io::duplex(65536);
        let tunnel = self.tunnel.clone();
        let metadata = Metadata {
            network: Network::Tcp,
            inbound_type: InboundType::Socks5,
            host: "route.test".into(),
            dst_port: port,
            src_ip: Some("192.0.2.5".parse().unwrap()),
            src_port: 5555,
            in_name: "office".into(),
            process: "media-player".into(),
            process_path: "/usr/bin/media-player".into(),
            uid: 1001,
            special_proxy: forced.into(),
            ..Default::default()
        };
        tokio::spawn(async move { tunnel.handle_tcp(server, metadata).await });
        client
    }

    async fn h2(&self) -> http2::SendRequest<Full<Bytes>> {
        let mut roots = RootCertStore::empty();
        roots.add(self.ca.cert_der().to_vec().into()).unwrap();
        let mut config = ClientConfig::builder_with_provider(default_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let io = TlsConnector::from(Arc::new(config))
            .connect(
                ServerName::try_from("route.test").unwrap(),
                self.connect(443, ""),
            )
            .await
            .unwrap();
        let (sender, driver) = http2::handshake(TokioExecutor::new(), TokioIo::new(io))
            .await
            .unwrap();
        tokio::spawn(driver);
        sender
    }
}

fn request(path: &str, ua: &str) -> Request<Full<Bytes>> {
    Request::builder()
        .uri(path)
        .header("host", "route.test")
        .header("user-agent", ua)
        .body(Full::new(Bytes::new()))
        .unwrap()
}

async fn send(
    sender: &mut http1::SendRequest<Full<Bytes>>,
    request: Request<Full<Bytes>>,
) -> Response<Incoming> {
    timeout(Duration::from_secs(5), async {
        sender.ready().await.unwrap();
        sender.send_request(request).await.unwrap()
    })
    .await
    .expect("HTTP/1.1 request timed out")
}

async fn body(resp: Response<Incoming>) -> Bytes {
    assert_eq!(resp.status(), StatusCode::OK);
    resp.into_body().collect().await.unwrap().to_bytes()
}

#[tokio::test]
async fn keep_alive_routes_after_rewrites_and_honors_live_selectors_and_upgrades() {
    let f = Fixture::new(true).await;
    let (mut tx, driver) = http1::handshake(TokioIo::new(f.connect(80, "")))
        .await
        .unwrap();
    tokio::spawn(driver.with_upgrades());
    for (path, status) in [("/local", 200), ("/blocked", 403)] {
        let resp = send(&mut tx, request(path, "Player/2.0")).await;
        assert_eq!(resp.status(), status);
        resp.into_body().collect().await.unwrap();
    }
    assert_eq!(f.a.connects.load(Ordering::SeqCst), 0);
    assert_eq!(f.b.connects.load(Ordering::SeqCst), 0);
    for (path, ua, expected) in [
        ("/old", "other", "A:/picked:other:"),
        ("/agent", "other", "B:/agent:Player/2.0:"),
        ("/picked", "Player/2.0", "A:/picked:Player/2.0:"),
        ("/via-ua", "PLAYER/1.x", "B:/via-ua:PLAYER/1.x:"),
    ] {
        let resp = send(&mut tx, request(path, ua)).await;
        assert_eq!(body(resp).await, expected);
    }
    assert_eq!(f.a.connects.load(Ordering::SeqCst), 1);
    assert_eq!(f.b.connects.load(Ordering::SeqCst), 1);

    let active = f.stats.snapshot().connections;
    assert_eq!(active.len(), 2);
    for route in active {
        let metadata = route.metadata;
        assert!(metadata.skip_mitm);
        assert_eq!(metadata.inbound_type, InboundType::Socks5);
        assert_eq!(metadata.src_port, 5555);
        assert_eq!(metadata.in_name, "office");
        assert_eq!(metadata.process, "media-player");
        assert_eq!(metadata.process_path, "/usr/bin/media-player");
        assert_eq!(metadata.uid, 1001);
    }

    let mut post = request("/picked", "other");
    post.headers_mut()
        .insert("content-type", "text/plain".parse().unwrap());
    *post.method_mut() = hyper::Method::POST;
    *post.body_mut() = Full::new(Bytes::from_static(b"x"));
    assert_eq!(body(send(&mut tx, post).await).await, "A:/picked:other:xx");
    let fallback = send(&mut tx, request("/normal", "other")).await;
    assert_eq!(body(fallback).await, "A:/normal:other:");
    for name in ["A", "B"] {
        f.tunnel.select_proxy("switch", name).unwrap();
        let resp = send(&mut tx, request("/switch", "other")).await;
        assert_eq!(
            body(resp).await,
            format!("{name}:/switch:other:").as_bytes()
        );
    }
    let mut ws = request("/socket", "other");
    ws.headers_mut()
        .insert("connection", "upgrade".parse().unwrap());
    ws.headers_mut()
        .insert("upgrade", "websocket".parse().unwrap());
    let resp = send(&mut tx, ws).await;
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    let mut io = TokioIo::new(hyper::upgrade::on(resp).await.unwrap());
    f.tunnel.select_proxy("switch", "A").unwrap();
    io.write_all(b"!").await.unwrap();
    let mut reply = [0; 2];
    io.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"B!");

    let (mut forced, driver) = http1::handshake(TokioIo::new(f.connect(80, "A")))
        .await
        .unwrap();
    tokio::spawn(driver);
    let resp = send(&mut forced, request("/blocked", "other")).await;
    assert_eq!(body(resp).await, "A:/blocked:other:");
}

#[tokio::test]
async fn replacing_the_runtime_does_not_retarget_an_existing_session_or_share_its_pool() {
    let f = Fixture::new(true).await;
    let (mut old, driver) = http1::handshake(TokioIo::new(f.connect(80, "")))
        .await
        .unwrap();
    tokio::spawn(driver);
    let req = || request("/picked", "other");
    assert_eq!(body(send(&mut old, req()).await).await, "A:/picked:other:");

    let previous = f.tunnel.http_engine_runtime().unwrap();
    let mut raw = RawConfig::default();
    raw.http_engine.enable = true;
    raw.http_engine.request_rules = vec!["URL-REGEX,/picked$,B".into()];
    let next = HttpEngineRuntime::from_config(
        &raw,
        previous.matcher.clone(),
        &f.tunnel,
        Arc::new(NoopInterceptor),
        previous.max_body_size,
    )
    .unwrap();
    f.tunnel.set_http_engine_runtime(Some(Arc::new(next)));
    let (mut new, driver) = http1::handshake(TokioIo::new(f.connect(80, "")))
        .await
        .unwrap();
    tokio::spawn(driver);
    assert_eq!(body(send(&mut new, req()).await).await, "B:/picked:other:");
    assert_eq!(body(send(&mut old, req()).await).await, "A:/picked:other:");
    assert_eq!(f.a.connects.load(Ordering::SeqCst), 1);
    assert_eq!(f.b.connects.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn chunked_upload_reaches_only_the_selected_exit_before_eof() {
    let f = Fixture::new(true).await;
    let mut io = f.connect(80, "");
    io.write_all(
        b"POST /stream HTTP/1.1\r\nHost: route.test\r\nUser-Agent: Player/1.0\r\n\
          Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\none\r\n",
    )
    .await
    .unwrap();
    timeout(Duration::from_secs(5), f.b.first_chunk.notified())
        .await
        .expect("upstream did not receive data before upload finished");
    io.write_all(b"3\r\ntwo\r\n0\r\n\r\n").await.unwrap();
    let mut reply = Vec::new();
    timeout(Duration::from_secs(5), io.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert!(reply.ends_with(b"onetwo"));
    assert_eq!(f.a.connects.load(Ordering::SeqCst), 0);
    assert_eq!(f.b.connects.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn concurrent_tls_h2_streams_split_by_effective_url_and_user_agent() {
    let f = Fixture::new(true).await;
    let mut tx = f.h2().await;
    let slow = tx.send_request(request("https://route.test/old", "other"));
    let fast = tx.send_request(request("https://route.test/agent", "other"));
    let (a, b) = timeout(Duration::from_secs(5), async { tokio::join!(slow, fast) })
        .await
        .expect("both exits must receive the concurrent streams");
    assert_eq!(body(a.unwrap()).await, "A:/picked:other:");
    assert_eq!(body(b.unwrap()).await, "B:/agent:Player/2.0:");
    assert!(
        tx.send_request(request("https://route.test/drop", "other"))
            .await
            .is_err()
    );
    let resp = tx
        .send_request(request("https://route.test/again", "Player/3.x"))
        .await
        .unwrap();
    assert_eq!(body(resp).await, "B:/again:Player/3.x:");
    assert_eq!(f.a.connects.load(Ordering::SeqCst), 1);
    assert_eq!(f.b.connects.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn routed_tls_does_not_bypass_certificate_verification_or_retry_another_exit() {
    let f = Fixture::new(false).await;
    let resp = f
        .h2()
        .await
        .send_request(request("https://route.test/verify", "Player/2.x"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(f.a.connects.load(Ordering::SeqCst), 0);
    assert_eq!(f.b.connects.load(Ordering::SeqCst), 1);
}
