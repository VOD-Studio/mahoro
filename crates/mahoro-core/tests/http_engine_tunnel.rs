#![cfg(feature = "mitm")]

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mahoro_common::constant::TunnelMode;
use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_core::config::{RawConfig, RawMitm};
use mahoro_core::mitm::HttpEngineRuntime;
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;
use mahoro_dns::resolver::{DnsResolver, ResolverConfig};
use mahoro_mitm::interceptor::{Interceptor, InterceptorChain};
use mahoro_mitm::map_local::{MapLocalInterceptor, MapLocalRuleSpec, MapLocalSource};
use mahoro_mitm::matcher::HostPortMatcher;
use mahoro_mitm::rewrite::{
    DEFAULT_MAX_BODY_SIZE, RejectKind, RewriteActionSpec, RewriteInterceptor, RewriteRuleSpec,
};
use mahoro_net::dialer::{DialOptions, Dialer};
use mahoro_outbound::adapter::{
    BoxFuture, BoxedStream, DelayHistory, DialContext, ProxyAdapter, ProxyType,
};
use mahoro_tls::ca::build_server_config;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

/// Proxy adapter routing configured `(host, port)` targets to local loopback servers
/// while recording every dialed `Metadata` to verify `skip_mitm` and routing rules.
struct RecordingProxy {
    name: String,
    default_addr: SocketAddr,
    routes: HashMap<(String, u16), SocketAddr>,
    dials: Arc<AtomicUsize>,
    seen_skip_mitm: Arc<Mutex<Vec<bool>>>,
}

impl RecordingProxy {
    fn new(
        name: &str,
        default_addr: SocketAddr,
        routes: HashMap<(String, u16), SocketAddr>,
    ) -> (Self, Arc<AtomicUsize>, Arc<Mutex<Vec<bool>>>) {
        let dials = Arc::new(AtomicUsize::new(0));
        let seen_skip_mitm = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                name: name.to_owned(),
                default_addr,
                routes,
                dials: Arc::clone(&dials),
                seen_skip_mitm: Arc::clone(&seen_skip_mitm),
            },
            dials,
            seen_skip_mitm,
        )
    }
}

impl ProxyAdapter for RecordingProxy {
    fn name(&self) -> &str {
        &self.name
    }

    fn proxy_type(&self) -> ProxyType {
        ProxyType::Direct
    }

    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        _ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        self.dials.fetch_add(1, Ordering::SeqCst);
        self.seen_skip_mitm.lock().unwrap().push(metadata.skip_mitm);
        let addr = self
            .routes
            .get(&(metadata.host.to_ascii_lowercase(), metadata.dst_port))
            .copied()
            .unwrap_or(self.default_addr);
        Box::pin(async move {
            let stream = TcpStream::connect(addr).await?;
            Ok(Box::new(stream) as BoxedStream)
        })
    }

    fn support_udp(&self) -> bool {
        false
    }

    fn record_delay(&self, _: u16) {}

    fn delay_history(&self) -> Vec<DelayHistory> {
        Vec::new()
    }
}

async fn spawn_plain_http_origin(
    body_prefix: &'static str,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let Ok(n) = tcp.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req_line = String::from_utf8_lossy(&buf[..n]);
                let first_line = req_line.lines().next().unwrap_or("");
                let body = format!("{body_prefix}:{first_line}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = tcp.write_all(resp.as_bytes()).await;
                let _ = tcp.shutdown().await;
            });
        }
    });
    (addr, task)
}

async fn spawn_echo_tcp_origin() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                if let Ok(n) = tcp.read(&mut buf).await
                    && n > 0
                {
                    let _ = tcp.write_all(&buf[..n]).await;
                    let _ = tcp.shutdown().await;
                }
            });
        }
    });
    (addr, task)
}

async fn spawn_https_origin(
    san: &str,
    body: &'static str,
) -> (SocketAddr, String, tokio::task::JoinHandle<()>) {
    let cert_key = rcgen::generate_simple_self_signed(vec![san.to_owned()]).unwrap();
    let cert_pem = cert_key.cert.pem();
    let key_pem = cert_key.signing_key.serialize_pem();
    let server_cfg = build_server_config(
        cert_pem.as_bytes(),
        key_pem.as_bytes(),
        vec![b"http/1.1".to_vec()],
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = vec![0u8; 4096];
                let Ok(n) = tls.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let first_line = req_text.lines().next().unwrap_or("");
                let out = format!("{body}|{first_line}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    out.len(),
                    out
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (addr, cert_pem, task)
}

fn build_tunnel(proxy: RecordingProxy) -> Arc<Tunnel> {
    let dialer = Arc::new(Dialer::new(DialOptions::default()));
    let resolver = Arc::new(DnsResolver::new(ResolverConfig::default()));
    let tunnel = Arc::new(Tunnel::new(
        TunnelMode::Direct,
        resolver,
        dialer,
        ConnectionManager::new(),
        None,
    ));
    tunnel.insert_proxy(Arc::new(proxy));
    tunnel
}

fn tcp_metadata(host: &str, port: u16) -> Metadata {
    Metadata {
        network: Network::Tcp,
        inbound_type: InboundType::Socks5,
        src_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        src_port: 55000,
        host: host.to_owned(),
        dst_ip: None,
        dst_port: port,
        ..Metadata::default()
    }
}

async fn run_raw_exchange(tunnel: &Arc<Tunnel>, metadata: Metadata, chunks: &[&[u8]]) -> Vec<u8> {
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let tunnel = Arc::clone(tunnel);
    let server_task = tokio::spawn(async move { tunnel.handle_tcp(server, metadata).await });

    for chunk in chunks {
        client.write_all(chunk).await.unwrap();
        client.flush().await.unwrap();
        if chunks.len() > 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    let mut out = Vec::new();
    let _ = timeout(Duration::from_secs(5), client.read_to_end(&mut out))
        .await
        .expect("timed out waiting for response");
    drop(client);
    let _ = timeout(Duration::from_secs(2), server_task).await;
    out
}

#[tokio::test]
async fn plaintext_http_engine_intercepts_port_80_without_mitm_and_sets_skip_mitm() {
    let (origin_addr, _origin_task) = spawn_plain_http_origin("origin-plain").await;
    let (proxy, dials, seen_skip_mitm) = RecordingProxy::new("DIRECT", origin_addr, HashMap::new());
    let tunnel = build_tunnel(proxy);
    assert!(tunnel.mitm_runtime().is_none());

    let map_local = Arc::new(
        MapLocalInterceptor::new(vec![MapLocalRuleSpec::new(
            r"^http://plain\.test/mock$",
            MapLocalSource::InlineText("local-mock-body".to_owned()),
        )])
        .unwrap(),
    );
    let rewrite = Arc::new(
        RewriteInterceptor::new(vec![
            RewriteRuleSpec::new(
                r"^http://plain\.test/ad$",
                RewriteActionSpec::Reject(RejectKind::Dict),
            ),
            RewriteRuleSpec::new(
                r"^http://plain\.test/api$",
                RewriteActionSpec::ResponseBody {
                    pattern: r"origin-plain".to_owned(),
                    replacement: "rewritten-plain".to_owned(),
                    max_body_size: Some(4096),
                },
            ),
        ])
        .unwrap(),
    );
    let chain = Arc::new(
        InterceptorChain::new()
            .with_interceptor(map_local as Arc<dyn Interceptor>)
            .with_interceptor(rewrite as Arc<dyn Interceptor>),
    );

    let matcher =
        Arc::new(HostPortMatcher::new(&["plain.test".to_owned()], &["80".to_owned()]).unwrap());
    let raw = RawConfig {
        mitm: RawMitm {
            enable: false,
            client_fingerprint: "none".to_owned(),
            ..RawMitm::default()
        },
        ..RawConfig::default()
    };
    let http_rt = Arc::new(
        HttpEngineRuntime::from_config(&raw, matcher, &tunnel, chain, DEFAULT_MAX_BODY_SIZE)
            .unwrap(),
    );
    tunnel.set_http_engine_runtime(Some(http_rt));

    // 1. Map Local short-circuits on port 80 with ZERO upstream dials and NO Root CA.
    let resp = run_raw_exchange(
        &tunnel,
        tcp_metadata("plain.test", 80),
        &[b"GET /mock HTTP/1.1\r\nHost: plain.test\r\nConnection: close\r\n\r\n"],
    )
    .await;
    let text = String::from_utf8_lossy(&resp);
    assert!(text.contains("200 OK"), "unexpected response: {text}");
    assert!(text.ends_with("local-mock-body"), "unexpected body: {text}");
    assert_eq!(dials.load(Ordering::SeqCst), 0);

    // 2. Ad-block reject-dict short-circuits with ZERO upstream dials.
    let resp = run_raw_exchange(
        &tunnel,
        tcp_metadata("plain.test", 80),
        &[b"GET /ad HTTP/1.1\r\nHost: plain.test\r\nConnection: close\r\n\r\n"],
    )
    .await;
    let text = String::from_utf8_lossy(&resp);
    assert!(text.contains("200 OK"), "unexpected response: {text}");
    assert!(text.ends_with("{}"), "unexpected body: {text}");
    assert_eq!(dials.load(Ordering::SeqCst), 0);

    // 3. Forwarded plaintext request rewrites response body and sets `skip_mitm = true` on dial.
    let resp = run_raw_exchange(
        &tunnel,
        tcp_metadata("plain.test", 80),
        &[b"GET /api HTTP/1.1\r\nHost: plain.test\r\nConnection: close\r\n\r\n"],
    )
    .await;
    let text = String::from_utf8_lossy(&resp);
    assert!(
        text.contains("rewritten-plain:GET /api HTTP/1.1"),
        "got: {text}"
    );
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    assert_eq!(seen_skip_mitm.lock().unwrap().as_slice(), &[true]);

    // 4. Unmatched host stays on untouched Passthrough (`skip_mitm = false`, no rewrite).
    let resp = run_raw_exchange(
        &tunnel,
        tcp_metadata("other.test", 80),
        &[b"GET /api HTTP/1.1\r\nHost: other.test\r\nConnection: close\r\n\r\n"],
    )
    .await;
    let text = String::from_utf8_lossy(&resp);
    assert!(
        text.contains("origin-plain:GET /api HTTP/1.1"),
        "got: {text}"
    );
    assert_eq!(dials.load(Ordering::SeqCst), 2);
    assert_eq!(seen_skip_mitm.lock().unwrap().as_slice(), &[true, false]);
}

#[tokio::test]
async fn non_http_and_raw_tls_on_matched_port_fallback_to_passthrough_with_exact_bytes() {
    let (echo_addr, _echo_task) = spawn_echo_tcp_origin().await;
    let (proxy, dials, seen_skip_mitm) = RecordingProxy::new("DIRECT", echo_addr, HashMap::new());
    let tunnel = build_tunnel(proxy);

    let rewrite = Arc::new(
        RewriteInterceptor::new(vec![RewriteRuleSpec::new(
            r"^http://frag\.test/ok$",
            RewriteActionSpec::Reject(RejectKind::Dict),
        )])
        .unwrap(),
    );
    let matcher = Arc::new(
        HostPortMatcher::new(&["*".to_owned()], &["80".to_owned(), "443".to_owned()]).unwrap(),
    );
    let raw = RawConfig {
        mitm: RawMitm {
            enable: false,
            client_fingerprint: "none".to_owned(),
            ..RawMitm::default()
        },
        ..RawConfig::default()
    };
    let http_rt = Arc::new(
        HttpEngineRuntime::from_config(&raw, matcher, &tunnel, rewrite, DEFAULT_MAX_BODY_SIZE)
            .unwrap(),
    );
    tunnel.set_http_engine_runtime(Some(http_rt));

    // 1. Raw binary protocol on port 80 falls back cleanly to Passthrough with exact bytes.
    let binary_payload = b"\x00\x01\x02BINARY-FRAME-PAYLOAD\xff\xfe";
    let echoed = run_raw_exchange(&tunnel, tcp_metadata("bin.test", 80), &[binary_payload]).await;
    assert_eq!(echoed.as_slice(), binary_payload);

    // 2. Raw TLS ClientHello arriving on an http-engine-matched port falls back to Passthrough.
    let fake_tls_client_hello = b"\x16\x03\x01\x00\x10FAKE-TLS-HELLO!!";
    let echoed_tls = run_raw_exchange(
        &tunnel,
        tcp_metadata("tls.test", 443),
        &[fake_tls_client_hello],
    )
    .await;
    assert_eq!(echoed_tls.as_slice(), fake_tls_client_hello);
    assert_eq!(dials.load(Ordering::SeqCst), 2);
    assert_eq!(seen_skip_mitm.lock().unwrap().as_slice(), &[false, false]);

    // 3. Fragmented HTTP/1.1 request ("G" then "ET ...") still classifies as HTTP/1.1 and intercepts.
    let resp = run_raw_exchange(
        &tunnel,
        tcp_metadata("frag.test", 80),
        &[
            b"G",
            b"ET /ok HTTP/1.1\r\nHost: frag.test\r\nConnection: close\r\n\r\n",
        ],
    )
    .await;
    let text = String::from_utf8_lossy(&resp);
    assert!(
        text.contains("200 OK"),
        "unexpected fragmented response: {text}"
    );
    assert!(
        text.ends_with("{}"),
        "expected reject-dict on fragmented HTTP: {text}"
    );
    assert_eq!(dials.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn plaintext_http_rewritten_to_https_dials_upstream_tls_with_trust_roots() {
    let (tls_addr, tls_cert_pem, _tls_task) =
        spawn_https_origin("secure-upstream.test", "from-https-origin").await;

    let mut routes = HashMap::new();
    routes.insert(("secure-upstream.test".to_owned(), 8443), tls_addr);
    let (proxy, dials, seen_skip_mitm) = RecordingProxy::new("DIRECT", tls_addr, routes);
    let tunnel = build_tunnel(proxy);

    let rewrite = Arc::new(
        RewriteInterceptor::new(vec![RewriteRuleSpec::new(
            r"^http://plain\.test/secure/(.*)$",
            RewriteActionSpec::UrlHeader {
                target: "https://secure-upstream.test:8443/upgraded/$1".to_owned(),
            },
        )])
        .unwrap(),
    );
    let matcher =
        Arc::new(HostPortMatcher::new(&["plain.test".to_owned()], &["80".to_owned()]).unwrap());
    let mut raw = RawConfig {
        mitm: RawMitm {
            enable: false,
            client_fingerprint: "none".to_owned(),
            ..RawMitm::default()
        },
        ..RawConfig::default()
    };
    raw.tls.custom_certificates.push(tls_cert_pem);

    let http_rt = Arc::new(
        HttpEngineRuntime::from_config(&raw, matcher, &tunnel, rewrite, DEFAULT_MAX_BODY_SIZE)
            .unwrap(),
    );
    tunnel.set_http_engine_runtime(Some(http_rt));

    let resp = run_raw_exchange(
        &tunnel,
        tcp_metadata("plain.test", 80),
        &[b"GET /secure/hello?x=1 HTTP/1.1\r\nHost: plain.test\r\nConnection: close\r\n\r\n"],
    )
    .await;
    let text = String::from_utf8_lossy(&resp);
    assert!(text.contains("200 OK"), "unexpected response: {text}");
    assert!(
        text.contains("from-https-origin|GET /upgraded/hello?x=1 HTTP/1.1"),
        "expected HTTPS origin payload, got: {text}"
    );
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    assert_eq!(seen_skip_mitm.lock().unwrap().as_slice(), &[true]);
}

#[tokio::test]
async fn intercepted_upstream_dial_preserves_routing_metadata_and_shares_connection_ids() {
    use mahoro_core::mitm::MitmRuntime;
    use mahoro_mitm::ca::{RootCa, RootCaStore};
    use mahoro_mitm::interceptor::NoopInterceptor;
    use mahoro_rules::rule::RuleWrapper;
    use mahoro_rules::rule::parser::parse_rule_line;

    let (forced_addr, _forced_srv) = spawn_plain_http_origin("via-forced").await;
    let (src_addr, _src_srv) = spawn_plain_http_origin("via-src-rule").await;
    let (direct_addr, _direct_srv) = spawn_plain_http_origin("via-direct").await;

    let (forced_proxy, forced_dials, _) =
        RecordingProxy::new("FORCED", forced_addr, HashMap::new());
    let (src_proxy, src_dials, _) = RecordingProxy::new("BY_SRC", src_addr, HashMap::new());
    let (direct_proxy, direct_dials, _) =
        RecordingProxy::new("DIRECT", direct_addr, HashMap::new());

    let dialer = Arc::new(Dialer::new(DialOptions::default()));
    let resolver = Arc::new(DnsResolver::new(ResolverConfig::default()));
    let tunnel = Arc::new(Tunnel::new(
        TunnelMode::Rule,
        resolver,
        dialer,
        ConnectionManager::new(),
        None,
    ));
    tunnel.insert_proxy(Arc::new(forced_proxy));
    tunnel.insert_proxy(Arc::new(src_proxy));
    tunnel.insert_proxy(Arc::new(direct_proxy));
    tunnel.update_rules(vec![
        Arc::new(RuleWrapper::new(
            parse_rule_line("SRC-IP-CIDR,198.51.100.42/32,BY_SRC", None).unwrap(),
        )),
        Arc::new(RuleWrapper::new(
            parse_rule_line("MATCH,DIRECT", None).unwrap(),
        )),
    ]);

    let raw = RawConfig::default();
    let ca_store = Arc::new(RootCaStore::new(Arc::new(RootCa::generate().unwrap())));
    let mitm_matcher =
        Arc::new(HostPortMatcher::new(&["tls.test".to_owned()], &["443".to_owned()]).unwrap());
    let mitm_rt = Arc::new(
        MitmRuntime::from_config(
            &raw,
            mitm_matcher,
            ca_store,
            &tunnel,
            Arc::new(NoopInterceptor),
        )
        .unwrap(),
    );
    let plain_matcher =
        Arc::new(HostPortMatcher::new(&["plain.test".to_owned()], &["80".to_owned()]).unwrap());
    let http_rt = Arc::new(HttpEngineRuntime::with_shared_engine(
        plain_matcher,
        Arc::clone(mitm_rt.engine.http_engine()),
        DEFAULT_MAX_BODY_SIZE,
    ));

    // Shared HttpEngine allocates strictly disjoint monotonic connection IDs across TLS and plaintext.
    let id1 = mitm_rt.engine.next_connection_id();
    let id2 = http_rt.next_connection_id();
    let id3 = mitm_rt.engine.next_connection_id();
    assert_eq!((id1, id2, id3), (1, 2, 3));

    tunnel.set_mitm_runtime(Some(mitm_rt));
    tunnel.set_http_engine_runtime(Some(http_rt));

    // 1. Forced listener proxy (`special_proxy`) survives plaintext HTTP Engine interception.
    let mut forced_meta = tcp_metadata("plain.test", 80);
    forced_meta.inbound_type = InboundType::Http;
    forced_meta.special_proxy = "FORCED".to_owned();
    let forced_resp = run_raw_exchange(
        &tunnel,
        forced_meta,
        &[b"GET /forced HTTP/1.1\r\nHost: plain.test\r\nConnection: close\r\n\r\n"],
    )
    .await;
    assert!(
        String::from_utf8_lossy(&forced_resp).contains("via-forced"),
        "expected forced proxy, got: {}",
        String::from_utf8_lossy(&forced_resp)
    );
    assert_eq!(forced_dials.load(Ordering::SeqCst), 1);
    assert_eq!(direct_dials.load(Ordering::SeqCst), 0);

    // 2. Source-dependent routing (`SRC-IP-CIDR`) and `inbound_type` survive interception.
    let mut src_meta = tcp_metadata("plain.test", 80);
    src_meta.inbound_type = InboundType::Socks5;
    src_meta.src_ip = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)));
    let src_resp = run_raw_exchange(
        &tunnel,
        src_meta,
        &[b"GET /by-src HTTP/1.1\r\nHost: plain.test\r\nConnection: close\r\n\r\n"],
    )
    .await;
    assert!(
        String::from_utf8_lossy(&src_resp).contains("via-src-rule"),
        "expected SRC-IP-CIDR route, got: {}",
        String::from_utf8_lossy(&src_resp)
    );
    assert_eq!(src_dials.load(Ordering::SeqCst), 1);
    assert_eq!(direct_dials.load(Ordering::SeqCst), 0);
}
