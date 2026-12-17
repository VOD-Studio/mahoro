#![cfg(feature = "mitm")]

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mahoro_common::constant::TunnelMode;
use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_core::config::{RawConfig, RawMitm, parse_and_validate};
use mahoro_core::mitm::MitmRuntime;
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;
use mahoro_dns::fakeip::{DEFAULT_FAKEIP_RANGE_V4, FakeIpPool};
use mahoro_dns::hosts::HostsTable;
use mahoro_dns::resolver::{DnsResolver, ResolverConfig};
use mahoro_mitm::ca::{RootCa, RootCaStore};
use mahoro_mitm::interceptor::NoopInterceptor;
use mahoro_mitm::matcher::HostPortMatcher;
use mahoro_net::dialer::{DialOptions, Dialer};
use mahoro_outbound::adapter::{
    BoxFuture, BoxedStream, DelayHistory, DialContext, ProxyAdapter, ProxyType,
};
use mahoro_rules::rule::RuleWrapper;
use mahoro_rules::rule::parser::parse_rule_line;
use mahoro_tls::ca::{
    build_root_store, build_server_config, calculate_fingerprint, default_crypto_provider,
};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

struct OriginServer {
    addr: SocketAddr,
    cert_pem: String,
    fingerprint: String,
    _task: tokio::task::JoinHandle<()>,
}

impl Drop for OriginServer {
    fn drop(&mut self) {
        self._task.abort();
    }
}

async fn spawn_https_origin(sans: &[&str], body: &'static str) -> OriginServer {
    let cert_key = rcgen::generate_simple_self_signed(
        sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
    )
    .expect("generate self-signed origin cert");
    let cert_pem = cert_key.cert.pem();
    let key_pem = cert_key.signing_key.serialize_pem();
    let fingerprint = calculate_fingerprint(cert_key.cert.der().as_ref());
    let server_config = build_server_config(
        cert_pem.as_bytes(),
        key_pem.as_bytes(),
        vec![b"http/1.1".to_vec()],
    )
    .expect("build origin ServerConfig");
    let acceptor = TlsAcceptor::from(server_config);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind origin");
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
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = tls.write_all(response.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });

    OriginServer {
        addr,
        cert_pem,
        fingerprint,
        _task: task,
    }
}

fn tls_connector_trusting(ca_pem: &str) -> TlsConnector {
    let roots = build_root_store(true, &[ca_pem.to_owned()]).expect("build trust store");
    let mut config = ClientConfig::builder_with_provider(default_crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(config))
}

async fn https_get<IO>(stream: IO, sni: &str, trusted_ca_pem: &str) -> io::Result<(String, String)>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let connector = tls_connector_trusting(trusted_ca_pem);
    let server_name = ServerName::try_from(sni.to_owned()).expect("valid SNI");
    let mut tls = connector.connect(server_name, stream).await?;
    let peer_fp = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|cert| calculate_fingerprint(cert.as_ref()))
        .expect("server presented certificate");
    let req = format!("GET /hello HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n");
    tls.write_all(req.as_bytes()).await?;
    tls.flush().await?;
    let mut resp = Vec::new();
    let _ = tls.read_to_end(&mut resp).await?;
    Ok((peer_fp, String::from_utf8_lossy(&resp).into_owned()))
}

fn attach_mitm(
    tunnel: &Arc<Tunnel>,
    hostnames: &[&str],
    ports: &[&str],
    ca_store: Arc<RootCaStore>,
) {
    let matcher = Arc::new(HostPortMatcher::new(hostnames, ports).expect("valid matcher"));
    let raw = RawConfig {
        mitm: RawMitm {
            enable: true,
            skip_cert_verify: true,
            client_fingerprint: "none".to_owned(),
            ..RawMitm::default()
        },
        ..RawConfig::default()
    };
    let runtime =
        MitmRuntime::from_config(&raw, matcher, ca_store, tunnel, Arc::new(NoopInterceptor))
            .expect("build MitmRuntime");
    tunnel.set_mitm_runtime(Some(Arc::new(runtime)));
}

#[tokio::test]
async fn matched_tls_is_intercepted_via_duplex_and_tcp_stream() {
    let origin = spawn_https_origin(&["api.example.com"], "hello-origin").await;
    let ca = Arc::new(RootCa::generate().unwrap());
    let ca_store = Arc::new(RootCaStore::new(Arc::clone(&ca)));

    let tunnel = Arc::new(Tunnel::new(
        TunnelMode::Direct,
        Arc::new(DnsResolver::new(ResolverConfig::default())),
        Arc::new(Dialer::new(DialOptions::default())),
        ConnectionManager::new(),
        None,
    ));
    let port_str = origin.addr.port().to_string();
    attach_mitm(&tunnel, &["*.example.com"], &[&port_str], ca_store);

    // 1. Via Tunnel::handle_tcp (duplex stream)
    let (client, inbound) = tokio::io::duplex(64 * 1024);
    let meta = Metadata {
        network: Network::Tcp,
        inbound_type: InboundType::Http,
        host: "api.example.com".to_owned(),
        dst_ip: Some(origin.addr.ip()),
        dst_port: origin.addr.port(),
        ..Metadata::default()
    };
    let t = Arc::clone(&tunnel);
    let server = tokio::spawn(async move { t.handle_tcp(inbound, meta).await });
    let (peer_fp, resp) = timeout(
        Duration::from_secs(5),
        https_get(client, "api.example.com", ca.cert_pem()),
    )
    .await
    .expect("duplex MITM completed")
    .expect("TLS handshake trusted Root CA");
    let _ = timeout(Duration::from_secs(2), server).await;

    assert_ne!(
        peer_fp, origin.fingerprint,
        "expected Leaf Certificate, not origin cert"
    );
    assert!(resp.contains("200 OK"), "unexpected response: {resp}");
    assert!(resp.ends_with("hello-origin"), "unexpected body: {resp}");

    // 2. Via Tunnel::handle_tcp_stream (real TcpStream)
    let pair_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let pair_addr = pair_listener.local_addr().unwrap();
    let (client_tcp, accepted) =
        tokio::join!(TcpStream::connect(pair_addr), pair_listener.accept());
    let client_tcp = client_tcp.unwrap();
    let (inbound_tcp, _) = accepted.unwrap();
    let meta = Metadata {
        network: Network::Tcp,
        inbound_type: InboundType::Socks5,
        host: "api.example.com".to_owned(),
        dst_ip: Some(origin.addr.ip()),
        dst_port: origin.addr.port(),
        ..Metadata::default()
    };
    let t = Arc::clone(&tunnel);
    let server = tokio::spawn(async move { t.handle_tcp_stream(inbound_tcp, meta).await });
    let (peer_fp, resp) = timeout(
        Duration::from_secs(5),
        https_get(client_tcp, "api.example.com", ca.cert_pem()),
    )
    .await
    .expect("tcp_stream MITM completed")
    .expect("TLS handshake trusted Root CA");
    let _ = timeout(Duration::from_secs(2), server).await;

    assert_ne!(peer_fp, origin.fingerprint);
    assert!(resp.ends_with("hello-origin"), "unexpected body: {resp}");
}

#[tokio::test]
async fn sniffed_pure_ip_tls_replays_prefix_and_is_intercepted() {
    let origin = spawn_https_origin(&["sniffed.example.com"], "sniffed-ok").await;
    let yaml = format!(
        "mode: direct\nsniffer:\n  enable: true\n  parse-pure-ip: true\n  override-destination: false\n  sniff:\n    TLS:\n      ports: [{}]\n",
        origin.addr.port()
    );
    let validated = parse_and_validate(yaml.as_bytes()).expect("valid sniffer config");
    let tunnel = Tunnel::from_validated_config(&validated, None, ConnectionManager::new())
        .expect("build tunnel");
    let ca = Arc::new(RootCa::generate().unwrap());
    let port_str = origin.addr.port().to_string();
    attach_mitm(
        &tunnel,
        &["sniffed.example.com"],
        &[&port_str],
        Arc::new(RootCaStore::new(Arc::clone(&ca))),
    );

    let (client, inbound) = tokio::io::duplex(64 * 1024);
    let meta = Metadata {
        network: Network::Tcp,
        inbound_type: InboundType::Tun,
        host: String::new(),
        dst_ip: Some(origin.addr.ip()),
        dst_port: origin.addr.port(),
        ..Metadata::default()
    };
    let t = Arc::clone(&tunnel);
    let server = tokio::spawn(async move { t.handle_tcp(inbound, meta).await });
    let (peer_fp, resp) = timeout(
        Duration::from_secs(5),
        https_get(client, "sniffed.example.com", ca.cert_pem()),
    )
    .await
    .expect("sniffed MITM completed")
    .expect("TLS handshake trusted Root CA");
    let _ = timeout(Duration::from_secs(2), server).await;

    assert_ne!(peer_fp, origin.fingerprint);
    assert!(resp.ends_with("sniffed-ok"), "unexpected body: {resp}");
}

#[tokio::test]
async fn unmatched_excluded_and_non_matching_port_take_passthrough() {
    let origin = spawn_https_origin(
        &[
            "api.example.com",
            "excluded.example.com",
            "other.example.org",
        ],
        "passthrough-ok",
    )
    .await;
    let other_port_origin = spawn_https_origin(&["api.example.com"], "other-port-ok").await;

    let ca = Arc::new(RootCa::generate().unwrap());
    let tunnel = Arc::new(Tunnel::new(
        TunnelMode::Direct,
        Arc::new(DnsResolver::new(ResolverConfig::default())),
        Arc::new(Dialer::new(DialOptions::default())),
        ConnectionManager::new(),
        None,
    ));
    let port_str = origin.addr.port().to_string();
    attach_mitm(
        &tunnel,
        &["*.example.com", "-excluded.example.com"],
        &[&port_str],
        Arc::new(RootCaStore::new(Arc::clone(&ca))),
    );

    // 1. Unmatched host
    for (host, target, expected_body) in [
        ("other.example.org", &origin, "passthrough-ok"),
        ("excluded.example.com", &origin, "passthrough-ok"),
        ("api.example.com", &other_port_origin, "other-port-ok"),
    ] {
        let (client, inbound) = tokio::io::duplex(64 * 1024);
        let meta = Metadata {
            network: Network::Tcp,
            host: host.to_owned(),
            dst_ip: Some(target.addr.ip()),
            dst_port: target.addr.port(),
            ..Metadata::default()
        };
        let t = Arc::clone(&tunnel);
        let server = tokio::spawn(async move { t.handle_tcp(inbound, meta).await });
        let (peer_fp, resp) = timeout(
            Duration::from_secs(5),
            https_get(client, host, &target.cert_pem),
        )
        .await
        .expect("passthrough completed")
        .expect("client trusted origin cert directly");
        let _ = timeout(Duration::from_secs(2), server).await;

        assert_eq!(
            peer_fp, target.fingerprint,
            "host={host} must receive origin cert"
        );
        assert!(
            resp.ends_with(expected_body),
            "unexpected body for {host}: {resp}"
        );
    }

    // 2. MITM disabled via set_mitm_runtime(None)
    tunnel.set_mitm_runtime(None);
    let (client, inbound) = tokio::io::duplex(64 * 1024);
    let meta = Metadata {
        network: Network::Tcp,
        host: "api.example.com".to_owned(),
        dst_ip: Some(origin.addr.ip()),
        dst_port: origin.addr.port(),
        ..Metadata::default()
    };
    let t = Arc::clone(&tunnel);
    let server = tokio::spawn(async move { t.handle_tcp(inbound, meta).await });
    let (peer_fp, resp) = timeout(
        Duration::from_secs(5),
        https_get(client, "api.example.com", &origin.cert_pem),
    )
    .await
    .expect("disabled passthrough completed")
    .expect("client trusted origin cert directly");
    let _ = timeout(Duration::from_secs(2), server).await;
    assert_eq!(peer_fp, origin.fingerprint);
    assert!(resp.ends_with("passthrough-ok"));
}

#[tokio::test]
async fn upstream_routes_through_rules_fakeip_and_hosts_without_recursion() {
    struct CountingAdapter {
        name: String,
        target: SocketAddr,
        dials: AtomicUsize,
        all_skip_mitm: AtomicBool,
        seen_hosts: Mutex<Vec<(String, Option<IpAddr>)>>,
    }

    impl ProxyAdapter for CountingAdapter {
        fn name(&self) -> &str {
            &self.name
        }

        fn proxy_type(&self) -> ProxyType {
            ProxyType::Direct
        }

        fn support_udp(&self) -> bool {
            false
        }

        fn record_delay(&self, _: u16) {}

        fn delay_history(&self) -> Vec<DelayHistory> {
            Vec::new()
        }

        fn dial_tcp<'a>(
            &'a self,
            metadata: &'a Metadata,
            _: &'a DialContext,
        ) -> BoxFuture<'a, io::Result<BoxedStream>> {
            self.dials.fetch_add(1, Ordering::SeqCst);
            if !metadata.skip_mitm {
                self.all_skip_mitm.store(false, Ordering::SeqCst);
            }
            self.seen_hosts
                .lock()
                .unwrap()
                .push((metadata.host.clone(), metadata.dst_ip));
            let target = self.target;
            Box::pin(async move {
                let stream = TcpStream::connect(target).await?;
                Ok(Box::new(stream) as BoxedStream)
            })
        }
    }

    let origin = spawn_https_origin(
        &["api.example.com", "fake.example.com", "blocked.example.com"],
        "routed-ok",
    )
    .await;

    let fake_pool = Arc::new(FakeIpPool::new(DEFAULT_FAKEIP_RANGE_V4, 32).unwrap());
    let fake_ip = fake_pool.lookup("fake.example.com").unwrap();
    let mut hosts = HostsTable::new(false);
    hosts.insert_str("fake.example.com", "127.0.0.1").unwrap();

    let resolver = Arc::new(DnsResolver::new(ResolverConfig {
        fakeip_v4: Some(fake_pool),
        hosts: Arc::new(hosts),
        use_hosts: true,
        ..Default::default()
    }));
    let tunnel = Arc::new(Tunnel::new(
        TunnelMode::Rule,
        resolver,
        Arc::new(Dialer::new(DialOptions::default())),
        ConnectionManager::new(),
        None,
    ));

    let adapter = Arc::new(CountingAdapter {
        name: "COUNTING".to_owned(),
        target: origin.addr,
        dials: AtomicUsize::new(0),
        all_skip_mitm: AtomicBool::new(true),
        seen_hosts: Mutex::new(Vec::new()),
    });
    tunnel.insert_proxy(adapter.clone());
    tunnel.update_rules(vec![
        Arc::new(RuleWrapper::new(
            parse_rule_line("DOMAIN,blocked.example.com,REJECT", None).unwrap(),
        )),
        Arc::new(RuleWrapper::new(
            parse_rule_line("DOMAIN,api.example.com,COUNTING", None).unwrap(),
        )),
        Arc::new(RuleWrapper::new(
            parse_rule_line("DOMAIN,fake.example.com,COUNTING", None).unwrap(),
        )),
        Arc::new(RuleWrapper::new(
            parse_rule_line("MATCH,DIRECT", None).unwrap(),
        )),
    ]);

    let ca = Arc::new(RootCa::generate().unwrap());
    let port_str = origin.addr.port().to_string();
    attach_mitm(
        &tunnel,
        &["*.example.com"],
        &[&port_str],
        Arc::new(RootCaStore::new(Arc::clone(&ca))),
    );

    // 1. Routed via COUNTING adapter with skip_mitm = true
    let (client, inbound) = tokio::io::duplex(64 * 1024);
    let meta = Metadata {
        network: Network::Tcp,
        host: "api.example.com".to_owned(),
        dst_ip: Some(origin.addr.ip()),
        dst_port: origin.addr.port(),
        ..Metadata::default()
    };
    let t = Arc::clone(&tunnel);
    let server = tokio::spawn(async move { t.handle_tcp(inbound, meta).await });
    let (peer_fp, resp) = timeout(
        Duration::from_secs(5),
        https_get(client, "api.example.com", ca.cert_pem()),
    )
    .await
    .unwrap()
    .unwrap();
    let _ = timeout(Duration::from_secs(2), server).await;
    assert_ne!(peer_fp, origin.fingerprint);
    assert!(resp.ends_with("routed-ok"));
    assert_eq!(adapter.dials.load(Ordering::SeqCst), 1);
    assert!(adapter.all_skip_mitm.load(Ordering::SeqCst));

    // 2. REJECT rule returns 502 Bad Gateway from HTTP Engine without dialing COUNTING
    let (client, inbound) = tokio::io::duplex(64 * 1024);
    let meta = Metadata {
        network: Network::Tcp,
        host: "blocked.example.com".to_owned(),
        dst_ip: Some(origin.addr.ip()),
        dst_port: origin.addr.port(),
        ..Metadata::default()
    };
    let t = Arc::clone(&tunnel);
    let server = tokio::spawn(async move { t.handle_tcp(inbound, meta).await });
    let (peer_fp, resp) = timeout(
        Duration::from_secs(5),
        https_get(client, "blocked.example.com", ca.cert_pem()),
    )
    .await
    .unwrap()
    .unwrap();
    let _ = timeout(Duration::from_secs(2), server).await;
    assert_ne!(peer_fp, origin.fingerprint);
    assert!(resp.contains("502"), "expected 502 for REJECT, got: {resp}");
    assert_eq!(adapter.dials.load(Ordering::SeqCst), 1);

    // 3. FakeIP reverse-mapped -> intercepted -> hosts override -> COUNTING
    let (client, inbound) = tokio::io::duplex(64 * 1024);
    let meta = Metadata {
        network: Network::Tcp,
        host: String::new(),
        dst_ip: Some(fake_ip),
        dst_port: origin.addr.port(),
        ..Metadata::default()
    };
    let t = Arc::clone(&tunnel);
    let server = tokio::spawn(async move { t.handle_tcp(inbound, meta).await });
    let (peer_fp, resp) = timeout(
        Duration::from_secs(5),
        https_get(client, "fake.example.com", ca.cert_pem()),
    )
    .await
    .unwrap()
    .unwrap();
    let _ = timeout(Duration::from_secs(2), server).await;
    assert_ne!(peer_fp, origin.fingerprint);
    assert!(resp.ends_with("routed-ok"));
    assert_eq!(adapter.dials.load(Ordering::SeqCst), 2);
    assert!(adapter.all_skip_mitm.load(Ordering::SeqCst));
    let seen = adapter.seen_hosts.lock().unwrap().clone();
    assert_eq!(
        seen[0],
        ("api.example.com".to_owned(), Some(origin.addr.ip()))
    );
    // hosts override resolves fake.example.com -> 127.0.0.1 and clears host via Metadata::pure()
    assert_eq!(
        seen[1],
        (String::new(), Some(IpAddr::V4(Ipv4Addr::LOCALHOST)))
    );

    // 4. Direct handle_tcp with skip_mitm = true bypasses MITM (even for matched host)
    let (client, inbound) = tokio::io::duplex(64 * 1024);
    let meta = Metadata {
        network: Network::Tcp,
        host: "api.example.com".to_owned(),
        dst_ip: Some(origin.addr.ip()),
        dst_port: origin.addr.port(),
        skip_mitm: true,
        ..Metadata::default()
    };
    let t = Arc::clone(&tunnel);
    let server = tokio::spawn(async move { t.handle_tcp(inbound, meta).await });
    let (peer_fp, resp) = timeout(
        Duration::from_secs(5),
        https_get(client, "api.example.com", &origin.cert_pem),
    )
    .await
    .unwrap()
    .unwrap();
    let _ = timeout(Duration::from_secs(2), server).await;
    assert_eq!(
        peer_fp, origin.fingerprint,
        "skip_mitm=true must bypass MITM"
    );
    assert!(resp.ends_with("routed-ok"));

    // 5. No Arc cycle between Tunnel and MitmRuntime
    let weak = Arc::downgrade(&tunnel);
    drop(tunnel);
    assert!(
        weak.upgrade().is_none(),
        "Tunnel must not leak due to Arc cycle"
    );
}

#[tokio::test]
async fn replacing_root_ca_flushes_cached_leaf_certificates() {
    let origin = spawn_https_origin(&["rotate.example.com"], "rotated-ok").await;
    let ca1 = Arc::new(RootCa::generate().unwrap());
    let ca2 = Arc::new(RootCa::generate().unwrap());
    let ca_store = Arc::new(RootCaStore::new(Arc::clone(&ca1)));

    let tunnel = Arc::new(Tunnel::new(
        TunnelMode::Direct,
        Arc::new(DnsResolver::new(ResolverConfig::default())),
        Arc::new(Dialer::new(DialOptions::default())),
        ConnectionManager::new(),
        None,
    ));
    let port_str = origin.addr.port().to_string();
    attach_mitm(
        &tunnel,
        &["rotate.example.com"],
        &[&port_str],
        Arc::clone(&ca_store),
    );

    // Handshake under CA 1
    let (client, inbound) = tokio::io::duplex(64 * 1024);
    let meta = Metadata {
        network: Network::Tcp,
        host: "rotate.example.com".to_owned(),
        dst_ip: Some(origin.addr.ip()),
        dst_port: origin.addr.port(),
        ..Metadata::default()
    };
    let t = Arc::clone(&tunnel);
    let server = tokio::spawn(async move { t.handle_tcp(inbound, meta).await });
    let (fp1, _) = timeout(
        Duration::from_secs(5),
        https_get(client, "rotate.example.com", ca1.cert_pem()),
    )
    .await
    .unwrap()
    .unwrap();
    let _ = timeout(Duration::from_secs(2), server).await;

    // Rotate Root CA to CA 2
    assert!(ca_store.replace(Arc::clone(&ca2)).is_some());

    // Handshake trusting CA 1 now fails
    let (client, inbound) = tokio::io::duplex(64 * 1024);
    let meta = Metadata {
        network: Network::Tcp,
        host: "rotate.example.com".to_owned(),
        dst_ip: Some(origin.addr.ip()),
        dst_port: origin.addr.port(),
        ..Metadata::default()
    };
    let t = Arc::clone(&tunnel);
    let server = tokio::spawn(async move { t.handle_tcp(inbound, meta).await });
    let old_ca_result = timeout(
        Duration::from_secs(5),
        https_get(client, "rotate.example.com", ca1.cert_pem()),
    )
    .await
    .unwrap();
    let _ = timeout(Duration::from_secs(2), server).await;
    assert!(
        old_ca_result.is_err(),
        "old Root CA must no longer verify rotated leaf cert"
    );

    // Handshake trusting CA 2 succeeds with a freshly minted Leaf Certificate
    let (client, inbound) = tokio::io::duplex(64 * 1024);
    let meta = Metadata {
        network: Network::Tcp,
        host: "rotate.example.com".to_owned(),
        dst_ip: Some(origin.addr.ip()),
        dst_port: origin.addr.port(),
        ..Metadata::default()
    };
    let t = Arc::clone(&tunnel);
    let server = tokio::spawn(async move { t.handle_tcp(inbound, meta).await });
    let (fp2, resp) = timeout(
        Duration::from_secs(5),
        https_get(client, "rotate.example.com", ca2.cert_pem()),
    )
    .await
    .unwrap()
    .unwrap();
    let _ = timeout(Duration::from_secs(2), server).await;
    assert_ne!(fp1, fp2);
    assert!(resp.ends_with("rotated-ok"));
}
