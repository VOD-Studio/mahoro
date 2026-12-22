#![cfg(feature = "mitm")]

mod mitm_support;

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use mahoro_common::constant::{LogLevel, TunnelMode};
use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_core::config::{RawConfig, RawMitm};
use mahoro_core::mitm::MitmRuntime;
use mahoro_core::tunnel::Tunnel;
use mahoro_mitm::ca::{RootCa, RootCaStore};
use mahoro_mitm::interceptor::NoopInterceptor;
use mahoro_mitm::matcher::HostPortMatcher;
use mahoro_mitm::pinning::PinningConfig;
use mahoro_outbound::adapter::{
    BoxFuture, BoxedStream, DelayHistory, DialContext, ProxyAdapter, ProxyType,
};
use mahoro_rules::rule::RuleWrapper;
use mahoro_rules::rule::parser::parse_rule_line;
use mitm_support::{https_get, new_tunnel, spawn_https_origin};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

async fn request_via_duplex(
    tunnel: &Arc<Tunnel>,
    src_ip: IpAddr,
    src_port: u16,
    host: &str,
    dst: SocketAddr,
    trusted_ca_pem: &str,
) -> io::Result<(String, String)> {
    let (client, inbound) = tokio::io::duplex(64 * 1024);
    let meta = Metadata {
        network: Network::Tcp,
        inbound_type: InboundType::Http,
        src_ip: Some(src_ip),
        src_port,
        host: host.to_owned(),
        dst_ip: Some(dst.ip()),
        dst_port: dst.port(),
        ..Metadata::default()
    };
    let t = Arc::clone(tunnel);
    let server = tokio::spawn(async move { t.handle_tcp(inbound, meta).await });
    let result = timeout(
        Duration::from_secs(5),
        https_get(client, host, "/", trusted_ca_pem),
    )
    .await
    .expect("client TLS request timed out");
    let _ = timeout(Duration::from_secs(2), server)
        .await
        .expect("server handle_tcp timed out");
    result
}

async fn request_via_tcp(
    tunnel: &Arc<Tunnel>,
    src_ip: IpAddr,
    host: &str,
    dst: SocketAddr,
    trusted_ca_pem: &str,
) -> io::Result<(String, String)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let pair_addr = listener.local_addr().unwrap();
    let (client, accepted) = tokio::join!(TcpStream::connect(pair_addr), listener.accept());
    let client = client.unwrap();
    let (inbound, _) = accepted.unwrap();
    let meta = Metadata {
        network: Network::Tcp,
        inbound_type: InboundType::Socks5,
        src_ip: Some(src_ip),
        src_port: 44444,
        host: host.to_owned(),
        dst_ip: Some(dst.ip()),
        dst_port: dst.port(),
        ..Metadata::default()
    };
    let t = Arc::clone(tunnel);
    let server = tokio::spawn(async move { t.handle_tcp_stream(inbound, meta).await });
    let result = timeout(
        Duration::from_secs(5),
        https_get(client, host, "/", trusted_ca_pem),
    )
    .await
    .expect("client TCP TLS request timed out");
    let _ = timeout(Duration::from_secs(2), server)
        .await
        .expect("server handle_tcp_stream timed out");
    result
}

fn attach_mitm_with_pinning(
    tunnel: &Arc<Tunnel>,
    hostnames: &[&str],
    port: u16,
    ca_store: Arc<RootCaStore>,
    pinning: PinningConfig,
) -> Arc<MitmRuntime> {
    let port_str = port.to_string();
    let matcher = Arc::new(HostPortMatcher::new(hostnames, &[port_str]).expect("valid matcher"));
    let raw = RawConfig {
        mitm: RawMitm {
            enable: true,
            skip_cert_verify: true,
            client_fingerprint: "none".to_owned(),
            auto_bypass_on_pinning: pinning.auto_bypass,
            ..RawMitm::default()
        },
        ..RawConfig::default()
    };
    let runtime = Arc::new(
        MitmRuntime::from_config_with_pinning(
            &raw,
            matcher,
            ca_store,
            tunnel,
            Arc::new(NoopInterceptor),
            pinning,
        )
        .expect("build MitmRuntime"),
    );
    tunnel.set_mitm_runtime(Some(Arc::clone(&runtime)));
    runtime
}

struct CountingAdapter {
    name: String,
    target: SocketAddr,
    dials: AtomicUsize,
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
        _: &'a Metadata,
        _: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        self.dials.fetch_add(1, Ordering::SeqCst);
        let target = self.target;
        Box::pin(async move {
            let stream = TcpStream::connect(target).await?;
            Ok(Box::new(stream) as BoxedStream)
        })
    }
}

#[tokio::test]
async fn disabled_auto_bypass_logs_and_records_without_bypassing() {
    let origin = spawn_https_origin(&["pinned.example.com"], "origin-body").await;
    let ca = Arc::new(RootCa::generate().unwrap());
    let tunnel = new_tunnel(TunnelMode::Direct);
    let (log_tx, mut log_rx) = mpsc::channel(32);
    tunnel.set_outbound_logger(log_tx);

    let runtime = attach_mitm_with_pinning(
        &tunnel,
        &["pinned.example.com"],
        origin.addr.port(),
        Arc::new(RootCaStore::new(Arc::clone(&ca))),
        PinningConfig::default(),
    );
    assert!(!runtime.auto_bypass_on_pinning);

    let client = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10));
    for _ in 0..3 {
        let res = request_via_duplex(
            &tunnel,
            client,
            12345,
            "pinned.example.com",
            origin.addr,
            &origin.cert_pem,
        )
        .await;
        assert!(res.is_err(), "untrusted Leaf Certificate must be rejected");
    }
    let tcp_res = request_via_tcp(
        &tunnel,
        client,
        "pinned.example.com",
        origin.addr,
        &origin.cert_pem,
    )
    .await;
    assert!(tcp_res.is_err(), "TCP stream must also be rejected");

    let events = runtime.pinning.recent_events();
    assert_eq!(events.len(), 4);
    for event in &events {
        assert_eq!(event.client_ip, Some(client));
        assert_eq!(event.host, "pinned.example.com");
        assert_eq!(event.alert, "unknown_ca");
        assert!(!event.bypass_activated);
    }

    assert!(runtime.pinning.active_bypasses().is_empty());
    assert!(runtime.should_intercept(
        Some(client),
        "pinned.example.com",
        Some(origin.addr.ip()),
        origin.addr.port(),
    ));

    let mut warnings = Vec::new();
    while let Ok(entry) = log_rx.try_recv() {
        warnings.push(entry);
    }
    assert_eq!(warnings.len(), 4);
    for (level, msg) in warnings {
        assert_eq!(level, LogLevel::Warning);
        assert!(msg.contains("ssl pinning detected"), "msg={msg}");
        assert!(msg.contains("client=10.0.0.10"), "msg={msg}");
        assert!(msg.contains("host=pinned.example.com"), "msg={msg}");
        assert!(msg.contains("alert=unknown_ca"), "msg={msg}");
        assert!(msg.contains("bypass_activated=false"), "msg={msg}");
    }
}

#[tokio::test]
async fn opt_in_auto_bypass_is_client_scoped_preserves_routing_and_resumes_after_ttl() {
    let origin = spawn_https_origin(
        &["pinned.example.com", "blocked.example.com"],
        "origin-secret",
    )
    .await;
    let ca = Arc::new(RootCa::generate().unwrap());
    let tunnel = new_tunnel(TunnelMode::Rule);

    let adapter = Arc::new(CountingAdapter {
        name: "COUNTING".to_owned(),
        target: origin.addr,
        dials: AtomicUsize::new(0),
    });
    tunnel.insert_proxy(adapter.clone());
    tunnel.update_rules(vec![
        Arc::new(RuleWrapper::new(
            parse_rule_line("DOMAIN,blocked.example.com,REJECT", None).unwrap(),
        )),
        Arc::new(RuleWrapper::new(
            parse_rule_line("DOMAIN,pinned.example.com,COUNTING", None).unwrap(),
        )),
        Arc::new(RuleWrapper::new(
            parse_rule_line("MATCH,DIRECT", None).unwrap(),
        )),
    ]);

    let runtime = attach_mitm_with_pinning(
        &tunnel,
        &["*.example.com"],
        origin.addr.port(),
        Arc::new(RootCaStore::new(Arc::clone(&ca))),
        PinningConfig {
            auto_bypass: true,
            threshold: 2,
            failure_window: Duration::from_secs(60),
            bypass_ttl: Duration::from_millis(150),
            ..PinningConfig::default()
        },
    );

    let client_a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let client_b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    // Client A (with src_port == 0) rejects the Leaf Certificate twice.
    for attempt in 1..=2 {
        let res = request_via_duplex(
            &tunnel,
            client_a,
            0,
            "pinned.example.com",
            origin.addr,
            &origin.cert_pem,
        )
        .await;
        assert!(res.is_err(), "attempt {attempt} should fail TLS handshake");
    }

    let events = runtime.pinning.recent_events();
    assert_eq!(events.len(), 2);
    assert!(events[0].bypass_activated);
    assert!(!events[1].bypass_activated);

    assert!(runtime.is_pinning_bypassed(
        Some(client_a),
        "pinned.example.com",
        Some(origin.addr.ip()),
    ));
    assert!(!runtime.should_intercept(
        Some(client_a),
        "pinned.example.com",
        Some(origin.addr.ip()),
        origin.addr.port(),
    ));
    assert_eq!(
        adapter.dials.load(Ordering::SeqCst),
        0,
        "pre-dial rejections must not have dialed upstream"
    );

    // 3rd connection from client A falls back to Passthrough, sees origin cert, and routes via COUNTING.
    let (fp_a, resp_a) = request_via_duplex(
        &tunnel,
        client_a,
        0,
        "pinned.example.com",
        origin.addr,
        &origin.cert_pem,
    )
    .await
    .expect("bypassed client A should connect via Passthrough");
    assert_eq!(fp_a, origin.fingerprint);
    assert!(resp_a.ends_with("origin-secret"));
    assert_eq!(adapter.dials.load(Ordering::SeqCst), 1);

    // While client A is bypassed, client B is still intercepted and sees Mahoro's Leaf Certificate.
    let (fp_b, resp_b) = request_via_duplex(
        &tunnel,
        client_b,
        50000,
        "pinned.example.com",
        origin.addr,
        ca.cert_pem(),
    )
    .await
    .expect("client B trusting Root CA should be intercepted");
    assert_ne!(fp_b, origin.fingerprint);
    assert!(resp_b.ends_with("origin-secret"));
    assert_eq!(adapter.dials.load(Ordering::SeqCst), 2);

    // After TTL expires, client A is intercepted again.
    sleep(Duration::from_millis(180)).await;
    assert!(!runtime.is_pinning_bypassed(
        Some(client_a),
        "pinned.example.com",
        Some(origin.addr.ip()),
    ));
    let after_ttl = request_via_duplex(
        &tunnel,
        client_a,
        0,
        "pinned.example.com",
        origin.addr,
        &origin.cert_pem,
    )
    .await;
    assert!(
        after_ttl.is_err(),
        "client A must be intercepted again after TTL expires"
    );

    // Verify REJECT routing rule still applies after Pinning Bypass activates.
    for _ in 0..2 {
        let _ = request_via_duplex(
            &tunnel,
            client_a,
            0,
            "blocked.example.com",
            origin.addr,
            &origin.cert_pem,
        )
        .await;
    }
    assert!(runtime.is_pinning_bypassed(
        Some(client_a),
        "blocked.example.com",
        Some(origin.addr.ip()),
    ));
    let rejected = request_via_duplex(
        &tunnel,
        client_a,
        0,
        "blocked.example.com",
        origin.addr,
        &origin.cert_pem,
    )
    .await;
    assert!(
        rejected.is_err(),
        "REJECT rule must still drop bypassed flow"
    );
    assert_eq!(adapter.dials.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn config_reload_clears_transient_pinning_bypass_without_arc_cycle() {
    let origin = spawn_https_origin(&["reload.example.com"], "reload-ok").await;
    let ca = Arc::new(RootCa::generate().unwrap());
    let ca_store = Arc::new(RootCaStore::new(Arc::clone(&ca)));
    let tunnel = new_tunnel(TunnelMode::Direct);

    let runtime_v1 = attach_mitm_with_pinning(
        &tunnel,
        &["reload.example.com"],
        origin.addr.port(),
        Arc::clone(&ca_store),
        PinningConfig {
            auto_bypass: true,
            threshold: 1,
            bypass_ttl: Duration::from_secs(600),
            ..PinningConfig::default()
        },
    );
    let weak_v1 = Arc::downgrade(&runtime_v1);
    let client = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));

    assert!(
        request_via_duplex(
            &tunnel,
            client,
            1000,
            "reload.example.com",
            origin.addr,
            &origin.cert_pem,
        )
        .await
        .is_err()
    );
    assert!(runtime_v1.is_pinning_bypassed(
        Some(client),
        "reload.example.com",
        Some(origin.addr.ip()),
    ));
    let (fp_bypass, _) = request_via_duplex(
        &tunnel,
        client,
        1000,
        "reload.example.com",
        origin.addr,
        &origin.cert_pem,
    )
    .await
    .expect("bypassed before reload");
    assert_eq!(fp_bypass, origin.fingerprint);

    // Simulate reload by attaching a fresh MitmRuntime.
    let runtime_v2 = attach_mitm_with_pinning(
        &tunnel,
        &["reload.example.com"],
        origin.addr.port(),
        ca_store,
        PinningConfig {
            auto_bypass: true,
            threshold: 1,
            bypass_ttl: Duration::from_secs(600),
            ..PinningConfig::default()
        },
    );
    drop(runtime_v1);
    assert!(
        weak_v1.upgrade().is_none(),
        "replaced MitmRuntime must drop with no Arc cycle"
    );
    assert!(!runtime_v2.is_pinning_bypassed(
        Some(client),
        "reload.example.com",
        Some(origin.addr.ip()),
    ));

    let (fp_after_reload, _) = request_via_duplex(
        &tunnel,
        client,
        1000,
        "reload.example.com",
        origin.addr,
        ca.cert_pem(),
    )
    .await
    .expect("client trusting Root CA should be intercepted after reload");
    assert_ne!(fp_after_reload, origin.fingerprint);

    // Clearing runtime drops runtime_v2 and leaves tunnel with strong_count == 1.
    tunnel.set_mitm_runtime(None);
    drop(runtime_v2);
    assert_eq!(Arc::strong_count(&tunnel), 1);
}
