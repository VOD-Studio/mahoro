//! End-to-end tests for opt-in, bounded per-connection decision tracing (#44).

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::{RData, Record};
use hickory_proto::serialize::binary::BinEncodable;
use mahoro_api::{ConfigChange, ConfigRuntime, Controller, RunningConfig};
use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_core::cache::CacheStore;
use mahoro_core::config::{RawConfig, parse_and_validate, parse_and_validate_at};
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;
use mahoro_core::udp::{SocksAddr, UdpPacket, UdpSessionLifetime};
use mahoro_dns::resolver::DnsError;
use mahoro_outbound::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DialContext, ProxyAdapter, ProxyType,
    TrackedDatagram,
};
use mahoro_outbound::group::{GroupMeta, SelectorGroup};
use mahoro_outbound::outbound::DirectAdapter;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Notify, mpsc};
use tower::ServiceExt;

struct TestRuntime(RwLock<RunningConfig>);

impl TestRuntime {
    fn new(raw: RawConfig, tunnel: Arc<Tunnel>) -> Arc<Self> {
        Arc::new(Self(RwLock::new(RunningConfig {
            raw: Arc::new(raw),
            tunnel,
        })))
    }
}

impl ConfigRuntime for TestRuntime {
    fn current(&self) -> RunningConfig {
        self.0.read().unwrap().clone()
    }

    fn apply(&self, _change: ConfigChange) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
}

async fn api_request(
    router: &axum::Router,
    method: Method,
    uri: &str,
    auth: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(auth) = auth {
        builder = builder.header(header::AUTHORIZATION, auth);
    }
    let body = match body {
        Some(val) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&val).unwrap())
        }
        None => Body::empty(),
    };
    let resp = router
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let parsed = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, parsed)
}

async fn spawn_tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = socket.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if socket.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_udp_echo() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..n], peer).await;
        }
    });
    addr
}

async fn spawn_udp_dns_server(answer_ip: std::net::Ipv4Addr) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            let Ok(req) = Message::from_vec(&buf[..n]) else {
                continue;
            };
            let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
            resp.metadata.response_code = ResponseCode::NoError;
            for query in &req.queries {
                resp.add_query(query.clone());
                if query.query_type() == hickory_proto::rr::RecordType::A {
                    resp.add_answer(Record::from_rdata(
                        query.name().clone(),
                        60,
                        RData::A(answer_ip.into()),
                    ));
                }
            }
            if let Ok(wire) = resp.to_bytes() {
                let _ = socket.send_to(&wire, peer).await;
            }
        }
    });
    addr
}

/// Outbound adapter connecting directly to a fixed loopback TCP/UDP peer (simulating a proxy hop).
struct FixedPeerAdapter {
    name: String,
    tcp_target: SocketAddr,
    udp_target: Option<SocketAddr>,
}

impl FixedPeerAdapter {
    fn tcp(name: &str, target: SocketAddr) -> Arc<Self> {
        Arc::new(Self {
            name: name.to_owned(),
            tcp_target: target,
            udp_target: None,
        })
    }

    fn udp(name: &str, target: SocketAddr) -> Arc<Self> {
        Arc::new(Self {
            name: name.to_owned(),
            tcp_target: target,
            udp_target: Some(target),
        })
    }
}

struct LoopbackDatagram {
    socket: Arc<UdpSocket>,
    target: SocketAddr,
}

impl DatagramSocket for LoopbackDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        _target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move { self.socket.send_to(payload, self.target).await })
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move { self.socket.recv_from(buffer).await })
    }
}

impl ProxyAdapter for FixedPeerAdapter {
    fn name(&self) -> &str {
        &self.name
    }
    fn proxy_type(&self) -> ProxyType {
        ProxyType::Socks5
    }
    fn support_udp(&self) -> bool {
        self.udp_target.is_some()
    }
    fn dial_tcp<'a>(
        &'a self,
        _metadata: &'a Metadata,
        _ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let stream = TcpStream::connect(self.tcp_target).await?;
            Ok(Box::new(stream) as BoxedStream)
        })
    }
    fn dial_datagram<'a>(
        &'a self,
        _metadata: &'a Metadata,
        _ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            let target = self
                .udp_target
                .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "no udp target"))?;
            let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
            Ok(TrackedDatagram {
                socket: Box::new(LoopbackDatagram { socket, target }),
                destination: target,
                destination_is_resolved: true,
                resolution: Default::default(),
                chain: vec![self.name.clone()],
                provider_chain: vec![String::new()],
                remote_destination: target.to_string(),
            })
        })
    }
    fn record_delay(&self, _delay_ms: u16) {}
    fn delay_history(&self) -> Vec<DelayHistory> {
        Vec::new()
    }
}

/// Outbound adapter that always fails immediately with a permanent error containing secret fixtures.
struct PermanentFailAdapter {
    name: String,
    error_message: String,
}

impl PermanentFailAdapter {
    fn new(name: &str, error_message: &str) -> Arc<Self> {
        Arc::new(Self {
            name: name.to_owned(),
            error_message: error_message.to_owned(),
        })
    }
}

impl ProxyAdapter for PermanentFailAdapter {
    fn name(&self) -> &str {
        &self.name
    }
    fn proxy_type(&self) -> ProxyType {
        ProxyType::Http
    }
    fn support_udp(&self) -> bool {
        true
    }
    fn dial_tcp<'a>(
        &'a self,
        _metadata: &'a Metadata,
        _ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            Err(io::Error::other(DnsError::NoAddresses(
                self.error_message.clone(),
            )))
        })
    }
    fn dial_datagram<'a>(
        &'a self,
        _metadata: &'a Metadata,
        _ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            Err(io::Error::other(DnsError::NoAddresses(
                self.error_message.clone(),
            )))
        })
    }
    fn record_delay(&self, _delay_ms: u16) {}
    fn delay_history(&self) -> Vec<DelayHistory> {
        Vec::new()
    }
}

#[tokio::test]
async fn disabled_by_default_preserves_connections_configs_and_zero_trace_retention() {
    let echo_addr = spawn_tcp_echo().await;
    let home = tempfile::tempdir().unwrap();
    let cache = Arc::new(CacheStore::open(home.path().join("mahoro-cache.redb")).unwrap());
    let cfg = parse_and_validate(b"secret: compat-secret\nmode: rule\nrules:\n  - MATCH,DIRECT\n")
        .unwrap();
    let stats = ConnectionManager::new();
    let tunnel =
        Tunnel::from_validated_config(&cfg, Some(Arc::clone(&cache)), Arc::clone(&stats)).unwrap();
    assert!(!stats.traces().is_enabled());

    let runtime = TestRuntime::new(cfg.raw.clone(), Arc::clone(&tunnel));
    let router = Controller::new(runtime).router();
    let auth = Some("Bearer compat-secret");

    // /configs omits connection-trace by default (ADR-002).
    let (status, configs) = api_request(&router, Method::GET, "/configs", auth, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(configs.get("connection-trace").is_none());

    // Open a live TCP connection while tracing is OFF.
    let (mut client, server) = tokio::io::duplex(4096);
    let meta = Metadata {
        network: Network::Tcp,
        inbound_type: InboundType::Socks5,
        dst_ip: Some(echo_addr.ip()),
        dst_port: echo_addr.port(),
        ..Default::default()
    };
    let t = Arc::clone(&tunnel);
    let relay = tokio::spawn(async move { t.handle_tcp(server, meta).await });
    client.write_all(b"ping").await.unwrap();
    let mut reply = [0u8; 4];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ping");

    // Existing /connections JSON stays strictly Mihomo-compatible.
    let (status, conns) = api_request(&router, Method::GET, "/connections", auth, None).await;
    assert_eq!(status, StatusCode::OK);
    let rows = conns["connections"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    let conn_obj = rows[0].as_object().unwrap();
    for forbidden in ["trace", "events", "terminal", "omitted_events"] {
        assert!(!conn_obj.contains_key(forbidden));
    }
    let conn_id = rows[0]["id"].as_str().unwrap().to_owned();

    // Connection deletion still works identically.
    let (status, _) = api_request(
        &router,
        Method::DELETE,
        &format!("/connections/{conn_id}"),
        auth,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    relay.await.unwrap().unwrap();

    // Disabled path retained zero trace flows and zero bytes.
    let (status, list) = api_request(&router, Method::GET, "/mahoro/traces", auth, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["enabled"], false);
    assert_eq!(list["retained_flows"], 0);
    assert_eq!(list["total_bytes"], 0);
    assert_eq!(list["traces"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn auth_denial_and_local_ipc_access_control() {
    let cfg = parse_and_validate(b"secret: top-secret\n").unwrap();
    let tunnel = Tunnel::from_validated_config(&cfg, None, ConnectionManager::new()).unwrap();
    let runtime = TestRuntime::new(cfg.raw.clone(), Arc::clone(&tunnel));
    let tcp_router = Controller::new(Arc::clone(&runtime) as Arc<dyn ConfigRuntime>).router();

    // 1. TCP controller with secret denies missing auth, wrong bearer, and query ?token= on HTTP.
    for (method, path) in [
        (Method::GET, "/mahoro/traces/state"),
        (Method::PATCH, "/mahoro/traces/state"),
        (Method::GET, "/mahoro/traces"),
        (Method::DELETE, "/mahoro/traces"),
        (Method::GET, "/mahoro/traces/does-not-exist"),
        (Method::DELETE, "/mahoro/traces/does-not-exist"),
        (Method::GET, "/mahoro/traces?token=top-secret"),
        (Method::GET, "/mahoro/traces/state?token=top-secret"),
    ] {
        let (status, _) = api_request(&tcp_router, method.clone(), path, None, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "no auth: {method} {path}");
        let (status, _) = api_request(
            &tcp_router,
            method.clone(),
            path,
            Some("Bearer wrong-secret"),
            None,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "wrong auth: {method} {path}"
        );
    }

    // Valid Bearer succeeds.
    let (status, state) = api_request(
        &tcp_router,
        Method::GET,
        "/mahoro/traces/state",
        Some("Bearer top-secret"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(state["enabled"], false);

    // 2. TCP controller with empty secret refuses unauthenticated access with 403 Forbidden.
    let empty_cfg = parse_and_validate(b"mode: rule\n").unwrap();
    let empty_tunnel =
        Tunnel::from_validated_config(&empty_cfg, None, ConnectionManager::new()).unwrap();
    let empty_runtime = TestRuntime::new(empty_cfg.raw.clone(), Arc::clone(&empty_tunnel));
    let unauth_tcp_router =
        Controller::new(Arc::clone(&empty_runtime) as Arc<dyn ConfigRuntime>).router();
    for (method, path) in [
        (Method::GET, "/mahoro/traces/state"),
        (Method::PATCH, "/mahoro/traces/state"),
        (Method::GET, "/mahoro/traces"),
        (Method::DELETE, "/mahoro/traces"),
        (Method::GET, "/mahoro/traces/some-id"),
        (Method::DELETE, "/mahoro/traces/some-id"),
    ] {
        let (status, _) = api_request(&unauth_tcp_router, method.clone(), path, None, None).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "empty secret TCP must deny: {method} {path}"
        );
    }

    // 3. OS-authenticated local IPC router succeeds even when secret is empty.
    let local_router = Controller::new(empty_runtime).local_router_with_config(&empty_cfg.raw);
    let (status, state) = api_request(
        &local_router,
        Method::GET,
        "/mahoro/traces/state",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(state["enabled"], false);
}

#[tokio::test]
async fn chained_tcp_connection_records_actual_members_dialer_proxy_and_survives_reselection() {
    let echo_addr = spawn_tcp_echo().await;
    // Start a local HTTP CONNECT proxy so a real `dialer-proxy` hop traverses RuntimeProxyDialer!
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        while let Ok((mut client, _)) = proxy_listener.accept().await {
            tokio::spawn(async move {
                let mut req_buf = [0u8; 1024];
                let n = client.read(&mut req_buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let head = String::from_utf8_lossy(&req_buf[..n]);
                let target_line = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let dest = if target_line.starts_with("127.0.0.1:") {
                    target_line.parse::<SocketAddr>().unwrap_or(echo_addr)
                } else {
                    echo_addr
                };
                let mut upstream = TcpStream::connect(dest).await.unwrap();
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    // Build a config with:
    // - FRONT_A (http proxy -> proxy_addr), FRONT_B (http proxy -> unreachable)
    // - FRONT_GROUP (Selector: [FRONT_A, FRONT_B], starts at FRONT_A)
    // - CHAIN_EXIT (http proxy -> proxy_addr with dialer-proxy: FRONT_GROUP)
    // - ALT_LEAF (DIRECT)
    // - INNER (Selector: [CHAIN_EXIT, ALT_LEAF])
    // - OUTER (Selector: [INNER, ALT_LEAF])
    // - rules: [DOMAIN,skip.test,PASS], [DOMAIN,chain.test,OUTER], [MATCH,DIRECT]
    let yaml = format!(
        r#"
secret: chain-secret
mode: rule
proxies:
  - name: FRONT_A
    type: http
    server: 127.0.0.1
    port: {port}
  - name: FRONT_B
    type: http
    server: 127.0.0.1
    port: 1
  - name: CHAIN_EXIT
    type: http
    server: 127.0.0.1
    port: {port}
    dialer-proxy: FRONT_GROUP
proxy-groups:
  - name: FRONT_GROUP
    type: select
    proxies: [FRONT_A, FRONT_B]
  - name: INNER
    type: select
    proxies: [CHAIN_EXIT, DIRECT]
  - name: OUTER
    type: select
    proxies: [INNER, DIRECT]
rules:
  - DOMAIN,skip.test,PASS
  - DOMAIN,chain.test,OUTER
  - MATCH,DIRECT
"#,
        port = proxy_addr.port(),
    );
    let cfg = parse_and_validate(yaml.as_bytes()).unwrap();
    let stats = ConnectionManager::new();
    let tunnel = Tunnel::from_validated_config(&cfg, None, Arc::clone(&stats)).unwrap();
    let runtime = TestRuntime::new(cfg.raw.clone(), Arc::clone(&tunnel));
    let router = Controller::new(runtime).router();
    let auth = Some("Bearer chain-secret");

    // Opt in via authenticated Controller API.
    let (status, state) = api_request(
        &router,
        Method::PATCH,
        "/mahoro/traces/state",
        auth,
        Some(json!({ "enable": true, "retention_ttl_ms": 60000 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(state["enabled"], true);

    let (mut client, server) = tokio::io::duplex(4096);
    let meta = Metadata {
        network: Network::Tcp,
        inbound_type: InboundType::Socks5,
        host: "chain.test".to_owned(),
        dst_port: echo_addr.port(),
        ..Default::default()
    };
    let t = Arc::clone(&tunnel);
    let relay = tokio::spawn(async move { t.handle_tcp(server, meta).await });

    client.write_all(b"hello-chain").await.unwrap();
    let mut reply = [0u8; 11];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"hello-chain");

    // While live, /connections ID matches /mahoro/traces/{id}.
    let (status, conns) = api_request(&router, Method::GET, "/connections", auth, None).await;
    assert_eq!(status, StatusCode::OK);
    let live_conn = conns["connections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["rulePayload"] == "chain.test")
        .expect("live tracked connection");
    assert_eq!(live_conn["metadata"]["remoteDestination"], "127.0.0.1");
    assert_eq!(live_conn["metadata"]["destinationIP"], "");
    let conn_id = live_conn["id"].as_str().unwrap().to_owned();

    let (status, live_trace) = api_request(
        &router,
        Method::GET,
        &format!("/mahoro/traces/{conn_id}"),
        auth,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(live_trace["id"], conn_id);
    assert_eq!(live_trace["status"], "active");
    assert_eq!(live_trace["has_tracker"], true);

    // Reselect every group AFTER the connection was established!
    tunnel.select_proxy("OUTER", "DIRECT").unwrap();
    tunnel.select_proxy("INNER", "DIRECT").unwrap();
    tunnel.select_proxy("FRONT_GROUP", "FRONT_B").unwrap();

    // Close the connection cleanly.
    drop(client);
    relay.await.unwrap().unwrap();
    proxy_task.abort();

    // Inspect the closed trace: it MUST report the actual dialed members, NOT later reselection!
    let (status, detail) = api_request(
        &router,
        Method::GET,
        &format!("/mahoro/traces/{conn_id}"),
        auth,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["status"], "closed");
    assert_eq!(detail["matched_rule_index"], 1);
    assert_eq!(detail["matched_rule"], "Domain");
    assert_eq!(detail["matched_rule_payload"], "chain.test");

    let chains: Vec<&str> = detail["chains"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(chains, vec!["CHAIN_EXIT", "INNER", "OUTER"]);
    assert!(!chains.contains(&"DIRECT"));

    let events = detail["events"].as_array().unwrap();
    // Monotonic elapsed_us check.
    let mut prev_us = 0u64;
    for ev in events {
        let us = ev["elapsed_us"].as_u64().unwrap();
        assert!(us >= prev_us, "elapsed_us must be monotonic: {events:?}");
        prev_us = us;
    }

    // Group selections: OUTER -> INNER, INNER -> CHAIN_EXIT, FRONT_GROUP -> FRONT_A.
    let group_picks: Vec<(&str, &str)> = events
        .iter()
        .filter(|e| e["stage"] == "group_select")
        .map(|e| (e["group"].as_str().unwrap(), e["member"].as_str().unwrap()))
        .collect();
    assert!(group_picks.contains(&("OUTER", "INNER")), "{group_picks:?}");
    assert!(
        group_picks.contains(&("INNER", "CHAIN_EXIT")),
        "{group_picks:?}"
    );
    assert!(
        group_picks.contains(&("FRONT_GROUP", "FRONT_A")),
        "{group_picks:?}"
    );
    assert!(
        !group_picks
            .iter()
            .any(|(_, m)| *m == "FRONT_B" || *m == "DIRECT"),
        "later reselection must not appear: {group_picks:?}"
    );

    // Dialer-proxy hop recorded actual FRONT_A chain.
    let hop = events
        .iter()
        .find(|e| e["stage"] == "dialer_proxy")
        .expect("dialer_proxy stage");
    assert_eq!(hop["via_proxy"], "FRONT_GROUP");
    assert_eq!(hop["outcome"], "ok");
    let hop_chain: Vec<&str> = hop["chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(hop_chain, vec!["FRONT_A", "FRONT_GROUP"]);

    // First reply and terminal outcome preserved.
    assert!(
        events
            .iter()
            .any(|e| e["stage"] == "first_reply" && e["bytes"].as_u64().unwrap() > 0)
    );
    assert_eq!(detail["terminal"]["status"], "closed");
    assert_eq!(detail["terminal"]["reason"], "eof");
    assert_eq!(detail["terminal"]["upload_bytes"], 11);
    assert_eq!(detail["terminal"]["download_bytes"], 11);
}

#[tokio::test]
async fn failed_tcp_and_udp_dials_retained_for_bounded_interval_and_redacted() {
    let cfg = parse_and_validate(
        br#"
secret: fail-secret
mode: rule
connection-trace:
  enable: true
  retention-ttl-ms: 5000
proxy-groups:
  - name: FAIL_GROUP
    type: select
    proxies: [DIRECT]
rules:
  - DOMAIN,fail-tcp.test,FAIL_GROUP
  - DOMAIN,fail-udp.test,FAIL_GROUP
  - MATCH,DIRECT
"#,
    )
    .unwrap();
    let stats = ConnectionManager::new();
    let tunnel = Tunnel::from_validated_config(&cfg, None, Arc::clone(&stats)).unwrap();
    let failing_leaf = PermanentFailAdapter::new(
        "FAIL_LEAF",
        "dial https://alice:supersecret@origin.test:8443/v1?api_key=k999&token=t888 failed Authorization: Bearer jwt-leak Cookie: sid=cookie-leak",
    );
    let group = Arc::new(
        SelectorGroup::new(
            "FAIL_GROUP".to_owned(),
            vec![failing_leaf, Arc::new(DirectAdapter::new())],
            Some("FAIL_LEAF"),
            GroupMeta::default(),
        )
        .unwrap(),
    );
    tunnel.insert_proxy(group);

    let runtime = TestRuntime::new(cfg.raw.clone(), Arc::clone(&tunnel));
    let router = Controller::new(runtime).router();
    let auth = Some("Bearer fail-secret");

    // 1. Failed TCP dial (never gets a live tracker).
    let (_client, server) = tokio::io::duplex(1024);
    let tcp_meta = Metadata {
        network: Network::Tcp,
        inbound_type: InboundType::Http,
        host: "fail-tcp.test".to_owned(),
        dst_port: 443,
        ..Default::default()
    };
    assert!(tunnel.handle_tcp(server, tcp_meta).await.is_err());

    // 2. Failed UDP dial (never gets a live tracker).
    let udp_meta = Metadata {
        network: Network::Udp,
        inbound_type: InboundType::Socks5,
        host: "fail-udp.test".to_owned(),
        dst_port: 53,
        ..Default::default()
    };
    let (_tx, mut rx) = mpsc::channel(4);
    let first = UdpPacket {
        target: SocksAddr::parse_host_port("fail-udp.test", 53),
        payload: b"hello".to_vec(),
        reply: (),
        resolver: Arc::clone(tunnel.resolver()),
    };
    assert!(
        tunnel
            .handle_udp(
                udp_meta,
                first,
                &mut rx,
                UdpSessionLifetime::Ingress,
                |_| {},
                |_, _, _| async { Ok(()) },
            )
            .await
            .is_err()
    );

    // Reselect FAIL_GROUP to DIRECT after the failures; retained traces still show FAIL_LEAF.
    tunnel.select_proxy("FAIL_GROUP", "DIRECT").unwrap();

    // /connections has ZERO live trackers.
    let (status, conns) = api_request(&router, Method::GET, "/connections", auth, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(conns["connections"].is_null());

    // /mahoro/traces?status=failed retains both TCP and UDP failed traces.
    let (status, list) = api_request(
        &router,
        Method::GET,
        "/mahoro/traces?status=failed",
        auth,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let traces = list["traces"].as_array().unwrap();
    assert_eq!(traces.len(), 2);

    for summary in traces {
        assert_eq!(summary["status"], "failed");
        assert_eq!(summary["has_tracker"], false);
        let id = summary["id"].as_str().unwrap();
        let (st, detail) = api_request(
            &router,
            Method::GET,
            &format!("/mahoro/traces/{id}"),
            auth,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let serialized = serde_json::to_string(&detail).unwrap();
        // Verify strict redaction of credentials, query strings, bearer token, and cookies.
        for forbidden in [
            "alice",
            "supersecret",
            "k999",
            "t888",
            "jwt-leak",
            "cookie-leak",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "leaked `{forbidden}` in trace JSON: {serialized}"
            );
        }
        assert!(serialized.contains("[REDACTED]"));
        assert_eq!(detail["terminal"]["status"], "failed");
        assert_eq!(detail["terminal"]["reason"], "dial_failed");
        let events = detail["events"].as_array().unwrap();
        assert!(
            events
                .iter()
                .any(|e| e["stage"] == "group_select" && e["member"] == "FAIL_LEAF")
        );
        assert!(
            events
                .iter()
                .any(|e| e["stage"] == "dial_attempt" && e["outcome"] == "error")
        );
    }

    // Bounded retention interval: lower TTL to 25ms, wait past expiry, and verify tick() cleans up.
    let (status, _) = api_request(
        &router,
        Method::PATCH,
        "/mahoro/traces/state",
        auth,
        Some(json!({ "retention_ttl_ms": 25 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _ = stats.tick();
    let (status, after) = api_request(&router, Method::GET, "/mahoro/traces", auth, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(after["retained_flows"], 0);
    assert_eq!(after["total_bytes"], 0);
    assert!(after["expired_flows"].as_u64().unwrap() >= 2);
}

#[tokio::test]
async fn fakeip_connections_report_the_dial_target_without_an_ip_rule() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let dns = spawn_udp_dns_server(std::net::Ipv4Addr::LOCALHOST).await;
        let tcp = spawn_tcp_echo().await;
        let udp = spawn_udp_echo().await;
        let yaml = format!(
            "find-process-mode: 'off'
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver: ['udp://{dns}']
proxies: [{{name: local, type: direct}}]
proxy-groups: [{{name: pick, type: select, proxies: [local]}}]
rules: ['MATCH,pick']"
        );
        let cfg = parse_and_validate(yaml.as_bytes()).unwrap();
        let tunnel = Tunnel::from_validated_config(&cfg, None, ConnectionManager::new()).unwrap();
        let router = Controller::new(TestRuntime::new(cfg.raw, tunnel.clone())).router();
        let fake = tunnel
            .resolver()
            .resolve_ip("target.test")
            .await
            .unwrap()
            .ips[0];
        assert!(tunnel.resolver().is_fakeip(fake));
        let target = |network, port| Metadata {
            network,
            inbound_type: InboundType::Tun,
            dst_ip: Some(fake),
            dst_port: port,
            ..Default::default()
        };
        let (mut client, server) = tokio::io::duplex(64);
        let t = tunnel.clone();
        let tcp_meta = target(Network::Tcp, tcp.port());
        let relay = tokio::spawn(async move { t.handle_tcp(server, tcp_meta).await });
        client.write_u8(7).await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 7);

        let first = UdpPacket {
            target: SocksAddr::from_socket_addr(SocketAddr::new(fake, udp.port())),
            payload: vec![8],
            reply: (),
            resolver: tunnel.resolver().clone(),
        };
        let udp_meta = target(Network::Udp, udp.port());
        let (tx, mut rx) = mpsc::channel(1);
        let (reply, mut replies) = mpsc::channel(1);
        let session = tokio::spawn(async move {
            tunnel
                .handle_udp(
                    udp_meta,
                    first,
                    &mut rx,
                    UdpSessionLifetime::Ingress,
                    |_| {},
                    move |_, _, payload| {
                        let result = reply.try_send(payload);
                        async move { result.map_err(io::Error::other) }
                    },
                )
                .await
        });
        assert_eq!(replies.recv().await.unwrap(), [8]);
        let (status, snapshot) =
            api_request(&router, Method::GET, "/connections", None, None).await;
        assert_eq!(status, StatusCode::OK);
        let connections = snapshot["connections"].as_array().unwrap();
        assert_eq!(connections.len(), 2);
        for connection in connections {
            let meta = &connection["metadata"];
            assert_eq!(meta["host"], "target.test");
            assert_eq!(meta["dnsMode"], "fake-ip");
            assert_eq!(meta["destinationIP"], "127.0.0.1");
            assert_eq!(connection["chains"], json!(["local", "pick"]));
        }
        drop((client, tx));
        relay.await.unwrap().unwrap();
        session.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_domain_via_proxy_separates_the_resolved_target_from_the_relay() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let target = std::net::Ipv4Addr::new(192, 0, 2, 7);
        let dns = spawn_udp_dns_server(target).await;
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = relay.local_addr().unwrap().port();
        let yaml = format!(
            "find-process-mode: 'off'
dns: {{enable: true, ipv6: false, nameserver: ['udp://{dns}']}}
proxies:
  - {{name: relay, type: ss, server: 127.0.0.1, port: {port}, udp: true, cipher: aes-128-gcm, password: test}}
rules: ['MATCH,relay']"
        );
        let cfg = parse_and_validate(yaml.as_bytes()).unwrap();
        let stats = ConnectionManager::new();
        let tunnel = Tunnel::from_validated_config(&cfg, None, stats.clone()).unwrap();
        let meta = Metadata {
            network: Network::Udp,
            inbound_type: InboundType::Socks5,
            host: "target.test".into(),
            dst_port: 443,
            ..Default::default()
        };
        let first = UdpPacket {
            target: SocksAddr::Domain(meta.host.clone(), meta.dst_port),
            payload: vec![7],
            reply: (),
            resolver: tunnel.resolver().clone(),
        };
        let (tx, mut rx) = mpsc::channel(1);
        let session = tokio::spawn(async move {
            tunnel
                .handle_udp(
                    meta,
                    first,
                    &mut rx,
                    UdpSessionLifetime::Ingress,
                    |_| {},
                    |_, _, _| async { Ok(()) },
                )
                .await
        });
        relay.recv_from(&mut [0; 256]).await.unwrap();
        let info = stats.snapshot().connections.pop().unwrap();
        assert_eq!(info.metadata.dst_ip, Some(target.into()));
        assert_eq!(info.metadata.remote_dst, "127.0.0.1");
        drop(tx);
        session.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn concurrent_tcp_udp_fakeip_dns_sniff_and_api_close_reason() {
    let tcp_echo = spawn_tcp_echo().await;
    let udp_echo = spawn_udp_echo().await;
    let dns_addr = spawn_udp_dns_server(std::net::Ipv4Addr::new(127, 0, 0, 1)).await;

    let yaml = format!(
        r#"
secret: full-secret
mode: rule
connection-trace:
  enable: true
  retention-ttl-ms: 60000
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver:
    - udp://127.0.0.1:{dns_port}
hosts:
  alias.test: resolved.test
sniffer:
  enable: true
  parse-pure-ip: true
  override-destination: true
  sniff:
    HTTP:
      ports: [80, {tcp_port}]
proxy-groups:
  - name: TCP_GROUP
    type: select
    proxies: [DIRECT]
  - name: UDP_GROUP
    type: select
    proxies: [DIRECT]
rules:
  - IP-CIDR,127.0.0.0/8,TCP_GROUP
  - MATCH,UDP_GROUP
"#,
        dns_port = dns_addr.port(),
        tcp_port = tcp_echo.port(),
    );
    let cfg = parse_and_validate(yaml.as_bytes()).unwrap();
    let stats = ConnectionManager::new();
    let tunnel = Tunnel::from_validated_config(&cfg, None, Arc::clone(&stats)).unwrap();
    let tcp_group = Arc::new(
        SelectorGroup::new(
            "TCP_GROUP".to_owned(),
            vec![FixedPeerAdapter::tcp("TCP_LEAF", tcp_echo)],
            Some("TCP_LEAF"),
            GroupMeta::default(),
        )
        .unwrap(),
    );
    let udp_group = Arc::new(
        SelectorGroup::new(
            "UDP_GROUP".to_owned(),
            vec![FixedPeerAdapter::udp("UDP_LEAF", udp_echo)],
            Some("UDP_LEAF"),
            GroupMeta::default(),
        )
        .unwrap(),
    );
    tunnel.insert_proxy(tcp_group);
    tunnel.insert_proxy(udp_group);

    let runtime = TestRuntime::new(cfg.raw.clone(), Arc::clone(&tunnel));
    let router = Controller::new(runtime).router();
    let auth = Some("Bearer full-secret");

    // Allocate a real FakeIP lease for `fakeip.test`.
    let fake_ip = tunnel
        .resolver()
        .resolve_ip("fakeip.test")
        .await
        .unwrap()
        .ips[0];
    assert!(tunnel.resolver().is_fakeip(fake_ip));

    // Launch concurrent TCP flows (including FakeIP + DNS rule lookup + HTTP sniff) + UDP flows.
    let mut tasks = Vec::new();
    for i in 0..6usize {
        let t = Arc::clone(&tunnel);
        let port = tcp_echo.port();
        tasks.push(tokio::spawn(async move {
            let (mut client, server) = tokio::io::duplex(4096);
            let meta = if i == 0 {
                Metadata {
                    network: Network::Tcp,
                    inbound_type: InboundType::Tun,
                    dst_ip: Some(fake_ip),
                    dst_port: port,
                    ..Default::default()
                }
            } else if i == 1 {
                // Pure IP -> triggers HTTP sniffer to extract Host: sniffed.test -> DNS lookup -> IP-CIDR match.
                Metadata {
                    network: Network::Tcp,
                    inbound_type: InboundType::Tun,
                    dst_ip: Some(IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 10))),
                    dst_port: port,
                    ..Default::default()
                }
            } else {
                Metadata {
                    network: Network::Tcp,
                    inbound_type: InboundType::Socks5,
                    host: "alias.test".to_owned(),
                    dst_port: port,
                    ..Default::default()
                }
            };
            let relay = tokio::spawn(async move { t.handle_tcp(server, meta).await });
            let payload: &[u8] = if i == 1 {
                b"GET / HTTP/1.1\r\nHost: sniffed.test\r\n\r\n"
            } else {
                b"concurrent-tcp"
            };
            client.write_all(payload).await.unwrap();
            let mut reply = vec![0u8; payload.len()];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, payload);
            drop(client);
            relay.await.unwrap().unwrap();
        }));
    }

    // Concurrent UDP flows (3 normal EOF + 1 force-closed via DELETE /connections/{id}).
    for _ in 0..3 {
        let t = Arc::clone(&tunnel);
        let port = udp_echo.port();
        tasks.push(tokio::spawn(async move {
            let meta = Metadata {
                network: Network::Udp,
                inbound_type: InboundType::Socks5,
                dst_ip: Some(IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 7))),
                dst_port: port,
                ..Default::default()
            };
            let (tx, mut rx) = mpsc::channel(4);
            let got_reply = Arc::new(Notify::new());
            let notify = Arc::clone(&got_reply);
            let first = UdpPacket {
                target: SocksAddr::from_socket_addr(SocketAddr::from(([198, 51, 100, 7], port))),
                payload: b"udp-ping".to_vec(),
                reply: (),
                resolver: Arc::clone(t.resolver()),
            };
            let handle = tokio::spawn(async move {
                t.handle_udp(
                    meta,
                    first,
                    &mut rx,
                    UdpSessionLifetime::Ingress,
                    |_| {},
                    move |_, _, payload| {
                        let notify = Arc::clone(&notify);
                        async move {
                            assert_eq!(payload, b"udp-ping");
                            notify.notify_one();
                            Ok(())
                        }
                    },
                )
                .await
            });
            got_reply.notified().await;
            drop(tx);
            handle.await.unwrap().unwrap();
        }));
    }

    // One active UDP flow closed via DELETE /connections/{id} to verify `api_close`.
    let api_udp_meta = Metadata {
        network: Network::Udp,
        inbound_type: InboundType::Socks5,
        dst_ip: Some(IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 9))),
        dst_port: udp_echo.port(),
        ..Default::default()
    };
    let (_keep_tx, mut api_rx) = mpsc::channel(4);
    let api_replied = Arc::new(Notify::new());
    let api_notify = Arc::clone(&api_replied);
    let api_first = UdpPacket {
        target: SocksAddr::from_socket_addr(SocketAddr::from(([198, 51, 100, 9], udp_echo.port()))),
        payload: b"udp-api-close".to_vec(),
        reply: (),
        resolver: Arc::clone(tunnel.resolver()),
    };
    let t_udp = Arc::clone(&tunnel);
    let api_udp_handle = tokio::spawn(async move {
        t_udp
            .handle_udp(
                api_udp_meta,
                api_first,
                &mut api_rx,
                UdpSessionLifetime::Ingress,
                |_| {},
                move |_, _, _| {
                    let api_notify = Arc::clone(&api_notify);
                    async move {
                        api_notify.notify_one();
                        Ok(())
                    }
                },
            )
            .await
    });
    api_replied.notified().await;

    let (status, conns) = api_request(&router, Method::GET, "/connections", auth, None).await;
    assert_eq!(status, StatusCode::OK);
    let udp_conn_id = conns["connections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| {
            c["metadata"]["network"] == "udp" && c["metadata"]["destinationIP"] == "198.51.100.9"
        })
        .expect("live UDP tracker")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, _) = api_request(
        &router,
        Method::DELETE,
        &format!("/connections/{udp_conn_id}"),
        auth,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    api_udp_handle.await.unwrap().unwrap();

    for task in tasks {
        task.await.unwrap();
    }

    // Verify all 10 flows (6 TCP + 4 UDP) recorded with distinct IDs and rich stages.
    let (status, list) = api_request(&router, Method::GET, "/mahoro/traces", auth, None).await;
    assert_eq!(status, StatusCode::OK);
    let traces = list["traces"].as_array().unwrap();
    assert_eq!(traces.len(), 10);

    let mut saw_fakeip = false;
    let mut saw_hosts = false;
    let mut saw_sniff = false;
    let mut saw_dns = false;
    let mut saw_udp_first_reply = false;

    for summary in traces {
        let id = summary["id"].as_str().unwrap();
        let (st, detail) = api_request(
            &router,
            Method::GET,
            &format!("/mahoro/traces/{id}"),
            auth,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let events = detail["events"].as_array().unwrap();
        if events
            .iter()
            .any(|e| e["stage"] == "fake_ip" && e["outcome"] == "hit")
        {
            saw_fakeip = true;
        }
        if events
            .iter()
            .any(|e| e["stage"] == "hosts" && e["outcome"] == "alias")
        {
            saw_hosts = true;
        }
        if events
            .iter()
            .any(|e| e["stage"] == "sniff" && e["outcome"] == "matched" && e["protocol"] == "http")
        {
            saw_sniff = true;
        }
        if events
            .iter()
            .any(|e| e["stage"] == "dns_lookup" && e["result_count"].as_u64().unwrap() > 0)
        {
            saw_dns = true;
        }
        if detail["network"] == "udp"
            && events
                .iter()
                .any(|e| e["stage"] == "first_reply" && e["bytes"].as_u64().unwrap() > 0)
        {
            saw_udp_first_reply = true;
        }
    }
    assert!(saw_fakeip, "expected fake_ip stage");
    assert!(saw_hosts, "expected hosts alias stage");
    assert!(saw_sniff, "expected http sniff stage");
    assert!(saw_dns, "expected dns_lookup stage");
    assert!(saw_udp_first_reply, "expected UDP first_reply stage");

    let (st, closed_udp) = api_request(
        &router,
        Method::GET,
        &format!("/mahoro/traces/{udp_conn_id}"),
        auth,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(closed_udp["terminal"]["status"], "closed");
    assert_eq!(closed_udp["terminal"]["reason"], "api_close");
}

#[tokio::test]
async fn caps_omissions_eviction_close_and_reload_cleanup() {
    let echo_addr = spawn_tcp_echo().await;
    let home = tempfile::tempdir().unwrap();
    let cfg_bytes = br#"
secret: cap-secret
mode: rule
connection-trace:
  enable: true
  max-events-per-flow: 1
  max-bytes-per-flow: 4096
  max-flows: 2
  max-total-bytes: 65536
  retention-ttl-ms: 60000
rules:
  - DOMAIN,cap.test,DIRECT
  - MATCH,DIRECT
"#;
    let cfg = parse_and_validate_at(cfg_bytes, home.path()).unwrap();
    let stats = ConnectionManager::new();
    let tunnel =
        Tunnel::from_validated_config_at(&cfg, None, Arc::clone(&stats), home.path()).unwrap();
    let runtime = TestRuntime::new(cfg.raw.clone(), Arc::clone(&tunnel));
    let router = Controller::new(Arc::clone(&runtime) as Arc<dyn ConfigRuntime>).router();
    let auth = Some("Bearer cap-secret");

    // Run 3 flows under max-flows=2 and max-events-per-flow=1.
    for _ in 0..3 {
        let (mut client, server) = tokio::io::duplex(2048);
        let meta = Metadata {
            network: Network::Tcp,
            inbound_type: InboundType::Socks5,
            host: "cap.test".to_owned(),
            dst_ip: Some(echo_addr.ip()),
            dst_port: echo_addr.port(),
            ..Default::default()
        };
        let t = Arc::clone(&tunnel);
        let relay = tokio::spawn(async move { t.handle_tcp(server, meta).await });
        client.write_all(b"hi").await.unwrap();
        let mut buf = [0u8; 2];
        client.read_exact(&mut buf).await.unwrap();
        drop(client);
        relay.await.unwrap().unwrap();
    }

    let (status, list) = api_request(&router, Method::GET, "/mahoro/traces", auth, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["retained_flows"], 2);
    assert_eq!(list["evicted_flows"], 1);
    for summary in list["traces"].as_array().unwrap() {
        assert_eq!(summary["truncated"], true);
        assert!(summary["omitted_events"].as_u64().unwrap() > 0);
        assert!(summary["omitted_bytes"].as_u64().unwrap() > 0);
        assert_eq!(summary["terminal"]["status"], "closed");
        assert_eq!(summary["terminal"]["reason"], "eof");
    }

    // Immediate cleanup on close when retention_ttl_ms = 0.
    let (status, _) = api_request(
        &router,
        Method::PATCH,
        "/mahoro/traces/state",
        auth,
        Some(json!({ "retention_ttl_ms": 0, "clear": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    {
        let (mut client, server) = tokio::io::duplex(2048);
        let meta = Metadata {
            network: Network::Tcp,
            inbound_type: InboundType::Socks5,
            dst_ip: Some(echo_addr.ip()),
            dst_port: echo_addr.port(),
            ..Default::default()
        };
        let t = Arc::clone(&tunnel);
        let relay = tokio::spawn(async move { t.handle_tcp(server, meta).await });
        client.write_all(b"ok").await.unwrap();
        let mut buf = [0u8; 2];
        client.read_exact(&mut buf).await.unwrap();
        drop(client);
        relay.await.unwrap().unwrap();
    }
    let (_, after_close) =
        api_request(&router, Method::GET, "/mahoro/traces/state", auth, None).await;
    assert_eq!(after_close["retained_flows"], 0);
    assert_eq!(after_close["total_bytes"], 0);

    // Re-enable with normal retention, keep one flow active across reload, verify reload cleans everything!
    let (status, _) = api_request(
        &router,
        Method::PATCH,
        "/mahoro/traces/state",
        auth,
        Some(json!({ "retention_ttl_ms": 60000, "max_events_per_flow": 32 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (mut active_client, active_server) = tokio::io::duplex(2048);
    let active_meta = Metadata {
        network: Network::Tcp,
        inbound_type: InboundType::Socks5,
        dst_ip: Some(echo_addr.ip()),
        dst_port: echo_addr.port(),
        ..Default::default()
    };
    let t = Arc::clone(&tunnel);
    let active_relay = tokio::spawn(async move { t.handle_tcp(active_server, active_meta).await });
    active_client.write_all(b"live").await.unwrap();
    let mut live_buf = [0u8; 4];
    active_client.read_exact(&mut live_buf).await.unwrap();
    assert_eq!(stats.traces().state().retained_flows, 1);

    // Reload with default config (connection-trace omitted -> disabled & cleared!).
    let reload_cfg =
        parse_and_validate_at(b"secret: cap-secret\nmode: rule\n", home.path()).unwrap();
    let gen_before = stats.traces().state().generation;
    let new_tunnel =
        Tunnel::reload_validated_config_at(&reload_cfg, None, &tunnel, &cfg.raw, home.path())
            .unwrap();
    *runtime.0.write().unwrap() = RunningConfig {
        raw: Arc::new(reload_cfg.raw),
        tunnel: new_tunnel,
    };

    let (_, after_reload) =
        api_request(&router, Method::GET, "/mahoro/traces/state", auth, None).await;
    assert_eq!(after_reload["enabled"], false);
    assert_eq!(after_reload["retained_flows"], 0);
    assert_eq!(after_reload["active_flows"], 0);
    assert_eq!(after_reload["total_bytes"], 0);
    assert!(after_reload["generation"].as_u64().unwrap() > gen_before);

    // Closing the stale pre-reload flow must NOT re-insert anything into the post-reload store.
    drop(active_client);
    active_relay.await.unwrap().unwrap();
    assert_eq!(stats.traces().state().retained_flows, 0);
    assert_eq!(stats.traces().state().total_bytes, 0);
}

#[cfg(feature = "mitm")]
#[tokio::test]
async fn http_engine_correlates_mitm_rewrites_and_scripts_without_storing_requests() {
    use mahoro_core::mitm::{HttpEngineRuntime, MitmRules};
    use mahoro_mitm::matcher::HostPortMatcher;

    // Local HTTP origin echoing a simple response.
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = origin.accept().await {
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });

    #[cfg(feature = "mitm-script")]
    let yaml = format!(
        r#"
secret: mitm-trace-secret
mode: rule
connection-trace:
  enable: true
  retention-ttl-ms: 60000
http-engine:
  enable: true
  hostname: ["engine.test"]
  ports: [{port}]
rewrite:
  - name: add-req-tag
    match: "^http://engine\\.test"
    action: request-header
    op: set
    header: X-Rewritten
    value: "yes"
  - name: add-resp-tag
    match: "^http://engine\\.test"
    action: response-header
    op: set
    header: X-Resp-Rewritten
    value: "yes"
scripts:
  - name: timing-script
    type: http-request
    match: "^http://engine\\.test"
    code: |
      const SCRIPT_SECRET_LITERAL = "script-source-secret-999";
      $done({{}});
rules:
  - DOMAIN,engine.test,DIRECT
  - MATCH,DIRECT
"#,
        port = origin_addr.port()
    );
    #[cfg(not(feature = "mitm-script"))]
    let yaml = format!(
        r#"
secret: mitm-trace-secret
mode: rule
connection-trace:
  enable: true
  retention-ttl-ms: 60000
http-engine:
  enable: true
  hostname: ["engine.test"]
  ports: [{port}]
rewrite:
  - name: add-req-tag
    match: "^http://engine\\.test"
    action: request-header
    op: set
    header: X-Rewritten
    value: "yes"
  - name: add-resp-tag
    match: "^http://engine\\.test"
    action: response-header
    op: set
    header: X-Resp-Rewritten
    value: "yes"
rules:
  - DOMAIN,engine.test,DIRECT
  - MATCH,DIRECT
"#,
        port = origin_addr.port()
    );

    let cfg = parse_and_validate(yaml.as_bytes()).unwrap();
    let stats = ConnectionManager::new();
    let tunnel = Tunnel::from_validated_config(&cfg, None, Arc::clone(&stats)).unwrap();
    let rules: Arc<MitmRules> = cfg.mitm_rules.clone().unwrap();

    #[cfg(feature = "mitm-script")]
    let script_interceptor = {
        use mahoro_core::script::{ResolvedScript, ScriptManager};
        let resolved = ResolvedScript::from_local_validated(&cfg.scripts);
        let mgr = Arc::new(ScriptManager::new(&cfg.raw, &tunnel, None, resolved).unwrap());
        let ic = mgr.interceptor();
        tunnel.set_script_manager(Some(mgr));
        ic
    };
    #[cfg(not(feature = "mitm-script"))]
    let script_interceptor = None;

    let interceptor = rules.build_interceptor_full(script_interceptor, None);
    let matcher = Arc::new(
        HostPortMatcher::new(&cfg.raw.http_engine.hostname, &cfg.raw.http_engine.ports).unwrap(),
    );
    let http_rt = Arc::new(
        HttpEngineRuntime::from_config(&cfg.raw, matcher, &tunnel, interceptor, 1024 * 1024)
            .unwrap(),
    );
    tunnel.set_http_engine_runtime(Some(http_rt));

    let runtime = TestRuntime::new(cfg.raw.clone(), Arc::clone(&tunnel));
    let router = Controller::new(runtime).router();
    let auth = Some("Bearer mitm-trace-secret");

    let (mut client, server) = tokio::io::duplex(8192);
    let meta = Metadata {
        network: Network::Tcp,
        inbound_type: InboundType::Http,
        host: "engine.test".to_owned(),
        dst_ip: Some(origin_addr.ip()),
        dst_port: origin_addr.port(),
        ..Default::default()
    };
    let t = Arc::clone(&tunnel);
    let relay = tokio::spawn(async move { t.handle_tcp(server, meta).await });

    let req = format!(
        "POST /private/path?token=query-secret-123&password=pw-secret-456 HTTP/1.1\r\n\
         Host: engine.test:{port}\r\n\
         Authorization: Bearer header-secret-789\r\n\
         Cookie: sid=cookie-secret-012\r\n\
         Content-Length: 31\r\n\
         Connection: close\r\n\r\n\
         {{\"secret\":\"body-secret-34567\"}}",
        port = origin_addr.port()
    );
    client.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    let resp_text = String::from_utf8_lossy(&resp);
    assert!(resp_text.contains("200 OK"), "{resp_text}");
    assert!(
        resp_text
            .to_ascii_lowercase()
            .contains("x-resp-rewritten: yes"),
        "{resp_text}"
    );
    relay.await.unwrap().unwrap();
    origin_task.await.unwrap();

    let (status, list) = api_request(&router, Method::GET, "/mahoro/traces", auth, None).await;
    assert_eq!(status, StatusCode::OK);
    let traces = list["traces"].as_array().unwrap();
    assert_eq!(traces.len(), 1);
    let id = traces[0]["id"].as_str().unwrap();

    let (status, detail) = api_request(
        &router,
        Method::GET,
        &format!("/mahoro/traces/{id}"),
        auth,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let events = detail["events"].as_array().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e["stage"] == "mitm_intercept" && e["mode"] == "http_engine"),
        "expected mitm_intercept event: {events:?}"
    );
    assert!(
        events.iter().any(|e| e["stage"] == "http_rewrite"
            && e["phase"] == "request"
            && e["rule"] == "add-req-tag"),
        "expected request http_rewrite event: {events:?}"
    );
    assert!(
        events.iter().any(|e| e["stage"] == "http_rewrite"
            && e["phase"] == "response"
            && e["rule"] == "add-resp-tag"),
        "expected response http_rewrite event: {events:?}"
    );
    #[cfg(feature = "mitm-script")]
    assert!(
        events.iter().any(|e| {
            e["stage"] == "http_script"
                && e["name"] == "timing-script"
                && e["kind"] == "http-request"
                && e["ok"] == true
                && e["duration_us"].is_u64()
        }),
        "expected http_script timing event: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| e["stage"] == "rule_match" && e["rule_payload"] == "engine.test"),
        "expected correlated upstream rule_match event: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| e["stage"] == "dial_attempt" && e["outcome"] == "ok"),
        "expected correlated upstream dial_attempt event: {events:?}"
    );

    // Ensure ZERO request content, query strings, headers, scripts, or bodies were stored!
    let serialized = serde_json::to_string(&detail).unwrap();
    for forbidden in [
        "query-secret-123",
        "pw-secret-456",
        "header-secret-789",
        "cookie-secret-012",
        "body-secret-34567",
        "script-source-secret-999",
        "/private/path",
        "X-Rewritten",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "trace leaked `{forbidden}`: {serialized}"
        );
    }
}

#[test]
fn websocket_connections_stays_compatible_and_cache_does_not_persist_traces() {
    let home = tempfile::tempdir().unwrap();
    let cache_path = home.path().join("mahoro-cache.redb");
    let cache = Arc::new(CacheStore::open(&cache_path).unwrap());
    // The upgraded WebSocket retains the tunnel independently of the listener.
    // Drop its runtime before inspecting the file locked by redb on Windows.
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(exercise_websocket_and_trace(cache));

    let db_bytes = std::fs::read(&cache_path).unwrap();
    assert!(
        !db_bytes
            .windows(b"never-persisted-history.test".len())
            .any(|w| w == b"never-persisted-history.test"),
        "connection traces must never be persisted to disk"
    );
}

async fn exercise_websocket_and_trace(cache: Arc<CacheStore>) {
    let echo_addr = spawn_tcp_echo().await;
    let cfg =
        parse_and_validate(b"secret: ws-secret\nmode: rule\nrules:\n  - MATCH,DIRECT\n").unwrap();
    let stats = ConnectionManager::new();
    let tunnel = Tunnel::from_validated_config(&cfg, Some(cache), Arc::clone(&stats)).unwrap();
    let runtime = TestRuntime::new(cfg.raw.clone(), Arc::clone(&tunnel));
    let controller = Controller::new(runtime);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctrl_addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = controller.serve(listener).await;
    });

    // Open a live connection while tracing is OFF.
    let (mut client, server) = tokio::io::duplex(4096);
    let meta = Metadata {
        network: Network::Tcp,
        inbound_type: InboundType::Socks5,
        host: "ws-compat.test".to_owned(),
        dst_ip: Some(echo_addr.ip()),
        dst_port: echo_addr.port(),
        ..Default::default()
    };
    let t = Arc::clone(&tunnel);
    let relay = tokio::spawn(async move { t.handle_tcp(server, meta).await });
    client.write_all(b"wsok").await.unwrap();
    let mut buf = [0u8; 4];
    client.read_exact(&mut buf).await.unwrap();

    // Perform an HTTP/1.1 WebSocket upgrade to /connections?token=ws-secret and read the first frame.
    let mut ws_sock = TcpStream::connect(ctrl_addr).await.unwrap();
    ws_sock
        .write_all(
            format!(
                "GET /connections?token=ws-secret&interval=200 HTTP/1.1\r\n\
                 Host: {ctrl_addr}\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                 Sec-WebSocket-Version: 13\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut raw = vec![0u8; 4096];
    let n = ws_sock.read(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw[..n]);
    assert!(
        text.starts_with("HTTP/1.1 101"),
        "unexpected WS upgrade: {text}"
    );
    let body_start = text.find("\r\n\r\n").unwrap() + 4;
    let mut frame_bytes = raw[body_start..n].to_vec();
    if frame_bytes.len() < 4 {
        let m = ws_sock.read(&mut raw).await.unwrap();
        frame_bytes.extend_from_slice(&raw[..m]);
    }
    // Decode single unmasked server text frame.
    assert_eq!(frame_bytes[0] & 0x0f, 0x1, "expected text frame");
    let len_byte = frame_bytes[1] & 0x7f;
    let (payload_offset, payload_len) = match len_byte {
        126 => (
            4,
            u16::from_be_bytes([frame_bytes[2], frame_bytes[3]]) as usize,
        ),
        n => (2, n as usize),
    };
    while frame_bytes.len() < payload_offset + payload_len {
        let m = ws_sock.read(&mut raw).await.unwrap();
        frame_bytes.extend_from_slice(&raw[..m]);
    }
    let payload: Value =
        serde_json::from_slice(&frame_bytes[payload_offset..payload_offset + payload_len]).unwrap();
    let obj = payload.as_object().unwrap();
    for key in ["downloadTotal", "uploadTotal", "connections", "memory"] {
        assert!(obj.contains_key(key), "missing {key} in WS /connections");
    }
    assert_eq!(
        obj.len(),
        4,
        "WS /connections must not add extra top-level keys"
    );
    let row = payload["connections"].as_array().unwrap()[0]
        .as_object()
        .unwrap();
    assert!(!row.contains_key("trace"));
    assert!(!row.contains_key("events"));

    drop(client);
    relay.await.unwrap().unwrap();
    server_task.abort();

    // Even after enabling tracing and completing a flow, CacheStore never persists browsing history.
    stats
        .traces()
        .update_state(mahoro_common::conn_trace::ConnectionTracePatch {
            enable: Some(true),
            ..Default::default()
        })
        .unwrap();
    let (mut c2, s2) = tokio::io::duplex(2048);
    let m2 = Metadata {
        network: Network::Tcp,
        inbound_type: InboundType::Socks5,
        host: "never-persisted-history.test".to_owned(),
        dst_ip: Some(echo_addr.ip()),
        dst_port: echo_addr.port(),
        ..Default::default()
    };
    let t2 = Arc::clone(&tunnel);
    let r2 = tokio::spawn(async move { t2.handle_tcp(s2, m2).await });
    c2.write_all(b"hi").await.unwrap();
    let mut b2 = [0u8; 2];
    c2.read_exact(&mut b2).await.unwrap();
    drop(c2);
    r2.await.unwrap().unwrap();
    assert_eq!(stats.traces().state().retained_flows, 1);
}

#[cfg(feature = "mitm")]
#[tokio::test]
async fn tls_mitm_handshake_correlates_into_flow_trace() {
    use mahoro_core::mitm::MitmRuntime;
    use mahoro_mitm::ca::{RootCa, RootCaStore};
    use mahoro_mitm::interceptor::NoopInterceptor;
    use mahoro_mitm::matcher::HostPortMatcher;

    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    // Generate an upstream self-signed TLS server cert for `tls-mitm.test`.
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["tls-mitm.test".to_owned()]).unwrap();
    let server_cert = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
    let server_key =
        rustls::pki_types::PrivateKeyDer::try_from(signing_key.serialize_der()).unwrap();
    let server_cfg =
        rustls::ServerConfig::builder_with_provider(mahoro_tls::ca::default_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![server_cert], server_key)
            .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
    let origin_task = tokio::spawn(async move {
        if let Ok((sock, _)) = origin.accept().await {
            let mut tls = acceptor.accept(sock).await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = tls.read(&mut buf).await;
            let _ = tls
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntls!")
                .await;
        }
    });

    let ca = RootCa::generate().unwrap();
    let ca_der = rustls::pki_types::CertificateDer::from(ca.cert_der().to_vec());
    let ca_store = Arc::new(RootCaStore::new(Arc::new(ca)));

    let yaml = r#"
secret: tls-trace-secret
mode: rule
connection-trace:
  enable: true
  retention-ttl-ms: 60000
mitm:
  enable: false
  skip-cert-verify: true
  h2: false
rules:
  - DOMAIN,tls-mitm.test,DIRECT
  - MATCH,DIRECT
"#;
    let mut cfg = parse_and_validate(yaml.as_bytes()).unwrap();
    cfg.raw.mitm.skip_cert_verify = true;
    cfg.raw.mitm.h2 = false;
    let stats = ConnectionManager::new();
    let tunnel = Tunnel::from_validated_config(&cfg, None, Arc::clone(&stats)).unwrap();
    let matcher = Arc::new(
        HostPortMatcher::new(
            &["tls-mitm.test".to_owned()],
            &[origin_addr.port().to_string()],
        )
        .unwrap(),
    );
    let mitm_rt = Arc::new(
        MitmRuntime::from_config(
            &cfg.raw,
            matcher,
            ca_store,
            &tunnel,
            Arc::new(NoopInterceptor),
        )
        .unwrap(),
    );
    tunnel.set_mitm_runtime(Some(mitm_rt));

    let runtime = TestRuntime::new(cfg.raw.clone(), Arc::clone(&tunnel));
    let router = Controller::new(runtime).router();
    let auth = Some("Bearer tls-trace-secret");

    // Client trusts the generated MITM Root CA.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_der).unwrap();
    let mut client_cfg =
        rustls::ClientConfig::builder_with_provider(mahoro_tls::ca::default_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));

    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let meta = Metadata {
        network: Network::Tcp,
        inbound_type: InboundType::Http,
        host: "tls-mitm.test".to_owned(),
        dst_ip: Some(origin_addr.ip()),
        dst_port: origin_addr.port(),
        ..Default::default()
    };
    let t = Arc::clone(&tunnel);
    let relay = tokio::spawn(async move { t.handle_tcp(server_io, meta).await });

    let server_name = rustls::pki_types::ServerName::try_from("tls-mitm.test").unwrap();
    let mut tls_client = connector.connect(server_name, client_io).await.unwrap();
    tls_client
        .write_all(
            format!(
                "GET /secret-tls?auth=topsecret HTTP/1.1\r\n\
                 Host: tls-mitm.test:{}\r\n\
                 Authorization: Bearer tls-bearer-secret\r\n\
                 Connection: close\r\n\r\n",
                origin_addr.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut resp = Vec::new();
    tls_client.read_to_end(&mut resp).await.unwrap();
    assert!(String::from_utf8_lossy(&resp).contains("tls!"));
    drop(tls_client);
    relay.await.unwrap().unwrap();
    origin_task.await.unwrap();

    let (status, list) = api_request(&router, Method::GET, "/mahoro/traces", auth, None).await;
    assert_eq!(status, StatusCode::OK);
    let id = list["traces"].as_array().unwrap()[0]["id"]
        .as_str()
        .unwrap();
    let (status, detail) = api_request(
        &router,
        Method::GET,
        &format!("/mahoro/traces/{id}"),
        auth,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let events = detail["events"].as_array().unwrap();
    assert!(
        events.iter().any(|e| {
            e["stage"] == "mitm_intercept"
                && e["mode"] == "tls_mitm"
                && e["handshake_ok"] == true
                && e["alpn"] == "http/1.1"
        }),
        "expected tls_mitm handshake event: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| e["stage"] == "rule_match" && e["rule_payload"] == "tls-mitm.test"),
        "expected correlated upstream rule_match: {events:?}"
    );
    let serialized = serde_json::to_string(&detail).unwrap();
    for forbidden in ["topsecret", "tls-bearer-secret", "/secret-tls"] {
        assert!(!serialized.contains(forbidden), "leaked `{forbidden}`");
    }
}
