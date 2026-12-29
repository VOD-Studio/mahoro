#![cfg(feature = "embed")]

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mahoro_core::config::parse_and_validate;
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;
use mahoro_outbound::adapter::{url_test_delay_expected, url_test_delay_expected_cancellable};
use mahoro_outbound::group::{DEFAULT_TEST_URL, GroupMeta, UrlTestGroup};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

const LIMIT: Duration = Duration::from_secs(5);
const OK: &[u8] = b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
const MISMATCH: &[u8] = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";

fn profile(url: &str, source: &str, timeout_ms: u32) -> String {
    format!("find-process-mode: 'off'
unified-delay: false
proxy-providers:
  local:
    {source}
    health-check: {{enable: true, interval: 3600, timeout: {timeout_ms}, url: '{url}', expected-status: '204'}}
proxy-groups:
  - {{name: manual, type: select, use: [local]}}
rules: ['MATCH,manual']")
}

fn inline(url: &str, timeout_ms: u32) -> Arc<Tunnel> {
    let yaml = profile(
        url,
        "type: inline\n    payload: [{name: same, type: direct}]",
        timeout_ms,
    );
    let config = parse_and_validate(yaml.as_bytes()).unwrap();
    Tunnel::from_validated_config(&config, None, ConnectionManager::new()).unwrap()
}

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/health", listener.local_addr().unwrap());
    (listener, url)
}

async fn request(listener: &TcpListener) -> TcpStream {
    let mut reader = BufReader::new(listener.accept().await.unwrap().0);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    assert_eq!(line, "HEAD /health HTTP/1.1\r\n");
    loop {
        line.clear();
        assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            return reader.into_inner();
        }
    }
}

async fn respond(listener: &TcpListener, response: &[u8]) {
    request(listener).await.write_all(response).await.unwrap();
}

#[tokio::test]
async fn manual_probes_neither_publish_nor_suppress_the_next_automatic_check() {
    timeout(LIMIT, async {
        let (listener, url) = listener().await;
        let tunnel = inline(&url, 10_000);
        let provider = &tunnel.proxy_providers()["local"];
        let mut events = provider.subscribe_health_checks();
        let context = tunnel.dial_context();
        let node = provider.snapshot().proxies[0].clone();
        let group = tunnel.get_proxy("manual").unwrap();
        assert_eq!(group.health_check_url(), Some(url.as_str()));
        for adapter in [&node, &group] {
            let (result, ()) = tokio::join!(
                url_test_delay_expected(
                    adapter.as_ref(),
                    &context,
                    &url,
                    LIMIT,
                    std::slice::from_ref(&(204..=204))
                ),
                respond(&listener, OK),
            );
            assert!(result.unwrap() > 0);
        }
        tokio::join!(provider.health_check(&context), respond(&listener, OK));
        assert!(events.is_empty());
        assert!(node.alive_for_url(&url));
        let before = Instant::now();
        tunnel.initialize_providers().await;
        let mut server = request(&listener).await;
        let received = Instant::now();
        assert!(events.is_empty());
        server.write_all(MISMATCH).await.unwrap();
        let event = events.recv().await.unwrap();
        assert!(before <= event.started && event.started <= received);
        assert_eq!(event.proxy_id, node.id());
        assert_eq!(&*event.url, url);
        assert!(!event.alive);
        assert!(node.alive());
        assert!(!node.alive_for_url(&url));
        assert_eq!(node.delay_history().len(), 3);
        assert!(events.is_empty());
        tunnel.stop_provider_updates();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn an_inflight_check_keeps_the_old_instance_id_after_same_name_replacement() {
    timeout(LIMIT, async {
        let (listener, url) = listener().await;
        let home = tempfile::tempdir().unwrap();
        let yaml = profile(&url, "type: file\n    path: local.yaml", 10_000);
        let config = parse_and_validate(yaml.as_bytes()).unwrap();
        let tunnel =
            Tunnel::from_validated_config_at(&config, None, ConnectionManager::new(), home.path())
                .unwrap();
        let provider = &tunnel.proxy_providers()["local"];
        assert!(
            provider
                .replace_from_bytes(b"proxies: [{name: same, type: direct}]".to_vec())
                .await
                .unwrap()
        );
        let mut events = provider.subscribe_health_checks();
        tunnel.initialize_providers().await;
        let mut first = request(&listener).await;
        let old = provider.snapshot().proxies[0].clone();
        assert!(
            provider
                .replace_from_bytes(
                    b"proxies: [{name: same, type: direct, ip-version: ipv4}]".to_vec()
                )
                .await
                .unwrap()
        );
        let new = provider.snapshot().proxies[0].clone();
        assert_eq!(old.name(), new.name());
        assert_ne!(old.id(), new.id());
        first.write_all(OK).await.unwrap();
        let success = events.recv().await.unwrap();
        assert_eq!(success.proxy_id, old.id());
        assert!(success.alive);
        drop(request(&listener).await);
        let failed = events.recv().await.unwrap();
        assert_eq!(failed.proxy_id, new.id());
        assert!(!failed.alive);
        assert!(old.alive_for_url(&url));
        assert!(!new.alive());
        assert!(!new.alive_for_url(&url));
        tunnel.stop_provider_updates();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancellation_and_drop_close_http_without_overwriting_a_success() {
    timeout(LIMIT, async {
        let (listener, url) = listener().await;
        let tunnel = inline(&url, 10_000);
        let provider = &tunnel.proxy_providers()["local"];
        let events = provider.subscribe_health_checks();
        let context = tunnel.dial_context();
        let node = provider.snapshot().proxies[0].clone();
        let (result, ()) = tokio::join!(
            url_test_delay_expected(node.as_ref(), &context, &url, LIMIT, &[]),
            respond(&listener, OK),
        );
        result.unwrap();
        let history = node.delay_history();
        let store = node.delay_store().unwrap();
        let cancel = CancellationToken::new();
        let (result, mut peer) = tokio::join!(
            url_test_delay_expected_cancellable(node.as_ref(), &context, &url, LIMIT, &[], &cancel),
            async {
                let peer = request(&listener).await;
                cancel.cancel();
                peer
            }
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        let result = url_test_delay_expected_cancellable(node.as_ref(), &context, &url, Duration::ZERO, &[], &cancel).await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
        let group = UrlTestGroup::new(
            "automatic".into(), vec![node.clone()], url.clone(), 0, LIMIT, GroupMeta::default(),
        ).unwrap();
        let mut peer = tokio::select! {
            _ = group.refresh(&context) => panic!("group probe completed without a response"),
            peer = request(&listener) => peer,
        };
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        let mut peer = tokio::select! {
            () = provider.health_check(&context) => panic!("manual probe completed without a response"),
            peer = request(&listener) => peer,
        };
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        tunnel.initialize_providers().await;
        let mut peer = request(&listener).await;
        tunnel.stop_provider_updates();
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(node.delay_history(), history);
        assert_eq!(store.url_history()[&url].history, history);
        assert!(events.is_empty());
    }).await.unwrap();
}

#[tokio::test]
async fn deadline_records_failure_for_both_manual_and_automatic_probes() {
    timeout(LIMIT, async {
        let (_listener, url) = listener().await;
        let tunnel = inline(&url, 50);
        let provider = &tunnel.proxy_providers()["local"];
        let mut events = provider.subscribe_health_checks();
        let node = provider.snapshot().proxies[0].clone();
        let result = url_test_delay_expected_cancellable(
            node.as_ref(),
            &tunnel.dial_context(),
            &url,
            Duration::from_millis(50),
            &[],
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(!node.alive());
        assert!(!node.alive_for_url(&url));
        assert!(events.is_empty());
        tunnel.initialize_providers().await;
        let failed = events.recv().await.unwrap();
        assert!(!failed.alive);
        assert_eq!(failed.proxy_id, node.id());
        assert_eq!(node.delay_history().len(), 2);
        assert!(node.delay_history().iter().all(|sample| sample.delay == 0));
        tunnel.stop_provider_updates();
    })
    .await
    .unwrap();
}

async fn dns_request(listener: &TcpListener) -> TcpStream {
    let mut stream = listener.accept().await.unwrap().0;
    let size = stream.read_u16().await.unwrap();
    stream
        .read_exact(&mut vec![0; usize::from(size)])
        .await
        .unwrap();
    stream
}

#[tokio::test]
async fn token_and_future_drop_cancel_the_underlying_dns_exchange() {
    timeout(LIMIT, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let yaml = format!("dns:\n  enable: true\n  ipv6: false\n  nameserver: ['tcp://{}']\nrules: ['MATCH,DIRECT']", listener.local_addr().unwrap());
        let config = parse_and_validate(yaml.as_bytes()).unwrap();
        let tunnel = Tunnel::from_validated_config(&config, None, ConnectionManager::new()).unwrap();
        let context = tunnel.dial_context();
        let node = tunnel.get_proxy("DIRECT").unwrap();
        let url = "http://pending.test/health";
        let cancel = CancellationToken::new();
        let (result, mut peer) = tokio::join!(
            url_test_delay_expected_cancellable(node.as_ref(), &context, url, LIMIT, &[], &cancel),
            async {
                let peer = dns_request(&listener).await;
                cancel.cancel();
                peer
            }
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        let mut peer = tokio::select! {
            result = url_test_delay_expected(node.as_ref(), &context, url, LIMIT, &[]) => panic!("unexpected DNS result: {result:?}"),
            peer = dns_request(&listener) => peer,
        };
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        assert!(node.delay_history().is_empty());
        assert!(node.delay_store().unwrap().url_history().is_empty());
    }).await.unwrap();
}

#[tokio::test]
async fn only_single_selection_groups_expose_an_effective_check_url() {
    let config = parse_and_validate(
        br#"
proxy-groups:
  - {name: auto, type: url-test, proxies: [DIRECT]}
  - {name: backup, type: fallback, proxies: [DIRECT], url: 'http://127.0.0.1/fallback'}
  - {name: manual, type: select, proxies: [auto, backup]}
  - {name: custom, type: select, proxies: [manual], url: 'http://127.0.0.1/selector'}
  - {name: balanced, type: load-balance, proxies: [DIRECT], url: 'http://127.0.0.1/balance'}
rules: ['MATCH,custom']
"#,
    )
    .unwrap();
    let tunnel = Tunnel::from_validated_config(&config, None, ConnectionManager::new()).unwrap();
    for (name, expected) in [
        ("GLOBAL", None),
        ("DIRECT", None),
        ("manual", None),
        ("custom", Some("http://127.0.0.1/selector")),
        ("auto", Some(DEFAULT_TEST_URL)),
        ("backup", Some("http://127.0.0.1/fallback")),
        ("balanced", None),
    ] {
        assert_eq!(
            tunnel.get_proxy(name).unwrap().health_check_url(),
            expected,
            "{name}"
        );
    }
}

#[tokio::test]
async fn startup_groups_share_a_budget_without_blocking_manual_checks() {
    timeout(LIMIT, async {
        let (listener, url) = listener().await;
        let mut yaml = String::from("unified-delay: false\nproxy-groups:\n");
        for i in 0..25 {
            yaml.push_str(&format!(
                "  - {{name: g{i}, type: url-test, proxies: [DIRECT], interval: 3600, url: '{url}'}}\n"
            ));
        }
        let config = parse_and_validate(yaml.as_bytes()).unwrap();
        let tunnel = Tunnel::from_validated_config(&config, None, ConnectionManager::new()).unwrap();
        let mut events: Vec<_> = (0..25)
            .map(|i| tunnel.proxy_providers()[&format!("g{i}")].subscribe_health_checks())
            .collect();
        tunnel.initialize_providers().await;

        // 占满首轮额度，随后只回应手动请求。若定时检查抢先连入或手动检查也在排队，这次测速无法完成。
        let mut held = Vec::new();
        for _ in 0..12 {
            held.push(request(&listener).await);
        }
        let context = tunnel.dial_context();
        tokio::join!(
            tunnel.proxy_providers()["g0"].health_check(&context),
            respond(&listener, OK)
        );
        assert!(events.iter().all(|rx| rx.is_empty()));
        for mut stream in held {
            stream.write_all(OK).await.unwrap();
        }
        for _ in 12..25 {
            respond(&listener, OK).await;
        }
        for rx in &mut events {
            assert!(rx.recv().await.unwrap().alive);
        }
        tunnel.shutdown_providers().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn initial_health_check_waits_for_local_rule_providers() {
    timeout(LIMIT, async {
        let dir = std::env::temp_dir().join(format!(
            "mahoro-embed-health-order-{}",
            std::process::id()
        ));
        let rules_dir = dir.join("rules");
        std::fs::create_dir_all(&rules_dir).unwrap();
        let mut payload = String::from("payload:\n");
        for i in 0..500 {
            payload.push_str(&format!("  - '+.host{i}.example.test'\n"));
        }
        std::fs::write(rules_dir.join("domains.yaml"), payload).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/health", listener.local_addr().unwrap());
        let yaml = format!(
            "find-process-mode: 'off'
unified-delay: false
proxy-providers:
  local:
    type: inline
    payload: [{{name: direct-node, type: direct}}]
    health-check: {{enable: true, interval: 3600, timeout: 3000, url: '{url}', expected-status: '204'}}
rule-providers:
  local_rules:
    type: file
    behavior: domain
    format: yaml
    path: rules/domains.yaml
proxy-groups:
  - {{name: manual, type: select, use: [local]}}
rules: ['RULE-SET,local_rules,manual', 'MATCH,DIRECT']
"
        );
        let config = parse_and_validate(yaml.as_bytes()).unwrap();
        let tunnel =
            Tunnel::from_validated_config_at(&config, None, ConnectionManager::new(), &dir)
                .unwrap();
        let observed_count = tokio::join!(tunnel.initialize_providers(), async {
            let mut stream = request(&listener).await;
            let count = tunnel
                .rule_providers()
                .get("local_rules")
                .unwrap()
                .info()
                .rule_count;
            stream.write_all(OK).await.unwrap();
            count
        })
        .1;
        assert_eq!(observed_count, 500);
        tunnel.stop_provider_updates();
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await
    .unwrap();
}
