#![cfg(feature = "embed")]

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use mahoro_core::cache::CacheStore;
use mahoro_core::config::parse_and_validate_at;
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;
use mahoro_rules::geodata::router::DomainMatcher;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::time::timeout;

const NODES: &str = "proxies: [{name: a, type: socks5, server: 192.0.2.1, port: 1080}]\n";

fn build(home: &Path, yaml: &str, cache: Option<Arc<CacheStore>>) -> Arc<Tunnel> {
    let config = parse_and_validate_at(yaml.as_bytes(), home).unwrap();
    Tunnel::from_validated_config_at(&config, cache, ConnectionManager::new(), home).unwrap()
}

#[tokio::test]
async fn byte_updates_publish_only_valid_persisted_snapshots_and_repair_missing_files() {
    let home = tempfile::tempdir().unwrap();
    let tunnel = build(
        home.path(),
        r#"
proxy-providers:
  file: {type: file, path: nodes.yaml, override: {additional-prefix: 'new-'}}
  inline: {type: inline, payload: [{name: a, type: direct}]}
rule-providers:
  http: {type: http, url: 'http://127.0.0.1/rules', interval: 7200, behavior: domain, format: text, path: domains.txt, size-limit: 64}
  inline: {type: inline, behavior: domain, payload: [inline.test]}
  cidrs: {type: file, behavior: ipcidr, format: yaml, path: cidrs.yaml}
  blocked: {type: file, behavior: domain, format: text, path: blocked, payload: [fallback.test]}
"#,
        None,
    );
    let rules = &tunnel.rule_providers()["http"];
    let proxies = &tunnel.proxy_providers()["file"];
    assert_eq!(rules.interval(), Duration::from_secs(7200));
    assert!(proxies.interval().is_zero());
    assert!(
        tunnel.proxy_providers()["inline"]
            .replace_from_bytes(NODES.into())
            .await
            .is_err()
    );
    assert!(
        tunnel.rule_providers()["inline"]
            .replace_from_bytes(b"new.test".to_vec())
            .await
            .is_err()
    );
    let path = home.path().join("nodes.yaml");
    assert!(proxies.replace_from_bytes(NODES.into()).await.unwrap());
    let mut contents = proxies.content_updates();
    let node = proxies.snapshot().proxies[0].clone();
    assert_eq!(node.name(), "new-a");
    assert!(
        proxies
            .replace_from_bytes(b"proxies: [".to_vec())
            .await
            .is_err()
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), NODES);
    fs::remove_file(&path).unwrap();
    assert!(!proxies.replace_from_bytes(NODES.into()).await.unwrap());
    assert!(!proxies.update_with_changed(&tunnel).await.unwrap());
    assert_eq!(proxies.snapshot().proxies[0].id(), node.id());
    assert!(!contents.has_changed().unwrap());
    fs::write(&path, NODES.replace("name: a", "name: b")).unwrap();
    assert!(proxies.update_with_changed(&tunnel).await.unwrap());
    assert!(contents.has_changed().unwrap());
    contents.borrow_and_update();
    assert_eq!(proxies.snapshot().proxies[0].name(), "new-b");
    assert!(proxies.replace_from_bytes(NODES.into()).await.unwrap());
    assert!(contents.has_changed().unwrap());
    assert_eq!(proxies.snapshot().proxies[0].name(), "new-a");

    let mut changed = tunnel.rule_provider_updates();
    let data = b"+.one.test\n";
    assert!(rules.replace_from_bytes(data.to_vec()).await.unwrap());
    changed.borrow_and_update();
    assert!(rules.apply_domain("sub.one.test"));
    assert!(!rules.replace_from_bytes(data.to_vec()).await.unwrap());
    assert!(rules.replace_from_bytes(Vec::new()).await.is_err());
    assert!(rules.replace_from_bytes(vec![b'x'; 64]).await.is_err());
    assert_eq!(fs::read(home.path().join("domains.txt")).unwrap(), data);
    fs::create_dir(home.path().join("blocked")).unwrap();
    let blocked = &tunnel.rule_providers()["blocked"];
    assert!(blocked.replace_from_bytes(data.to_vec()).await.is_err());
    assert!(blocked.apply_domain("fallback.test"));
    assert!(!changed.has_changed().unwrap());
    let cidrs = &tunnel.rule_providers()["cidrs"];
    assert!(
        cidrs
            .replace_from_bytes(b"payload:\n  - 192.0.2.0/24\n".to_vec())
            .await
            .unwrap()
    );
    assert!(changed.has_changed().unwrap());
    assert!(
        cidrs
            .replace_from_bytes(b"payload:\n  - not-an-ip\n".to_vec())
            .await
            .is_err()
    );
    assert_eq!(cidrs.info().rule_count, 1);
    assert_eq!(
        fs::read(home.path().join("cidrs.yaml")).unwrap(),
        b"payload:\n  - 192.0.2.0/24\n"
    );
}

async fn reply(listener: &TcpListener, status: &str, usage: &str, body: &str) -> String {
    let mut stream = BufReader::new(listener.accept().await.unwrap().0);
    let mut request = String::new();
    while !request.ends_with("\r\n\r\n") {
        assert_ne!(stream.read_line(&mut request).await.unwrap(), 0);
    }
    let response = format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nETag: \"one\"\r\nSubscription-Userinfo: {usage}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream
        .get_mut()
        .write_all(response.as_bytes())
        .await
        .unwrap();
    request.to_ascii_lowercase()
}

#[tokio::test]
async fn quota_and_etag_follow_the_request_identity_not_the_provider_name() {
    timeout(Duration::from_secs(8), async {
        let home = tempfile::tempdir().unwrap();
        let cache_path = home.path().join("cache.db");
        let cache = Arc::new(CacheStore::open(&cache_path).unwrap());
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let yaml = format!(
            "find-process-mode: 'off'
etag-support: true
global-ua: agent-one
proxy-providers:
  feed:
    type: http
    path: data.yaml
    url: http://{}/secret-marker
    header: {{X-Key: [key-marker], X-B: [value]}}
    interval: 3600
    size-limit: 4096",
            server.local_addr().unwrap()
        );
        let new = |yaml: &str| build(home.path(), yaml, Some(cache.clone()));
        let tunnel = new(&yaml);
        let feed = &tunnel.proxy_providers()["feed"];
        assert_eq!(feed.interval(), Duration::from_secs(3600));
        let mut updates = feed.subscription_updates();
        let mut content = feed.content_updates();
        let (result, request) = tokio::join!(
            feed.update_with_changed(&tunnel),
            reply(
                &server,
                "200 OK",
                "upload=2; total=10; extra=other-marker",
                NODES
            )
        );
        assert!(result.unwrap());
        assert!(request.contains("user-agent: agent-one"));
        assert!(updates.has_changed().unwrap());
        updates.borrow_and_update();
        assert!(content.has_changed().unwrap());
        content.borrow_and_update();
        let first = feed.snapshot().proxies[0].id();
        for (status, usage, body, notified, total) in [
            ("200 OK", "total=11; total=-4; upload=2", NODES, true, 11),
            ("304 Not Modified", "upload=2; total=12", "", true, 12),
            ("200 OK", "upload=2; total=12; expire=nan", NODES, false, 12),
            ("200 OK", "total=0;download=0", NODES, false, 12),
            (
                "200 OK",
                "total=-2; upload=1e100;expire=INVALID",
                NODES,
                false,
                12,
            ),
            ("200 OK", "", NODES, false, 12),
        ] {
            let (result, request) = tokio::join!(
                feed.update_with_changed(&tunnel),
                reply(&server, status, usage, body)
            );
            assert!(request.contains("if-none-match: \"one\""));
            assert!(!result.unwrap());
            assert_eq!(updates.has_changed().unwrap(), notified);
            assert!(!content.has_changed().unwrap());
            updates.borrow_and_update();
            let snapshot = feed.snapshot();
            assert_eq!(snapshot.subscription_info.unwrap().total, total);
            assert_eq!(snapshot.proxies[0].id(), first);
        }
        let (result, _) = tokio::join!(
            feed.update_with_changed(&tunnel),
            reply(&server, "503 Service Unavailable", "total=99", "bad")
        );
        assert!(result.is_err());
        assert!(!updates.has_changed().unwrap());
        assert!(feed.replace_from_bytes(vec![b'x'; 4096]).await.is_err());
        assert!(
            feed.replace_from_bytes(NODES.replace("1080", "1081").into())
                .await
                .unwrap()
        );
        assert!(!updates.has_changed().unwrap());
        assert_eq!(feed.snapshot().subscription_info.unwrap().total, 12);
        let restored = new(&yaml.replace(
            "X-Key: [key-marker], X-B: [value]",
            "X-B: [value], X-Key: [key-marker]",
        ));
        restored.initialize_providers().await;
        assert_eq!(
            restored.proxy_providers()["feed"]
                .snapshot()
                .subscription_info
                .unwrap()
                .total,
            12
        );
        restored.shutdown_providers().await;
        for other in [
            yaml.replace("agent-one", "agent-two"),
            yaml.replace("key-marker", "key-two"),
            yaml.replace("secret-marker", "another"),
            yaml.replace("feed:", "other:"),
        ] {
            let changed = new(&other);
            changed.initialize_providers().await;
            let provider = changed
                .proxy_providers()
                .get("feed")
                .unwrap_or_else(|| &changed.proxy_providers()["other"]);
            assert!(provider.snapshot().subscription_info.is_none());
            let (result, request) = tokio::join!(
                provider.update_with_changed(&changed),
                reply(&server, "200 OK", "", NODES)
            );
            result.unwrap();
            assert!(!request.contains("if-none-match"));
            changed.shutdown_providers().await;
        }
        drop(restored);
        drop(tunnel);
        drop(cache);
        let cached = fs::read(&cache_path).unwrap();
        for secret in ["key-marker", "other-marker", "secret-marker"] {
            assert!(
                !cached
                    .windows(secret.len())
                    .any(|bytes| bytes == secret.as_bytes())
            );
        }
    })
    .await
    .unwrap();
}
