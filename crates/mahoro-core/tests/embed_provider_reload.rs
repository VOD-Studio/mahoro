#![cfg(feature = "embed")]

use std::fs;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, OpCode};
use hickory_proto::rr::{Record, RecordType};
use mahoro_common::metadata::{InboundType, Metadata};
use mahoro_core::config::parse_and_validate_at;
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;
use mahoro_rules::geodata::router::DomainMatcher;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(5);

async fn blocked(tunnel: &Tunnel, host: &str) -> bool {
    tunnel
        .dry_run_match(Metadata {
            host: host.to_owned(),
            dst_port: 443,
            inbound_type: InboundType::Tun,
            ..Default::default()
        })
        .await
        .unwrap()
        .blocked
}

#[tokio::test]
async fn reload_retains_only_ready_domain_and_ip_sets_and_moves_the_update_stream_on_activation() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let yaml = r#"find-process-mode: 'off'
dns:
  enable: true
  nameserver: [127.0.0.1]
  nameserver-policy: {'rule-set:domains': 127.0.0.2}
rule-providers:
  domains: {type: http, url: 'http://127.0.0.1:1/list', behavior: domain, format: text, path: domains}
  ips: {type: file, behavior: ipcidr, format: text, path: ips}
  classical: {type: file, behavior: classical, format: text, path: classical}
  inline: {type: inline, behavior: domain, payload: [one.test]}
  missing: {type: file, behavior: domain, path: missing, payload: [fallback.test]}
rules: ['RULE-SET,domains,REJECT', 'RULE-SET,ips,REJECT,no-resolve', 'MATCH,DIRECT']
"#;
    fs::write(home.join("domains"), "+.one.test\n").unwrap();
    fs::write(home.join("ips"), "192.0.2.0/24\n").unwrap();
    fs::write(home.join("classical"), "DOMAIN,one.test\n").unwrap();
    let profile = parse_and_validate_at(yaml.as_bytes(), home).unwrap();
    let old =
        Tunnel::from_validated_config_at(&profile, None, ConnectionManager::new(), home).unwrap();
    old.initialize_providers().await;
    let reload = |yaml: &str, path: &std::path::Path| {
        let next = parse_and_validate_at(yaml.as_bytes(), path).unwrap();
        Tunnel::reload_validated_config_at(&next, None, &old, &profile.raw, path).unwrap()
    };
    let shared = |other: &Tunnel, name: &str| {
        Arc::ptr_eq(&old.rule_providers()[name], &other.rule_providers()[name])
    };
    let other = tempfile::tempdir().unwrap();
    assert!(!shared(&reload(yaml, other.path()), "domains"));
    assert!(!shared(
        &reload(&yaml.replace(":1/list", ":1/other"), home),
        "domains"
    ));
    assert!(!shared(
        &reload(&yaml.replace("path: ips", "path: other"), home),
        "ips"
    ));
    fs::remove_file(home.join("domains")).unwrap();
    let next = reload(yaml, home);
    for name in ["domains", "ips"] {
        assert!(shared(&next, name), "{name}");
    }
    for name in ["classical", "inline", "missing"] {
        assert!(!shared(&next, name), "{name}");
    }
    assert!(blocked(&next, "sub.one.test").await);
    let prior_updates = old.rule_provider_updates();
    next.initialize_providers().await;
    assert!(!shared(&reload(yaml, home), "domains"));
    assert!(blocked(&next, "sub.one.test").await);
    let updates = next.rule_provider_updates();
    assert!(
        next.rule_providers()["domains"]
            .replace_from_bytes(b"+.two.test\n".to_vec())
            .await
            .unwrap()
    );
    assert!(updates.has_changed().unwrap());
    assert!(!prior_updates.has_changed().unwrap());
    assert!(!blocked(&next, "sub.one.test").await);
    assert!(blocked(&next, "sub.two.test").await);
    next.shutdown_providers().await;
}

#[tokio::test]
async fn only_changed_dns_dependencies_invalidate_answers() {
    timeout(LIMIT, async {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = dns.local_addr().unwrap();
        let yaml = format!(
            "find-process-mode: 'off'
ipv6: true
dns:
  enable: true
  ipv6: false
  use-system-hosts: false
  nameserver: ['{addr}']
  nameserver-policy: {{'rule-set:policy': '{addr}'}}
rule-providers:
  policy: {{type: file, path: policy, behavior: domain, format: text}}
  unrelated: {{type: file, path: unrelated, behavior: domain, format: text}}
rules: ['MATCH,DIRECT']"
        );
        for name in ["policy", "unrelated"] {
            fs::write(home.join(name), "+.one.test\n").unwrap();
        }
        let profile = parse_and_validate_at(yaml.as_bytes(), home).unwrap();
        let tunnel =
            Tunnel::from_validated_config_at(&profile, None, ConnectionManager::new(), home)
                .unwrap();
        tunnel.initialize_providers().await;
        // Internal lookups follow global ipv6, not the DNS listener's AAAA policy.
        // Each cache miss asks both questions, in either order.
        let addresses = |last: u8| {
            [
                IpAddr::from([192, 0, 2, last]),
                IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::from(last)]),
            ]
        };
        let server = tokio::spawn(async move {
            let mut bytes = [0; 1024];
            for [v4, v6] in [addresses(1), addresses(2)] {
                for _ in 0..2 {
                    let (len, peer) = dns.recv_from(&mut bytes).await.unwrap();
                    let request = Message::from_vec(&bytes[..len]).unwrap();
                    let question = &request.queries[0];
                    let ip = match question.query_type() {
                        RecordType::A => v4,
                        RecordType::AAAA => v6,
                        kind => panic!("unexpected question: {kind}"),
                    };
                    let mut reply = Message::response(request.metadata.id, OpCode::Query);
                    reply.add_query(question.clone());
                    reply.add_answer(Record::from_rdata(question.name().clone(), 60, ip.into()));
                    dns.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
                }
            }
        });
        let resolve = || tunnel.resolver().resolve_real_ip("one.test");
        let first = resolve().await.unwrap();
        assert!(!first.from_cache);
        assert_eq!(first.ips, addresses(1));
        assert!(
            tunnel.rule_providers()["unrelated"]
                .replace_from_bytes(b"+.two.test\n".to_vec())
                .await
                .unwrap()
        );
        let cached = resolve().await.unwrap();
        assert!(cached.from_cache);
        assert_eq!(cached.ips, first.ips);
        assert!(
            tunnel.rule_providers()["policy"]
                .replace_from_bytes(b"+.two.test\n".to_vec())
                .await
                .unwrap()
        );
        let refreshed = resolve().await.unwrap();
        assert!(!refreshed.from_cache);
        assert_eq!(refreshed.ips, addresses(2));
        server.await.unwrap();
        tunnel.shutdown_providers().await;
    })
    .await
    .unwrap();
}

async fn request(listener: &TcpListener) -> (String, TcpStream) {
    let mut stream = BufReader::new(listener.accept().await.unwrap().0);
    let mut headers = String::new();
    while !headers.ends_with("\r\n\r\n") {
        assert_ne!(stream.read_line(&mut headers).await.unwrap(), 0);
    }
    let path = headers.split_ascii_whitespace().nth(1).unwrap().to_owned();
    (path, stream.into_inner())
}

async fn reply(stream: &mut TcpStream, body: &str) {
    let response = format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await.unwrap();
}

#[tokio::test]
async fn cached_first_then_proxies_then_eight_prioritized_rules_and_shutdown_joins_all_downloads() {
    timeout(LIMIT, async {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        fs::write(home.join("cached"), "+.cached.test\n").unwrap();
        fs::write(home.join("bad"), "proxies: [").unwrap();
        fs::write(home.join("z-dns"), "").unwrap();
        let mut yaml = format!("find-process-mode: 'off'
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-filter: ['rule-set:z-fake']
  nameserver: [127.0.0.1]
  nameserver-policy: {{'rule-set:z-dns': 127.0.0.2}}
  proxy-server-nameserver: [127.0.0.1]
  proxy-server-nameserver-policy: {{'rule-set:z-proxy': 127.0.0.3}}
proxy-providers:
  nodes: {{type: http, url: 'http://{addr}/nodes', path: bad}}
rules: ['RULE-SET,z-route,REJECT', 'RULE-SET,cached,REJECT', 'MATCH,DIRECT']
rule-providers:\n");
        for name in ["a7", "a6", "a5", "a4", "a3", "a2", "a1", "a0", "cached", "z-route", "z-dns", "z-proxy", "z-fake"] {
            yaml.push_str(&format!("  {name}: {{type: http, url: 'http://{addr}/{name}', path: {name}, behavior: domain, format: text}}\n"));
        }
        let profile = parse_and_validate_at(yaml.as_bytes(), home).unwrap();
        let tunnel = Tunnel::from_validated_config_at(&profile, None, ConnectionManager::new(), home).unwrap();
        tokio::join!(tunnel.initialize_providers(), tunnel.initialize_providers());
        assert!(blocked(&tunnel, "cached.test").await);
        let (path, mut socket) = request(&listener).await;
        assert_eq!(path, "/nodes");
        reply(&mut socket, "proxies: [{name: sample, type: direct}]").await;
        let mut active = Vec::new();
        for _ in 0..8 {
            active.push(request(&listener).await);
        }
        assert_eq!(tunnel.proxy_providers()["nodes"].snapshot().proxies[0].name(), "sample");
        active.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(active.iter().map(|(path,_)| path.as_str()).collect::<Vec<_>>(), ["/a0", "/a1", "/a2", "/a3", "/z-dns", "/z-fake", "/z-proxy", "/z-route"]);
        let mut updates = tunnel.rule_provider_updates();
        reply(&mut active.pop().unwrap().1, "+.hit.test\n").await;
        updates.changed().await.unwrap();
        assert!(blocked(&tunnel, "hit.test").await);
        let next = request(&listener).await;
        assert_eq!(next.0, "/a4");
        active.push(next);
        tunnel.shutdown_providers().await;
        for (_, mut stream) in active {
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        }
        assert!(!home.join("a4").exists());
        assert_eq!(fs::read(home.join("z-dns")).unwrap(), b"");
    }).await.unwrap();
}

#[tokio::test]
async fn a_discarded_candidate_keeps_the_old_download_but_activation_cancels_it() {
    timeout(LIMIT, async {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let yaml = format!("find-process-mode: 'off'\nrule-providers:\n  remote: {{type: http, interval: 60, path: list, url: 'http://{}/rules', behavior: domain, format: text}}", listener.local_addr().unwrap());
        fs::write(home.join("list"), "local.test\n").unwrap();
        fs::OpenOptions::new().write(true).open(home.join("list")).unwrap().set_modified(std::time::SystemTime::UNIX_EPOCH).unwrap();
        let profile = parse_and_validate_at(yaml.as_bytes(), home).unwrap();
        let old = Tunnel::from_validated_config_at(&profile, None, ConnectionManager::new(), home).unwrap();
        old.initialize_providers().await;
        let (_, mut conn) = request(&listener).await;
        let next = parse_and_validate_at(b"rules: ['MATCH,DIRECT']", home).unwrap();
        let reload = || Tunnel::reload_validated_config_at(&next, None, &old, &profile.raw, home).unwrap();
        let mut events = old.rule_provider_updates();
        drop(reload());
        reply(&mut conn, "fresh.test\n").await;
        events.changed().await.unwrap();
        assert!(old.rule_providers()["remote"].apply_domain("fresh.test"));
        let same = Tunnel::reload_validated_config_at(&profile, None, &old, &profile.raw, home).unwrap();
        assert!(Arc::ptr_eq(&same.rule_providers()["remote"], &old.rule_providers()["remote"]));
        let different = parse_and_validate_at(yaml.replace("path: list", "path: missing").as_bytes(), home).unwrap();
        let second = Tunnel::reload_validated_config_at(&different, None, &old, &profile.raw, home).unwrap();
        second.initialize_providers().await;
        let (_, mut conn) = request(&listener).await;
        let activated = Tunnel::reload_validated_config_at(&next, None, &second, &different.raw, home).unwrap();
        activated.initialize_providers().await;
        assert_eq!(conn.read(&mut [0]).await.unwrap(), 0);
        assert!(!home.join("missing").exists());
        activated.shutdown_providers().await;
    }).await.unwrap();
}
