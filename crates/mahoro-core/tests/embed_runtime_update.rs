#![cfg(feature = "embed")]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, OpCode, Query};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use mahoro_common::constant::TunnelMode;
use mahoro_common::structure::DynValue;
use mahoro_core::config::parse_and_validate_at;
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;
use mahoro_dns::hosts::HostValue;
use mahoro_dns::{SystemDnsProvider, set_system_dns_provider};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(5);

fn query(kind: RecordType) -> Message {
    let mut request = Message::query();
    request.add_query(Query::query(Name::from_ascii("lease.test.").unwrap(), kind));
    request
}

#[tokio::test]
async fn unpublished_settings_are_inert_and_live_updates_preserve_leases_selection_and_observers() {
    let dir = tempfile::tempdir().unwrap();
    let mut profile = parse_and_validate_at(
        br#"ipv6: false
hosts: {old.test: 192.0.2.1}
dns:
  enable: true
  ipv6: true
  use-system-hosts: false
  enhanced-mode: fake-ip
  nameserver: [rcode://success]
  direct-nameserver: [rcode://success]
  proxy-server-nameserver: [rcode://success]
proxy-groups:
  - {name: group, type: select, proxies: [DIRECT, REJECT]}
rule-providers:
  inline: {type: inline, behavior: domain, payload: [one.test]}
rules: ['RULE-SET,inline,group', 'MATCH,DIRECT']
"#,
        dir.path(),
    )
    .unwrap();
    let tunnel =
        Tunnel::from_validated_config_at(&profile, None, ConnectionManager::new(), dir.path())
            .unwrap();
    tunnel.select_proxy("group", "REJECT").unwrap();
    tunnel.set_mode(TunnelMode::Global);
    tunnel.set_rules_disabled(&[(0, true)].into());
    let provider = tunnel.rule_providers()["inline"].clone();
    let geo = tunnel.geo_runtime().unwrap().clone();
    let resolver = tunnel.resolver().clone();
    let (events, mut observed) = tokio::sync::mpsc::unbounded_channel();
    resolver.set_query_observer(Some(Arc::new(move |event| {
        events.send(event.question.query_type()).unwrap();
    })));
    resolver.set_module_hosts([("overlay.test".into(), vec![HostValue::parse("192.0.2.4")])]);
    let a = query(RecordType::A);
    let aaaa = query(RecordType::AAAA);
    let v4 = resolver.exchange(&a).await.unwrap().answers.remove(0);
    assert_eq!(observed.try_recv().unwrap(), RecordType::A);
    let raw = &mut profile.raw;
    raw.hosts.clear();
    raw.hosts
        .insert("new.test".into(), DynValue::String("192.0.2.2".into()));
    raw.ipv6 = true;
    raw.dns.fake_ip_range6 = "fd00:1234::/64".into();
    let pending = tunnel.prepare_runtime_update(raw).unwrap();
    drop(pending);
    assert_eq!(
        resolver.host_override("old.test"),
        Some(HostValue::parse("192.0.2.1"))
    );
    assert!(resolver.host_override("new.test").is_none());
    assert!(resolver.exchange(&aaaa).await.unwrap().answers.is_empty());
    assert_eq!(observed.try_recv().unwrap(), RecordType::AAAA);
    raw.dns.nameserver.clear();
    assert!(tunnel.prepare_runtime_update(raw).is_err());
    assert!(resolver.host_override("new.test").is_none());
    raw.dns.nameserver.push("rcode://success".into());
    let range4 = std::mem::take(&mut raw.dns.fake_ip_range);
    let range6 = std::mem::take(&mut raw.dns.fake_ip_range6);
    assert!(tunnel.prepare_runtime_update(raw).is_err());
    raw.dns.fake_ip_range = range4;
    raw.dns.fake_ip_range6 = range6;
    tunnel.prepare_runtime_update(raw).unwrap().apply();
    for linked in [
        resolver.as_ref(),
        resolver.direct().unwrap(),
        resolver.proxy_server(),
    ] {
        assert!(linked.host_override("old.test").is_none());
        assert_eq!(
            linked.host_override("new.test"),
            Some(HostValue::parse("192.0.2.2"))
        );
        assert_eq!(
            linked.host_override("overlay.test"),
            Some(HostValue::parse("192.0.2.4"))
        );
    }
    let v6 = resolver.exchange(&aaaa).await.unwrap().answers.remove(0);
    assert_eq!(observed.try_recv().unwrap(), RecordType::AAAA);
    let RData::AAAA(ip) = v6.data else {
        panic!("expected AAAA")
    };
    raw.dns.ipv6 = false;
    tunnel.prepare_runtime_update(raw).unwrap().apply();
    assert!(resolver.exchange(&aaaa).await.unwrap().answers.is_empty());
    for linked in [
        resolver.as_ref(),
        resolver.direct().unwrap(),
        resolver.proxy_server(),
    ] {
        assert!(linked.ipv6_enabled());
    }
    raw.dns.ipv6 = true;
    tunnel.prepare_runtime_update(raw).unwrap().apply();
    assert_eq!(
        resolver.exchange(&aaaa).await.unwrap().answers,
        std::slice::from_ref(&v6)
    );
    let cidr = std::mem::take(&mut raw.dns.fake_ip_range6);
    raw.ipv6 = false;
    tunnel.prepare_runtime_update(raw).unwrap().apply();
    assert!(resolver.exchange(&aaaa).await.unwrap().answers.is_empty());
    assert_eq!(
        resolver.lookup_fakeip_host(ip.0.into()).as_deref(),
        Some("lease.test")
    );
    raw.ipv6 = true;
    raw.dns.fake_ip_range6 = cidr;
    resolver.set_fake_ipv6_enabled(false);
    tunnel.prepare_runtime_update(raw).unwrap().apply();
    assert!(resolver.exchange(&aaaa).await.unwrap().answers.is_empty());
    resolver.set_fake_ipv6_enabled(true);
    assert_eq!(resolver.exchange(&aaaa).await.unwrap().answers, [v6]);
    assert_eq!(resolver.exchange(&a).await.unwrap().answers, [v4]);
    assert!(Arc::ptr_eq(tunnel.resolver(), &resolver));
    assert!(Arc::ptr_eq(tunnel.geo_runtime().unwrap(), &geo));
    assert!(Arc::ptr_eq(&tunnel.rule_providers()["inline"], &provider));
    assert_eq!(
        tunnel.get_proxy("group").unwrap().now().as_deref(),
        Some("REJECT")
    );
    assert_eq!(tunnel.mode(), TunnelMode::Global);
    assert!(tunnel.rules_info()[0].disabled);
}

async fn reply(socket: &UdpSocket, last: u8) {
    let mut bytes = [0; 512];
    let (len, peer) = socket.recv_from(&mut bytes).await.unwrap();
    let request = Message::from_vec(&bytes[..len]).unwrap();
    let question = &request.queries[0];
    let mut answer = Message::response(request.metadata.id, OpCode::Query);
    answer.add_query(question.clone());
    answer.add_answer(Record::from_rdata(
        question.name().clone(),
        60,
        RData::A(Ipv4Addr::new(192, 0, 2, last).into()),
    ));
    socket
        .send_to(&answer.to_vec().unwrap(), peer)
        .await
        .unwrap();
}

#[tokio::test]
async fn system_upstream_toggles_retire_only_the_old_primary_answers() {
    timeout(LIMIT, async {
        let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let system = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = system.local_addr().unwrap();
        let previous = set_system_dns_provider(Some(Arc::new(SystemDnsProvider::new(move || {
            Ok(vec![addr])
        }))));
        let mut raw = mahoro_core::config::RawConfig {
            ipv6: false,
            ..Default::default()
        };
        raw.dns.enable = true;
        raw.dns.use_system_hosts = false;
        raw.dns.nameserver = vec![dns.local_addr().unwrap().to_string()];
        let tunnel = Tunnel::from_raw_config(&raw, None).unwrap();
        let resolve = || tunnel.resolver().resolve_real_ip("cache.test");
        let (first, ()) = tokio::join!(resolve(), reply(&dns, 1));
        assert_eq!(first.unwrap().ips, [IpAddr::from([192, 0, 2, 1])]);
        raw.unified_delay = !raw.unified_delay;
        tunnel.prepare_runtime_update(&raw).unwrap().apply();
        assert!(resolve().await.unwrap().from_cache);
        raw.dns.nameserver.push("system://".into());
        tunnel.prepare_runtime_update(&raw).unwrap().apply();
        let (second, ()) = tokio::join!(resolve(), async {
            dns.recv_from(&mut [0; 512]).await.unwrap();
            reply(&system, 2).await;
        });
        assert_eq!(second.unwrap().ips, [IpAddr::from([192, 0, 2, 2])]);
        raw.dns.nameserver.pop();
        tunnel.prepare_runtime_update(&raw).unwrap().apply();
        let (third, ()) = tokio::join!(resolve(), reply(&dns, 3));
        assert_eq!(third.unwrap().ips, [IpAddr::from([192, 0, 2, 3])]);
        set_system_dns_provider(previous);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn provider_uses_only_committed_user_agents() {
    timeout(LIMIT, async {
        let dir = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let yaml = format!(
            "global-ua: before
proxy-providers:
  nodes: {{type: http, url: 'http://{addr}/nodes', path: nodes}}
rules: ['MATCH,DIRECT']
"
        );
        let mut profile = parse_and_validate_at(yaml.as_bytes(), dir.path()).unwrap();
        let tunnel =
            Tunnel::from_validated_config_at(&profile, None, ConnectionManager::new(), dir.path())
                .unwrap();
        let provider = &tunnel.proxy_providers()["nodes"];
        profile.raw.global_ua = "after".into();
        let update = tunnel.prepare_runtime_update(&profile.raw).unwrap();
        let refresh = async |expected: &str| {
            let (result, ()) = tokio::join!(tunnel.refresh_proxy_provider(provider), async {
                let mut stream = BufReader::new(listener.accept().await.unwrap().0);
                let mut request = String::new();
                while !request.ends_with("\r\n\r\n") {
                    assert_ne!(stream.read_line(&mut request).await.unwrap(), 0);
                }
                assert!(
                    request
                        .to_ascii_lowercase()
                        .contains(&format!("\r\nuser-agent: {expected}\r\n"))
                );
                let body = "proxies: [{name: sample, type: direct}]";
                let response = format!(
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            });
            result.unwrap();
        };
        refresh("before").await;
        update.apply();
        refresh("after").await;
    })
    .await
    .unwrap();
}
