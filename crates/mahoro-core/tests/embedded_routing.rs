#![cfg(feature = "embed")]

use std::sync::Arc;

use mahoro_common::constant::LogLevel;
use mahoro_common::metadata::{InboundType, Metadata};
use mahoro_core::config::parse_and_validate;
use mahoro_core::logging::set_log_observer;
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;
use mahoro_dns::resolver::QueryInitiator;
use mahoro_net::dialer::Dialer;
use mahoro_outbound::adapter::DialContext;
use tokio::sync::mpsc;

fn destination(host: &str) -> Metadata {
    Metadata {
        inbound_type: InboundType::Tun,
        host: host.into(),
        dst_port: 443,
        ..Default::default()
    }
}

#[tokio::test]
async fn one_shared_resolver_attributes_live_dials_and_rule_lookups() {
    let config = parse_and_validate(
        br#"
find-process-mode: 'off'
dns:
  enable: true
  ipv6: false
  nameserver: ['rcode://success']
proxies:
  - {name: upstream, type: socks5, server: proxy.test, port: 12345}
rules:
  - IP-CIDR,192.0.2.0/24,REJECT
  - MATCH,DIRECT
"#,
    )
    .unwrap();
    let tunnel = Tunnel::from_validated_config(&config, None, ConnectionManager::new()).unwrap();
    let (dns, mut queries) = mpsc::channel(8);
    tunnel
        .resolver()
        .set_query_observer(Some(Arc::new(move |event| {
            dns.try_send((event.initiator, event.question.name().to_utf8()))
                .unwrap();
        })));
    let (events, mut logs) = mpsc::unbounded_channel();
    set_log_observer(
        LogLevel::Info,
        Some(Arc::new(move |record| {
            events
                .send((record.level, record.template, record.message.to_owned()))
                .unwrap();
        })),
    );
    let result = tunnel
        .dry_run_match(destination("rule.test"))
        .await
        .unwrap();
    assert!(result.direct);
    assert_eq!(
        queries.try_recv().unwrap(),
        (QueryInitiator::Rule, "rule.test.".into())
    );
    assert!(logs.try_recv().is_err());
    let ctx = DialContext::new(Arc::new(Dialer::default()), tunnel.resolver().clone());
    for (name, initiator, expected) in [
        ("DIRECT", QueryInitiator::Direct, "target.test."),
        ("upstream", QueryInitiator::Proxy, "proxy.test."),
    ] {
        let adapter = tunnel.get_proxy(name).unwrap();
        assert!(
            adapter
                .dial_tcp(&destination("target.test"), &ctx)
                .await
                .is_err()
        );
        assert_eq!(queries.try_recv().unwrap(), (initiator, expected.into()));
    }
    assert!(queries.try_recv().is_err());
    let (_client, inbound) = tokio::io::duplex(64);
    tunnel
        .handle_tcp(inbound, destination("failed.test"))
        .await
        .unwrap_err();
    let (level, template, message) = logs.try_recv().unwrap();
    assert_eq!(level, LogLevel::Warning);
    assert!(template.contains("dial {} (match {}/{})"));
    assert!(!template.contains("failed.test"));
    assert!(message.contains("dial DIRECT (match Match/") && message.contains("failed.test:443"));
    assert!(logs.try_recv().is_err());
    assert!(tunnel.stats().is_empty());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let (client, inbound) = tokio::io::duplex(64);
    drop(client);
    let (forwarded, _) = tokio::join!(
        tunnel.handle_tcp(
            inbound,
            Metadata {
                src_ip: Some(target.ip()),
                src_port: 3000,
                dst_ip: Some(target.ip()),
                dst_port: target.port(),
                inbound_type: InboundType::Tun,
                ..Default::default()
            }
        ),
        async { drop(listener.accept().await.unwrap()) }
    );
    forwarded.unwrap();
    let (level, template, message) = logs.try_recv().unwrap();
    assert_eq!(level, LogLevel::Info);
    assert_eq!(template, "[{}] {} --> {} match {} using {}");
    assert_eq!(
        message,
        format!("[TCP] 127.0.0.1:3000 --> {target} match Match using DIRECT")
    );
    assert!(logs.try_recv().is_err());
    set_log_observer(LogLevel::Silent, None);
    tunnel.resolver().set_query_observer(None);
}
