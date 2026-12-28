use std::sync::Arc;

use mahoro_common::constant::TunnelMode;
use mahoro_common::metadata::{Metadata, Network};
use mahoro_dns::fakeip::{DEFAULT_FAKEIP_RANGE_V4, FakeIpPool};
use mahoro_dns::resolver::{DnsResolver, ResolverConfig};
use mahoro_net::dialer::{DialOptions, Dialer};
use mahoro_outbound::adapter::{
    BoxFuture, BoxedStream, DelayHistory, DialContext, ProxyAdapter, ProxyType,
    with_pending_handshake,
};
use mahoro_rules::rule::RuleWrapper;
use mahoro_rules::rule::parser::parse_rule_line;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::stats::ConnectionManager;
use crate::tunnel::Tunnel;

#[tokio::test]
async fn udp_handoff_is_idempotent_and_keeps_an_existing_queue_on_conflict() {
    let config = crate::config::RawConfig::default();
    let old = Tunnel::from_raw_config(&config, None).unwrap();
    let new = Tunnel::from_raw_config(&config, None).unwrap();
    new.inherit_udp_dispatcher(&old).unwrap();
    new.inherit_udp_dispatcher(&old).unwrap();
    assert!(Arc::ptr_eq(new.udp_dispatcher(), old.udp_dispatcher()));

    let active = Tunnel::from_raw_config(&config, None).unwrap();
    let queue = active.udp_dispatcher().clone();
    assert!(active.inherit_udp_dispatcher(&old).is_err());
    assert!(Arc::ptr_eq(active.udp_dispatcher(), &queue));
}

#[tokio::test]
async fn concurrent_controller_and_direct_selections_persist_the_live_member() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let cache = Arc::new(crate::cache::CacheStore::open(home.join("cache.db")).unwrap());
    let config = crate::config::parse_and_validate_at(
        b"profile: {store-selected: true}\nproxy-groups:\n  - {name: pick, type: select, proxies: [DIRECT, REJECT]}\n",
        home,
    )
    .unwrap();
    let tunnel = Tunnel::from_validated_config_at(
        &config,
        Some(cache.clone()),
        ConnectionManager::new(),
        home,
    )
    .unwrap();
    let group = tunnel.get_proxy("pick").unwrap();
    let runtime = tokio::runtime::Handle::current();
    let barrier = std::sync::Barrier::new(2);
    for _ in 0..16 {
        std::thread::scope(|scope| {
            scope.spawn(|| {
                barrier.wait();
                runtime
                    .block_on(tunnel.select_proxy_manually("pick", "REJECT"))
                    .unwrap();
            });
            barrier.wait();
            tunnel.select_proxy("pick", "DIRECT").unwrap();
        });
        assert_eq!(group.now().unwrap(), cache.selected_map().unwrap()["pick"]);
    }
}

#[tokio::test]
async fn reload_uses_current_targets_flags_and_counters_even_when_patterns_match() {
    use crate::config::parse_and_validate_at;
    use std::collections::HashMap;

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let mut yaml = String::from("find-process-mode: 'off'\nrules:\n");
    for i in 0..20 {
        yaml.push_str(&format!("  - DOMAIN,d{i}.test,REJECT\n"));
    }
    yaml.push_str("  - IP-CIDR,192.0.2.0/24,REJECT,no-resolve\n  - MATCH,DIRECT\n");
    let config = parse_and_validate_at(yaml.as_bytes(), home).unwrap();
    let old =
        Tunnel::from_validated_config_at(&config, None, ConnectionManager::new(), home).unwrap();
    let request = || Metadata {
        host: "d7.test".to_owned(),
        dst_port: 443,
        ..Default::default()
    };
    assert_eq!(
        old.match_proxy(&mut request()).await.adapter.name(),
        "REJECT"
    );
    old.set_rules_disabled(&HashMap::from([(7, true)]));
    let reload = |text: &str| {
        let next = old.parse_reload_at(text.as_bytes(), home).unwrap();
        Tunnel::reload_validated_config_at(&next, None, &old, &config.raw, home).unwrap()
    };
    let fresh = reload(&yaml);
    assert_eq!(fresh.rules_info()[7].hit_count, 0);
    assert_eq!(fresh.rules_info()[0].miss_count, 0);
    assert_eq!(
        fresh.match_proxy(&mut request()).await.adapter.name(),
        "REJECT"
    );
    assert!(old.rules_info()[7].disabled);
    let changed = reload(&yaml.replace("d7.test,REJECT", "d7.test,DIRECT"));
    assert_eq!(
        changed.match_proxy(&mut request()).await.adapter.name(),
        "DIRECT"
    );
    let changed = reload(
        &yaml
            .replace("d7.test", "other.test")
            .replace("no-resolve", "src"),
    );
    assert_eq!(
        changed.match_proxy(&mut request()).await.adapter.name(),
        "DIRECT"
    );
    let mut by_ip = Metadata {
        src_ip: Some("192.0.2.15".parse().unwrap()),
        dst_ip: Some("198.51.100.1".parse().unwrap()),
        ..Default::default()
    };
    assert_eq!(
        changed.match_proxy(&mut by_ip).await.adapter.name(),
        "REJECT"
    );
    assert!(
        old.parse_reload_at(yaml.replace("REJECT", "Missing").as_bytes(), home)
            .is_err()
    );
}

#[tokio::test]
async fn prefetched_payload_does_not_block_server_first_data() {
    use std::time::Duration;

    use tokio::sync::Notify;

    use crate::stats::NewTrackerParams;

    let stats = ConnectionManager::new();
    let tracker = stats.track(NewTrackerParams {
        metadata: Metadata::default(),
        chains: Vec::new(),
        provider_chains: Vec::new(),
        rule: String::new(),
        rule_payload: String::new(),
        initial_upload: 0,
        initial_download: 0,
        push_to_manager: true,
    });
    let cancel = Notify::new();
    let (mut client, mut inbound) = tokio::io::duplex(32);
    let (outbound, mut server) = tokio::io::duplex(1);
    let relay = super::relay::relay_bidirectional(
        super::tcp::InboundStream::Dyn(&mut inbound),
        Box::new(outbound),
        b"prefix ".to_vec(),
        &tracker,
        &cancel,
        None,
    );
    let exchange = async {
        server.write_all(b"!").await.unwrap();
        let mut greeting = [0];
        client.read_exact(&mut greeting).await.unwrap();
        assert_eq!(&greeting, b"!");

        client.write_all(b"tail").await.unwrap();
        client.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
        let mut payload = Vec::new();
        server.read_to_end(&mut payload).await.unwrap();
        assert_eq!(payload, b"prefix tail");
    };
    let (relay, ()) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(relay, exchange)
    })
    .await
    .unwrap();
    relay.unwrap();
    assert_eq!(stats.total(), (11, 1));
}

#[tokio::test]
async fn borrowed_plaintext_survives_short_writes_and_backpressure() {
    let data = b"first record, second record";
    let mut source = &data[..];
    let (mut writer, mut reader) = tokio::io::duplex(3);
    let send = async {
        loop {
            let n = std::future::poll_fn(|cx| {
                super::relay::poll_buffered_write(cx, &mut source, &mut writer)
            })
            .await
            .unwrap();
            if n == 0 {
                break;
            }
        }
        drop(writer);
    };
    let mut output = Vec::new();
    let (_, received) = tokio::join!(send, reader.read_to_end(&mut output));
    assert_eq!(received.unwrap(), data.len());
    assert_eq!(&output, data);
}

#[tokio::test]
async fn bulk_upload_flushes_accepted_bytes_before_reporting_a_source_error() {
    use std::io::ErrorKind;
    use std::pin::Pin;
    use std::task::Poll;
    use tokio::io::{AsyncWrite, BufWriter};

    let (writer, mut reader) = tokio::io::duplex(3);
    let mut writer = BufWriter::new(writer);
    let mut dir = super::relay::CopyDir::new(Vec::new());
    let mut bytes = 0;
    let send = async {
        let mut source = &b"accepted"[..];
        let error = std::future::poll_fn(|cx| {
            dir.poll_copy(
                cx,
                &mut source,
                &mut writer,
                &mut bytes,
                |src, dst, cx, _, read_error| {
                    if src.is_empty() {
                        *read_error = Some(ErrorKind::ConnectionReset.into());
                        return Some(Poll::Ready(Ok(0)));
                    }
                    let result = Pin::new(dst).poll_write(cx, src);
                    if let Poll::Ready(Ok(n)) = result {
                        *src = &src[n..];
                    }
                    Some(result)
                },
            )
        })
        .await
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ConnectionReset);
        drop(writer);
    };
    let mut output = Vec::new();
    let (_, read) = tokio::join!(send, reader.read_to_end(&mut output));
    assert_eq!(read.unwrap(), bytes);
    assert_eq!(output, b"accepted");
}

#[tokio::test]
async fn relay_delivers_complete_records_before_a_read_error_under_backpressure() {
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, ReadBuf};

    struct Records(u8);
    impl AsyncRead for Records {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.0 == 4 {
                return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
            }
            buf.put_slice(&[self.0; 4096]);
            self.0 += 1;
            Poll::Ready(Ok(()))
        }
    }

    let mut dir = super::relay::CopyDir::new(Vec::new());
    let (mut writer, mut reader) = tokio::io::duplex(997);
    let mut bytes = 0;
    let mut source = Records(0);
    let send = async {
        let error = std::future::poll_fn(|cx| {
            dir.poll_copy(cx, &mut source, &mut writer, &mut bytes, |_, _, _, _, _| {
                None
            })
        })
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        drop(writer);
    };
    let mut output = Vec::new();
    let (_, received) = tokio::join!(send, reader.read_to_end(&mut output));
    assert_eq!(received.unwrap(), 4 * 4096);
    assert_eq!(bytes, output.len());
    for (i, record) in output.chunks(4096).enumerate() {
        assert_eq!(record, &[i as u8; 4096]);
    }
}

#[tokio::test]
async fn failed_early_handshake_replays_the_original_payload_once() {
    use std::io;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    struct Pending(Arc<AtomicUsize>);

    impl ProxyAdapter for Pending {
        fn name(&self) -> &str {
            "pending"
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
            Box::pin(async move {
                let (stream, mut peer) = tokio::io::duplex(1024);
                if self.0.fetch_add(1, Ordering::Relaxed) != 0 {
                    tokio::spawn(async move {
                        let mut payload = [0; 7];
                        peer.read_exact(&mut payload).await.unwrap();
                        peer.write_all(&payload).await.unwrap();
                        peer.shutdown().await.unwrap();
                        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
                    });
                }
                Ok(with_pending_handshake(Box::new(stream), None))
            })
        }
    }

    let stats = ConnectionManager::new();
    let tunnel = Tunnel::new(
        TunnelMode::Direct,
        Arc::new(DnsResolver::new(ResolverConfig::default())),
        Arc::new(Dialer::default()),
        stats.clone(),
        None,
    );
    let attempts = Arc::new(AtomicUsize::new(0));
    tunnel.insert_proxy(Arc::new(Pending(attempts.clone())));
    let metadata = Metadata {
        dst_ip: Some("127.0.0.1".parse().unwrap()),
        dst_port: 12345,
        special_proxy: "pending".to_owned(),
        ..Metadata::default()
    };
    let (mut client, inbound) = tokio::io::duplex(1024);
    client.write_all(b"payload").await.unwrap();
    client.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        let (relay, echo) = tokio::join!(tunnel.handle_tcp(inbound, metadata), async {
            let mut echo = Vec::new();
            client.read_to_end(&mut echo).await.unwrap();
            echo
        },);
        relay.unwrap();
        assert_eq!(echo, b"payload");
    })
    .await
    .unwrap();
    assert_eq!(attempts.load(Ordering::Relaxed), 2);
    let (up, down) = stats.total();
    assert_eq!((up, down), (7, 7));
}

#[tokio::test]
async fn cancelled_tcp_relay_unregisters_its_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = listener.local_addr().unwrap();
    let stats = ConnectionManager::new();
    let tunnel = Tunnel::new(
        TunnelMode::Direct,
        Arc::new(DnsResolver::new(ResolverConfig::default())),
        Arc::new(Dialer::default()),
        stats.clone(),
        None,
    );
    let (mut client, inbound) = tokio::io::duplex(1024);
    let relay = tokio::spawn(async move {
        let metadata = Metadata {
            network: Network::Tcp,
            dst_ip: Some(destination.ip()),
            dst_port: destination.port(),
            ..Metadata::default()
        };
        tunnel.handle_tcp(inbound, metadata).await
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let (mut target, _) = listener.accept().await.unwrap();
        client.write_all(b"active").await.unwrap();
        target.read_exact(&mut [0; 6]).await.unwrap();
        assert_eq!(stats.snapshot().connections.len(), 1);
        relay.abort();
        assert!(relay.await.unwrap_err().is_cancelled());
        assert!(stats.snapshot().connections.is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tunnel_routes_rules_fakeip_modes_and_relays_with_stats() {
    // Loopback echo backend
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                if let Ok(n) = s.read(&mut buf).await
                    && n > 0
                {
                    let _ = s.write_all(&buf[..n]).await;
                    let _ = s.shutdown().await;
                }
            });
        }
    });

    let fake_pool = Arc::new(FakeIpPool::new(DEFAULT_FAKEIP_RANGE_V4, 32).unwrap());
    let fake_ip = fake_pool.lookup("blocked.example").unwrap();

    let resolver = Arc::new(DnsResolver::new(ResolverConfig {
        fakeip_v4: Some(fake_pool),
        ..Default::default()
    }));
    let dialer = Arc::new(Dialer::new(DialOptions::default()));
    let stats = ConnectionManager::new();

    let tunnel = Arc::new(Tunnel::new(
        TunnelMode::Rule,
        resolver,
        dialer,
        Arc::clone(&stats),
        None,
    ));
    tunnel.update_rules(vec![
        Arc::new(RuleWrapper::new(
            parse_rule_line("DOMAIN,blocked.example,REJECT", None).unwrap(),
        )),
        Arc::new(RuleWrapper::new(
            parse_rule_line("MATCH,DIRECT", None).unwrap(),
        )),
    ]);

    // 1. FakeIP reverse lookup triggers DOMAIN,blocked.example,REJECT
    let mut blocked_meta = Metadata {
        network: Network::Tcp,
        dst_ip: Some(fake_ip),
        dst_port: 443,
        ..Default::default()
    };
    let matched = tunnel.match_proxy(&mut blocked_meta).await;
    assert_eq!(matched.adapter.name(), "REJECT");
    assert_eq!(blocked_meta.host, "blocked.example");
    assert_eq!(matched.rule_name, "Domain");

    // 2. Switching mode to Direct bypasses REJECT rule
    tunnel.set_mode(TunnelMode::Direct);
    let m2 = tunnel.match_proxy(&mut blocked_meta).await;
    assert_eq!(m2.adapter.name(), "DIRECT");
    tunnel.set_mode(TunnelMode::Rule);

    // 3. End-to-end TCP relay through Tunnel + live traffic accounting
    let (mut client, server_side) = tokio::io::duplex(4096);
    let direct_meta = Metadata {
        network: Network::Tcp,
        dst_ip: Some(echo_addr.ip()),
        dst_port: echo_addr.port(),
        ..Default::default()
    };
    let t_clone = Arc::clone(&tunnel);
    let relay_task =
        tokio::spawn(async move { t_clone.handle_tcp(server_side, direct_meta).await });

    client.write_all(b"mahoro-tunnel-ok").await.unwrap();
    client.shutdown().await.unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    assert_eq!(&resp, b"mahoro-tunnel-ok");
    relay_task.await.unwrap().unwrap();

    let (up, down) = stats.total();
    assert_eq!(up, 16);
    assert_eq!(down, 16);
    assert!(stats.is_empty());
}
