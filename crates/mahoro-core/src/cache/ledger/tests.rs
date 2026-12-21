use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_transport::socks5::{CMD_CONNECT, SocksAddr, server_handshake};
use redb::backends::InMemoryBackend;
use redb::{BackendError, Database, StorageBackend};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Notify, mpsc};
use tokio::time::timeout;

use super::*;
use crate::config::parse_and_validate;
use crate::stats::ConnectionManager;
use crate::tunnel::Tunnel;
use crate::udp::{UdpPacket, UdpSessionLifetime};

fn settings() -> Settings {
    Settings {
        enable: true,
        retention_days: 3,
        max_keys_per_day: 8,
        ..Settings::default()
    }
}

fn store(backend: impl StorageBackend) -> Arc<CacheStore> {
    let db = Database::builder().create_with_backend(backend).unwrap();
    Arc::new(CacheStore::initialize(db, None, Some(AtomicBool::new(true))).unwrap())
}

fn start(settings: Settings) -> Arc<Ledger> {
    let ledger = Ledger::start(store(InMemoryBackend::new()), &settings);
    ledger.clock.store(0, Ordering::Relaxed);
    ledger
}

fn params() -> NewTrackerParams {
    NewTrackerParams {
        metadata: Metadata {
            host: "Sensitive.Example.".into(),
            process: "private-app".into(),
            process_path: "/hidden/path/private-app".into(),
            in_user: "username:password".into(),
            remote_dst: "198.51.100.123".into(),
            ..Metadata::default()
        },
        chains: vec!["landing".into(), "policy".into()],
        provider_chains: Vec::new(),
        rule: "Domain".into(),
        rule_payload: "sensitive.example".into(),
        initial_upload: 3,
        initial_download: 1,
        push_to_manager: true,
    }
}

async fn rows(ledger: &Arc<Ledger>, group_by: Group) -> Vec<(Option<String>, u64, u64, u64)> {
    ledger
        .query(Query {
            group_by,
            ..Query::default()
        })
        .await
        .unwrap()
        .days
        .into_iter()
        .flat_map(|day| day.rows)
        .map(|row| {
            (
                row.key,
                row.totals.upload,
                row.totals.download,
                row.totals.connections,
            )
        })
        .collect()
}

fn persisted(cache: &CacheStore) -> Vec<u8> {
    let txn = cache.db.begin_read().unwrap();
    let table = txn.open_table(DAYS).unwrap();
    let mut bytes = Vec::new();
    for item in table.iter().unwrap() {
        bytes.extend_from_slice(item.unwrap().1.value());
    }
    bytes
}

#[test]
fn rejects_overcommitted_buffers_and_invalid_offsets_before_activation() {
    for config in [
        "retention-days: 0",
        "retention-days: 90, max-keys-per-day: 100",
        "max-keys-per-day: 0",
        "utc-offset-minutes: 841",
        "flush-interval-secs: 0",
        "track-applicaton: true",
    ] {
        let yaml = format!("traffic-ledger: {{enable: true, {config}}}");
        assert!(parse_and_validate(yaml.as_bytes()).is_err(), "{yaml}");
    }
}

#[tokio::test]
async fn disabled_leaves_schema_untouched_and_privacy_opt_ins_are_independent() {
    let disabled = start(Settings::default());
    assert!(disabled.record(&params(), None).is_none());
    let txn = disabled.cache.db.begin_read().unwrap();
    assert!(matches!(
        txn.open_table(DAYS),
        Err(TableError::TableDoesNotExist(_))
    ));
    assert!(matches!(
        txn.open_table(GENERATION),
        Err(TableError::TableDoesNotExist(_))
    ));

    for (track_host, track_application) in
        [(false, false), (true, false), (false, true), (true, true)]
    {
        let ledger = start(Settings {
            track_host,
            track_application,
            ..settings()
        });
        let mut flow = params();
        ledger.record(&flow, Some("front")).unwrap();
        flow.metadata.sniff_host = "https://user:password@example.test/private".into();
        flow.metadata.process = "C:\\hidden\\bad.exe".into();
        flow.chains = vec!["https://user:password@example.test/private".into()];
        ledger.record(&flow, None).unwrap();
        flow.metadata.sniff_host = "203.0.113.88".into();
        ledger.record(&flow, None).unwrap();
        ledger.flush().await.unwrap();
        let data = String::from_utf8(persisted(&ledger.cache)).unwrap();
        assert_eq!(data.contains("sensitive.example"), track_host);
        assert_eq!(data.contains("private-app"), track_application);
        for forbidden in [
            "Sensitive",
            "https",
            "password",
            "hidden",
            "203.0.113.88",
            "198.51.100.123",
        ] {
            assert!(!data.contains(forbidden));
        }
        assert_eq!(
            rows(&ledger, Group::Total).await,
            [(Some(String::new()), 9, 3, 3)]
        );
    }
}

#[tokio::test]
async fn long_lived_flows_split_at_local_midnight_and_interface_change_before_flush() {
    let ledger = start(Settings {
        utc_offset_minutes: 330,
        retention_days: 2,
        ..settings()
    });
    let midnight = 86_400 - 330 * 60;
    ledger.clock.store(midnight - 1, Ordering::Relaxed);
    ledger.set_interface("eth0");
    let recorder = ledger.record(&params(), Some("front")).unwrap();
    recorder.upload(2);
    ledger.clock.store(midnight, Ordering::Relaxed);
    recorder.download(8);
    ledger.set_interface("wwan0");
    recorder.upload(11);
    recorder.download(13);
    let query = || Query {
        from: Some("1970-01-01".into()),
        to: Some("1970-01-03".into()),
        group_by: Group::Interface,
    };
    let result = ledger.query(query()).await.unwrap();
    assert_eq!(result.days.len(), 2);
    assert_eq!(result.days[0].date, "1970-01-01");
    assert_eq!(
        result.days[0].rows[0].totals,
        Totals {
            upload: 5,
            download: 1,
            connections: 1
        }
    );
    assert_eq!(
        rows(&ledger, Group::Interface).await,
        [
            (Some("eth0".into()), 0, 8, 0),
            (Some("wwan0".into()), 11, 13, 0),
        ]
    );
    ledger.clock.store(midnight + 86_400, Ordering::Relaxed);
    // Even an idle day evicts the expired projection, including private groups.
    let result = ledger.query(query()).await.unwrap();
    assert_eq!(result.days.len(), 1);
    assert_eq!(result.days[0].date, "1970-01-02");
    assert!(rows(&ledger, Group::Total).await.is_empty());
}

#[tokio::test]
async fn restart_persists_only_business_deltas_and_graceful_disable_retires_writers() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("cache.redb");
    {
        let ledger = Ledger::start(Arc::new(CacheStore::open(&path).unwrap()), &settings());
        ledger.clock.store(0, Ordering::Relaxed);
        let flow = ledger.record(&params(), None).unwrap();
        ledger.flush().await.unwrap();
        flow.upload(8);
        ledger.shutdown().await.unwrap();
        flow.download(1000);
        assert!(ledger.record(&params(), None).is_none());
    }
    let ledger = Ledger::start(Arc::new(CacheStore::open(&path).unwrap()), &settings());
    ledger.clock.store(0, Ordering::Relaxed);
    ledger.record(&params(), None).unwrap();
    assert_eq!(
        rows(&ledger, Group::Total).await,
        [(Some(String::new()), 14, 2, 2)]
    );
}

#[tokio::test]
async fn reconfigure_stops_sensitive_deltas_on_existing_flows_and_hides_prior_days() {
    let private = Settings {
        track_host: true,
        track_application: true,
        ..settings()
    };
    let ledger = start(private);
    let flow = ledger.record(&params(), None).unwrap();
    ledger.flush().await.unwrap();
    ledger.reconfigure(&settings()).await.unwrap();
    flow.upload(5);
    ledger.record(&params(), None).unwrap();
    for group_by in [Group::Host, Group::Application] {
        assert!(matches!(
            ledger
                .query(Query {
                    group_by,
                    ..Query::default()
                })
                .await,
            Err(QueryError::Invalid(_))
        ));
    }
    ledger.reconfigure(&private).await.unwrap();
    assert_eq!(
        rows(&ledger, Group::Host).await,
        [(Some("sensitive.example".into()), 3, 1, 1)]
    );
    assert_eq!(
        rows(&ledger, Group::Application).await,
        [(Some("private-app".into()), 3, 1, 1)]
    );
    assert_eq!(
        rows(&ledger, Group::Total).await,
        [(Some(String::new()), 11, 2, 2)]
    );
}

#[tokio::test]
async fn clear_fences_other_writers_preserves_cache_and_counts_only_later_transfers() {
    let ledger = start(settings());
    let cache = &ledger.cache;
    let ip = "198.18.0.2".parse().unwrap();
    cache.fakeip_v4().put_lease("lease.example", ip).unwrap();
    cache.set_selected("auto", "node").unwrap();
    cache.set_storage("setting", b"42").unwrap();
    let stale = Ledger::start(Arc::clone(cache), &settings());
    stale.clock.store(0, Ordering::Relaxed);
    let old = stale.record(&params(), None).unwrap();
    let long = ledger.record(&params(), None).unwrap();
    ledger.flush().await.unwrap();
    long.upload(7);
    ledger.clear().await.unwrap();
    old.upload(10);
    assert!(stale.flush().await.is_err());
    assert!(rows(&ledger, Group::Total).await.is_empty());
    long.download(12);
    assert_eq!(
        rows(&ledger, Group::Total).await,
        [(Some(String::new()), 0, 12, 0)]
    );
    assert!(stale.clear().await.is_err());
    assert_eq!(cache.selected_map().unwrap()["auto"], "node");
    assert_eq!(
        cache.fakeip_v4().get_by_host("lease.example").unwrap(),
        Some(ip)
    );
    assert_eq!(cache.get_storage("setting").unwrap().unwrap(), b"42");
}

#[tokio::test]
async fn overflow_saturates_and_high_cardinality_is_bounded_across_batches_and_reload() {
    let mut opts = Settings {
        track_host: true,
        max_keys_per_day: 4,
        ..settings()
    };
    let ledger = start(opts);
    let mut flow = params();
    for i in 0..4096 {
        flow.metadata.host = format!("site-{i}.example");
        ledger.record(&flow, None).unwrap();
        if i == 511 {
            ledger.flush().await.unwrap();
        }
    }
    let hosts = rows(&ledger, Group::Host).await;
    assert_eq!(hosts.len(), 5);
    assert_eq!(hosts[4], (None, 4092 * 3, 4092, 4092));
    assert!(persisted(&ledger.cache).len() < 2048);
    assert_eq!(
        rows(&ledger, Group::Policy).await,
        [(Some("policy".into()), 4096 * 3, 4096, 4096)]
    );
    opts.max_keys_per_day = 1;
    ledger.reconfigure(&opts).await.unwrap();
    let hosts = rows(&ledger, Group::Host).await;
    assert_eq!(hosts.len(), 2);
    assert_eq!(hosts[1], (None, 4095 * 3, 4095, 4095));
    let recorder = ledger.record(&flow, None).unwrap();
    recorder.upload(i64::MAX);
    ledger.flush().await.unwrap();
    recorder.upload(i64::MAX);
    recorder.download(-1);
    assert_eq!(
        rows(&ledger, Group::Total).await,
        [(Some(String::new()), u64::MAX, 4097, 4097)]
    );
}

#[derive(Debug, Default)]
struct StorageProbe {
    writes: AtomicUsize,
    fail: AtomicBool,
    synced: Notify,
}

#[derive(Debug)]
struct ObservedBackend(InMemoryBackend, Arc<StorageProbe>);

impl StorageBackend for ObservedBackend {
    fn len(&self) -> Result<u64, BackendError> {
        self.0.len()
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
        self.0.read(offset, out)
    }

    fn set_len(&self, len: u64) -> Result<(), BackendError> {
        self.0.set_len(len)
    }

    fn sync_data(&self) -> Result<(), BackendError> {
        self.0.sync_data()?;
        self.1.synced.notify_one();
        Ok(())
    }

    fn write(&self, offset: u64, bytes: &[u8]) -> Result<(), BackendError> {
        self.1.writes.fetch_add(1, Ordering::Relaxed);
        if self.1.fail.load(Ordering::Acquire) {
            return Err(std::io::Error::from(std::io::ErrorKind::StorageFull).into());
        }
        self.0.write(offset, bytes)
    }
}

#[tokio::test]
async fn periodic_flush_writes_without_a_query_and_not_per_chunk() {
    let probe = Arc::new(StorageProbe::default());
    let cache = store(ObservedBackend(InMemoryBackend::new(), probe.clone()));
    let ledger = Ledger::start(
        cache,
        &Settings {
            flush_interval_secs: 1,
            ..settings()
        },
    );
    let before = probe.writes.load(Ordering::Relaxed);
    let flow = ledger.record(&params(), None).unwrap();
    for _ in 0..8192 {
        flow.upload(8);
        flow.download(2);
    }
    assert_eq!(probe.writes.load(Ordering::Relaxed), before);
    timeout(Duration::from_secs(4), async {
        loop {
            probe.synced.notified().await;
            if probe.writes.load(Ordering::Relaxed) != before {
                break;
            }
        }
    })
    .await
    .unwrap();
    // The sync callback may run just before the transaction becomes visible.
    let _writer = ledger.writer.lock().unwrap();
    let data = String::from_utf8(persisted(&ledger.cache)).unwrap();
    assert!(data.contains("\"upload\":65539"));
    assert!(data.contains("\"download\":16385"));
}

#[tokio::test]
async fn disk_failure_is_reported_and_does_not_stop_relay_accounting() {
    let probe = Arc::new(StorageProbe::default());
    let cache = store(ObservedBackend(InMemoryBackend::new(), probe.clone()));
    let ledger = Ledger::start(cache, &settings());
    let manager = ConnectionManager::new();
    manager.set_ledger(Some(Arc::clone(&ledger)));
    let flow = manager.track(params());
    probe.fail.store(true, Ordering::Release);
    assert!(ledger.flush().await.is_err());
    flow.record_upload(13);
    assert_eq!(manager.total(), (16, 1));
    assert!(ledger.clear().await.is_err());
    probe.fail.store(false, Ordering::Release);
    flow.close();
}

#[tokio::test]
async fn failed_transaction_restores_pending_deltas_exactly_once() {
    let ledger = start(settings());
    let txn = ledger.cache.db.begin_write().unwrap();
    let key = (EPOCH_DAY, Group::Leaf as u8);
    txn.open_table(DAYS)
        .unwrap()
        .insert(key, b"corrupt".as_slice())
        .unwrap();
    txn.commit().unwrap();
    let flow = ledger.record(&params(), None).unwrap();
    assert!(ledger.flush().await.is_err());
    flow.upload(17);
    let txn = ledger.cache.db.begin_write().unwrap();
    txn.open_table(DAYS).unwrap().remove(key).unwrap();
    txn.commit().unwrap();
    ledger.flush().await.unwrap();
    assert_eq!(
        rows(&ledger, Group::Total).await,
        [(Some(String::new()), 20, 1, 1)]
    );
}

#[tokio::test]
async fn close_and_flush_races_reconcile_with_business_totals() {
    let ledger = start(settings());
    let manager = ConnectionManager::new();
    manager.set_ledger(Some(ledger.clone()));
    let thread_manager = manager.clone();
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let other = Arc::clone(&barrier);
    let client = std::thread::spawn(move || {
        for _ in 0..8 {
            let flow = thread_manager.track(params());
            other.wait();
            flow.record_download(37);
            flow.close();
            // A completed write may be reported by the other relay half after close.
            flow.record_upload(9);
        }
    });
    for _ in 0..8 {
        barrier.wait();
        ledger.flush().await.unwrap();
    }
    client.join().unwrap();
    assert!(manager.is_empty());
    assert_eq!(manager.total(), (96, 304));
    assert_eq!(
        rows(&ledger, Group::Total).await,
        [(Some(String::new()), 96, 304, 8)]
    );
}

async fn socks_hop(listener: TcpListener, target: SocketAddr) {
    let (mut client, bind) = listener.accept().await.unwrap();
    let (requested, command, _) = server_handshake(&mut client, bind, None).await.unwrap();
    assert_eq!(requested.port(), target.port());
    assert_eq!(command, CMD_CONNECT);
    let mut server = TcpStream::connect(target).await.unwrap();
    tokio::io::copy_bidirectional(&mut client, &mut server)
        .await
        .unwrap();
}

fn target(network: Network, addr: SocketAddr) -> Metadata {
    Metadata {
        network,
        inbound_type: InboundType::Tun,
        dst_ip: Some(addr.ip()),
        dst_port: addr.port(),
        ..Metadata::default()
    }
}

#[tokio::test]
async fn two_socks_hops_and_a_udp_round_trip_bill_only_the_two_business_flows() {
    let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let landing = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = endpoint.local_addr().unwrap();
    let udp_addr = udp.local_addr().unwrap();
    let landing_addr = landing.local_addr().unwrap();
    let yaml = format!(
        "find-process-mode: 'off'\nproxies:\n  - {{name: front, type: socks5, server: 127.0.0.1, port: {}}}\n  - {{name: landing, type: socks5, server: 127.0.0.1, port: {}, dialer-proxy: front}}\nrules: ['NETWORK,UDP,DIRECT', 'MATCH,landing']",
        front.local_addr().unwrap().port(),
        landing_addr.port()
    );
    let config = parse_and_validate(yaml.as_bytes()).unwrap();
    let manager = ConnectionManager::new();
    let tunnel = Tunnel::from_validated_config(&config, None, manager.clone()).unwrap();
    let ledger = start(settings());
    manager.set_ledger(Some(ledger.clone()));
    timeout(Duration::from_secs(5), async {
        let (mut client, inbound) = tokio::io::duplex(64);
        let exchange = async {
            client.write_all(b"hello").await.unwrap();
            let (mut server, _) = endpoint.accept().await.unwrap();
            let mut buf = [0; 5];
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");
            server.write_all(b"ok").await.unwrap();
            client.read_exact(&mut buf[..2]).await.unwrap();
            assert_eq!(&buf[..2], b"ok");
            client.shutdown().await.unwrap();
            server.shutdown().await.unwrap();
        };
        let (tcp, (), (), ()) = tokio::join!(
            tunnel.handle_tcp(inbound, target(Network::Tcp, destination)),
            socks_hop(front, landing_addr),
            socks_hop(landing, destination),
            exchange,
        );
        tcp.unwrap();
        let (tx, mut queue) = mpsc::channel(1);
        let (received, mut reply) = mpsc::channel(1);
        let first = UdpPacket {
            target: SocksAddr::from_socket_addr(udp_addr),
            payload: b"ping".to_vec(),
            resolver: tunnel.resolver().clone(),
            reply: received,
        };
        let exchange = async {
            let mut buf = [0; 64];
            let (n, from) = udp.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"ping");
            udp.send_to(b"response", from).await.unwrap();
            assert_eq!(reply.recv().await.unwrap(), b"response");
            drop(tx);
        };
        let route = tunnel.handle_udp(
            target(Network::Udp, udp_addr),
            first,
            &mut queue,
            UdpSessionLifetime::Ingress,
            |_| {},
            |sender, _, data| async move {
                sender.send(data).await.unwrap();
                Ok(())
            },
        );
        let (result, ()) = tokio::join!(route, exchange);
        result.unwrap();
    })
    .await
    .unwrap();
    assert_eq!(manager.total(), (9, 10));
    assert_eq!(
        rows(&ledger, Group::Total).await,
        [(Some(String::new()), 9, 10, 2)]
    );
    assert_eq!(
        rows(&ledger, Group::FrontHop).await,
        [
            (Some("front".into()), 5, 2, 1),
            (Some(String::new()), 4, 8, 1),
        ]
    );
}
