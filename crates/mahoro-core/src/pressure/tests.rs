use mahoro_common::buffer_pool::PooledBuffer;
use mahoro_common::constant::TunnelMode;
use mahoro_common::metadata::{Metadata, Network};
use mahoro_dns::fakeip::{DEFAULT_FAKEIP_RANGE_V4, FakeIpPool};
use mahoro_dns::resolver::{DnsResolver, ResolverConfig};
use mahoro_net::dialer::{DialOptions, Dialer};
use mahoro_rules::rule::RuleWrapper;
use mahoro_rules::rule::parser::parse_rule_line;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;
use crate::stats::ConnectionManager;

fn settings() -> Settings {
    Settings {
        enable: true,
        budget_bytes: Some(100),
        ..Settings::default()
    }
}

fn rss(value: u64) -> Input {
    Input::Sample(Sample {
        rss_bytes: Some(value),
        cgroup: None,
    })
}

#[test]
fn hysteresis_requires_consecutive_samples_per_recovery_step() {
    use Level::*;
    let mut signals = Signals::default();
    for (percent, expected) in [
        (69, Normal),
        (70, Elevated),
        (69, Elevated),
        (85, High),
        (95, Critical),
        (89, Critical),
        (89, Critical),
        (90, Critical),
        (89, Critical),
        (89, Critical),
        (89, High),
        (80, High),
        (79, High),
        (79, High),
        (79, Elevated),
        (65, Elevated),
        (64, Elevated),
        (64, Elevated),
        (64, Normal),
    ] {
        signals.update(&settings(), Instant::now(), rss(percent));
        assert_eq!(signals.level, expected, "{percent}%");
    }
}

#[test]
fn host_floor_expires_and_cannot_hide_a_busier_cgroup() {
    let settings = settings();
    let mut signals = Signals::default();
    let now = Instant::now();
    let later = now + Duration::from_millis(settings.ttl_ms());
    let missing = || Input::Sample(Sample::default());
    signals.update(&settings, now, missing());
    assert_eq!(signals.level, Level::Normal);
    signals.update(&settings, now, Input::Host(Level::High));
    for _ in 0..4 {
        signals.update(&settings, now, rss(10));
    }
    assert_eq!(signals.level, Level::High);
    let sample = Sample {
        rss_bytes: Some(20),
        cgroup: Some(Group {
            current_bytes: 196,
            limit_bytes: 200,
        }),
    };
    signals.update(&settings, now, Input::Sample(sample));
    for _ in 0..4 {
        signals.update(&settings, now, Input::Host(Level::Normal));
    }
    assert_eq!(signals.level, Level::Critical);
    signals.update(&settings, now, Input::Host(Level::Critical));
    for _ in 0..3 {
        signals.update(&settings, later, missing());
    }
    assert_eq!(signals.host(later), None);
    assert_eq!(signals.level, Level::High);
    assert_eq!(Sample::default().percent(settings.budget_bytes), None);
    assert_eq!(sample.percent(None), Some(98));
    assert_eq!(
        Sample {
            rss_bytes: Some(u64::MAX),
            cgroup: None
        }
        .percent(Some(u64::MAX)),
        Some(100)
    );
}

#[test]
fn invalid_limits_do_not_reach_the_timer_or_semaphore() {
    for json in [
        r#"{"budget-bytes":0}"#,
        r#"{"sample-interval-ms":0}"#,
        r#"{"sample-interval-ms":500,"host-ttl-ms":499}"#,
        r#"{"critical-jobs":0}"#,
        r#"{"critical-jobs":65}"#,
    ] {
        assert!(
            serde_json::from_str::<Settings>(json)
                .unwrap()
                .validate()
                .is_err()
        );
    }
    assert!(serde_json::from_str::<Settings>(r#"{"budget":1}"#).is_err());
}

fn tunnel(pool: Arc<FakeIpPool>) -> Arc<Tunnel> {
    Arc::new(Tunnel::new(
        TunnelMode::Rule,
        Arc::new(DnsResolver::new(ResolverConfig {
            fakeip_v4: Some(pool),
            cache_max_size: 32,
            ..Default::default()
        })),
        Arc::new(Dialer::new(DialOptions::default())),
        ConnectionManager::new(),
        None,
    ))
}

#[tokio::test]
async fn disabled_and_report_only_never_throttle_or_change_budgets() {
    let tunnel = tunnel(Arc::new(
        FakeIpPool::new(DEFAULT_FAKEIP_RANGE_V4, 32).unwrap(),
    ));
    let disabled = Watchdog::start(&tunnel, &Settings::default());
    assert!(disabled.worker.get().is_none());
    assert!(!disabled.notify_host(Level::Critical));
    let initial = tunnel.resolver().response_cache_budget();
    let observer = Watchdog::start(
        &tunnel,
        &Settings {
            report_only: true,
            ..settings()
        },
    );
    for _ in 0..HISTORY {
        observer.update(rss(100));
        for _ in 0..9 {
            observer.update(rss(10));
        }
    }
    observer.notify_host(Level::Critical);
    let snapshot = observer.snapshot().unwrap();
    assert_eq!(snapshot.transitions.len(), HISTORY);
    assert_eq!(snapshot.transitions.back().unwrap().to, Level::Critical);
    assert_eq!(snapshot.level, Level::Critical);
    assert_eq!(snapshot.dns_max_entries, initial);
    assert_eq!(snapshot.background_job_limit, None);
    assert!(observer.admit_background().await.unwrap().is_none());
    observer.stop();
    assert!(!observer.notify_host(Level::High));
}

#[cfg(feature = "mitm")]
fn capture_batch(store: &mahoro_mitm::capture::CaptureStore) -> usize {
    use mahoro_mitm::capture::{CaptureEntry, CaptureStatus, CapturedBody};
    let mut allocated = 0;
    for _ in 0..24 {
        if store.should_capture("fixture.test", None, 443, true) {
            allocated += 256 * 1024;
            store
                .insert(CaptureEntry {
                    status: CaptureStatus::Completed,
                    response_body: CapturedBody {
                        data: vec![0x5a; 256 * 1024].into(),
                        ..Default::default()
                    },
                    ..Default::default()
                })
                .unwrap();
        }
    }
    allocated
}

// Keep one real routed stream open and apply the same bounded workload each
// phase. RSS is observational (allocator- and platform-dependent); admission,
// budgets, evictions and the echoed payload are deterministic assertions.
#[tokio::test]
async fn constrained_workload_preserves_live_stream_fakeip_and_policy() {
    let pool = Arc::new(FakeIpPool::new(DEFAULT_FAKEIP_RANGE_V4, 32).unwrap());
    let fake_ip = pool.lookup("blocked.example").unwrap();
    let tunnel = tunnel(pool);
    tunnel.update_rules(
        ["DOMAIN,blocked.example,REJECT", "MATCH,DIRECT"]
            .map(|rule| Arc::new(RuleWrapper::new(parse_rule_line(rule, None).unwrap())))
            .into(),
    );
    #[cfg(feature = "mitm")]
    let store = {
        use mahoro_mitm::capture::{CaptureConfig, CaptureStore};
        let store = Arc::new(CaptureStore::new(CaptureConfig {
            max_memory: 8 * 1024 * 1024,
            ..Default::default()
        }));
        tunnel.set_capture_store(Some(store.clone()));
        store
    };
    let watchdog = Watchdog::start(&tunnel, &settings());
    // Inject deterministic values rather than competing with the machine's
    // real startup sample. The current-thread runtime has not yielded yet.
    watchdog.worker.get().unwrap().abort();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let (mut rx, mut tx) = socket.split();
        tokio::io::copy(&mut rx, &mut tx).await.unwrap();
    });
    let (mut client, server) = tokio::io::duplex(4096);
    let relay = {
        let tunnel = tunnel.clone();
        tokio::spawn(async move {
            tunnel
                .handle_tcp(
                    server,
                    Metadata {
                        network: Network::Tcp,
                        dst_ip: Some(addr.ip()),
                        dst_port: addr.port(),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
        })
    };
    let initial = tunnel.resolver().response_cache_budget();
    for (phase, expected) in [(0, Level::Normal), (1, Level::Critical), (2, Level::Normal)] {
        match phase {
            0 => {
                watchdog.update(rss(50));
            }
            1 => {
                drop(PooledBuffer::new(65_536));
                watchdog.notify_host(Level::Critical);
                let permit = watchdog.admit_background().await.unwrap().unwrap();
                let mut blocked = std::pin::pin!(watchdog.admit_background());
                assert!(futures_util::poll!(&mut blocked).is_pending());
                drop(permit);
                assert!(blocked.await.unwrap().is_some());
            }
            _ => {
                watchdog.notify_host(Level::Normal);
                for _ in 0..9 {
                    watchdog.update(rss(50));
                }
                assert!(watchdog.admit_background().await.unwrap().is_none());
            }
        }
        let mut metadata = Metadata {
            network: Network::Tcp,
            dst_ip: Some(fake_ip),
            dst_port: 443,
            ..Default::default()
        };
        assert_eq!(
            tunnel.match_proxy(&mut metadata).await.adapter.name(),
            "REJECT"
        );
        assert_eq!(metadata.host, "blocked.example");
        #[cfg(feature = "mitm")]
        {
            let allocated = capture_batch(&store);
            eprintln!("phase={phase} capture_payload_allocated={allocated}");
            assert_eq!(allocated, if phase == 1 { 0 } else { 6 * 1024 * 1024 });
        }
        let payload = [phase; 1024];
        client.write_all(&payload).await.unwrap();
        let mut reply = [0; 1024];
        tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, payload);
        let snapshot = watchdog.snapshot().unwrap();
        let actual = Sample::collect();
        eprintln!("phase={phase} measured={actual:?} budgets={snapshot:?}");
        assert_eq!(snapshot.level, expected);
        assert_eq!(snapshot.active_connections, 1);
        assert_eq!(
            snapshot.dns_max_entries,
            if phase == 1 { initial / 4 } else { initial }
        );
        if phase == 1 {
            assert!(snapshot.reclaimed.idle_buffer_bytes >= 65_536);
            #[cfg(feature = "mitm")]
            {
                assert_eq!(snapshot.capture_skips, 24);
                assert!(snapshot.capture_bytes.unwrap() <= 2 * 1024 * 1024);
                assert!(snapshot.reclaimed.capture_bytes >= 4 * 1024 * 1024);
                assert!(store.get(1).is_none());
                assert!(store.get(24).is_some());
            }
        }
    }
    client.shutdown().await.unwrap();
    relay.await.unwrap();
    echo.await.unwrap();
    watchdog.notify_host(Level::Critical);
    let _active = watchdog.admit_background().await.unwrap().unwrap();
    let mut blocked = std::pin::pin!(watchdog.admit_background());
    assert!(futures_util::poll!(&mut blocked).is_pending());
    #[cfg(feature = "mitm")]
    store.set_recording(false);
    watchdog.stop();
    assert!(blocked.await.is_err());
    assert!(!watchdog.notify_host(Level::Critical));
    assert_eq!(tunnel.resolver().response_cache_budget(), initial);
    #[cfg(feature = "mitm")]
    {
        assert!(!store.is_recording());
        store.set_recording(true);
        assert!(store.is_recording());
        assert_eq!(store.state().max_memory, store.config().max_memory);
    }
}
