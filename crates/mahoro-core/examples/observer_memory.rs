//! Held ConnectionManager entries only: no sockets, relay tasks, UDP associations or HTTP.
//! Run with `--features embed --example observer_memory -- snapshot mixed full 128 512 2048`.
//! The parity driver adds `--sync` to sample this process at quiescent boundaries.

#[cfg(not(feature = "embed"))]
fn main() {
    eprintln!("observer_memory requires --features embed");
    std::process::exit(2);
}

#[cfg(feature = "embed")]
fn main() {
    bench::run();
}

#[cfg(feature = "embed")]
mod bench {
    use std::io::{self, Read, Write};
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    use std::time::Instant;

    use mahoro_common::constant::TunnelMode;
    use mahoro_common::metadata::{InboundType, Metadata, Network};
    use mahoro_core::stats::{
        ConnectionManager, ConnectionObserver, ConnectionTracker, DialFailure, NewTrackerParams,
        Snapshot,
    };
    use mahoro_core::tunnel::Tunnel;
    use mahoro_dns::resolver::DnsResolver;

    // Vary both label length and policy across the same repeating traffic mix. Each
    // step adds owned data to the previous one, without changing the cancellation hook.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Shape {
        Bare,
        Metadata,
        Rules,
        Full,
    }

    struct Labels {
        host: &'static str,
        rule: &'static str,
        payload: &'static str,
        chain: [&'static str; 3],
        providers: [&'static str; 3],
    }

    const LABELS: [Labels; 3] = [
        Labels {
            host: "api.example.net",
            rule: "DomainSuffix",
            payload: "example.net",
            chain: ["edge-1", "auto", "default"],
            providers: ["edges", "", ""],
        },
        Labels {
            host: "media-02.streaming.example.org",
            rule: "RuleSet",
            payload: "streaming-services-international",
            chain: ["us-west-02-premium", "regional-fallback", "streaming"],
            providers: ["west-coast-subscription", "", ""],
        },
        Labels {
            host: "cdn.assets.example.com",
            rule: "Domain",
            payload: "cdn.assets.example.com",
            chain: ["东京 03", "自动选择", "代理"],
            providers: ["节点订阅", "", ""],
        },
    ];

    fn initial(network: Network) -> (i64, i64) {
        if network == Network::Tcp {
            (17, 29)
        } else {
            (53, 0)
        }
    }

    fn totals(network: Network) -> (i64, i64) {
        if network == Network::Tcp {
            (273, 1053)
        } else {
            (309, 1024)
        }
    }

    fn params(index: usize, network: Network, shape: Shape) -> NewTrackerParams {
        let labels = &LABELS[index % LABELS.len()];
        let mut metadata = Metadata {
            network,
            inbound_type: InboundType::Socks5,
            src_ip: Some(Ipv4Addr::from(0x0a00_0001 + (index / 32768) as u32).into()),
            src_port: 32768 + (index % 32768) as u16,
            dst_ip: Some(Ipv4Addr::new(192, 0, 2, 10).into()),
            dst_port: if network == Network::Tcp { 443 } else { 53 },
            in_port: 7890,
            ..Default::default()
        };
        if shape != Shape::Bare {
            metadata.host = labels.host.into();
            metadata.in_name = "mixed-in".into();
            metadata.process = "browser".into();
            metadata.process_path = "/usr/bin/browser".into();
        }
        let (initial_upload, initial_download) = initial(network);
        let mut params = NewTrackerParams {
            metadata,
            chains: Vec::new(),
            provider_chains: Vec::new(),
            rule: String::new(),
            rule_payload: String::new(),
            initial_upload,
            initial_download,
            push_to_manager: true,
        };
        if matches!(shape, Shape::Rules | Shape::Full) {
            params.rule = labels.rule.into();
            params.rule_payload = labels.payload.into();
        }
        if shape == Shape::Full {
            params.chains = labels.chain.iter().map(|s| (*s).to_owned()).collect();
            params.provider_chains = labels.providers.iter().map(|s| (*s).to_owned()).collect();
        }
        params
    }

    // A bounded, non-retaining host. No ID list or callback log to bill to the manager.
    #[derive(Default)]
    struct Events {
        opens: AtomicUsize,
        closes: AtomicUsize,
        reentrant: bool,
    }

    impl ConnectionObserver for Events {
        fn on_open(&self, tracker: &ConnectionTracker) {
            assert!(tracker.push_to_manager() && !tracker.is_closed());
            assert_eq!(tracker.total(), initial(tracker.metadata().network));
            if self.reentrant {
                tracker.close();
                assert_eq!(self.closes.load(Relaxed), 0);
            }
            self.opens.fetch_add(1, Relaxed);
        }

        fn on_close(&self, tracker: &ConnectionTracker) {
            assert!(tracker.is_closed());
            if self.reentrant {
                assert_eq!(self.opens.load(Relaxed), 1);
            } else {
                assert_eq!(tracker.total(), totals(tracker.metadata().network));
            }
            self.closes.fetch_add(1, Relaxed);
        }

        fn on_dial_failure(&self, _: DialFailure<'_>) {
            panic!("no dials in the tracker workload");
        }
    }

    fn check_snapshot(snapshot: &Snapshot, manager: &ConnectionManager, shape: Shape) {
        assert_eq!(snapshot.connections.len(), manager.len());
        assert_eq!(
            (snapshot.upload_total, snapshot.download_total),
            manager.total()
        );
        for info in &snapshot.connections {
            let tracker = manager.get(&info.id).unwrap();
            let meta = tracker.metadata();
            assert_eq!((info.upload, info.download), totals(meta.network));
            assert_eq!(info.metadata.network, meta.network);
            assert_eq!(info.metadata.src_ip, meta.src_ip);
            assert_eq!(info.metadata.src_port, meta.src_port);
            assert_eq!(info.metadata.host, meta.host);
            if shape != Shape::Bare {
                let labels = LABELS.iter().find(|l| l.host == meta.host).unwrap();
                if matches!(shape, Shape::Rules | Shape::Full) {
                    assert_eq!(info.rule, labels.rule);
                    assert_eq!(info.rule_payload, labels.payload);
                }
                if shape == Shape::Full {
                    assert_eq!(info.chains, labels.chain);
                    assert_eq!(info.provider_chains, labels.providers);
                }
            }
        }
    }

    // Keep lifecycle probes outside *all* measured regions, including the no-observer run.
    fn check_replacement() {
        let manager = ConnectionManager::new();
        let old = Arc::new(Events::default());
        manager.set_observer(Some(old.clone()));
        let tracker = manager.track(params(0, Network::Tcp, Shape::Full));
        tracker.record_upload(256);
        tracker.record_download(1024);
        assert_eq!(old.opens.load(Relaxed), 1);
        let new = Arc::new(Events::default());
        manager.set_observer(Some(new.clone()));
        check_snapshot(&manager.snapshot(), &manager, Shape::Full);
        assert!(manager.close_connection(&tracker.id_string()));
        assert_eq!(old.closes.load(Relaxed), 0);
        assert_eq!(new.opens.load(Relaxed), 0);
        assert_eq!(new.closes.load(Relaxed), 1);
        let nested = Arc::new(Events {
            reentrant: true,
            ..Default::default()
        });
        manager.set_observer(Some(nested.clone()));
        assert!(
            manager
                .track(params(1, Network::Udp, Shape::Full))
                .is_closed()
        );
        assert_eq!(nested.closes.load(Relaxed), 1);
        assert!(manager.is_empty());
    }

    pub(super) fn run() {
        let mut args = std::env::args().skip(1).peekable();
        let sync = args.next_if(|arg| arg == "--sync").is_some();
        let mode = args.next().expect("mode: none, observer or snapshot");
        assert!(matches!(mode.as_str(), "none" | "observer" | "snapshot"));
        let workload = args.next().expect("workload: tcp, udp or mixed");
        let shape = match args.next().as_deref() {
            Some("bare") => Shape::Bare,
            Some("metadata") => Shape::Metadata,
            Some("rules") => Shape::Rules,
            Some("full") => Shape::Full,
            _ => panic!("shape: bare, metadata, rules or full"),
        };
        let levels: Vec<usize> = args.map(|n| n.parse().unwrap()).collect();
        assert!(!levels.is_empty() && levels[0] > 0 && levels.windows(2).all(|w| w[0] < w[1]));

        let mut input = io::stdin().lock();
        let mut output = io::stdout().lock();
        let mut point = |phase: &str, live: usize, (up, down): (i64, i64), ns: u128| {
            writeln!(output, r#"{{"phase":"{phase}","live":{live},"upload":{up},"download":{down},"ns":{ns},"low_memory":{}}}"#, cfg!(feature = "low-memory")).unwrap();
            if sync {
                output.flush().unwrap();
                input.read_exact(&mut [0]).unwrap();
            }
        };
        point("base", 0, (0, 0), 0);
        let tunnel = Tunnel::new(
            TunnelMode::Rule,
            Arc::new(DnsResolver::new(Default::default())),
            Arc::default(),
            ConnectionManager::new(),
            None,
        );
        let manager = tunnel.stats();
        let events = (mode != "none").then(|| Arc::new(Events::default()));
        if let Some(observer) = &events {
            manager.set_observer(Some(observer.clone()));
        }
        let cancelled = Arc::new(AtomicUsize::new(0));
        let mut first = None;
        let mut expected = (0, 0);
        point("fixed", manager.len(), manager.total(), 0);
        for &level in &levels {
            let start = Instant::now();
            for index in manager.len()..level {
                let network = match workload.as_str() {
                    "tcp" => Network::Tcp,
                    "udp" => Network::Udp,
                    "mixed" => [Network::Tcp, Network::Udp][index % 2],
                    _ => panic!("workload: tcp, udp or mixed"),
                };
                let tracker = manager.track(params(index, network, shape));
                first.get_or_insert(tracker.id());
                let count = cancelled.clone();
                tracker.set_on_close(move || {
                    count.fetch_add(1, Relaxed);
                });
                tracker.record_upload(256);
                tracker.record_download(1024);
                let (up, down) = totals(network);
                assert_eq!(tracker.total(), (up, down));
                expected.0 += up;
                expected.1 += down;
            }
            let ns = start.elapsed().as_nanos();
            assert_eq!(manager.len(), level);
            assert_eq!(manager.total(), expected);
            if let Some(observer) = &events {
                assert_eq!(observer.opens.load(Relaxed), level);
                assert_eq!(observer.closes.load(Relaxed), 0);
            }
            point("held", manager.len(), manager.total(), ns);
            if mode == "snapshot" {
                let start = Instant::now();
                let snapshot = manager.snapshot();
                let ns = start.elapsed().as_nanos();
                point("snapshot", snapshot.connections.len(), manager.total(), ns);
                check_snapshot(&snapshot, manager, shape);
                let start = Instant::now();
                drop(snapshot);
                let ns = start.elapsed().as_nanos();
                point("released", manager.len(), manager.total(), ns);
            }
        }

        let live = manager.len();
        let start = Instant::now();
        let id = first.unwrap().to_string();
        assert!(manager.close_connection(&id));
        assert!(!manager.close_connection(&id));
        drop(id);
        assert_eq!(cancelled.load(Relaxed), 1);
        assert_eq!(manager.close_all(), live - 1);
        let ns = start.elapsed().as_nanos();
        assert_eq!(cancelled.load(Relaxed), live);
        assert_eq!(Arc::strong_count(&cancelled), 1);
        if let Some(observer) = &events {
            assert_eq!(observer.closes.load(Relaxed), live);
        }
        assert!(manager.is_empty());
        assert_eq!(manager.total(), expected);
        point("drained", manager.len(), manager.total(), ns);
        drop(cancelled);
        drop(events);
        let drained = Arc::downgrade(manager);
        drop(tunnel);
        assert!(
            drained.upgrade().is_none(),
            "remaining tracker or manager owner"
        );
        drop(drained);
        point("dropped", 0, expected, 0);
        check_replacement();
    }
}
