#![cfg(feature = "embed")]

use std::net::SocketAddr;
use std::sync::{Arc, Barrier, Mutex, Weak};

use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_core::stats::{
    ConnectionManager, ConnectionObserver, ConnectionTracker, DialFailure, NewTrackerParams,
};
use uuid::Uuid;

#[derive(Debug, PartialEq)]
enum Event {
    Open(Uuid),
    Close(Uuid, bool, (i64, i64)),
    Failure(Network),
}

struct Capture<F> {
    manager: Weak<ConnectionManager>,
    opened: F,
    events: Mutex<Vec<Event>>,
}

impl<F: Fn(&ConnectionTracker) + Send + Sync> ConnectionObserver for Capture<F> {
    fn on_open(&self, tracker: &ConnectionTracker) {
        (self.opened)(tracker);
        self.events.lock().unwrap().push(Event::Open(tracker.id()));
    }

    fn on_close(&self, tracker: &ConnectionTracker) {
        assert!(self.manager.upgrade().unwrap().get(&tracker.id()).is_none());
        self.events.lock().unwrap().push(Event::Close(
            tracker.id(),
            tracker.push_to_manager(),
            tracker.total(),
        ));
    }

    fn on_dial_failure(&self, failure: DialFailure<'_>) {
        assert_eq!(failure.metadata.raw_src_addr, Some(source()));
        assert_eq!(failure.metadata.raw_dst_addr, Some(destination()));
        assert_eq!(
            (failure.rule, failure.rule_payload),
            ("Domain", "route.test")
        );
        assert_eq!(failure.chains(), ["leaf", "group"]);
        assert!(failure.error.to_string().contains("final rejection"));
        self.events
            .lock()
            .unwrap()
            .push(Event::Failure(failure.metadata.network));
    }
}

fn observe<F: Fn(&ConnectionTracker) + Send + Sync + 'static>(
    manager: &Arc<ConnectionManager>,
    opened: F,
) -> Arc<Capture<F>> {
    let capture = Arc::new(Capture {
        manager: Arc::downgrade(manager),
        opened,
        events: Mutex::default(),
    });
    manager.set_observer(Some(capture.clone()));
    capture
}

fn source() -> SocketAddr {
    ([127, 0, 0, 1], 40000).into()
}

fn destination() -> SocketAddr {
    ([127, 0, 0, 1], 443).into()
}

fn params(push_to_manager: bool) -> NewTrackerParams {
    NewTrackerParams {
        metadata: Metadata {
            inbound_type: InboundType::Tun,
            raw_src_addr: Some(source()),
            raw_dst_addr: Some(destination()),
            ..Default::default()
        },
        chains: Vec::new(),
        provider_chains: Vec::new(),
        rule: String::new(),
        rule_payload: String::new(),
        initial_upload: 2,
        initial_download: 3,
        push_to_manager,
    }
}

#[test]
fn api_close_inside_open_defers_the_close_event_and_preserves_cancellation() {
    let manager = ConnectionManager::new();
    let weak = Arc::downgrade(&manager);
    let capture = observe(&manager, move |tracker| {
        assert_eq!(tracker.metadata().raw_src_addr, Some(source()));
        assert_eq!(tracker.metadata().raw_dst_addr, Some(destination()));
        assert!(
            weak.upgrade()
                .unwrap()
                .close_connection(&tracker.id_string())
        );
    });
    let tracker = manager.track(params(true));
    let (cancel, cancelled) = std::sync::mpsc::channel();
    tracker.set_on_close(move || cancel.send(()).unwrap());
    tracker.close();
    assert_eq!(cancelled.try_iter().count(), 1);
    assert_eq!(manager.total(), (2, 3));
    assert_eq!(
        *capture.events.lock().unwrap(),
        [
            Event::Open(tracker.id()),
            Event::Close(tracker.id(), true, (2, 3)),
        ]
    );
}

#[test]
fn snapshot_connections_close_once_for_the_current_observer() {
    let manager = ConnectionManager::new();
    let existing = manager.track(params(true));
    let old = observe(&manager, |_| {});
    let nested = manager.track(params(false));
    let capture = observe(&manager, |_| {});
    assert_eq!(manager.snapshot().connections.len(), 2);
    existing.record_upload(10);
    existing.record_download(20);
    nested.record_upload(50);
    manager.leave(&nested.id());
    nested.close();
    assert_eq!(manager.close_all(), 1);
    existing.close();
    assert_eq!(manager.total(), (12, 23));
    assert_eq!(*old.events.lock().unwrap(), [Event::Open(nested.id())]);
    assert_eq!(
        *capture.events.lock().unwrap(),
        [
            Event::Close(nested.id(), false, (52, 3)),
            Event::Close(existing.id(), true, (12, 23)),
        ]
    );
}

#[test]
fn concurrent_bulk_close_cannot_overtake_open() {
    let manager = ConnectionManager::new();
    let barrier = Arc::new(Barrier::new(2));
    let gate = barrier.clone();
    let capture = observe(&manager, move |_| {
        gate.wait();
        gate.wait();
    });
    std::thread::scope(|scope| {
        let opening = scope.spawn(|| manager.track(params(true)));
        barrier.wait();
        let count = manager.close_all();
        barrier.wait();
        let tracker = opening.join().unwrap();
        assert_eq!(count, 1);
        assert!(tracker.is_closed());
        assert_eq!(
            *capture.events.lock().unwrap(),
            [
                Event::Open(tracker.id()),
                Event::Close(tracker.id(), true, (2, 3)),
            ]
        );
    });
}

#[test]
fn detaching_during_registration_drains_open_without_retaining_the_observer() {
    let manager = ConnectionManager::new();
    let barrier = Arc::new(Barrier::new(2));
    let gate = barrier.clone();
    let capture = observe(&manager, move |_| {
        gate.wait();
    });
    std::thread::scope(|scope| {
        let opening = scope.spawn(|| manager.track(params(true)));
        barrier.wait();
        manager.set_observer(None);
        assert_eq!(capture.events.lock().unwrap().len(), 1);
        let tracker = opening.join().unwrap();
        let weak = Arc::downgrade(&capture);
        drop(capture);
        assert!(weak.upgrade().is_none());
        tracker.close();
        assert!(manager.is_empty());
    });
}

#[cfg(unix)]
mod dials {
    use std::io;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use mahoro_common::constant::TunnelMode;
    use mahoro_core::tunnel::Tunnel;
    use mahoro_core::udp::{UdpPacket, UdpSessionLifetime};
    use mahoro_dns::resolver::{DnsResolver, ResolverConfig};
    use mahoro_net::dialer::{Dialer, set_socket_protector};
    use mahoro_net::loopback::LoopbackRejection;
    use mahoro_outbound::group::SelectorGroup;
    use mahoro_outbound::outbound::Socks5Adapter;
    use mahoro_rules::rule::{RuleWrapper, parser::parse_rule_line};
    use mahoro_transport::socks5::SocksAddr;
    use tokio::sync::{Notify, mpsc};

    use super::*;

    async fn dial(tunnel: &Tunnel, network: Network, inbound_type: InboundType) -> io::Result<()> {
        let metadata = Metadata {
            network,
            inbound_type,
            host: "route.test".into(),
            dst_ip: Some(destination().ip()),
            dst_port: destination().port(),
            raw_src_addr: Some(source()),
            raw_dst_addr: Some(destination()),
            ..Default::default()
        };
        if network == Network::Tcp {
            let (_client, inbound) = tokio::io::duplex(16);
            return tunnel.handle_tcp(inbound, metadata).await;
        }
        let first = UdpPacket {
            target: SocksAddr::from_socket_addr(destination()),
            payload: vec![1],
            reply: (),
            resolver: tunnel.resolver().clone(),
        };
        let (_sender, mut packets) = mpsc::channel(1);
        tunnel
            .handle_udp(
                metadata,
                first,
                &mut packets,
                UdpSessionLifetime::Ingress,
                |_| {},
                |_, _, _| std::future::ready(Ok(())),
            )
            .await
    }

    #[tokio::test]
    async fn only_final_business_dial_errors_are_reported_for_tcp_and_udp() {
        let manager = ConnectionManager::new();
        let tunnel = Tunnel::new(
            TunnelMode::Rule,
            Arc::new(DnsResolver::new(ResolverConfig::default())),
            Arc::new(Dialer::default()),
            manager.clone(),
            None,
        );
        let leaf = Socks5Adapter::new("leaf".into(), "127.0.0.1".into(), 1080, None, None, true);
        let group = SelectorGroup::new(
            "group".into(),
            vec![Arc::new(leaf)],
            None,
            Default::default(),
        )
        .unwrap();
        tunnel.insert_proxy(Arc::new(group));
        tunnel.update_rules(vec![Arc::new(RuleWrapper::new(
            parse_rule_line("DOMAIN,route.test,group", None).unwrap(),
        ))]);
        // 该集成测试进程只有这里拨号。两种协议都在 SOCKS 控制连接出站前被宿主拒绝。
        for network in [Network::Tcp, Network::Udp] {
            let capture = observe(&manager, |_| {});
            let attempts = Arc::new(AtomicUsize::new(0));
            let counter = attempts.clone();
            let retrying = Arc::new(Notify::new());
            let signal = retrying.clone();
            let previous = set_socket_protector(Some(Arc::new(move |_| {
                if counter.fetch_add(1, Ordering::Relaxed) == 0 {
                    signal.notify_one();
                    return Err(io::ErrorKind::ConnectionRefused.into());
                }
                Err(io::Error::other(LoopbackRejection(
                    "final rejection".into(),
                )))
            })));
            tokio::select! {
                biased;
                () = retrying.notified() => {},
                result = dial(&tunnel, network, InboundType::Tun) => panic!("{result:?}"),
            }
            assert_eq!(attempts.swap(0, Ordering::Relaxed), 1);
            assert!(capture.events.lock().unwrap().is_empty());
            dial(&tunnel, network, InboundType::Inner)
                .await
                .unwrap_err();
            assert_eq!(attempts.swap(0, Ordering::Relaxed), 2);
            assert!(capture.events.lock().unwrap().is_empty());
            let error = dial(&tunnel, network, InboundType::Tun).await.unwrap_err();
            set_socket_protector(previous);
            assert!(error.to_string().contains("final rejection"));
            assert_eq!(attempts.load(Ordering::Relaxed), 2);
            assert!(manager.is_empty());
            assert_eq!(*capture.events.lock().unwrap(), [Event::Failure(network)]);
        }
    }
}
