#![cfg(feature = "embed")]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_core::config::parse_and_validate;
use mahoro_core::stats::{ConnectionManager, ConnectionObserver, ConnectionTracker, DialFailure};
use mahoro_core::tunnel::Tunnel;
use mahoro_core::udp::{UdpPacket, UdpSessionLifetime};
use mahoro_transport::socks5::SocksAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(3);

fn tunnel(yaml: &str) -> Arc<Tunnel> {
    let config =
        parse_and_validate(format!("find-process-mode: 'off'\n{yaml}").as_bytes()).unwrap();
    Tunnel::from_validated_config(&config, None, ConnectionManager::new()).unwrap()
}

fn target(network: Network, destination: SocketAddr) -> Metadata {
    Metadata {
        network,
        inbound_type: InboundType::Tun,
        dst_ip: Some(destination.ip()),
        dst_port: destination.port(),
        ..Default::default()
    }
}

async fn udp(tunnel: Arc<Tunnel>, destination: SocketAddr) {
    let (_tx, mut queue) = mpsc::channel(1);
    let first = UdpPacket {
        target: SocksAddr::from_socket_addr(destination),
        payload: b"ping".to_vec(),
        resolver: tunnel.resolver().clone(),
        reply: (),
    };
    tunnel
        .handle_udp(
            target(Network::Udp, destination),
            first,
            &mut queue,
            UdpSessionLifetime::Ingress,
            |_| {},
            |_, _, _| std::future::ready(Ok(())),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn cancelled_wait_and_nested_reload_never_readmit_an_old_queue_entry() {
    let old = tunnel("rules: ['MATCH,REJECT']");
    let new = tunnel("rules: ['MATCH,REJECT']");
    let queued = old.admit_forwarding(InboundType::Tun).unwrap();
    let pause = old.suspend_forwarding();
    new.inherit_forwarding_status(&old);
    assert!(queued.is_cancelled());
    assert!(new.admit_forwarding(InboundType::Tun).is_none());
    tokio::select! {
        biased;
        () = pause.wait() => panic!("dispatch queue was not drained"),
        () = std::future::ready(()) => (),
    }
    drop(pause);
    let fresh = new.admit_forwarding(InboundType::Tun).unwrap();
    assert!(!fresh.is_cancelled());
    let one = new.suspend_forwarding();
    let two = old.suspend_forwarding();
    one.allow_internal();
    one.allow_internal();
    assert!(!old.allows_inbound(InboundType::Inner));
    drop(two);
    assert!(new.allows_inbound(InboundType::Inner));
    assert!(old.admit_forwarding(InboundType::Socks5).is_none());
    drop(fresh);
    tokio::select! {
        biased;
        () = one.wait() => panic!("lost the earlier generation"),
        () = std::future::ready(()) => (),
    }
    assert_eq!(
        queued.run(async { panic!("retired packet ran") }).await,
        None::<()>
    );
    timeout(LIMIT, one.wait()).await.unwrap();
    drop(one);
    let resumed = old.admit_forwarding(InboundType::Tun).unwrap();
    assert_eq!(resumed.run(async { 12 }).await, Some(12));
}

#[tokio::test]
async fn detached_host_holds_admission_without_retaining_retired_tunnel() {
    let previous = tunnel("rules: ['MATCH,REJECT']");
    let paused = previous.suspend_forwarding();
    paused.allow_internal();
    let next = tunnel("rules: ['MATCH,DIRECT']");
    next.inherit_forwarding_status(&previous);
    let retired = Arc::downgrade(&previous);
    drop(previous);
    assert!(retired.upgrade().is_none());
    paused.wait().await;
    assert!(next.admit_forwarding(InboundType::Tun).is_none());
    assert!(next.admit_forwarding(InboundType::Inner).is_some());
    drop(paused);
    assert!(next.admit_forwarding(InboundType::Tun).is_some());
}

#[tokio::test]
async fn suspension_releases_established_tcp_and_udp_before_resume() {
    timeout(LIMIT, async {
        let tunnel = tunnel("rules: ['MATCH,DIRECT']");
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = tcp.local_addr().unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for round in 1..=2 {
            let (mut client, inbound) = tokio::io::duplex(128);
            let active = tunnel.clone();
            let relay = tokio::spawn(async move {
                active
                    .handle_tcp(inbound, target(Network::Tcp, destination))
                    .await
                    .unwrap();
            });
            let datagram = tokio::spawn(udp(tunnel.clone(), receiver.local_addr().unwrap()));
            client.write_all(b"send").await.unwrap();
            let (mut peer, _) = tcp.accept().await.unwrap();
            let mut received = [0; 4];
            peer.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"send");
            let (size, source) = receiver.recv_from(&mut received).await.unwrap();
            assert_eq!(&received[..size], b"ping");
            assert_eq!(tunnel.stats().len(), 2);
            let pause = tunnel.suspend_forwarding();
            pause.wait().await;
            assert!(tunnel.stats().is_empty());
            std::net::UdpSocket::bind(source).unwrap();
            assert_eq!(client.read(&mut received).await.unwrap(), 0);
            assert_eq!(peer.read(&mut received).await.unwrap(), 0);
            let (mut blocked, inbound) = tokio::io::duplex(16);
            tunnel
                .handle_tcp(inbound, target(Network::Tcp, destination))
                .await
                .unwrap();
            assert_eq!(blocked.read(&mut received).await.unwrap(), 0);
            udp(tunnel.clone(), receiver.local_addr().unwrap()).await;
            assert_eq!(tunnel.rules_info()[0].hit_count, 2 * round);
            relay.await.unwrap();
            datagram.await.unwrap();
        }
    })
    .await
    .unwrap();
}

struct NoEvents;

impl ConnectionObserver for NoEvents {
    fn on_open(&self, _: &ConnectionTracker) {
        panic!("unexpected open");
    }
    fn on_close(&self, _: &ConnectionTracker) {
        panic!("unexpected close");
    }
    fn on_dial_failure(&self, _: DialFailure<'_>) {
        panic!("cancelled dial was reported as a failure");
    }
}

async fn greeting(listener: &TcpListener) -> TcpStream {
    let (mut stream, _) = listener.accept().await.unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), 5);
    let count = stream.read_u8().await.unwrap();
    stream
        .read_exact(&mut vec![0; usize::from(count)])
        .await
        .unwrap();
    stream
}

#[tokio::test]
async fn suspension_reaches_both_socks_handshakes_before_a_tracker_exists() {
    timeout(LIMIT, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tunnel = tunnel(&format!("proxies:\n  - {{name: stalled, type: socks5, server: 127.0.0.1, port: {}, udp: true}}\nrules: ['MATCH,stalled']",listener.local_addr().unwrap().port()));
        tunnel.stats().set_observer(Some(Arc::new(NoEvents)));
        let destination = "192.0.2.1:443".parse().unwrap();
        let (_client, inbound) = tokio::io::duplex(128);
        let tcp = tunnel.clone();
        let relay = tokio::spawn(async move {
            tcp.handle_tcp(inbound, target(Network::Tcp, destination)).await.unwrap();
        });
        let datagram = tokio::spawn(udp(tunnel.clone(), destination));
        let mut first = greeting(&listener).await;
        let mut second = greeting(&listener).await;
        assert!(tunnel.stats().is_empty());
        let pause = tunnel.suspend_forwarding();
        pause.wait().await;
        assert_eq!(first.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(second.read(&mut [0]).await.unwrap(), 0);
        relay.await.unwrap();
        datagram.await.unwrap();
    }).await.unwrap();
}
