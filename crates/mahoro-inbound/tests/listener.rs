#![cfg(feature = "embed")]

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use mahoro_common::metadata::InboundType;
use mahoro_core::config::RawConfig;
use mahoro_core::tunnel::Tunnel;
use mahoro_inbound::http::HttpListener;
use mahoro_inbound::mixed::MixedListener;
use mahoro_inbound::socks::SocksListener;
use mahoro_inbound::{ListenerHandle, spawn_connection};
use mahoro_transport::socks5::{self, SocksAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

const LOCAL: &str = "127.0.0.1:0";

fn direct() -> Arc<Tunnel> {
    Tunnel::from_raw_config(
        &RawConfig {
            rules: vec!["MATCH,DIRECT".into()],
            ..RawConfig::default()
        },
        None,
    )
    .unwrap()
}

async fn bounded<T>(work: impl Future<Output = T>) -> T {
    timeout(Duration::from_secs(5), work)
        .await
        .expect("listener timed out")
}

async fn mixed(tunnel: &Arc<Tunnel>) -> (SocketAddr, ListenerHandle) {
    let listener =
        MixedListener::bind(LOCAL.parse().unwrap(), "mixed".into(), None, tunnel.clone())
            .await
            .unwrap();
    (listener.local_addr(), listener.start())
}

async fn partial_socks(addr: SocketAddr) -> TcpStream {
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    client.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    client
}

async fn eof(stream: &mut TcpStream) {
    assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
}

async fn headers(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(stream.read_u8().await.unwrap());
    }
    String::from_utf8(bytes).unwrap()
}

#[tokio::test]
async fn mixed_bind_rolls_back_both_protocols_and_rebinds() {
    let tunnel = direct();
    let bind = |addr| MixedListener::bind(addr, "mixed".into(), None, tunnel.clone());
    let udp = UdpSocket::bind(LOCAL).await.unwrap();
    let addr = udp.local_addr().unwrap();
    assert_eq!(
        bind(addr).await.err().unwrap().kind(),
        io::ErrorKind::AddrInUse
    );
    let tcp = TcpListener::bind(addr).await.unwrap();
    drop(udp);
    assert_eq!(
        bind(addr).await.err().unwrap().kind(),
        io::ErrorKind::AddrInUse
    );
    drop(tcp);
    for _ in 0..2 {
        let handle = bind(addr).await.unwrap().start();
        assert!(UdpSocket::bind(addr).await.is_err());
        bounded(handle.close()).await.unwrap();
    }
}

#[tokio::test]
async fn listener_shutdown_owns_handshakes_without_stopping_its_neighbor() {
    bounded(async {
        let tunnel = direct();
        let (addr, mixed) = mixed(&tunnel).await;
        let socks =
            SocksListener::bind(LOCAL.parse().unwrap(), "socks".into(), None, tunnel.clone())
                .await
                .unwrap();
        let socks_addr = socks.local_addr();
        let socks = socks.start();
        let mut first = partial_socks(addr).await;
        let mut other = partial_socks(socks_addr).await;
        mixed.close().await.unwrap();
        eof(&mut first).await;
        other
            .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut response = [0; 10];
        other.read_exact(&mut response).await.unwrap();
        assert_eq!(response[..2], [5, 0]);
        socks.close().await.unwrap();
        eof(&mut other).await;
    })
    .await;
}

#[tokio::test]
async fn http_close_joins_connect_upgrade_and_pending_origin_response() {
    bounded(async {
        let tunnel = direct();
        let backend = TcpListener::bind(LOCAL).await.unwrap();
        let target = backend.local_addr().unwrap();
        let http = HttpListener::bind(LOCAL.parse().unwrap(), "http".into(), None, tunnel.clone()).await.unwrap();
        let addr = http.local_addr();
        let http = http.start();
        let mut connect = TcpStream::connect(addr).await.unwrap();
        connect.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes()).await.unwrap();
        assert!(headers(&mut connect).await.starts_with("HTTP/1.1 200"));
        connect.write_all(b"a").await.unwrap();
        let (mut connected, _) = backend.accept().await.unwrap();
        assert_eq!(connected.read_u8().await.unwrap(), b'a');

        let mut upgrade = TcpStream::connect(addr).await.unwrap();
        upgrade.write_all(format!("GET http://{target}/up HTTP/1.1\r\nHost: {target}\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n").as_bytes()).await.unwrap();
        let (mut upgraded, _) = backend.accept().await.unwrap();
        assert!(headers(&mut upgraded).await.starts_with("GET /up "));
        upgraded.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n").await.unwrap();
        assert!(headers(&mut upgrade).await.starts_with("HTTP/1.1 101"));
        upgrade.write_all(b"b").await.unwrap();
        assert_eq!(upgraded.read_u8().await.unwrap(), b'b');

        let mut pending = TcpStream::connect(addr).await.unwrap();
        pending.write_all(format!("GET http://{target}/busy HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes()).await.unwrap();
        let (mut origin, _) = backend.accept().await.unwrap();
        assert!(headers(&mut origin).await.starts_with("GET /busy "));
        assert_eq!(tunnel.stats().len(), 3);
        http.close().await.unwrap();
        assert!(tunnel.stats().is_empty());
        for stream in [&mut connect, &mut connected, &mut upgrade, &mut upgraded, &mut pending, &mut origin] {
            eof(stream).await;
        }
    }).await;
}

#[tokio::test]
async fn mixed_pause_drains_handshake_and_udp_then_reuses_the_same_source() {
    bounded(async {
        let tunnel = direct();
        let (addr, handle) = mixed(&tunnel).await;
        let client = UdpSocket::bind(LOCAL).await.unwrap();
        let backend = UdpSocket::bind(LOCAL).await.unwrap();
        let target = SocksAddr::from_socket_addr(backend.local_addr().unwrap());
        for byte in [1, 2] {
            let packet = socks5::encode_udp_packet(&target, &[byte]).unwrap();
            client.send_to(&packet, addr).await.unwrap();
            let mut buf = [0; 32];
            let (size, peer) = backend.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..size], &[byte]);
            backend.send_to(&[byte], peer).await.unwrap();
            let (size, source) = client.recv_from(&mut buf).await.unwrap();
            assert_eq!(source, addr);
            assert_eq!(&buf[..size], packet);
            assert_eq!(tunnel.stats().len(), 1);
            if byte == 1 {
                let mut partial = partial_socks(addr).await;
                let pause = tunnel.suspend_forwarding();
                pause.wait().await;
                assert!(tunnel.stats().is_empty());
                eof(&mut partial).await;
            }
        }
        handle.close().await.unwrap();
        assert!(tunnel.stats().is_empty());
        let rebound = MixedListener::bind(addr, "new".into(), None, tunnel)
            .await
            .unwrap();
        rebound.start().close().await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn external_acceptor_preserves_service_failure_after_joining_workers() {
    bounded(async {
        let tunnel = direct();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let (mut client, stream) = tokio::io::duplex(16);
        let handle = ListenerHandle::start(async move {
            spawn_connection(&tunnel, InboundType::Http, async move {
                let _stream = stream;
                tx.send(()).unwrap();
                std::future::pending().await
            });
            rx.await.unwrap();
            Err(io::ErrorKind::ConnectionAborted.into())
        });
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(
            handle.close().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
    })
    .await;
}
