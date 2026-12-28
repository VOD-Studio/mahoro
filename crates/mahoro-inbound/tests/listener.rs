#![cfg(feature = "embed")]

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use mahoro_common::metadata::InboundType;
use mahoro_core::config::{RawConfig, unmarshal_raw_config};
use mahoro_core::tunnel::Tunnel;
use mahoro_inbound::embed::Listeners;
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
async fn switching_http_users_releases_relays_even_when_origins_hold_their_write_halves() {
    bounded(async {
        let tunnel = direct();
        let backend = TcpListener::bind(LOCAL).await.unwrap();
        let target = backend.local_addr().unwrap();
        let (addr, handle) = mixed(&tunnel).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        let mut held = Vec::<TcpStream>::new();
        for user in ["YTpw", "Yjpw", "YTpw"] {
            let request = format!(
                "GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\n\
                 Proxy-Connection: keep-alive\r\nProxy-Authorization: Basic {user}\r\n\r\n"
            );
            client.write_all(request.as_bytes()).await.unwrap();
            let (mut origin, _) = backend.accept().await.unwrap();
            assert!(headers(&mut origin).await.starts_with("GET / "));
            origin
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx")
                .await
                .unwrap();
            assert!(headers(&mut client).await.starts_with("HTTP/1.1 200"));
            assert_eq!(client.read_u8().await.unwrap(), b'x');
            if let Some(previous) = held.last_mut() {
                eof(previous).await;
            }
            assert_eq!(tunnel.stats().len(), 1);
            held.push(origin);
        }
        handle.close().await.unwrap();
        assert!(tunnel.stats().is_empty());
        eof(held.last_mut().unwrap()).await;
    })
    .await;
}

async fn udp_roundtrip(client: &UdpSocket, backend: &UdpSocket, addr: SocketAddr, byte: u8) {
    let target = SocksAddr::from_socket_addr(backend.local_addr().unwrap());
    let packet = socks5::encode_udp_packet(&target, &[byte]).unwrap();
    client.send_to(&packet, addr).await.unwrap();
    let mut buf = [0; 32];
    let (size, peer) = backend.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..size], &[byte]);
    backend.send_to(&[byte], peer).await.unwrap();
    let (size, source) = client.recv_from(&mut buf).await.unwrap();
    assert_eq!(source, addr);
    assert_eq!(&buf[..size], packet);
}

#[tokio::test]
async fn mixed_pause_drains_handshake_and_udp_then_reuses_the_same_source() {
    bounded(async {
        let tunnel = direct();
        let (addr, handle) = mixed(&tunnel).await;
        let client = UdpSocket::bind(LOCAL).await.unwrap();
        let backend = UdpSocket::bind(LOCAL).await.unwrap();
        for byte in [1, 2] {
            udp_roundtrip(&client, &backend, addr, byte).await;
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

fn addresses<const N: usize>() -> [SocketAddr; N] {
    // 同时保留两种传输的临时端口，避免本用例中的后续分配重复。
    let pairs: [_; N] = std::array::from_fn(|_| {
        let tcp = std::net::TcpListener::bind(LOCAL).unwrap();
        let udp = std::net::UdpSocket::bind(tcp.local_addr().unwrap()).unwrap();
        (tcp, udp)
    });
    pairs.map(|(tcp, _)| tcp.local_addr().unwrap())
}

async fn bind(
    raw: &RawConfig,
    tunnel: &Arc<Tunnel>,
    mixed: bool,
    dns: bool,
) -> io::Result<Listeners> {
    let tunnel = tunnel.clone();
    Listeners::bind(
        raw,
        Path::new("."),
        Arc::new(move || tunnel.clone()),
        mixed,
        dns,
    )
    .await
}

#[tokio::test]
async fn optional_mixed_skips_only_occupied_sockets() {
    bounded(async {
        let tunnel = direct();
        let busy = UdpSocket::bind(LOCAL).await.unwrap();
        let addr = busy.local_addr().unwrap();
        let mut raw = RawConfig {
            mixed_port: addr.port() as isize,
            ..RawConfig::default()
        };
        let group = bind(&raw, &tunnel, false, true).await.unwrap();
        assert_eq!(group.skipped_mixed_port(), addr.port());
        assert!(!group.is_open());
        drop(TcpListener::bind(addr).await.unwrap());
        group.close().await.unwrap();
        assert_eq!(
            bind(&raw, &tunnel, true, true).await.err().unwrap().kind(),
            io::ErrorKind::AddrInUse
        );
        drop(busy);
        let busy = TcpListener::bind(addr).await.unwrap();
        let group = bind(&raw, &tunnel, false, true).await.unwrap();
        assert_eq!(group.skipped_mixed_port(), addr.port());
        group.close().await.unwrap();
        raw.port = raw.mixed_port;
        assert_eq!(
            bind(&raw, &tunnel, false, true).await.err().unwrap().kind(),
            io::ErrorKind::AddrInUse
        );
        drop(busy);
        raw.port = 0;
        raw.mixed_port = 65536;
        assert_eq!(
            bind(&raw, &tunnel, false, true).await.err().unwrap().kind(),
            io::ErrorKind::InvalidInput
        );
    })
    .await;
}

#[tokio::test]
async fn dns_is_atomic_and_only_inherited_failures_degrade() {
    bounded(async {
        let [dns, socks] = addresses();
        let mut raw = RawConfig {
            socks_port: socks.port() as isize,
            ..RawConfig::default()
        };
        raw.dns.enable = true;
        raw.dns.listen = dns.to_string();
        raw.dns.nameserver = vec!["rcode://success".into()];
        let tunnel = Tunnel::from_raw_config(&raw, None).unwrap();
        let busy = UdpSocket::bind(dns).await.unwrap();
        assert_eq!(
            bind(&raw, &tunnel, true, true).await.err().unwrap().kind(),
            io::ErrorKind::AddrInUse
        );
        drop(TcpListener::bind(socks).await.unwrap());
        drop(UdpSocket::bind(socks).await.unwrap());
        let group = bind(&raw, &tunnel, true, false).await.unwrap();
        assert!(group.skipped_dns());
        assert!(group.is_open());
        drop(TcpListener::bind(dns).await.unwrap());
        let mut client = partial_socks(socks).await;
        group.close().await.unwrap();
        eof(&mut client).await;
        drop(busy);
        let group = bind(&raw, &tunnel, true, true).await.unwrap();
        assert!(!group.skipped_dns());
        let query = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x01a\x07invalid\0\0\x01\0\x01";
        let udp = UdpSocket::bind(LOCAL).await.unwrap();
        udp.send_to(query, dns).await.unwrap();
        let mut buf = [0; 512];
        let (len, peer) = udp.recv_from(&mut buf).await.unwrap();
        assert_eq!(peer, dns);
        assert!(len >= 12 && buf[..2] == query[..2] && buf[2] & 128 != 0);
        let mut tcp = TcpStream::connect(dns).await.unwrap();
        tcp.write_u16(query.len() as u16).await.unwrap();
        tcp.write_all(query).await.unwrap();
        let size = tcp.read_u16().await.unwrap() as usize;
        tcp.read_exact(&mut buf[..size]).await.unwrap();
        assert!(size >= 12 && buf[..2] == query[..2] && buf[2] & 128 != 0);
        group.close().await.unwrap();
        eof(&mut tcp).await;
        drop(TcpListener::bind(dns).await.unwrap());
        drop(UdpSocket::bind(dns).await.unwrap());
    })
    .await;
}

#[tokio::test]
async fn standard_and_named_listeners_enforce_auth_and_join_handshakes() {
    bounded(async {
        let [http, mixed, named] = addresses();
        let tunnel = direct();
        let mut raw = unmarshal_raw_config(
            format!(
                "listeners:\n  - {{name: local, type: socks, listen: 127.0.0.1, port: {}}}\n",
                named.port()
            )
            .as_bytes(),
        )
        .unwrap();
        raw.port = http.port() as isize;
        raw.mixed_port = mixed.port() as isize;
        raw.authentication = vec!["local:only".into()];
        let group = bind(&raw, &tunnel, true, true).await.unwrap();
        let mut client = TcpStream::connect(http).await.unwrap();
        client
            .write_all(b"CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n")
            .await
            .unwrap();
        assert!(headers(&mut client).await.starts_with("HTTP/1.1 407"));
        for addr in [mixed, named] {
            let mut client = TcpStream::connect(addr).await.unwrap();
            client.write_all(&[5, 2, 0, 2]).await.unwrap();
            assert_eq!(client.read_u16().await.unwrap(), 0x0502);
        }
        group.close().await.unwrap();
        raw.skip_auth_prefixes = vec!["127.0.0.0/8".into()];
        let group = bind(&raw, &tunnel, true, true).await.unwrap();
        let mut a = partial_socks(mixed).await;
        let mut b = partial_socks(named).await;
        group.close().await.unwrap();
        eof(&mut a).await;
        eof(&mut b).await;
        raw.lan_disallowed_ips = vec!["127.0.0.1/32".into()];
        let group = bind(&raw, &tunnel, true, true).await.unwrap();
        for addr in [mixed, named] {
            let mut client = TcpStream::connect(addr).await.unwrap();
            eof(&mut client).await;
        }
        group.close().await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn forwards_join_both_sides_and_do_not_pause_other_listeners() {
    bounded(async {
        let tunnel = direct();
        let (other_addr, other) = mixed(&tunnel).await;
        let mut neighbor = partial_socks(other_addr).await;
        let backend = TcpListener::bind(LOCAL).await.unwrap();
        let target = backend.local_addr().unwrap();
        let [fixed, named] = addresses();
        let config = format!(
            "tunnels: ['tcp/udp,{fixed},{target}']\nlisteners:\n  - name: service\n    type: tunnel\n    listen: 127.0.0.1\n    port: {}\n    network: [tcp, udp]\n    target: '{target}'\n",
            named.port()
        );
        let raw = unmarshal_raw_config(config.as_bytes()).unwrap();
        let group = bind(&raw, &tunnel, true, true).await.unwrap();
        let mut clients = Vec::new();
        for addr in [fixed, named] {
            let mut client = TcpStream::connect(addr).await.unwrap();
            client.write_all(b"x").await.unwrap();
            let (mut remote, _) = backend.accept().await.unwrap();
            assert_eq!(remote.read_u8().await.unwrap(), b'x');
            clients.push((client, remote));
        }
        group.close().await.unwrap();
        for (mut client, mut remote) in clients {
            eof(&mut client).await;
            eof(&mut remote).await;
        }
        assert!(tunnel.stats().is_empty());
        drop(UdpSocket::bind(fixed).await.unwrap());
        drop(UdpSocket::bind(named).await.unwrap());
        neighbor.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        assert_eq!(neighbor.read_u16().await.unwrap(), 0x0500);
        other.close().await.unwrap();
    }).await;
}

#[tokio::test]
async fn named_udp_failure_rolls_back_encrypted_servers_and_bound_tcp() {
    bounded(async {
        let [ss, vmess, named] = addresses();
        let tunnel = direct();
        let config = format!(
            "listeners:\n  - {{name: service, type: mixed, listen: 127.0.0.1, port: {}, udp: true}}\n",
            named.port()
        );
        let mut raw = unmarshal_raw_config(config.as_bytes()).unwrap();
        raw.ss_config = format!("ss://aes-128-gcm:local@{ss}");
        raw.vmess_config = format!("vmess://local:test@{vmess}");
        let busy = UdpSocket::bind(named).await.unwrap();
        assert_eq!(bind(&raw, &tunnel, false, false).await.err().unwrap().kind(), io::ErrorKind::AddrInUse);
        for addr in [ss, vmess, named] { drop(TcpListener::bind(addr).await.unwrap()); }
        drop(UdpSocket::bind(ss).await.unwrap());
        drop(busy);
        let group = bind(&raw, &tunnel, true, true).await.unwrap();
        let mut a = TcpStream::connect(ss).await.unwrap();
        let mut b = TcpStream::connect(vmess).await.unwrap();
        let mut c = partial_socks(named).await;
        group.close().await.unwrap();
        eof(&mut a).await;
        eof(&mut b).await;
        eof(&mut c).await;
    }).await;
}

#[tokio::test]
async fn tuic_without_tls_files_rebinds_after_close() {
    bounded(async {
        let [addr] = addresses();
        let tunnel = direct();
        let mut raw = RawConfig::default();
        raw.tuic_server.enable = true;
        raw.tuic_server.listen = addr.to_string();
        raw.tuic_server.token = vec!["loopback".into()];
        let busy = UdpSocket::bind(addr).await.unwrap();
        assert_eq!(
            bind(&raw, &tunnel, false, false)
                .await
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::AddrInUse
        );
        drop(busy);
        let group = tokio::spawn(async move { bind(&raw, &tunnel, true, true).await })
            .await
            .unwrap()
            .unwrap();
        assert!(group.is_open());
        assert_eq!(
            UdpSocket::bind(addr).await.err().unwrap().kind(),
            io::ErrorKind::AddrInUse
        );
        tokio::spawn(group.close()).await.unwrap().unwrap();
        drop(UdpSocket::bind(addr).await.unwrap());
    })
    .await;
}

#[tokio::test]
async fn mixed_group_joins_udp_with_a_shared_running_tunnel() {
    bounded(async {
        let [addr] = addresses();
        let raw = RawConfig {
            mixed_port: addr.port() as isize,
            ..RawConfig::default()
        };
        let tunnel = direct();
        let client = UdpSocket::bind(LOCAL).await.unwrap();
        let backend = UdpSocket::bind(LOCAL).await.unwrap();
        for byte in [1, 2] {
            let group = bind(&raw, &tunnel, true, true).await.unwrap();
            udp_roundtrip(&client, &backend, addr, byte).await;
            assert_eq!(tunnel.stats().len(), 1);
            group.close().await.unwrap();
            assert!(tunnel.stats().is_empty());
        }
    })
    .await;
}
