#![cfg(all(target_os = "linux", feature = "device"))]

use std::fs::File;
use std::net::{IpAddr, Ipv4Addr, Shutdown};
use std::os::fd::AsFd;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixListener, UnixStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use mahoro_tun::device::{Bytes, Datagram, TunDevice, TunFdOptions, TunHealthCounters, UdpSocket};
use rustix::fs::{OFlags, fcntl_getfl};
use tcpip::wire::{ipv4, protocol, tcp, udp};
use tokio::time::{advance, timeout};
use xtun::checksum::pseudo_v4;

const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const REMOTE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
const WINDOW: Duration = Duration::from_secs(8);
const DEADLINE: Duration = Duration::from_secs(1);

fn attach(
    tun: &impl AsFd,
    addresses: &[IpAddr],
    health: Option<Arc<TunHealthCounters>>,
) -> TunDevice {
    TunDevice::from_fd_with_options(
        tun.as_fd().try_clone_to_owned().unwrap(),
        1500,
        addresses,
        TunFdOptions {
            allow_io_uring: false,
            health,
        },
    )
    .unwrap()
}

fn request(payload: &[u8]) -> Vec<u8> {
    let len = udp::HEADER_LEN + payload.len();
    let mut bytes = vec![0; ipv4::HEADER_LEN + len];
    ipv4::Header::new(LOCAL, REMOTE, protocol::UDP, len).emit(&[], &mut bytes);
    udp::Header {
        src_port: 12345,
        dst_port: 53,
        len,
        checksum: 0,
    }
    .emit(&mut bytes[ipv4::HEADER_LEN..]);
    bytes[ipv4::HEADER_LEN + udp::HEADER_LEN..].copy_from_slice(payload);
    bytes
}

fn syn() -> [u8; 40] {
    let mut packet = [0; 40];
    ipv4::Header::new(LOCAL, REMOTE, protocol::TCP, tcp::HEADER_LEN).emit(&[], &mut packet);
    let segment = &mut packet[ipv4::HEADER_LEN..];
    tcp::Header {
        src_port: 12345,
        dst_port: 443,
        seq: 1,
        ack: 0,
        flags: tcp::Flags::SYN,
        window: 4096,
        checksum: 0,
        urgent: 0,
        header_len: tcp::HEADER_LEN,
    }
    .emit(segment);
    let checksum = pseudo_v4(
        &LOCAL.octets(),
        &REMOTE.octets(),
        protocol::TCP,
        tcp::HEADER_LEN as u16,
    )
    .bytes(segment)
    .checksum();
    segment[16..18].copy_from_slice(&checksum.to_be_bytes());
    packet
}

async fn receive(peer: &UnixDatagram, udp: &UdpSocket) -> Datagram {
    peer.send(&request(b"query")).unwrap();
    timeout(DEADLINE, udp.recv()).await.unwrap().unwrap()
}

#[tokio::test]
async fn raw_queue_forwards_ip_and_counts_both_borrowed_and_owned_frames() {
    let (tun, peer) = UnixDatagram::pair().unwrap();
    let health = Arc::new(TunHealthCounters::new(WINDOW, || panic!("write fault")));
    let device = attach(&tun, &[], Some(health.clone()));
    assert!(fcntl_getfl(&tun).unwrap().contains(OFlags::NONBLOCK));
    let udp = device.bind_udp().unwrap();
    let first = receive(&peer, &udp).await;
    assert_eq!(first.payload, &b"query"[..]);
    let payload = [0x42; 1400];
    peer.send(&request(&payload)).unwrap();
    let second = timeout(DEADLINE, udp.recv()).await.unwrap().unwrap();
    assert_eq!(second.payload, &payload[..]);
    assert_eq!(health.read_packets(), 2);

    udp.send(&[first.reply(Bytes::from_static(b"answer"))])
        .await
        .unwrap();
    peer.set_nonblocking(true).unwrap();
    let peer = tokio::net::UnixDatagram::from_std(peer).unwrap();
    let mut packet = [0; 1500];
    let len = timeout(DEADLINE, peer.recv(&mut packet))
        .await
        .unwrap()
        .unwrap();
    let ip = ipv4::Header::parse(&packet[..len], true).unwrap();
    assert_eq!((ip.src, ip.dst), (REMOTE, LOCAL));
    let segment = &packet[ip.header_len..len];
    assert_eq!(
        pseudo_v4(
            &REMOTE.octets(),
            &LOCAL.octets(),
            protocol::UDP,
            segment.len() as u16
        )
        .bytes(segment)
        .fold(),
        u16::MAX
    );
    assert_eq!(&segment[udp::HEADER_LEN..], b"answer");
    assert_eq!(health.write_packets(), 1);
    assert_eq!(health.short_writes(), 0);
    assert_eq!(health.write_errors(), 0);
    assert_eq!(health.write_would_block(), 0);
    assert_eq!(health.read_eofs(), 0);
    assert_eq!(health.read_errors(), 0);
    timeout(DEADLINE, device.close_checked())
        .await
        .unwrap()
        .unwrap();
    peer.send(b"original").await.unwrap();
    assert_eq!(tun.recv(&mut packet).unwrap(), 8);
    assert_eq!(&packet[..8], b"original");
    drop(tun);
    assert!(peer.send(b"closed").await.is_err());
}

#[tokio::test]
async fn loopback_reflects_a_single_frame_without_entering_the_stack() {
    let (tun, peer) = UnixDatagram::pair().unwrap();
    let health = Arc::new(TunHealthCounters::new(WINDOW, || panic!("write fault")));
    let device = attach(&tun, &[REMOTE.into()], Some(health.clone()));
    let mut expected = syn();
    peer.send(&expected).unwrap();
    peer.set_nonblocking(true).unwrap();
    let peer = tokio::net::UnixDatagram::from_std(peer).unwrap();
    let mut response = [0; 64];
    let len = timeout(DEADLINE, peer.recv(&mut response))
        .await
        .unwrap()
        .unwrap();
    expected[12..16].copy_from_slice(&REMOTE.octets());
    expected[16..20].copy_from_slice(&LOCAL.octets());
    assert_eq!(&response[..len], &expected);
    assert_eq!(health.read_packets(), 1);
    assert_eq!(health.write_packets(), 1);
    device.close().await;
}

#[tokio::test]
async fn adoption_rolls_back_the_copy_and_shared_status_flags() {
    let options = TunFdOptions {
        allow_io_uring: false,
        health: None,
    };
    let (tun, peer) = UnixDatagram::pair().unwrap();
    let original = fcntl_getfl(&tun).unwrap();
    let fd = tun.as_fd().try_clone_to_owned().unwrap();
    assert!(TunDevice::from_fd_with_options(fd, 0, &[], options.clone()).is_err());
    assert_eq!(fcntl_getfl(&tun).unwrap(), original);
    tun.send(b"live").unwrap();
    let mut data = [0; 4];
    assert_eq!(peer.recv(&mut data).unwrap(), 4);
    drop(tun);
    assert!(peer.send(b"closed").is_err());

    // 普通字符设备不能注册到 epoll，覆盖设置非阻塞之后的失败路径。
    let file = File::open("/dev/null").unwrap();
    let flags = fcntl_getfl(&file).unwrap();
    let fd = file.as_fd().try_clone_to_owned().unwrap();
    assert!(TunDevice::from_fd_with_options(fd, 1500, &[], options).is_err());
    assert_eq!(fcntl_getfl(file).unwrap(), flags);
}

#[tokio::test]
async fn checked_close_reports_a_driver_that_lost_its_queue() {
    let (tun, peer) = UnixDatagram::pair().unwrap();
    let health = Arc::new(TunHealthCounters::new(WINDOW, || panic!("write fault")));
    let device = attach(&tun, &[], Some(health.clone()));
    drop(tun);
    peer.set_nonblocking(true).unwrap();
    peer.send(&[]).unwrap();
    timeout(DEADLINE, async {
        loop {
            if let Err(e) = peer.send(b"pending")
                && e.kind() != std::io::ErrorKind::WouldBlock
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(health.read_eofs(), 1);
    assert_eq!(health.read_errors(), 0);
    assert_eq!(health.read_packets(), 0);
    assert_eq!(
        device.close_checked().await.unwrap_err().kind(),
        std::io::ErrorKind::UnexpectedEof
    );
}

#[tokio::test]
async fn terminal_read_error_is_visible_before_close_and_is_not_eof() {
    // 待接入的连接让监听套接字读就绪，但 read 而非 accept 会返回 EINVAL。
    let address =
        SocketAddr::from_abstract_name(format!("mahoro-listen-{}", std::process::id())).unwrap();
    let listener = UnixListener::bind_addr(&address).unwrap();
    let _client = UnixStream::connect_addr(&address).unwrap();
    let health = Arc::new(TunHealthCounters::new(WINDOW, || panic!("write fault")));
    let device = attach(&listener, &[], Some(health.clone()));
    timeout(DEADLINE, async {
        while health.read_errors() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(health.read_errors(), 1);
    assert_eq!(health.read_eofs(), 0);
    assert_eq!(health.read_packets(), 0);
    assert_eq!(
        device.close_checked().await.unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
}

#[tokio::test(start_paused = true)]
async fn write_fault_requires_sustained_failure_and_includes_loopback_writes() {
    for loopback in [false, true] {
        let address = |suffix: &str| {
            SocketAddr::from_abstract_name(format!(
                "mahoro-{}-{loopback}-{suffix}",
                std::process::id()
            ))
            .unwrap()
        };
        let tun = UnixDatagram::bind_addr(&address("tun")).unwrap();
        let peer = UnixDatagram::bind_addr(&address("peer")).unwrap();
        peer.connect_addr(&tun.local_addr().unwrap()).unwrap();
        peer.set_nonblocking(true).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let health = Arc::new(TunHealthCounters::new(WINDOW, move || {
            count.fetch_add(1, Ordering::Relaxed);
        }));
        let addresses = [REMOTE.into()];
        let device = attach(
            &tun,
            if loopback { &addresses } else { &[] },
            Some(health.clone()),
        );
        let udp = device.bind_udp().unwrap();
        let reply = receive(&peer, &udp)
            .await
            .reply(Bytes::from_static(b"response"));
        let send = || udp.send(std::slice::from_ref(&reply));

        // 未连接时写失败；连接后一次真实成功必须清掉故障窗口。
        send().await.unwrap();
        receive(&peer, &udp).await;
        assert_eq!(health.write_errors(), 1);
        assert_eq!(health.write_packets(), 0);
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        tun.connect_addr(&peer.local_addr().unwrap()).unwrap();
        send().await.unwrap();
        receive(&peer, &udp).await;
        let mut packet = [0; 64];
        let len = peer.recv(&mut packet).unwrap();
        assert_eq!(&packet[28..len], b"response");
        assert_eq!(health.write_packets(), 1);
        assert_eq!(health.write_errors(), 1);
        peer.shutdown(Shutdown::Read).unwrap();
        for (delay, expected, errors) in [(WINDOW, 0, 2), (WINDOW * 3, 0, 3), (WINDOW, 1, 4)] {
            advance(delay).await;
            if loopback && delay == WINDOW {
                peer.send(&syn()).unwrap();
            } else {
                send().await.unwrap();
            }
            // 同一驱动继续交付后续 UDP，不能因一次写错就退出。
            receive(&peer, &udp).await;
            assert_eq!(calls.load(Ordering::Relaxed), expected);
            assert_eq!(health.write_errors(), errors);
            assert_eq!(health.write_packets(), 1);
            assert_eq!(health.short_writes(), 0);
            assert_eq!(health.write_would_block(), 0);
        }
        device.close().await;
    }
}

#[tokio::test]
async fn blocked_queue_preserves_packets_and_order_until_writable() {
    check_blocked_queue(None).await;
    let health = Arc::new(TunHealthCounters::new(Duration::ZERO, || {
        panic!("write fault")
    }));
    check_blocked_queue(Some(health.clone())).await;
    assert!(health.write_would_block() > 0);
    assert_eq!(health.write_packets(), 2);
    assert_eq!(health.short_writes(), 0);
    assert_eq!(health.write_errors(), 0);
}

async fn check_blocked_queue(health: Option<Arc<TunHealthCounters>>) {
    let (tun, peer) = UnixDatagram::pair().unwrap();
    tun.set_nonblocking(true).unwrap();
    let mut filled = 0;
    loop {
        match tun.send(&[0; 2048]) {
            Ok(_) => filled += 1,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("{error}"),
        }
    }
    let device = attach(&tun, &[], health);
    let udp = device.bind_udp().unwrap();
    let input = receive(&peer, &udp).await;
    udp.send(&[
        input.reply(Bytes::from_static(b"one")),
        input.reply(Bytes::from_static(b"two")),
    ])
    .await
    .unwrap();
    receive(&peer, &udp).await;
    let mut packet = [0; 64];
    peer.set_nonblocking(true).unwrap();
    for _ in 0..filled {
        peer.recv(&mut packet).unwrap();
    }
    let peer = tokio::net::UnixDatagram::from_std(peer).unwrap();
    for body in [b"one", b"two"] {
        let len = timeout(DEADLINE, peer.recv(&mut packet))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&packet[28..len], body);
    }
    device.close().await;
}
