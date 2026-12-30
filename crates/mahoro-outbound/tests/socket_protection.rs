#![cfg(all(unix, feature = "embed"))]

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mahoro_common::metadata::{Metadata, Network};
use mahoro_dns::resolver::{DnsResolver, ResolverConfig};
use mahoro_net::dialer::{Dialer, set_socket_protector};
use mahoro_outbound::adapter::DialContext;
use mahoro_outbound::outbound::parse_proxy;
use socket2::{SockRef, Type};
use tokio::net::{TcpListener, UdpSocket};

// 保护钩子是进程全局的，独立测试进程内串行覆盖各协议，避免干扰其他本地服务器。
#[tokio::test]
async fn denied_underlay_never_reaches_the_peer() -> io::Result<()> {
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let context = DialContext::new(
        Arc::new(Dialer::default()),
        Arc::new(DnsResolver::new(ResolverConfig::default())),
    );
    let target = Metadata {
        network: Network::Tcp,
        dst_ip: Some("192.0.2.1".parse().unwrap()),
        dst_port: 443,
        ..Default::default()
    };
    let seen = Arc::new(Mutex::new(Vec::new()));
    let observed = seen.clone();
    let previous = set_socket_protector(Some(Arc::new(move |fd| {
        let socket = SockRef::from(&fd);
        assert_eq!(socket.local_addr()?.as_socket().unwrap().port(), 0);
        assert!(socket.peer_addr().is_err());
        observed.lock().unwrap().push(socket.r#type()?);
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "underlay denied",
        ))
    })));

    // 测试用 P-256 标量 1 及其生成元，分别编码为 SEC1 和 SPKI。
    #[cfg(feature = "proto-masque")]
    const MASQUE: &str = "private-key: MCUCAQEEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB\n\
        public-key: MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9Q==";
    for (kind, network, keys, expected) in [
        ("socks5", "tcp", "", Type::STREAM),
        #[cfg(feature = "proto-wireguard")]
        (
            "wireguard",
            "udp",
            "private-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n\
             public-key: AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
            Type::DGRAM,
        ),
        #[cfg(feature = "proto-masque")]
        ("masque", "h2", MASQUE, Type::STREAM),
        #[cfg(feature = "proto-masque")]
        ("masque", "h3", MASQUE, Type::DGRAM),
    ] {
        let peer = if expected == Type::STREAM {
            tcp.local_addr()?
        } else {
            udp.local_addr()?
        };
        let config = mahoro_common::yaml::from_str(&format!(
            "name: test\ntype: {kind}\nserver: {}\nport: {}\nnetwork: {network}\nip: 10.0.0.2\n{keys}",
            peer.ip(), peer.port()
        ))
        .unwrap();
        let adapter = parse_proxy(&config).unwrap();
        let mut packet = [0; 1];
        tokio::select! {
            result = adapter.dial_tcp(&target, &context) => {
                assert!(result.is_err(), "{kind}/{network} ignored protection failure");
            }
            _ = tcp.accept() => panic!("{kind}/{network} connected directly"),
            _ = udp.recv_from(&mut packet) => panic!("{kind}/{network} sent a datagram"),
            _ = tokio::time::sleep(Duration::from_secs(2)) => panic!("{kind}/{network} hung"),
        }
        assert_eq!(*seen.lock().unwrap(), [expected], "{kind}/{network}");
        seen.lock().unwrap().clear();
    }

    let datagram = Metadata {
        network: Network::Udp,
        ..target
    };
    for (kind, peer, keys, expected) in [
        (
            "ss",
            udp.local_addr()?,
            "password: fixture\ncipher: none",
            Type::DGRAM,
        ),
        (
            "snell",
            tcp.local_addr()?,
            "psk: fixture\nversion: 3",
            Type::STREAM,
        ),
    ] {
        let config = mahoro_common::yaml::from_str(&format!(
            "name: test\ntype: {kind}\nserver: {}\nport: {}\nudp: true\nip-version: ipv4\n\
             interface-name: unbound0\nrouting-mark: 23\n{keys}",
            peer.ip(),
            peer.port()
        ))
        .unwrap();
        let adapter = parse_proxy(&config).unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            adapter.dial_datagram(&datagram, &context),
        )
        .await?;
        assert!(result.is_err(), "{kind} ignored underlay denial");
        assert_eq!(*seen.lock().unwrap(), [expected], "{kind}");
        seen.lock().unwrap().clear();
    }

    #[cfg(all(
        feature = "proto-faketcp",
        any(target_os = "linux", target_os = "android")
    ))]
    {
        // 不需要 CAP_NET_RAW：握手 fd 被拒绝时，连原始套接字都不应创建。
        let error = mahoro_transport::hysteria::faketcp::dial(tcp.local_addr()?, None)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(error.to_string(), "underlay denied");
        assert_eq!(*seen.lock().unwrap(), [Type::STREAM]);
    }
    set_socket_protector(previous);
    Ok(())
}
