use mahoro_core::config::RawConfig;
use mahoro_core::udp::UDP_QUEUE_CAPACITY;
use mahoro_core::udp_dispatch::PacketSource;
use serde_json::{Value, to_value};
use tokio::time::timeout;

use super::*;

const LIMIT: Duration = Duration::from_secs(3);

pub(super) fn direct() -> Arc<Tunnel> {
    Tunnel::from_raw_config(
        &RawConfig {
            connection_notes: true,
            rules: vec!["MATCH,DIRECT".into()],
            ..RawConfig::default()
        },
        None,
    )
    .unwrap()
}

pub(super) fn details(tunnel: &Tunnel) -> Value {
    let notes = tunnel.notes().unwrap();
    let index = to_value(notes.index()).unwrap();
    let flows = index["flows"].as_array().unwrap();
    assert_eq!(flows.len(), 1);
    to_value(notes.get(flows[0]["id"].as_str().unwrap()).unwrap()).unwrap()
}

fn ingress() -> FramedIngress {
    let (tx, _rx) = mpsc::channel(1);
    FramedIngress::new(
        Metadata {
            network: Network::Udp,
            inbound_type: InboundType::Socks5,
            ..Metadata::default()
        },
        tx,
        true,
    )
}

#[tokio::test]
async fn admission_and_full_queues_do_not_fabricate_flows_or_replace_old_packets() {
    let tunnel = direct();
    let source = ingress();
    let target = SocksAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST, 10001);
    let paused = tunnel.suspend_forwarding();
    source.forward(&tunnel, target.clone(), vec![99]);
    drop(paused);

    // A live association whose consumer has not drained any packets yet.
    let (sender, mut receiver) = SessionInbox::channel();
    for n in 0..UDP_QUEUE_CAPACITY {
        assert!(
            sender
                .try_send(UdpPacket {
                    target: target.clone(),
                    payload: vec![n as u8],
                    resolver: tunnel.resolver().clone(),
                    reply: source.reply.clone(),
                })
                .is_ok()
        );
    }
    source.sessions.senders.insert(
        SessionKey {
            #[cfg(feature = "embed")]
            owner: None,
            dispatch: source.key,
        },
        PacketSender {
            sender,
            generation: tunnel.admit_forwarding(InboundType::Socks5).unwrap(),
        },
    );
    // The current-thread runtime cannot drain the partition until the first await.
    source.forward(
        &tunnel,
        SocksAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST, 0),
        vec![1],
    );
    for _ in 0..UDP_QUEUE_CAPACITY {
        source.forward(&tunnel, target.clone(), vec![255]);
    }
    let index = || to_value(tunnel.notes().unwrap().index()).unwrap();
    let rejected = index()["udp_drops"]["dispatch_rejected"].as_u64().unwrap();
    assert!(rejected > 0 && rejected < UDP_QUEUE_CAPACITY as u64);
    let result = timeout(LIMIT, async {
        loop {
            tokio::task::yield_now().await;
            let result = index();
            if result["udp_drops"]["session_full"] == UDP_QUEUE_CAPACITY as u64 - rejected {
                break result;
            }
        }
    })
    .await
    .unwrap();
    let drops = &result["udp_drops"];
    assert_eq!(drops["admission_rejected"], 1);
    assert_eq!(drops["invalid_target"], 1);
    assert!(result["flows"].as_array().unwrap().is_empty());
    for n in 0..UDP_QUEUE_CAPACITY {
        assert_eq!(receiver.recv().await.unwrap().payload, [n as u8]);
    }
}

#[tokio::test]
async fn a_closed_ingress_and_a_quiet_peer_have_distinct_outcomes() {
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for reply in [true, false] {
        let tunnel = direct();
        let source = ingress();
        let target = SocksAddr::from_socket_addr(echo.local_addr().unwrap());
        source.forward(&tunnel, target, vec![1]);
        let mut buffer = [0; 1];
        let (_, peer) = timeout(LIMIT, echo.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(buffer, [1]);
        if reply {
            // The ingress's frame reader has been dropped, not the UDP socket.
            echo.send_to(&[2], peer).await.unwrap();
        } else {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(61)).await;
            tokio::time::resume();
        }
        timeout(LIMIT, async {
            while !tunnel.stats().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let record = details(&tunnel);
        let udp = &record["udp"];
        assert_eq!(udp["send_accepted"], 1);
        assert_eq!(udp["replies"], u64::from(reply));
        assert_eq!(udp["writeback_errors"], u64::from(reply));
        assert_eq!(udp["receive_errors"], 0);
        assert_eq!(udp["writeback_accepted"], 0);
        assert_eq!(
            record["outcome"],
            if reply { "error" } else { "idle-timeout" }
        );
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn tun_checks_reply_family_after_restoring_the_ipv4_lease() {
    use mahoro_core::config::parse_and_validate;
    use mahoro_dns::hosts::HostValue;
    use mahoro_tun::device::{TunDevice, TunFdOptions};

    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let config = parse_and_validate(format!(
        "ipv6: true\nconnection-notes: true\n\
         dns: {{enable: true, enhanced-mode: fake-ip, fake-ip-range: 198.18.0.1/16, nameserver: [rcode://name_error]}}\n\
         proxies: [{{name: relay, type: ss, udp: true, server: 127.0.0.1, port: {}, cipher: none, password: fixture}}]\n\
         rules: ['MATCH,relay']",
        relay.local_addr().unwrap().port()
    ).as_bytes()).unwrap();
    let tunnel = Tunnel::from_raw_config(&config.raw, None).unwrap();
    let domain = "lease.test";
    let IpAddr::V4(lease) = tunnel.resolver().resolve_ip(domain).await.unwrap().ips[0] else {
        panic!("expected IPv4 lease")
    };
    assert!(tunnel.resolver().is_fakeip(lease.into()));
    tunnel
        .resolver()
        .set_module_hosts([(domain.to_owned(), vec![HostValue::parse("fd73::1")])]);
    let (fd, wire) = std::os::unix::net::UnixDatagram::pair().unwrap();
    wire.set_nonblocking(true).unwrap();
    let wire = tokio::net::UnixDatagram::from_std(wire).unwrap();
    let device = TunDevice::from_fd_with_options(
        fd.into(),
        1500,
        &[],
        TunFdOptions {
            allow_io_uring: false,
            health: None,
        },
    )
    .unwrap();
    let sessions = UdpSessions::default();
    let source = std::net::Ipv4Addr::new(192, 0, 2, 10);
    sessions.forward_tun(
        (source, 12001).into(),
        UdpIngress {
            target: SocksAddr::Ipv4(lease, 443),
            payload: Cow::Borrowed(b"request"),
            inbound_type: InboundType::Tun,
            name: "tun".into(),
            user: String::new(),
            proxy: String::new(),
            rule: String::new(),
            tunnel: tunnel.clone(),
        },
        device.bind_udp().unwrap(),
    );
    let mut buf = [0; 256];
    let (n, peer) = timeout(LIMIT, relay.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let frame = |ip: &str, payload: &[u8]| {
        let mut packet = SocksAddr::Ipv6(ip.parse().unwrap(), 443)
            .to_bytes()
            .unwrap();
        packet.extend_from_slice(payload);
        packet
    };
    assert_eq!(&buf[..n], frame("fd73::1", b"request"));
    relay
        .send_to(&frame("fd73::2", b"incompatible"), peer)
        .await
        .unwrap();
    for data in [b"valid".as_slice(), b"later"] {
        relay.send_to(&frame("fd73::1", data), peer).await.unwrap();
        let n = timeout(LIMIT, wire.recv(&mut buf)).await.unwrap().unwrap();
        assert_eq!(buf[0] >> 4, 4);
        assert_eq!(&buf[12..16], &lease.octets());
        assert_eq!(&buf[16..20], &source.octets());
        assert_eq!(&buf[20..22], &443u16.to_be_bytes());
        assert_eq!(&buf[22..24], &12001u16.to_be_bytes());
        assert_eq!(&buf[28..n], data);
    }
    let record = details(&tunnel);
    let udp = &record["udp"];
    assert_eq!(udp["replies"], 3);
    assert_eq!(udp["writeback_accepted"], 2);
    assert_eq!(udp["incompatible_family"], 1);
    assert_eq!(udp["writeback_errors"], 0);
    drop(sessions);
    device.close().await;
}
