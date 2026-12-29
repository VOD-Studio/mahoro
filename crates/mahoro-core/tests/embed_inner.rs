#![cfg(feature = "embed")]

use std::io;
use std::sync::Arc;
use std::time::Duration;

use mahoro_common::metadata::{InboundType, Network};
use mahoro_core::config::parse_and_validate;
use mahoro_core::inner::{dial_inner_tcp, dial_inner_udp, prepare_inner_tcp};
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

const LIMIT: Duration = Duration::from_secs(3);

fn tunnel(yaml: &str) -> Arc<Tunnel> {
    let config =
        parse_and_validate(format!("find-process-mode: 'off'\n{yaml}").as_bytes()).unwrap();
    Tunnel::from_validated_config(&config, None, ConnectionManager::new()).unwrap()
}

#[tokio::test]
async fn prepared_inner_route_checks_the_instance_without_dialing_or_matching_twice() {
    let tunnel = tunnel(
        "proxies: [{name: one, type: direct}, {name: two, type: direct}]\n\
         proxy-groups: [{name: rotate, type: load-balance, strategy: round-robin, proxies: [one,two]}]\n\
         rules: ['DOMAIN,rotate.test,rotate', 'DOMAIN,other.test,two', 'MATCH,one']",
    );
    let cancel = CancellationToken::new();
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    let selected = prepare_inner_tcp(&tunnel, "127.0.0.1", port, &cancel)
        .await
        .unwrap();
    let other = prepare_inner_tcp(&tunnel, "other.test", port, &cancel)
        .await
        .unwrap();
    let dynamic = prepare_inner_tcp(&tunnel, "rotate.test", port, &cancel)
        .await
        .unwrap();
    assert!(selected.node().unwrap().direct);
    assert!(selected.node() != other.node());
    assert!(dynamic.node().is_none());
    assert_eq!(
        selected.destination(),
        ("", Some("127.0.0.1".parse().unwrap()))
    );
    assert!(tunnel.stats().is_empty());
    let node = selected.node();
    let mut stream = selected.dial(node, &cancel).await.unwrap();
    stream.write_all(b"x").await.unwrap();
    let (mut peer, _) = server.accept().await.unwrap();
    assert_eq!(peer.read_u8().await.unwrap(), b'x');
    assert_eq!(tunnel.rules_info()[2].hit_count, 1);
    assert_eq!(tunnel.stats().len(), 1);
    cancel.cancel();
    assert_eq!(
        other.dial(None, &cancel).await.err().unwrap().kind(),
        io::ErrorKind::Interrupted
    );
}

#[tokio::test]
async fn internal_rules_reach_hosts_and_explicit_proxy_while_business_is_suspended() {
    timeout(LIMIT, async {
        let tunnel = tunnel(
            "hosts: {local.test: 127.0.0.1}\nrules: ['DOMAIN,local.test,DIRECT', 'MATCH,REJECT']",
        );
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pause = tunnel.suspend_forwarding();
        pause.wait().await;
        assert!(!tunnel.allows_inbound(InboundType::Inner));
        let cancel = CancellationToken::new();
        let mut stream = dial_inner_tcp(
            &tunnel,
            "local.test",
            tcp.local_addr().unwrap().port(),
            "",
            &cancel,
        )
        .await
        .unwrap();
        let (mut peer, _) = tcp.accept().await.unwrap();
        let (socket, destination) = dial_inner_udp(
            &tunnel,
            "127.0.0.1",
            udp.local_addr().unwrap().port(),
            "DIRECT",
            &cancel,
        )
        .await
        .unwrap();
        let snapshot = tunnel.stats().snapshot();
        let connection = snapshot
            .connections
            .iter()
            .find(|info| info.metadata.network == Network::Tcp)
            .unwrap();
        assert_eq!(connection.metadata.inbound_type, InboundType::Inner);
        assert_eq!(connection.rule, "Domain");
        assert_eq!(connection.rule_payload, "local.test");
        assert_eq!(connection.chains, ["DIRECT"]);
        assert_eq!(tunnel.rules_info()[1].hit_count, 0);
        assert_eq!(destination, udp.local_addr().unwrap());
        cancel.cancel();
        stream.write_all(b"one").await.unwrap();
        let mut bytes = [0; 3];
        peer.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"one");
        socket.send_to(b"two", destination).await.unwrap();
        let (count, source) = udp.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..count], b"two");
        udp.send_to(b"ack", source).await.unwrap();
        assert_eq!(
            socket.recv_from(&mut bytes).await.unwrap(),
            (3, destination)
        );
        assert_eq!(&bytes, b"ack");
        drop((stream, socket));
        assert!(tunnel.stats().is_empty());
        assert_eq!(tunnel.stats().total(), (6, 3));
        assert!(!tunnel.allows_inbound(InboundType::Tun));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn local_udp_handlers_do_not_publish_placeholder_destinations() {
    let tunnel = tunnel(
        "proxies: [{name: local-dns, type: dns}]\nrules: ['DOMAIN,dns.test,local-dns', 'MATCH,REJECT']",
    );
    let cancel = CancellationToken::new();
    for host in ["dns.test", "discard.test"] {
        let (socket, _) = dial_inner_udp(&tunnel, host, 53, "", &cancel)
            .await
            .unwrap();
        let info = tunnel.stats().snapshot().connections.pop().unwrap();
        assert_eq!(info.metadata.host, host);
        assert_eq!(info.metadata.dst_ip, None);
        drop(socket);
    }
}

async fn cancelled(tunnel: &Tunnel, token: &CancellationToken, network: Network, host: &str) {
    let error = match network {
        Network::Tcp => dial_inner_tcp(tunnel, host, 443, "", token).await.err(),
        Network::Udp => dial_inner_udp(tunnel, host, 443, "", token).await.err(),
        _ => unreachable!(),
    };
    assert_eq!(error.unwrap().kind(), io::ErrorKind::Interrupted);
}

async fn wait_request(listener: &TcpListener, dns: bool) -> TcpStream {
    let (mut server, _) = listener.accept().await.unwrap();
    let size = if dns {
        server.read_u16().await.unwrap()
    } else {
        assert_eq!(server.read_u8().await.unwrap(), 5);
        u16::from(server.read_u8().await.unwrap())
    };
    server
        .read_exact(&mut vec![0; usize::from(size)])
        .await
        .unwrap();
    server
}

#[tokio::test]
async fn cancelling_either_inner_dial_drops_inflight_rule_dns_and_proxy_handshakes() {
    timeout(LIMIT, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tunnel = tunnel(&format!("dns:\n  enable: true\n  ipv6: false\n  nameserver: ['tcp://{addr}']\nproxies:\n  - {{name: slow, type: socks5, server: 127.0.0.1, port: {}, udp: true}}\nrules: ['IP-CIDR,192.0.2.0/24,slow', 'MATCH,REJECT']",addr.port()));
        for network in [Network::Tcp, Network::Udp] {
            for dns in [true, false] {
                let token = CancellationToken::new();
                let host = if dns { "wait.test" } else { "192.0.2.5" };
                let ((), mut server) = tokio::join!(cancelled(&tunnel, &token, network, host), async {
                    let server = wait_request(&listener, dns).await;
                    token.cancel();
                    server
                });
                assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
                assert!(tunnel.stats().is_empty());
            }
        }
        assert_eq!(tunnel.rules_info()[0].hit_count, 2);
        assert_eq!(tunnel.rules_info()[1].hit_count, 0);
    }).await.unwrap();
}

#[tokio::test]
async fn already_cancelled_or_invalid_target_never_enters_rule_matching() {
    let tunnel = tunnel("rules: ['MATCH,REJECT']");
    let cancel = CancellationToken::new();
    cancel.cancel();
    for network in [Network::Tcp, Network::Udp] {
        cancelled(&tunnel, &cancel, network, "example.test").await;
    }
    let valid = CancellationToken::new();
    let invalid = dial_inner_tcp(&tunnel, "", 443, "", &valid)
        .await
        .err()
        .unwrap();
    assert_eq!(invalid.kind(), io::ErrorKind::InvalidInput);
    let invalid = dial_inner_udp(&tunnel, "example.test", 0, "", &valid)
        .await
        .err()
        .unwrap();
    assert_eq!(invalid.kind(), io::ErrorKind::InvalidInput);
    assert!(
        dial_inner_tcp(&tunnel, "example.test", 443, "unknown", &valid)
            .await
            .is_err()
    );
    assert_eq!(tunnel.rules_info()[0].hit_count, 0);
    assert!(tunnel.stats().is_empty());
}

#[tokio::test]
async fn dropping_a_paused_provider_download_releases_its_predial() {
    timeout(LIMIT, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let yaml = format!("find-process-mode: 'off'\nproxies:\n  - {{name: slow, type: socks5, server: 127.0.0.1, port: {}}}\nproxy-providers:\n  test:\n    type: http\n    url: http://192.0.2.3/sample.yaml\n    path: provider.yaml\n    proxy: slow\nrules: ['MATCH,REJECT']",listener.local_addr().unwrap().port());
        let home = tempfile::tempdir().unwrap();
        let config = parse_and_validate(yaml.as_bytes()).unwrap();
        let tunnel = Tunnel::from_validated_config_at(&config, None, ConnectionManager::new(), home.path()).unwrap();
        let _paused = tunnel.suspend_forwarding();
        let provider = &tunnel.proxy_providers()["test"];
        let mut stream = tokio::select! {
            result = tunnel.refresh_proxy_provider(provider) => panic!("unexpected result: {result:?}"),
            stream = wait_request(&listener, false) => stream,
        };
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        assert!(!home.path().join("provider.yaml").exists());
        assert!(tunnel.stats().is_empty());
    }).await.unwrap();
}
