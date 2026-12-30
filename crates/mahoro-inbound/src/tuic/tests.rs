use std::time::Duration;

use mahoro_common::metadata::{Metadata, Network};
use mahoro_core::config::{RawConfig, parse_and_validate};
use mahoro_core::udp::{UdpPacket, UdpSessionLifetime};
use mahoro_transport::tuic::server::{Server, ServerOptions};
use mahoro_transport::tuic::v4;
use quinn_jls::crypto::rustls::{QuicServerConfig, mihomo_quic_provider};
use quinn_jls::rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc};

use super::*;

async fn server(v5: bool) -> Server {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let mut tls = ServerConfig::builder_with_provider(mihomo_quic_provider())
        .with_protocol_versions(&[&quinn_jls::rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut options = ServerOptions::default();
    if v5 {
        options.users.insert([0x11; 16], "fixture".into());
    } else {
        options.tokens.push(v4::token("fixture"));
    }
    Server::bind(
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        Arc::new(QuicServerConfig::try_from(tls).unwrap()),
        options,
    )
    .unwrap()
}

async fn relay_after_loss(v5: bool, mode: &str) {
    let endpoint = server(v5).await;
    let local = endpoint.local_addr().unwrap();
    let auth = if v5 {
        "uuid: 11111111-1111-1111-1111-111111111111, password: fixture"
    } else {
        "token: fixture"
    };
    let config = parse_and_validate(format!(
        "proxies: [{{name: relay, type: tuic, server: 127.0.0.1, port: {}, {auth}, sni: localhost, skip-cert-verify: true, alpn: [h3], udp-relay-mode: {mode}}}]\nrules: ['MATCH,relay']",
        local.port()
    ).as_bytes()).unwrap();
    let tunnel = Tunnel::from_raw_config(&config.raw, None).unwrap();
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = echo.local_addr().unwrap();
    let address = SocksAddr::from_socket_addr(target);
    let metadata = Metadata {
        network: Network::Udp,
        src_ip: Some(local.ip()),
        src_port: 27000,
        dst_ip: Some(target.ip()),
        dst_port: target.port(),
        ..Default::default()
    };
    let (uploads, mut sent) = mpsc::unbounded_channel();
    let packet = |payload: &[u8]| UdpPacket {
        target: address.clone(),
        payload: payload.to_vec(),
        reply: uploads.clone(),
        resolver: tunnel.resolver().clone(),
    };
    let (tx, mut rx) = mpsc::channel(1);
    let (replies, mut received) = mpsc::unbounded_channel();
    let release = Arc::new(Notify::new());
    let client = tokio::spawn({
        let first = packet(b"open");
        let metadata = metadata.clone();
        let tunnel = tunnel.clone();
        let release = release.clone();
        async move {
            tunnel
                .handle_udp(
                    metadata,
                    first,
                    &mut rx,
                    UdpSessionLifetime::Ingress,
                    |ack| ack.send(()).unwrap(),
                    move |_, origin, bytes| {
                        assert_eq!(origin, target);
                        let paused = bytes == b"pause";
                        replies.send(bytes).unwrap();
                        let release = release.clone();
                        async move {
                            if paused {
                                release.notified().await;
                            }
                            Ok(())
                        }
                    },
                )
                .await
        }
    });
    // Accept exactly one connection. The second association also acts as a
    // round-trip barrier while neither end consumes the first association.
    let (requests, mut opened) = mpsc::channel(4);
    let driver = tokio::spawn(endpoint.accept().await.unwrap().run(requests));
    let Some(Request::Udp(slow)) = opened.recv().await else {
        panic!("no UDP request")
    };
    sent.recv().await.unwrap();
    assert_eq!(slow.association.recv_from().await.unwrap().0, b"open");
    slow.association.send_to(b"pause", &address).await.unwrap();
    assert_eq!(received.recv().await.unwrap(), b"pause");
    let other = tunnel
        .get_proxy("relay")
        .unwrap()
        .dial_datagram(&metadata, &tunnel.dial_context())
        .await
        .unwrap();
    other.socket.send_to(b"second", target).await.unwrap();
    let Some(Request::Udp(live)) = opened.recv().await else {
        panic!("missing parallel association")
    };
    assert_eq!(live.peer, slow.peer);
    assert_eq!(live.association.recv_from().await.unwrap().0, b"second");
    for batch in 0..20_u8 {
        for _ in 0..8 {
            tx.send(packet(b"upload")).await.unwrap();
            sent.recv().await.unwrap();
            slow.association.send_to(b"reply", &address).await.unwrap();
        }
        other.socket.send_to(&[batch], target).await.unwrap();
        assert_eq!(live.association.recv_from().await.unwrap().0, [batch]);
        live.association.send_to(&[batch], &address).await.unwrap();
        let mut buffer = [0; 2];
        assert_eq!(
            other.socket.recv_from(&mut buffer).await.unwrap(),
            (1, target)
        );
        assert_eq!(buffer[0], batch);
    }

    let direct = Tunnel::from_raw_config(&RawConfig::default(), None).unwrap();
    let inbound = tokio::spawn(handle_request(
        Request::Udp(slow),
        local,
        ProxyRoute::from("test"),
        MuxOptions::default(),
        direct.clone(),
        Arc::new(move || direct.clone()),
    ));
    release.notify_one();
    let mut buf = [0; 32];
    let mut source = None;
    for _ in 0..128 {
        assert_eq!(received.recv().await.unwrap(), b"reply");
        let (n, from) = echo.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"upload");
        assert_eq!(*source.get_or_insert(from), from);
    }
    // No client upload between the overflow and this unsolicited reply.
    let source = source.unwrap();
    echo.send_to(b"after gap", source).await.unwrap();
    assert_eq!(received.recv().await.unwrap(), b"after gap");
    tx.send(packet(b"same route")).await.unwrap();
    let (n, from) = echo.recv_from(&mut buf).await.unwrap();
    assert_eq!((&buf[..n], from), (b"same route".as_slice(), source));
    assert!(opened.try_recv().is_err());
    drop(tx);
    client.await.unwrap().unwrap();
    assert_eq!(
        inbound.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    driver.abort();
}

#[tokio::test]
async fn both_forwarders_survive_a_gap_on_the_same_association() {
    for v5 in [false, true] {
        for mode in ["native", "quic"] {
            tokio::time::timeout(Duration::from_secs(5), relay_after_loss(v5, mode))
                .await
                .unwrap_or_else(|_| panic!("stalled after queue loss: v5={v5}, mode={mode}"));
        }
    }
}
