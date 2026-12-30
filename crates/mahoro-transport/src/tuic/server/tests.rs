use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use futures_util::FutureExt;
use quinn_jls::crypto::rustls::{QuicClientConfig, QuicServerConfig, mihomo_quic_provider};
use quinn_jls::rustls;
use quinn_jls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn_jls::{ClientConfig, Connection, Endpoint, ServerConfig, TransportConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use uuid::Uuid;

use super::{AssocVersion, Handler, Request, Server, ServerOptions, datagram_limits};
use crate::shadowquic::CongestionOptions;
use crate::socks5::SocksAddr;
use crate::tuic::go_peer::{echo, pattern};
use crate::tuic::types::{
    AssocId, Dialed, Handle, UDP_ASSOCIATION_QUEUE, UdpAssociation, is_too_many_open_streams,
};
use crate::tuic::{UdpRelayMode, v4, v5};

const TEST_UUID_STR: &str = "00112233-4455-6677-8899-aabbccddeeff";
const TEST_PASSWORD: &str = "fixture-password";
const TEST_TOKEN: &str = "fixture-token";

fn test_cert() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert = generated.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        generated.signing_key.serialize_der(),
    ));
    (cert, key)
}

fn quic_configs() -> (Arc<QuicServerConfig>, ClientConfig, Vec<u8>) {
    let (cert, key) = test_cert();
    let cert_der = cert.as_ref().to_vec();
    let provider = mihomo_quic_provider();
    let mut server_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    server_tls.max_early_data_size = u32::MAX;
    let server = Arc::new(QuicServerConfig::try_from(server_tls).unwrap());

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];
    let client = ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_tls).unwrap()));
    (server, client, cert_der)
}

async fn dial_local(client: &ClientConfig, server: SocketAddr) -> io::Result<Dialed> {
    let bind: SocketAddr = if server.is_ipv4() {
        "127.0.0.1:0".parse().unwrap()
    } else {
        "[::1]:0".parse().unwrap()
    };
    let endpoint = Endpoint::client(bind)?;
    let connection = endpoint
        .connect_with(client.clone(), server, "localhost")
        .map_err(io::Error::other)?
        .await
        .map_err(io::Error::other)?;
    Ok(Dialed {
        endpoint,
        connection,
    })
}

// Complete the real QUIC handshake before pausing time for the client's five-second releases.
async fn client_pair(server: &Endpoint, client: &ClientConfig) -> (Dialed, Connection) {
    let (dialed, peer) = tokio::join!(dial_local(client, server.local_addr().unwrap()), async {
        server.accept().await.unwrap().await.unwrap()
    });
    (dialed.unwrap(), peer)
}

fn dial_once(dialed: Dialed) -> impl Fn() -> std::future::Ready<io::Result<Dialed>> {
    let pending = std::cell::Cell::new(Some(dialed));
    move || std::future::ready(Ok(pending.take().expect("unexpected redial")))
}

#[tokio::test]
async fn v4_reconnect_ignores_old_releases_and_rolls_back_failed_opens() {
    let (tls, config, _) = quic_configs();
    let mut transport = TransportConfig::default();
    transport.max_concurrent_bidi_streams(1_u32.into());
    let mut server = ServerConfig::with_crypto(tls);
    server.transport_config(Arc::new(transport));
    let server = Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap();
    let (first, _first_peer) = client_pair(&server, &config).await;
    let (next, _next_peer) = client_pair(&server, &config).await;
    let first_conn = first.connection.clone();
    let next_conn = next.connection.clone();
    let first = dial_once(first);
    let next = dial_once(next);
    let client = v4::client::Client::new(
        Arc::new(v4::client::ClientOptions {
            token: v4::token(TEST_TOKEN),
            udp_relay_mode: UdpRelayMode::Native,
            request_timeout: None,
            max_udp_relay_packet_size: 1373,
            fast_open: true,
            max_open_streams: 3,
        }),
        false,
    );
    let target = v4::Address::from_target("echo.example", None, 443);
    tokio::time::pause();
    drop(client.open_tcp(&target, &first).await.unwrap());
    first_conn.close(0_u32.into(), b"reconnect");
    // v4 TCP discovers the loss on the next synchronous OpenStream.
    assert!(client.open_tcp(&target, &first).await.is_err());
    let stream = client.open_tcp(&target, &next).await.unwrap();
    // The peer's single stream credit is exhausted, not the local reservation limit.
    let error = client.open_tcp(&target, &next).await.err().unwrap();
    assert!(!is_too_many_open_streams(&error));
    assert_eq!(client.open_streams(), 1);
    client.close().await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(client.open_streams(), 1);
    assert!(next_conn.close_reason().is_none());

    drop(stream);
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(client.open_streams(), 0);
    assert!(next_conn.close_reason().is_some());
}

fn v5_udp_client() -> v5::client::Client {
    v5::client::Client::new(
        Arc::new(v5::client::ClientOptions {
            uuid: Uuid::parse_str(TEST_UUID_STR).unwrap().into_bytes(),
            password: TEST_PASSWORD.to_owned(),
            udp_relay_mode: UdpRelayMode::Quic,
            max_udp_relay_packet_size: v5::MAX_FRAG_SIZE,
            max_open_streams: 3,
        }),
        true,
    )
}

#[tokio::test]
async fn v5_failed_dissociate_cannot_retire_a_new_connection_or_its_inputs() {
    let (tls, config, _) = quic_configs();
    let server = Endpoint::server(
        ServerConfig::with_crypto(tls),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let (first, _first_peer) = client_pair(&server, &config).await;
    let (next, _next_peer) = client_pair(&server, &config).await;
    let first_conn = first.connection.clone();
    let client = v5_udp_client();
    tokio::time::pause();
    let old = client.associate(&dial_once(first)).await.unwrap();
    first_conn.close(0_u32.into(), b"reconnect");
    let target = "192.0.2.1:53".parse().unwrap();
    assert!(old.send_to(b"lost", target).await.is_err());
    let live = client.associate(&dial_once(next)).await.unwrap();

    // Both the failed command and the old receive loops see the first connection's error.
    old.close().await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(client.open_streams(), 1);
    assert!(live.recv_from().now_or_never().is_none());
    live.close().await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(client.open_streams(), 0);
}

#[tokio::test]
async fn v5_cancelled_dissociate_releases_exactly_one_association() {
    let (tls, mut config, _) = quic_configs();
    let mut transport = TransportConfig::default();
    // Allow OpenUniStream, but keep the Dissociate write pending.
    transport.send_window(0);
    config.transport_config(Arc::new(transport));
    let server = Endpoint::server(
        ServerConfig::with_crypto(tls),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let (dialed, _peer) = client_pair(&server, &config).await;
    let dial = dial_once(dialed);
    let client = v5_udp_client();
    tokio::time::pause();
    let cancelled = client.associate(&dial).await.unwrap();
    let _live = client.associate(&dial).await.unwrap();
    assert!(cancelled.close().now_or_never().is_none());
    let error = cancelled.recv_from().now_or_never().unwrap().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
    cancelled.close().await;
    drop(cancelled);

    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(client.open_streams(), 2);
    let error = client.associate(&dial).await.err().unwrap();
    assert!(is_too_many_open_streams(&error));
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(client.open_streams(), 1);
    let _replacement = client.associate(&dial).await.unwrap();
    assert_eq!(client.open_streams(), 2);
}

async fn udp_pair(block_writes: bool) -> (Endpoint, Dialed, Connection) {
    let (tls, mut config, _) = quic_configs();
    if block_writes {
        let mut transport = TransportConfig::default();
        transport.send_window(0);
        config.transport_config(Arc::new(transport));
    }
    let server = Endpoint::server(
        ServerConfig::with_crypto(tls),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let (dialed, peer) = client_pair(&server, &config).await;
    (server, dialed, peer)
}

async fn association<K: AssocId, D: Default>(
    handle: &Arc<Handle<K>>,
    dial: &impl Fn() -> std::future::Ready<io::Result<Dialed>>,
    first: K,
) -> io::Result<UdpAssociation<K, D>> {
    let slot = handle.0.connection(dial, |_| {}).await?;
    UdpAssociation::new(handle, slot, first)
}

#[tokio::test]
async fn exhausted_ids_roll_back_and_cancelled_close_releases_the_id_once() {
    // Exercise an actually full namespace with two live queues, not 65,535.
    #[derive(Clone, Copy, PartialEq, Eq, Hash)]
    struct Id(bool);
    impl AssocId for Id {
        const CAPACITY: u64 = 2;
        fn next(self) -> Self {
            Self(!self.0)
        }
        fn dissociate(self) -> Vec<u8> {
            v5::dissociate(u16::from(self.0))
        }
    }

    let (_server, dialed, _peer) = udp_pair(true).await;
    let dial = dial_once(dialed);
    let client = Handle::new(4);
    let open = || association::<_, ()>(&client, &dial, Id(false));
    tokio::time::pause();
    let first = open().await.unwrap();
    let live = open().await.unwrap();
    assert_ne!(first.id.0, live.id.0);
    assert!(is_too_many_open_streams(&open().await.err().unwrap()));
    assert_eq!(client.0.open_streams(), 2);

    assert!(first.close().now_or_never().is_none());
    drop(first);
    // A late Dissociate must not be able to retire an association reusing the same ID.
    assert!(is_too_many_open_streams(&open().await.err().unwrap()));
    assert_eq!(client.0.open_streams(), 2);
    tokio::time::sleep(Duration::from_secs(6)).await;
    let replacement = open().await.unwrap();
    assert_ne!(live.id.0, replacement.id.0);
    assert_eq!(client.0.open_streams(), 2);

    // The detached Dissociate is blocked by the same zero send window, with no caller to
    // cancel it. Its write deadline and delayed release must both finish.
    drop(replacement);
    tokio::time::sleep(Duration::from_secs(11)).await;
    assert_eq!(client.0.open_streams(), 1);
}

#[tokio::test]
async fn v5_overflow_preserves_fifo_and_isolates_partial_packets_and_fragments() {
    let (_server, dialed, _peer) = udp_pair(false).await;
    let dial = dial_once(dialed);
    let client = Handle::new(3);
    let open = || association::<_, v5::frag::Defragger>(&client, &dial, u16::MAX - 1);
    let slow = open().await.unwrap();
    let live = open().await.unwrap();
    assert_eq!(live.id, 0);
    let target = v5::Address::from_target("example.test", None, 53);
    let packet = |id, n| v5::Packet::new(id, n, target.clone(), n.to_be_bytes().to_vec());
    for n in 0..UDP_ASSOCIATION_QUEUE - 1 {
        slow.conn
            .deliver(slow.id, packet(slow.id, n as u16).to_bytes().into());
    }
    // The last admitted datagram leaves both an incomplete v5 bag and a partial command.
    let mut fragment = packet(slow.id, 900);
    fragment.frag_total = 2;
    let mut bytes = fragment.to_bytes();
    bytes.push(v5::VERSION);
    slow.conn.deliver(slow.id, bytes.into());
    for _ in 0..3 {
        slow.conn
            .deliver(slow.id, packet(slow.id, 901).to_bytes().into());
    }
    live.conn
        .deliver(live.id, packet(live.id, 902).to_bytes().into());
    let mut other = live.input.lock().await;
    let read = v5::Packet::decode;
    let incomplete = v5::DecodeError::is_incomplete;
    assert_eq!(
        other.read(read, incomplete).await.unwrap(),
        packet(live.id, 902)
    );

    let mut input = slow.input.lock().await;
    for n in 0..UDP_ASSOCIATION_QUEUE - 1 {
        let received = input.read(read, incomplete).await.unwrap();
        assert_eq!(received, packet(slow.id, n as u16));
    }
    let first = input.read(read, incomplete).await.unwrap();
    assert!(input.defragger.feed(first).is_none());
    fragment.frag_id = 1;
    slow.conn.deliver(slow.id, fragment.to_bytes().into());
    let second = input.read(read, incomplete).await.unwrap();
    assert_eq!(second, fragment);
    assert!(input.defragger.feed(second).is_none());
    slow.conn
        .deliver(slow.id, packet(slow.id, 903).to_bytes().into());
    assert_eq!(
        input.read(read, incomplete).await.unwrap(),
        packet(slow.id, 903)
    );
}

#[tokio::test]
async fn v4_overflow_clears_partial_frame_even_if_read_is_cancelled_but_not_decode_errors() {
    let (_server, dialed, _peer) = udp_pair(false).await;
    let dial = dial_once(dialed);
    let client = Handle::new(2);
    let slow = association::<_, ()>(&client, &dial, 7_u32).await.unwrap();
    let target = v4::Address::from_target("example.test", None, 53);
    let packet = |n| v4::Packet::new(slow.id, target.clone(), vec![n]);
    for n in 0..UDP_ASSOCIATION_QUEUE {
        let mut bytes = packet(n as u8).to_bytes();
        if n == UDP_ASSOCIATION_QUEUE - 1 {
            bytes.push(v4::VERSION);
        }
        slow.conn.deliver(slow.id, bytes.into());
    }
    slow.conn.deliver(slow.id, packet(200).to_bytes().into());

    let mut input = slow.input.lock().await;
    let read = v4::Packet::decode;
    let incomplete = v4::DecodeError::is_incomplete;
    for n in 0..UDP_ASSOCIATION_QUEUE {
        assert_eq!(input.read(read, incomplete).await.unwrap(), packet(n as u8));
    }
    tokio::task::yield_now().await;
    assert!(input.read(read, incomplete).now_or_never().is_none());
    let mut bytes = packet(201).to_bytes();
    bytes.extend_from_slice(&v4::heartbeat());
    slow.conn.deliver(slow.id, bytes.into());
    assert_eq!(input.read(read, incomplete).await.unwrap(), packet(201));
    let error = input.read(read, incomplete).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn v4_close_discards_queued_data_and_wakes_pending_receivers() {
    let (_server, dialed, _peer) = udp_pair(false).await;
    let dial = dial_once(dialed);
    let client = Handle::new(3);
    let open = || association::<_, ()>(&client, &dial, u32::MAX);
    let queued = open().await.unwrap();
    let waiting = open().await.unwrap();
    assert_eq!(waiting.id, 0);
    let target = v4::Address::from_target("example.test", None, 53);
    let packet = v4::Packet::new(queued.id, target, b"before".to_vec());
    queued.conn.deliver(queued.id, packet.to_bytes().into());
    let mut input = waiting.input.lock().await;
    let pending = input.read(v4::Packet::decode, v4::DecodeError::is_incomplete);
    tokio::pin!(pending);
    assert!(futures_util::poll!(&mut pending).is_pending());
    queued.close().await;
    let mut input = queued.input.lock().await;
    let error = input
        .read(v4::Packet::decode, v4::DecodeError::is_incomplete)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
    assert!(futures_util::poll!(&mut pending).is_pending());
    waiting.close().await;
    assert_eq!(
        pending.await.unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
}

#[tokio::test]
async fn server_overflow_preserves_fifo_and_accepts_new_packets() {
    let (_server, _dialed, peer) = udp_pair(false).await;
    let handler = Handler::<_, u32, ()>::new((), 1373);
    let target = SocksAddr::Domain("example.test".to_owned(), 53);
    let deliver = |n: u16| {
        handler.deliver(
            7,
            AssocVersion::V4(7),
            UdpRelayMode::Native,
            Arc::from(""),
            &peer,
            |_| Some((target.clone(), n.to_be_bytes().to_vec())),
        )
    };
    let Some(Request::Udp(request)) = deliver(0) else {
        panic!("first packet must open an association");
    };
    for n in 1..UDP_ASSOCIATION_QUEUE + 3 {
        assert!(deliver(n as u16).is_none());
    }
    let assoc = request.association;
    for n in 0..UDP_ASSOCIATION_QUEUE {
        let (payload, address) = assoc.recv_from().await.unwrap();
        assert_eq!(payload, (n as u16).to_be_bytes());
        assert_eq!(address, target);
    }
    assert!(deliver(904).is_none());
    assert_eq!(assoc.recv_from().await.unwrap().0, 904_u16.to_be_bytes());
    let pending = assoc.recv_from();
    tokio::pin!(pending);
    assert!(futures_util::poll!(&mut pending).is_pending());
    handler.dissociate(7);
    assert_eq!(
        pending.await.unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
}

#[tokio::test]
async fn shutdown_releases_the_socket_before_returning() {
    let (tls, _, _) = quic_configs();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let mut server = Server::bind(socket, tls.clone(), dual_options()).unwrap();
    for _ in 0..8 {
        tokio::time::timeout(Duration::from_secs(3), server.close_and_release())
            .await
            .expect("UDP port release timed out");
        let socket = UdpSocket::bind(address).await.unwrap();
        server = Server::bind(socket, tls.clone(), dual_options()).unwrap();
    }
    server.close_and_release().await;
}

async fn start_echo_server(
    bind: &str,
    options: ServerOptions,
) -> (
    SocketAddr,
    ClientConfig,
    Vec<u8>,
    Arc<Server>,
    tokio::task::JoinHandle<()>,
) {
    let (server_tls, client_config, cert_der) = quic_configs();
    let socket = UdpSocket::bind(bind).await.unwrap();
    let server = Arc::new(Server::bind(socket, server_tls, options).unwrap());
    let address = server.local_addr().unwrap();
    let runner = server.clone();
    let task = tokio::spawn(async move {
        let (tx, mut rx) = mpsc::channel(64);
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                incoming = runner.accept() => {
                    let Some(incoming) = incoming else { break };
                    let tx = tx.clone();
                    tasks.spawn(async move { incoming.run(tx).await; });
                }
                Some(request) = rx.recv() => {
                    tasks.spawn(async move {
                        match request {
                            Request::Tcp(tcp) => {
                                if matches!(&tcp.target, SocksAddr::Domain(host, _) if host == "refused.example") {
                                    tcp.reject().await;
                                    return;
                                }
                                let Ok(mut stream) = tcp.accept().await else { return };
                                let mut buf = vec![0u8; 16 * 1024];
                                while let Ok(n) = stream.read(&mut buf).await {
                                    if n == 0 {
                                        break;
                                    }
                                    if stream.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                }
                                let _ = stream.shutdown().await;
                            }
                            Request::Udp(udp) => {
                                while let Ok((payload, target)) = udp.association.recv_from().await {
                                    if udp.association.send_to(&payload, &target).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                }
            }
        }
        tasks.shutdown().await;
    });
    (address, client_config, cert_der, server, task)
}

fn dual_options() -> ServerOptions {
    let uuid = Uuid::parse_str(TEST_UUID_STR).unwrap().into_bytes();
    let (max_udp, max_frame) = datagram_limits(1500);
    ServerOptions {
        tokens: vec![v4::token(TEST_TOKEN)],
        users: HashMap::from([(uuid, TEST_PASSWORD.to_owned())]),
        congestion: CongestionOptions::from_config("bbr", 32, ""),
        max_idle_time: Duration::from_secs(15),
        authentication_timeout: Duration::from_secs(1),
        max_udp_relay_packet_size: max_udp,
        max_datagram_frame_size: max_frame,
    }
}

#[test]
fn datagram_limits_match_reference_defaults_and_caps() {
    assert_eq!(datagram_limits(0), (1373, 1400));
    assert_eq!(datagram_limits(1500), (1373, 1400));
    assert_eq!(datagram_limits(1000), (1000, 1027));
    assert_eq!(datagram_limits(1373), (1373, 1400));
}

// Negotiate a fixed DATAGRAM payload limit in both directions. Quinn reserves
// nine bytes for framing; the path MTU must not be the tighter constraint.
async fn native_pair(
    path: u32,
    limit: usize,
) -> (Endpoint, v5::client::Association, super::ServerAssociation) {
    let (tls, mut config, _) = quic_configs();
    let mut transport = TransportConfig::default();
    transport
        .initial_mtu(1280)
        .max_datagram_frame_size((path + 9).into());
    let transport = Arc::new(transport);
    config.transport_config(transport.clone());
    let mut server = ServerConfig::with_crypto(tls);
    server.transport_config(transport);
    let endpoint = Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap();
    let (dialed, peer) = client_pair(&endpoint, &config).await;
    assert_eq!(dialed.connection.max_datagram_size(), Some(path as usize));
    assert_eq!(peer.max_datagram_size(), Some(path as usize));

    let uuid = Uuid::parse_str(TEST_UUID_STR).unwrap().into_bytes();
    let client = v5::client::Client::new(
        Arc::new(v5::client::ClientOptions {
            uuid,
            password: TEST_PASSWORD.to_owned(),
            udp_relay_mode: UdpRelayMode::Native,
            max_udp_relay_packet_size: limit,
            max_open_streams: 32,
        }),
        true,
    );
    let client = client.associate(&dial_once(dialed)).await.unwrap();
    let handler = v5::server::Handler::new(Arc::new(dual_options().users), limit);
    let mut auth = peer.accept_uni().await.unwrap();
    let mut version = [0];
    auth.read_exact(&mut version).await.unwrap();
    assert_eq!(version, [v5::VERSION]);
    handler
        .handle_uni_stream(&mut auth, &peer, &mpsc::channel(1).0)
        .await;

    // A header-only IPv4 datagram fits even on a path with no room for data.
    client
        .send_to(b"", "127.0.0.1:53".parse().unwrap())
        .await
        .unwrap();
    let bytes = peer.read_datagram().await.unwrap();
    let Some(Request::Udp(request)) = handler.handle_datagram_fast(&bytes, &peer) else {
        panic!("expected a native v5 association");
    };
    let server = request.association;
    assert!(server.recv_from().await.unwrap().0.is_empty());
    (endpoint, client, server)
}

#[tokio::test]
async fn v5_native_exact_fit_and_retry_in_both_directions() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // With a 1197-byte path, v1.19.36 subtracts 27 on retry, producing
        // 1199-byte IPv6 datagrams and needlessly short IPv4 fragments.
        for limit in [4, 1170, 1400] {
            let (_endpoint, client, server) = native_pair(1197, limit).await;
            for (target, header) in [("127.0.0.1:53", 17), ("[::1]:5353", 29)] {
                let target = target.parse().unwrap();
                let address = v5::Address::from_socket_addr(target);
                let source = address.to_socks_addr().unwrap();
                let size = limit.min(1197 - header);
                for len in [size, size + 1, size * 2 + 1] {
                    let payload = pattern(len, 0x35);
                    assert_eq!(client.send_to(&payload, target).await.unwrap(), len);
                    let mut defragger = v5::frag::Defragger::default();
                    let count = len.div_ceil(size);
                    for index in 0..count {
                        let datagram = server.connection.read_datagram().await.unwrap();
                        assert!(datagram.len() <= 1197);
                        let (packet, used) = v5::Packet::decode(&datagram).unwrap();
                        assert_eq!(used, datagram.len());
                        assert_eq!(usize::from(packet.frag_total), count);
                        assert_eq!(
                            packet.data.len(),
                            size.min(len - size * usize::from(packet.frag_id))
                        );
                        let result = defragger.feed(packet);
                        if index + 1 == count {
                            let delivered = result.unwrap();
                            assert!(delivered.data == payload);
                            assert_eq!(delivered.address, address);
                        } else {
                            assert!(result.is_none());
                        }
                    }
                    let reply = pattern(len, 0x64);
                    assert_eq!(server.send_to(&reply, &source).await.unwrap(), len);
                    let (received, from) = client.recv_from().await.unwrap();
                    assert!(received == reply);
                    assert_eq!(from, address);
                }
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn v5_native_invalid_sizes_emit_nothing_in_both_directions() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let v4 = "127.0.0.1:53";
        let v6 = "[::1]:5353";
        for (target, path, limit) in [
            // Four data bytes per fragment from either configuration or TooLarge.
            (v4, 1197, 4),
            (v4, 21, 1170),
            (v6, 33, 1170),
            // Zero configured size, header only, or not even the whole header.
            (v4, 1197, 0),
            (v4, 17, 1170),
            (v6, 29, 1170),
            (v6, 28, 1170),
        ] {
            let (_endpoint, client, server) = native_pair(path, limit).await;
            let target = target.parse().unwrap();
            let source = v5::Address::from_socket_addr(target)
                .to_socks_addr()
                .unwrap();
            let lengths: &[usize] = if limit == 4 || path == 21 || path == 33 {
                &[256 * 4, 257 * 4]
            } else {
                &[1]
            };
            for &len in lengths {
                let payload = pattern(len, 0x28);
                let errors = [
                    client.send_to(&payload, target).await.unwrap_err(),
                    server.send_to(&payload, &source).await.unwrap_err(),
                ];
                for error in errors {
                    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
                    if len > 1 {
                        assert!(error.to_string().contains(&(len / 4).to_string()));
                    }
                }
            }
            // A following datagram must be the first one seen at both peers.
            let next = "127.0.0.1:54".parse().unwrap();
            client.send_to(b"", next).await.unwrap();
            let bytes = server.connection.read_datagram().await.unwrap();
            let (packet, _) = v5::Packet::decode(&bytes).unwrap();
            assert!(packet.data.is_empty());
            assert_eq!(packet.address.socket_addr(), Some(next));
            let address = v5::Address::from_socket_addr(next);
            server
                .send_to(b"", &address.to_socks_addr().unwrap())
                .await
                .unwrap();
            let (reply, from) = client.recv_from().await.unwrap();
            assert!(reply.is_empty());
            assert_eq!(from, address);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn server_relays_v5_and_v4_tcp_and_udp_with_native_clients() {
    let (address, client_tls, _, server, task) =
        start_echo_server("127.0.0.1:0", dual_options()).await;
    let uuid = Uuid::parse_str(TEST_UUID_STR).unwrap().into_bytes();

    // v5 native (fragmented UDP + TCP)
    let v5_native = v5::client::Client::new(
        Arc::new(v5::client::ClientOptions {
            uuid,
            password: TEST_PASSWORD.to_owned(),
            udp_relay_mode: UdpRelayMode::Native,
            max_udp_relay_packet_size: v5::MAX_FRAG_SIZE,
            max_open_streams: 32,
        }),
        true,
    );
    let dial = || dial_local(&client_tls, address);
    let target = v5::Address::from_target("echo.example", None, 443);
    let mut stream = v5_native.open_tcp(&target, &dial).await.unwrap();
    echo(&mut stream, &pattern(64 * 1024, 0x11)).await;
    stream.shutdown().await.unwrap();

    let assoc = v5_native.associate(&dial).await.unwrap();
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5353);
    let big = pattern(6000, 0x22);
    assoc.send_to(&big, dst).await.unwrap();
    let (reply, from) = assoc.recv_from().await.unwrap();
    assert_eq!(reply, big);
    assert_eq!(from.socket_addr(), Some(dst));
    assoc.close().await;
    v5_native.close().await;

    // v5 QUIC UDP mode
    let v5_quic = v5::client::Client::new(
        Arc::new(v5::client::ClientOptions {
            uuid,
            password: TEST_PASSWORD.to_owned(),
            udp_relay_mode: UdpRelayMode::Quic,
            max_udp_relay_packet_size: v5::MAX_FRAG_SIZE,
            max_open_streams: 32,
        }),
        true,
    );
    let assoc = v5_quic.associate(&dial).await.unwrap();
    let dst6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 5354);
    let payload = pattern(4096, 0x33);
    assoc.send_to(&payload, dst6).await.unwrap();
    let (reply, from) = assoc.recv_from().await.unwrap();
    assert_eq!(reply, payload);
    assert_eq!(from.socket_addr(), Some(dst6));
    assoc.close().await;
    v5_quic.close().await;

    // v4 TCP (accept + reject) and UDP (native + quic)
    let v4_client = v4::client::Client::new(
        Arc::new(v4::client::ClientOptions {
            token: v4::token(TEST_TOKEN),
            udp_relay_mode: UdpRelayMode::Native,
            request_timeout: Some(Duration::from_secs(3)),
            max_udp_relay_packet_size: 1373,
            fast_open: false,
            max_open_streams: 32,
        }),
        true,
    );
    let mut stream = v4_client.open_tcp(&target, &dial).await.unwrap();
    echo(&mut stream, &pattern(32 * 1024, 0x44)).await;
    stream.shutdown().await.unwrap();

    let refused = v5::Address::from_target("refused.example", None, 443);
    assert!(v4_client.open_tcp(&refused, &dial).await.is_err());

    let assoc = v4_client.associate(&dial).await.unwrap();
    let small = pattern(512, 0x55);
    assoc.send_to(&small, dst).await.unwrap();
    let (reply, from) = assoc.recv_from().await.unwrap();
    assert_eq!(reply, small);
    assert_eq!(from.socket_addr(), Some(dst));
    assoc.close().await;
    v4_client.close().await;

    let v4_quic = v4::client::Client::new(
        Arc::new(v4::client::ClientOptions {
            token: v4::token(TEST_TOKEN),
            udp_relay_mode: UdpRelayMode::Quic,
            request_timeout: Some(Duration::from_secs(3)),
            max_udp_relay_packet_size: 1373,
            fast_open: true,
            max_open_streams: 32,
        }),
        true,
    );
    let mut stream = v4_quic.open_tcp(&target, &dial).await.unwrap();
    echo(&mut stream, &pattern(16 * 1024, 0x66)).await;
    stream.shutdown().await.unwrap();
    let assoc = v4_quic.associate(&dial).await.unwrap();
    let larger = pattern(3000, 0x77);
    assoc.send_to(&larger, dst).await.unwrap();
    let (reply, from) = assoc.recv_from().await.unwrap();
    assert_eq!(reply, larger);
    assert_eq!(from.socket_addr(), Some(dst));
    assoc.close().await;
    v4_quic.close().await;

    server.close().await;
    let _ = task.await;
}

#[tokio::test]
async fn server_rejects_wrong_credentials_and_times_out_unauthenticated_peers() {
    let mut options = dual_options();
    options.authentication_timeout = Duration::from_millis(150);
    let (address, client_tls, _, server, task) = start_echo_server("127.0.0.1:0", options).await;

    // Wrong v5 password -> AUTHENTICATION_FAILED
    let dialed = dial_local(&client_tls, address).await.unwrap();
    let uuid = Uuid::parse_str(TEST_UUID_STR).unwrap().into_bytes();
    let mut bad_token = [0u8; 32];
    dialed
        .connection
        .export_keying_material(&mut bad_token, &uuid, b"wrong")
        .unwrap();
    let mut uni = dialed.connection.open_uni().await.unwrap();
    uni.write_all(&v5::authenticate(uuid, bad_token))
        .await
        .unwrap();
    uni.finish().unwrap();
    let reason = dialed.connection.closed().await;
    assert!(
        matches!(
            reason,
            quinn_jls::ConnectionError::ApplicationClosed(ref frame)
                if frame.error_code == quinn_jls::VarInt::from_u32(v5::AUTHENTICATION_FAILED)
        ),
        "unexpected close reason: {reason:?}"
    );

    // Wrong v4 token -> AUTHENTICATION_FAILED
    let dialed = dial_local(&client_tls, address).await.unwrap();
    let mut uni = dialed.connection.open_uni().await.unwrap();
    uni.write_all(&v4::authenticate(v4::token("wrong")))
        .await
        .unwrap();
    uni.finish().unwrap();
    let reason = dialed.connection.closed().await;
    assert!(
        matches!(
            reason,
            quinn_jls::ConnectionError::ApplicationClosed(ref frame)
                if frame.error_code == quinn_jls::VarInt::from_u32(v4::AUTHENTICATION_FAILED)
        ),
        "unexpected close reason: {reason:?}"
    );

    // Silent client -> AUTHENTICATION_TIMEOUT
    let dialed = dial_local(&client_tls, address).await.unwrap();
    let reason = tokio::time::timeout(Duration::from_secs(2), dialed.connection.closed())
        .await
        .expect("server should close idle unauthenticated connection");
    assert!(
        matches!(
            reason,
            quinn_jls::ConnectionError::ApplicationClosed(ref frame)
                if frame.error_code == quinn_jls::VarInt::from_u32(v5::AUTHENTICATION_TIMEOUT)
        ),
        "unexpected timeout reason: {reason:?}"
    );

    // Pre-auth Connect waits until Authenticate arrives, then proceeds.
    let dialed = dial_local(&client_tls, address).await.unwrap();
    let (mut send, mut recv) = dialed.connection.open_bi().await.unwrap();
    send.write_all(&v5::connect(&v5::Address::from_target(
        "queued.example",
        None,
        80,
    )))
    .await
    .unwrap();
    send.write_all(b"queued-before-auth").await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    let mut good_token = [0u8; 32];
    dialed
        .connection
        .export_keying_material(&mut good_token, &uuid, TEST_PASSWORD.as_bytes())
        .unwrap();
    let mut uni = dialed.connection.open_uni().await.unwrap();
    uni.write_all(&v5::authenticate(uuid, good_token))
        .await
        .unwrap();
    uni.finish().unwrap();
    let mut echoed = [0u8; 18];
    recv.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"queued-before-auth");

    server.close().await;
    let _ = task.await;
}

#[tokio::test]
async fn server_reports_user_handles_heartbeats_and_dissociates_udp() {
    let (server_tls, client_tls, _) = quic_configs();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = Arc::new(Server::bind(socket, server_tls, dual_options()).unwrap());
    let address = server.local_addr().unwrap();
    let (tx, mut rx) = mpsc::channel(64);
    let runner = server.clone();
    let accept_task = tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        while let Some(incoming) = runner.accept().await {
            let tx = tx.clone();
            tasks.spawn(async move { incoming.run(tx).await });
        }
        tasks.shutdown().await;
    });

    // v5: user is hyphenated UUID, heartbeat datagram is ignored, dissociate closes association
    let dialed = dial_local(&client_tls, address).await.unwrap();
    let uuid = Uuid::parse_str(TEST_UUID_STR).unwrap().into_bytes();
    let mut token = [0u8; 32];
    dialed
        .connection
        .export_keying_material(&mut token, &uuid, TEST_PASSWORD.as_bytes())
        .unwrap();
    let mut auth = dialed.connection.open_uni().await.unwrap();
    auth.write_all(&v5::authenticate(uuid, token))
        .await
        .unwrap();
    auth.finish().unwrap();
    dialed
        .connection
        .send_datagram(bytes::Bytes::from(v5::heartbeat()))
        .unwrap();
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9001);
    let pkt = v5::Packet::new(7, 1, v5::Address::from_socket_addr(dst), b"hello".to_vec());
    dialed
        .connection
        .send_datagram(bytes::Bytes::from(pkt.to_bytes()))
        .unwrap();
    let Request::Udp(udp) = rx.recv().await.unwrap() else {
        panic!("expected UDP request");
    };
    assert_eq!(&*udp.user, TEST_UUID_STR);
    let (payload, target) = udp.association.recv_from().await.unwrap();
    assert_eq!(payload, b"hello");
    assert_eq!(target, SocksAddr::from_socket_addr(dst));

    let mut dissoc = dialed.connection.open_uni().await.unwrap();
    dissoc.write_all(&v5::dissociate(7)).await.unwrap();
    dissoc.finish().unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), udp.association.recv_from())
            .await
            .unwrap()
            .is_err()
    );
    assert!(
        udp.association
            .send_to(b"late", &SocksAddr::from_socket_addr(dst))
            .await
            .is_err()
    );

    // v4: user is empty, heartbeat uni-stream is ignored, dissociate closes association
    let dialed4 = dial_local(&client_tls, address).await.unwrap();
    let mut auth4 = dialed4.connection.open_uni().await.unwrap();
    auth4
        .write_all(&v4::authenticate(v4::token(TEST_TOKEN)))
        .await
        .unwrap();
    auth4.finish().unwrap();
    let mut hb4 = dialed4.connection.open_uni().await.unwrap();
    hb4.write_all(&v4::heartbeat()).await.unwrap();
    hb4.finish().unwrap();
    let pkt4 = v4::Packet::new(9, v5::Address::from_socket_addr(dst), b"hi-v4".to_vec());
    dialed4
        .connection
        .send_datagram(bytes::Bytes::from(pkt4.to_bytes()))
        .unwrap();
    let Request::Udp(udp4) = rx.recv().await.unwrap() else {
        panic!("expected v4 UDP request");
    };
    assert_eq!(&*udp4.user, "");
    let (payload, target) = udp4.association.recv_from().await.unwrap();
    assert_eq!(payload, b"hi-v4");
    assert_eq!(target, SocksAddr::from_socket_addr(dst));

    let mut dissoc4 = dialed4.connection.open_uni().await.unwrap();
    dissoc4.write_all(&v4::dissociate(9)).await.unwrap();
    dissoc4.finish().unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), udp4.association.recv_from())
            .await
            .unwrap()
            .is_err()
    );
    assert!(
        udp4.association
            .send_to(b"late", &SocksAddr::from_socket_addr(dst))
            .await
            .is_err()
    );

    drop(dialed);
    drop(dialed4);
    server.close().await;
    let _ = accept_task.await;
}

#[tokio::test]
#[ignore = "needs MAHORO_TUIC_CLIENT built from tests/fixtures/tuic-client-probe.go"]
async fn pinned_go_clients_interoperate_with_rust_server() {
    let probe = std::env::var_os("MAHORO_TUIC_CLIENT")
        .expect("set MAHORO_TUIC_CLIENT to built tuic-client-probe.go");
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        let (address, _, cert_der, server, task) = start_echo_server(bind, dual_options()).await;
        let cert_hex = hex::encode(cert_der);
        let probe = probe.clone();
        let output = tokio::task::spawn_blocking(move || {
            Command::new(probe)
                .arg(address.to_string())
                .arg(cert_hex)
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(
            output.status.success(),
            "Go TUIC client probe failed on {bind}:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        server.close().await;
        let _ = task.await;
    }
}
