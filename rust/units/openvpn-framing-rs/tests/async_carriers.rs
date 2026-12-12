use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use openvpn_framing_rs::async_client::{AsyncClient, Carrier as SessionCarrier, ClientEvent};
use openvpn_framing_rs::async_tcp_control::{AsyncTcpControl, TcpEvent};
use openvpn_framing_rs::async_udp_control::AsyncUdpControl;
use openvpn_framing_rs::cipher_policy::{CipherPolicy, DataCipher};
use openvpn_framing_rs::client_control::{ClientControl, MAX_CONTROL_PAYLOAD, Protection};
use openvpn_framing_rs::client_options::{Transport, install_options, install_peer_info};
use openvpn_framing_rs::data_payload::DataPayload;
use openvpn_framing_rs::key_method::ClientRandoms;
use openvpn_framing_rs::negotiation::NegotiationOptions;
use openvpn_framing_rs::tls_auth::TlsAuth;
use openvpn_framing_rs::tls_crypt::{Role, TlsCrypt};
use openvpn_framing_rs::tls_crypt_v2::TlsCryptV2;
use openvpn_framing_rs::{ControlOpcode, ControlPacket, append_tcp_packet};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::Instant;

const LOCAL: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
const REMOTE: [u8; 8] = [8, 7, 6, 5, 4, 3, 2, 1];

#[tokio::test]
#[ignore = "set OPENVPN_TCP_TLS_GO_PEER to the pinned control and TLS peer"]
async fn async_tcp_control_carries_a_pinned_tls_session() {
    let peer = std::env::var_os("OPENVPN_TCP_TLS_GO_PEER").unwrap();
    for version in ["12", "13"] {
        for (mode, protection) in protection_cases() {
            exchange_tls(&peer, mode, version, protection, false).await;
        }
    }
}

#[tokio::test]
#[ignore = "set OPENVPN_TCP_TLS_GO_PEER to the pinned control and TLS peer"]
async fn async_udp_control_retransmits_the_initial_reset_and_first_tls_packet() {
    let peer = std::env::var_os("OPENVPN_TCP_TLS_GO_PEER").unwrap();
    for (index, (mode, protection)) in protection_cases().into_iter().enumerate() {
        let version = if index % 2 == 0 { "12" } else { "13" };
        exchange_tls(&peer, mode, version, protection, true).await;
    }
}

#[tokio::test]
#[ignore = "set OPENVPN_TCP_TLS_GO_PEER to the pinned control and TLS peer"]
async fn async_client_negotiates_keys_and_exchanges_interleaved_data() {
    let peer = std::env::var_os("OPENVPN_TCP_TLS_GO_PEER").unwrap();
    let [_, _, (crypt, tcp_protection), (crypt_v2, udp_protection)] = protection_cases();
    let (mut go_tcp, mut tcp_output, address, tcp_config) =
        spawn_peer(&peer, &[crypt, "13", "async-negotiate"]);
    let socket = TcpStream::connect(address).await.unwrap();
    let state = ClientControl::new(LOCAL, tcp_protection, 1_700_000_000).unwrap();
    let tcp = AsyncTcpControl::establish(socket, state).await.unwrap();
    let _tcp_client = negotiate_and_exchange(
        tcp,
        fixture_tls(tcp_config),
        Transport::Tcp,
        DataCipher::Aes192Gcm,
        "",
    )
    .await;
    finish_peer(&mut go_tcp, &mut tcp_output);

    let (mut go_udp, mut udp_output, address, udp_config) =
        spawn_peer(&peer, &[crypt_v2, "12", "udp-async-negotiate", "SHA512"]);
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(address).await.unwrap();
    let state = ClientControl::new(LOCAL, udp_protection, 1_700_000_000).unwrap();
    let udp = AsyncUdpControl::establish(socket, state).await.unwrap();
    let _udp_client = negotiate_and_exchange(
        udp,
        fixture_tls(udp_config),
        Transport::Udp,
        DataCipher::Aes192Cbc,
        "SHA512",
    )
    .await;
    finish_peer(&mut go_udp, &mut udp_output);
}

#[tokio::test]
#[ignore = "set OPENVPN_TCP_TLS_GO_PEER to the pinned control and TLS peer"]
async fn async_client_rekeys_the_established_tunnel_on_tcp_and_udp() {
    let peer = std::env::var_os("OPENVPN_TCP_TLS_GO_PEER").unwrap();
    let [_, (auth_mode, tcp_protection), (crypt, udp_protection), _] = protection_cases();
    let (mut go_tcp, mut tcp_output, address, config) =
        spawn_peer(&peer, &[auth_mode, "13", "async-client-rekey"]);
    let socket = TcpStream::connect(address).await.unwrap();
    let state = ClientControl::new(LOCAL, tcp_protection, 1_700_000_000).unwrap();
    let tcp = AsyncTcpControl::establish(socket, state).await.unwrap();
    let mut tcp = negotiate_and_exchange(
        tcp,
        fixture_tls(config.clone()),
        Transport::Tcp,
        DataCipher::Aes192Gcm,
        "",
    )
    .await;
    exchange_rekey(
        &mut tcp,
        fixture_tls(config),
        Transport::Tcp,
        DataCipher::Aes192Gcm,
        "",
        Duration::from_secs(8),
    )
    .await;
    finish_peer(&mut go_tcp, &mut tcp_output);

    let (mut go_udp, mut udp_output, address, config) =
        spawn_peer(&peer, &[crypt, "12", "udp-async-client-rekey", "SHA512"]);
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(address).await.unwrap();
    let state = ClientControl::new(LOCAL, udp_protection, 1_700_000_000).unwrap();
    let udp = AsyncUdpControl::establish(socket, state).await.unwrap();
    let mut udp = negotiate_and_exchange(
        udp,
        fixture_tls(config.clone()),
        Transport::Udp,
        DataCipher::Aes192Cbc,
        "SHA512",
    )
    .await;
    exchange_rekey(
        &mut udp,
        fixture_tls(config),
        Transport::Udp,
        DataCipher::Aes192Cbc,
        "SHA512",
        Duration::from_secs(8),
    )
    .await;
    finish_peer(&mut go_udp, &mut udp_output);
}

#[tokio::test]
#[ignore = "set OPENVPN_TCP_TLS_GO_PEER to the pinned control and TLS peer"]
async fn continued_rekey_push_can_use_the_previous_key_transition_window() {
    let peer = std::env::var_os("OPENVPN_TCP_TLS_GO_PEER").unwrap();
    let (mut go, mut output, address, config) =
        spawn_peer(&peer, &["plain", "13", "async-client-rekey-delayed"]);
    let socket = TcpStream::connect(address).await.unwrap();
    let state = ClientControl::new(LOCAL, Protection::Plain, 1_700_000_000).unwrap();
    let carrier = AsyncTcpControl::establish(socket, state).await.unwrap();
    let mut client = negotiate_and_exchange(
        carrier,
        fixture_tls(config.clone()),
        Transport::Tcp,
        DataCipher::Aes192Gcm,
        "",
    )
    .await;
    client.set_transition_window(Duration::from_secs(4));
    let start = Instant::now();
    exchange_rekey(
        &mut client,
        fixture_tls(config),
        Transport::Tcp,
        DataCipher::Aes192Gcm,
        "",
        Duration::from_millis(650),
    )
    .await;
    assert!(start.elapsed() >= Duration::from_secs(1));
    finish_peer(&mut go, &mut output);
}

#[tokio::test]
#[ignore = "set OPENVPN_TCP_TLS_GO_PEER to the pinned control and TLS peer"]
async fn async_client_reports_fragmented_late_authentication_failure() {
    let peer = std::env::var_os("OPENVPN_TCP_TLS_GO_PEER").unwrap();
    let (mut go, mut output, address, config) =
        spawn_peer(&peer, &["plain", "13", "async-auth-close"]);
    let socket = TcpStream::connect(address).await.unwrap();
    let state = ClientControl::new(LOCAL, Protection::Plain, 1_700_000_000).unwrap();
    let carrier = AsyncTcpControl::establish(socket, state).await.unwrap();
    let mut client = negotiate_and_exchange(
        carrier,
        fixture_tls(config),
        Transport::Tcp,
        DataCipher::Aes192Gcm,
        "",
    )
    .await;
    let mut received = Vec::new();
    loop {
        let raw = client.next_carrier_event().await.unwrap().unwrap();
        if let Some(ClientEvent::Control(plaintext)) =
            client.handle_carrier_event(raw).await.unwrap()
        {
            received.extend_from_slice(&plaintext);
            if let Err(error) = client.input_control(&plaintext) {
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                break;
            }
        }
    }
    assert_eq!(
        received,
        b"PUSH_REPLY,auth-token late-token\0AUTH_FAILED,fixture\0"
    );
    drop(go.stdin.take());
    finish_peer(&mut go, &mut output);
}

#[tokio::test]
#[ignore = "set OPENVPN_TCP_TLS_GO_PEER to the pinned control and TLS peer"]
async fn negotiation_keeps_a_soft_reset_received_before_final_udp_push() {
    let peer = std::env::var_os("OPENVPN_TCP_TLS_GO_PEER").unwrap();
    let [_, _, (crypt, protection), _] = protection_cases();
    let (mut go, mut output, address, config) =
        spawn_peer(&peer, &[crypt, "12", "udp-push-reordered", "SHA512"]);
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(address).await.unwrap();
    let state = ClientControl::new(LOCAL, protection, 1_700_000_000).unwrap();
    let carrier = AsyncUdpControl::establish(socket, state).await.unwrap();
    let mut client = negotiate_client(
        carrier,
        fixture_tls(config.clone()),
        Transport::Udp,
        DataCipher::Aes192Cbc,
        "SHA512",
    )
    .await;
    take_early_data(&mut client).await;
    let raw = client.next_carrier_event().await.unwrap().unwrap();
    let Some(ClientEvent::Control(plaintext)) = client.handle_carrier_event(raw).await.unwrap()
    else {
        panic!("expected the earlier control text before the saved reset");
    };
    assert_eq!(plaintext, b"_continued\0");
    client.input_control(&plaintext).unwrap();
    let raw = client.next_carrier_event().await.unwrap().unwrap();
    let Some(ClientEvent::PeerReset(reset)) = client.handle_carrier_event(raw).await.unwrap()
    else {
        panic!("expected the saved peer reset after negotiation");
    };
    assert_eq!(reset.key_id, 1);
    assert_eq!(
        client.negotiated.push.auth_token(),
        Some((&b"cached-user"[..], "late-token"))
    );
    complete_rekey(
        &mut client,
        fixture_tls(config),
        Transport::Udp,
        DataCipher::Aes192Cbc,
        "SHA512",
        Duration::from_secs(8),
    )
    .await;
    finish_peer(&mut go, &mut output);
}

#[tokio::test]
#[ignore = "set OPENVPN_TCP_TLS_GO_PEER to the pinned control and TLS peer"]
async fn deferred_authentication_replaces_the_initial_push_deadline() {
    let peer = std::env::var_os("OPENVPN_TCP_TLS_GO_PEER").unwrap();
    let policy = CipherPolicy {
        primary: DataCipher::Aes128Gcm,
        preferred: &[DataCipher::Aes128Gcm, DataCipher::Aes192Gcm],
        fallback: None,
    };
    let options = install_options(Transport::Tcp, policy.primary, "", false).unwrap();
    let info = install_peer_info(policy.primary, policy.preferred, false, &BTreeMap::new());
    for (mode, min_ms, max_ms) in [
        ("auth-wait-extend", 1200, 3000),
        ("auth-wait-shorten", 900, 2000),
        ("auth-wait-zero", 200, 900),
    ] {
        let (mut go, mut output, address, config) = spawn_peer(&peer, &["plain", "13", mode]);
        let socket = TcpStream::connect(address)
            .await
            .unwrap()
            .into_std()
            .unwrap();
        // Keep the fixture socket open for the peer's witness after a timeout.
        let guard = socket.try_clone().unwrap();
        let socket = TcpStream::from_std(socket).unwrap();
        let state = ClientControl::new(LOCAL, Protection::Plain, 1_700_000_000).unwrap();
        let carrier = AsyncTcpControl::establish(socket, state).await.unwrap();
        let randoms = ClientRandoms::generate().unwrap();
        let record = randoms.record(
            options.as_bytes(),
            info.as_bytes(),
            b"fixture",
            b"fixture-password",
        );
        let start = Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            AsyncClient::negotiate(
                carrier,
                fixture_tls(config),
                &record,
                &policy,
                NegotiationOptions::default(),
            ),
        )
        .await
        .expect("the control deadline must fire before the caller timeout");
        let elapsed = start.elapsed();
        if mode == "auth-wait-extend" {
            let client = result.unwrap();
            assert_eq!(
                client.negotiated.auth_pending_timeout,
                Some(Duration::from_secs(3))
            );
            assert_eq!(client.negotiated.push.peer_id, 42);
        } else {
            let error = result.err().expect("the peer has no final PUSH_REPLY");
            assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{mode}");
        }
        assert!(
            (Duration::from_millis(min_ms)..Duration::from_millis(max_ms)).contains(&elapsed),
            "{mode} elapsed {elapsed:?}",
        );
        drop(go.stdin.take());
        finish_peer(&mut go, &mut output);
        drop(guard);
    }
}

async fn exchange_rekey<C: SessionCarrier>(
    client: &mut AsyncClient<C>,
    fresh: ClientConnection,
    transport: Transport,
    expected: DataCipher,
    auth: &str,
    handshake_wait: Duration,
) {
    assert_eq!(
        client.negotiated.push.auth_token(),
        Some((&b"cached-user"[..], "old-token"))
    );
    let mut retiring_tls = Vec::new();
    loop {
        let raw = client.next_carrier_event().await.unwrap().unwrap();
        match client.handle_carrier_event(raw).await.unwrap() {
            Some(ClientEvent::Control(plaintext)) => {
                client.input_control(&plaintext).unwrap();
                retiring_tls.extend(plaintext);
            }
            Some(ClientEvent::PeerReset(reset)) => {
                assert_eq!(reset.key_id, 1);
                break;
            }
            None => (),
            _ => panic!("unexpected record before rekey"),
        }
    }
    assert_eq!(
        retiring_tls,
        b"PUSH_REPLY,auth-token late-token\0retiring TLS payload"
    );
    assert_eq!(
        client.negotiated.push.auth_token(),
        Some((&b"cached-user"[..], "late-token"))
    );
    complete_rekey(client, fresh, transport, expected, auth, handshake_wait).await;
}

async fn complete_rekey<C: SessionCarrier>(
    client: &mut AsyncClient<C>,
    fresh: ClientConnection,
    transport: Transport,
    expected: DataCipher,
    auth: &str,
    handshake_wait: Duration,
) {
    let policy = CipherPolicy {
        primary: DataCipher::Aes128Gcm,
        preferred: &[DataCipher::Aes128Gcm, expected],
        fallback: None,
    };
    let options = install_options(transport, policy.primary, auth, false).unwrap();
    let info = install_peer_info(policy.primary, policy.preferred, false, &BTreeMap::new());
    let randoms = ClientRandoms::generate().unwrap();
    let record = randoms.record(
        options.as_bytes(),
        info.as_bytes(),
        b"original",
        b"original",
    );
    let start = Instant::now();
    client
        .renegotiate(fresh, &record, &policy, auth, start + handshake_wait)
        .await
        .unwrap();
    assert_eq!(client.negotiated.cipher, expected);
    assert_eq!(client.negotiated.push.peer_id, 42);
    assert_eq!(client.negotiated.push.prefixes.len(), 2);
    assert_eq!(
        client.negotiated.auth_pending_timeout,
        Some(Duration::from_secs(75))
    );
    let expected_token = match transport {
        Transport::Tcp => (&b"rotated-user"[..], "new-token"),
        Transport::Udp => {
            assert!(start.elapsed() >= Duration::from_millis(850));
            (&b"cached-user"[..], "late-token")
        }
    };
    assert_eq!(client.negotiated.push.auth_token(), Some(expected_token));
    client.send_ip(b"client before activation").await.unwrap();
    for expected in [b"server epoch 0", b"server epoch 1"] {
        loop {
            let raw = client.next_carrier_event().await.unwrap().unwrap();
            match client.handle_carrier_event(raw).await.unwrap() {
                Some(ClientEvent::Data(DataPayload::Ip(bytes))) => {
                    assert_eq!(bytes, expected);
                    break;
                }
                None => (),
                _ => panic!("unexpected record during rekey activation"),
            }
        }
    }
    client.send_ip(b"client after activation").await.unwrap();
    client.write_control(&[0x93; 4096]).await.unwrap();
    let mut seen = Vec::new();
    while seen.len() < 4096 {
        let raw = client.next_carrier_event().await.unwrap().unwrap();
        if let Some(ClientEvent::Control(bytes)) = client.handle_carrier_event(raw).await.unwrap() {
            seen.extend(bytes);
        }
    }
    assert_eq!(seen, [0x8e; 4096]);
    client.write_control(&[0x7f]).await.unwrap();
}

async fn negotiate_client<C: SessionCarrier>(
    carrier: C,
    tls: ClientConnection,
    transport: Transport,
    expected: DataCipher,
    auth: &str,
) -> AsyncClient<C> {
    let policy = CipherPolicy {
        primary: DataCipher::Aes128Gcm,
        preferred: &[DataCipher::Aes128Gcm, expected],
        fallback: None,
    };
    let options = install_options(transport, policy.primary, auth, false).unwrap();
    let peer_info = install_peer_info(policy.primary, policy.preferred, false, &BTreeMap::new());
    let randoms = ClientRandoms::generate().unwrap();
    let record = randoms.record(
        options.as_bytes(),
        peer_info.as_bytes(),
        b"fixture",
        b"fixture-password",
    );
    let client = AsyncClient::negotiate(
        carrier,
        tls,
        &record,
        &policy,
        NegotiationOptions {
            auth,
            comp_lzo: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(client.negotiated.cipher, expected);
    assert_eq!(client.negotiated.push.peer_id, 42);
    assert_eq!(
        client.negotiated.push.prefixes,
        ["10.42.0.17/24", "fd42::17/64"].map(|network| network.parse().unwrap())
    );
    assert_eq!(
        client.negotiated.auth_pending_timeout,
        Some(Duration::from_secs(75))
    );
    assert_eq!(client.negotiated.control_remainder, b"INFO");
    client
}

async fn take_early_data<C: SessionCarrier>(client: &mut AsyncClient<C>) {
    let queued = client.next_carrier_event().await.unwrap().unwrap();
    let Some(ClientEvent::Data(DataPayload::Ip(queued))) =
        client.handle_carrier_event(queued).await.unwrap()
    else {
        panic!("expected data before final push")
    };
    assert_eq!(queued, b"queued before push");
}

async fn negotiate_and_exchange<C: SessionCarrier>(
    carrier: C,
    tls: ClientConnection,
    transport: Transport,
    expected: DataCipher,
    auth: &str,
) -> AsyncClient<C> {
    let mut client = negotiate_client(carrier, tls, transport, expected, auth).await;
    take_early_data(&mut client).await;
    client.write_control(b"client-control\0").await.unwrap();
    client.send_ip(b"client data key").await.unwrap();
    let mut control = Vec::new();
    let mut data = None;
    while control.len() < b"_continued\0".len() || data.is_none() {
        let event = client.next_carrier_event().await.unwrap().unwrap();
        match client.handle_carrier_event(event).await.unwrap() {
            Some(ClientEvent::Data(DataPayload::Ip(packet))) => data = Some(packet),
            Some(ClientEvent::Control(bytes)) => {
                client.input_control(&bytes).unwrap();
                control.extend(bytes);
            }
            None => (),
            _ => panic!("unexpected event during application traffic"),
        }
    }
    assert_eq!(control, b"_continued\0");
    assert_eq!(data.unwrap(), b"server data key");
    client.write_control(&[0x7f]).await.unwrap();
    client
}

fn finish_peer(go: &mut Child, stdout: &mut BufReader<ChildStdout>) {
    let mut confirmed = String::new();
    stdout.read_line(&mut confirmed).unwrap();
    assert_eq!(confirmed.trim_end(), "confirmed");
    assert!(go.wait().unwrap().success());
}

enum Carrier {
    Tcp(AsyncTcpControl<TcpStream>),
    Udp(AsyncUdpControl<UdpSocket>),
}

impl Carrier {
    fn remote_session(&self) -> [u8; 8] {
        match self {
            Self::Tcp(carrier) => carrier.remote_session(),
            Self::Udp(carrier) => carrier.remote_session(),
        }
    }

    async fn next_event(&mut self) -> io::Result<Option<TcpEvent>> {
        match self {
            Self::Tcp(carrier) => carrier.next_event().await,
            Self::Udp(carrier) => carrier.next_event().await.map(Some),
        }
    }

    async fn send_pending_ack(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(carrier) => carrier.send_pending_ack().await,
            Self::Udp(carrier) => carrier.send_pending_ack().await,
        }
    }

    async fn send_control(&mut self, bytes: Vec<u8>) -> io::Result<()> {
        match self {
            Self::Tcp(carrier) => carrier.send_control(bytes).await,
            Self::Udp(carrier) => carrier.send_control(bytes).await,
        }
    }
}

async fn exchange_tls(peer: &OsStr, mode: &str, version: &str, protection: Protection, udp: bool) {
    let args = if udp {
        &[mode, version, "udp-stream"][..]
    } else {
        &[mode, version][..]
    };
    let (mut go, mut output, address, config) = spawn_peer(peer, args);
    let mut tls = fixture_tls(config);
    let state = ClientControl::new(LOCAL, protection, 1_700_000_000).unwrap();
    let start = Instant::now();
    let mut carrier = if udp {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(&address).await.unwrap();
        let established = AsyncUdpControl::establish(socket, state).await.unwrap();
        assert!(start.elapsed() >= Duration::from_millis(850), "{mode}");
        Carrier::Udp(established)
    } else {
        let socket = TcpStream::connect(&address).await.unwrap();
        Carrier::Tcp(AsyncTcpControl::establish(socket, state).await.unwrap())
    };
    assert_eq!(carrier.remote_session(), REMOTE);
    let mut response = Vec::new();
    let mut requested = false;
    while response.len() < 3 * 4096 {
        if !requested && !tls.is_handshaking() {
            tls.writer()
                .write_all(&[0x12, 0x34, 0x56].repeat(4096))
                .unwrap();
            requested = true;
        }
        flush_tls(&mut carrier, &mut tls).await;
        match carrier.next_event().await.unwrap() {
            Some(TcpEvent::Control(bytes)) => {
                tls.read_tls(&mut bytes.as_slice()).unwrap();
                tls.process_new_packets().unwrap();
            }
            Some(TcpEvent::ControlProgress) => (),
            _ => panic!("expected TLS control progress from {mode} TLS {version}"),
        }
        carrier.send_pending_ack().await.unwrap();
        drain_tls(&mut tls, &mut response);
    }
    assert_eq!(response, [0x78, 0x9a, 0xbc].repeat(4096));
    if udp {
        assert!(start.elapsed() >= Duration::from_millis(1800), "{mode}");
    }
    tls.writer().write_all(&[0x7f]).unwrap();
    flush_tls(&mut carrier, &mut tls).await;
    let mut confirmed = String::new();
    output.read_line(&mut confirmed).unwrap();
    assert_eq!(confirmed.trim_end(), "confirmed", "{mode} TLS {version}");
    assert!(go.wait().unwrap().success(), "{mode} TLS {version}");
}

fn spawn_peer(
    peer: &OsStr,
    args: &[&str],
) -> (Child, BufReader<ChildStdout>, String, Arc<ClientConfig>) {
    let mut command = Command::new(peer);
    command.args(args);
    let mut go = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(go.stdout.take().unwrap());
    let mut ready = String::new();
    output.read_line(&mut ready).unwrap();
    let (address, root) = ready.trim_end().split_once('\t').unwrap();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(hex::decode(root).unwrap()))
        .unwrap();
    let mut config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    (go, output, address.to_owned(), Arc::new(config))
}

fn fixture_tls(config: Arc<ClientConfig>) -> ClientConnection {
    ClientConnection::new(
        config,
        ServerName::try_from("openvpn.fixture.test").unwrap(),
    )
    .unwrap()
}

async fn flush_tls(carrier: &mut Carrier, tls: &mut ClientConnection) {
    let mut wire = Vec::new();
    while tls.wants_write() {
        tls.write_tls(&mut wire).unwrap();
    }
    for chunk in wire.chunks(MAX_CONTROL_PAYLOAD) {
        carrier.send_control(chunk.to_vec()).await.unwrap();
    }
}

fn drain_tls(tls: &mut ClientConnection, output: &mut Vec<u8>) {
    let mut chunk = [0; 4096];
    loop {
        match tls.reader().read(&mut chunk) {
            Ok(0) => return,
            Ok(count) => output.extend_from_slice(&chunk[..count]),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return,
            Err(error) => panic!("{error}"),
        }
    }
}

#[tokio::test]
async fn cancelled_poll_preserves_the_length_prefix_and_full_payload() {
    let (client, mut peer) = tokio::io::duplex(4096);
    let (first_sent, first_read) = tokio::sync::oneshot::channel();
    let (resume, resume_read) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let reset_size = peer.read_u16().await.unwrap().into();
        peer.read_exact(&mut vec![0; reset_size]).await.unwrap();
        let mut packet = Vec::new();
        ControlPacket {
            opcode: ControlOpcode::HardResetServerV2,
            key_id: 0,
            local_session: REMOTE,
            ack_ids: vec![0],
            ack_remote_session: LOCAL,
            message_id: 0,
            payload: &[],
        }
        .append(&mut packet)
        .unwrap();
        let mut wire = Vec::new();
        append_tcp_packet(&mut wire, &packet).unwrap();
        peer.write_all(&wire).await.unwrap();

        let ack_size = peer.read_u16().await.unwrap().into();
        peer.read_exact(&mut vec![0; ack_size]).await.unwrap();
        peer.write_all(&[0xff]).await.unwrap();
        first_sent.send(()).unwrap();
        resume_read.await.unwrap();
        peer.write_all(&[0xff]).await.unwrap();
        let mut data = vec![0xab; 65_535];
        data[0] = 9 << 3;
        peer.write_all(&data).await.unwrap();
    });
    let client_state = ClientControl::new(LOCAL, Protection::Plain, 0).unwrap();
    let mut client = AsyncTcpControl::establish(client, client_state)
        .await
        .unwrap();
    first_read.await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(20), client.next_event())
            .await
            .is_err()
    );
    resume.send(()).unwrap();
    let Some(TcpEvent::Data(data)) = client.next_event().await.unwrap() else {
        panic!("expected the complete data packet");
    };
    assert_eq!(data.len(), 65_535);
    assert_eq!(data[0], 9 << 3);
    assert_eq!(data[1..], vec![0xab; 65_534]);
    server.await.unwrap();
}

fn protection_cases() -> [(&'static str, Protection); 4] {
    let key = std::array::from_fn(|index| index as u8);
    let mut body = key.to_vec();
    body.extend_from_slice(b"wrapped-client-key-fixture");
    let pem = pem::encode(&pem::Pem::new("OpenVPN tls-crypt-v2 client key", body));
    [
        ("plain", Protection::Plain),
        (
            "auth",
            Protection::Auth(TlsAuth::new(&key, "1", "SHA384").unwrap()),
        ),
        (
            "crypt",
            Protection::Crypt(TlsCrypt::new(&key, Role::Client)),
        ),
        (
            "crypt-v2",
            Protection::CryptV2(TlsCryptV2::from_pem(pem.as_bytes()).unwrap()),
        ),
    ]
}
