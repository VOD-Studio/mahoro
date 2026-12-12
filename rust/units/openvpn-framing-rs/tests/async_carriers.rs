use std::ffi::OsStr;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use openvpn_framing_rs::async_tcp_control::{AsyncTcpControl, TcpEvent};
use openvpn_framing_rs::async_udp_control::AsyncUdpControl;
use openvpn_framing_rs::client_control::{ClientControl, MAX_CONTROL_PAYLOAD, Protection};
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
    let mut command = Command::new(peer);
    command.args([mode, version]);
    if udp {
        command.arg("udp-stream");
    }
    let mut go = command.stdout(Stdio::piped()).spawn().unwrap();
    let mut output = BufReader::new(go.stdout.take().unwrap());
    let mut ready = String::new();
    output.read_line(&mut ready).unwrap();
    let (address, root) = ready.trim_end().split_once('\t').unwrap();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(hex::decode(root).unwrap()))
        .unwrap();
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut tls = ClientConnection::new(
        Arc::new(config),
        ServerName::try_from("openvpn.fixture.test").unwrap(),
    )
    .unwrap();
    let state = ClientControl::new(LOCAL, protection, 1_700_000_000).unwrap();
    let start = Instant::now();
    let mut carrier = if udp {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(address).await.unwrap();
        let established = AsyncUdpControl::establish(socket, state).await.unwrap();
        assert!(start.elapsed() >= Duration::from_millis(850), "{mode}");
        Carrier::Udp(established)
    } else {
        let socket = TcpStream::connect(address).await.unwrap();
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
