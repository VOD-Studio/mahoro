use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use openvpn_framing_rs::cipher_policy::{CipherPolicy, DataCipher};
use openvpn_framing_rs::client_control::{ClientControl, PeerReset, Protection};
use openvpn_framing_rs::client_options::{Transport, install_options, install_peer_info};
use openvpn_framing_rs::data_channel::DataChannel;
use openvpn_framing_rs::data_epochs::{DEFAULT_TRANSITION_WINDOW, DataEpochs};
use openvpn_framing_rs::data_payload::DataPayload;
use openvpn_framing_rs::key_method::{ClientRecord, DirectionKeys, RandomPair, SessionKeys};
use openvpn_framing_rs::negotiation::{
    NegotiationOptions, begin_rekey, negotiate_initial, negotiate_initial_with_auth,
    negotiate_initial_with_options,
};
use openvpn_framing_rs::push::PushReply;
use openvpn_framing_rs::tcp_control::TcpControl;
use openvpn_framing_rs::tls_auth::TlsAuth;
use openvpn_framing_rs::tls_crypt::{Role, TlsCrypt};
use openvpn_framing_rs::tls_crypt_v2::TlsCryptV2;
use openvpn_framing_rs::udp_control::UdpControl;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, ProtocolVersion, RootCertStore, StreamOwned};
use zeroize::Zeroizing;

#[test]
#[ignore = "set OPENVPN_TCP_TLS_GO_PEER to the pinned TCP TLS peer"]
fn carries_a_verified_tls_stream_over_tcp_in_each_control_mode() {
    let peer = std::env::var_os("OPENVPN_TCP_TLS_GO_PEER").unwrap();
    for (version, protocol) in [
        ("12", ProtocolVersion::TLSv1_2),
        ("13", ProtocolVersion::TLSv1_3),
    ] {
        for (mode, protection) in protection_cases() {
            let (go, mut stream) = connect(&peer, &[mode, version], protection);
            stream.write_all(&[0x12, 0x34, 0x56].repeat(4096)).unwrap();
            stream.flush().unwrap();
            assert_eq!(stream.conn.protocol_version(), Some(protocol), "{mode}");
            let mut output = vec![0; 3 * 4096];
            stream.read_exact(&mut output).unwrap();
            assert_eq!(output, [0x78, 0x9a, 0xbc].repeat(4096), "{mode}");
            confirm_exchange(&mut stream);
            assert!(go.finished(), "{mode} TLS {version}");
        }
    }
}

#[test]
#[ignore = "set OPENVPN_TCP_TLS_GO_PEER to the pinned TCP TLS peer"]
fn negotiates_openvpn_and_exchanges_interleaved_tcp_control_and_data() {
    let peer = std::env::var_os("OPENVPN_TCP_TLS_GO_PEER").unwrap();
    for version in ["12", "13"] {
        for (mode, protection) in protection_cases() {
            let (go, mut stream) = connect(&peer, &[mode, version, "negotiate"], protection);
            exercise_exchange(
                &mut stream,
                Transport::Tcp,
                DataCipher::Aes192Gcm,
                "",
                false,
                TcpControl::write_data,
                read_tcp_data,
            );
            assert!(go.finished(), "{mode} TLS {version}");
        }
    }
}

#[test]
#[ignore = "set OPENVPN_TCP_TLS_GO_PEER to the pinned control and TLS peer"]
fn retries_udp_reset_and_tls_control_packets_over_a_real_socket() {
    let peer = std::env::var_os("OPENVPN_TCP_TLS_GO_PEER").unwrap();
    for (index, (mode, protection)) in protection_cases().into_iter().enumerate() {
        let version = if index % 2 == 0 { "12" } else { "13" };
        let start = Instant::now();
        let (go, mut stream) = connect_udp(&peer, &[mode, version, "udp-negotiate"], protection);
        exercise_exchange(
            &mut stream,
            Transport::Udp,
            DataCipher::Aes192Gcm,
            "",
            false,
            UdpControl::write_data,
            UdpControl::read_data,
        );
        assert!(start.elapsed() >= Duration::from_millis(1800), "{mode}");
        assert!(go.finished(), "{mode} TLS {version}");
    }
}

#[test]
#[ignore = "set OPENVPN_TCP_TLS_GO_PEER to the pinned control and TLS peer"]
fn negotiates_openvpn_cbc_and_exchanges_tcp_and_udp_data() {
    let peer = std::env::var_os("OPENVPN_TCP_TLS_GO_PEER").unwrap();
    for (version, auth) in [("12", ""), ("13", "SHA512")] {
        for (mode, protection) in protection_cases() {
            let (go, mut stream) = connect(&peer, &[mode, version, "negotiate", auth], protection);
            exercise_exchange(
                &mut stream,
                Transport::Tcp,
                DataCipher::Aes192Cbc,
                auth,
                false,
                TcpControl::write_data,
                read_tcp_data,
            );
            assert!(go.finished(), "CBC {mode} TLS {version}");
        }
    }
    for (index, (mode, protection)) in protection_cases().into_iter().enumerate() {
        let (version, auth) = if index % 2 == 0 {
            ("12", "")
        } else {
            ("13", "SHA512")
        };
        let (go, mut stream) =
            connect_udp(&peer, &[mode, version, "udp-negotiate", auth], protection);
        exercise_exchange(
            &mut stream,
            Transport::Udp,
            DataCipher::Aes192Cbc,
            auth,
            false,
            UdpControl::write_data,
            UdpControl::read_data,
        );
        assert!(go.finished(), "CBC {mode} UDP TLS {version}");
    }
}

#[test]
#[ignore = "set OPENVPN_TCP_TLS_GO_PEER to the pinned control and TLS peer"]
fn exchanges_comp_lzo_packets_and_unframed_pings() {
    let peer = std::env::var_os("OPENVPN_TCP_TLS_GO_PEER").unwrap();
    let (tcp, mut stream) = connect(&peer, &["plain", "13", "tcp-lzo"], Protection::Plain);
    exercise_exchange(
        &mut stream,
        Transport::Tcp,
        DataCipher::Aes192Gcm,
        "",
        true,
        TcpControl::write_data,
        read_tcp_data,
    );
    assert!(tcp.finished());
    let (udp, mut stream) = connect_udp(
        &peer,
        &["crypt", "12", "udp-lzo", "SHA1"],
        Protection::Crypt(TlsCrypt::new(
            &std::array::from_fn(|i| i as u8),
            Role::Client,
        )),
    );
    exercise_exchange(
        &mut stream,
        Transport::Udp,
        DataCipher::Aes192Cbc,
        "SHA1",
        true,
        UdpControl::write_data,
        UdpControl::read_data,
    );
    assert!(udp.finished());
}

fn read_tcp_data(sock: &mut TcpControl<ShortIo>) -> io::Result<Vec<u8>> {
    Ok(sock.read_data()?.expect("expected TCP data before EOF"))
}

#[test]
#[ignore = "set OPENVPN_TCP_TLS_GO_PEER to the pinned control and TLS peer"]
fn replaces_tls_after_a_peer_reset_on_tcp_and_udp() {
    let peer = std::env::var_os("OPENVPN_TCP_TLS_GO_PEER").unwrap();
    for (version, protocol) in [
        ("12", ProtocolVersion::TLSv1_2),
        ("13", ProtocolVersion::TLSv1_3),
    ] {
        for (mode, protection) in protection_cases() {
            let (go, old) = connect(&peer, &[mode, version, "tcp-rekey"], protection);
            let _fresh = exchange_second_tls(
                old,
                &go,
                protocol,
                Transport::Tcp,
                RekeyIo {
                    wait_reset: TcpControl::wait_for_peer_reset,
                    respond_reset: TcpControl::respond_to_peer_reset,
                    write_packet: TcpControl::write_data,
                    read_packet: read_tcp_data,
                },
            );
            assert!(go.finished(), "{mode} TCP TLS {version}");
        }
    }
    let (go, old) = connect_udp(
        &peer,
        &["plain", "13", "udp-rekey", "SHA384"],
        Protection::Plain,
    );
    let _fresh = exchange_second_tls(
        old,
        &go,
        ProtocolVersion::TLSv1_3,
        Transport::Udp,
        RekeyIo {
            wait_reset: UdpControl::wait_for_peer_reset,
            respond_reset: UdpControl::respond_to_peer_reset,
            write_packet: UdpControl::write_data,
            read_packet: UdpControl::read_data,
        },
    );
    assert!(go.finished());
}

struct RekeyIo<T> {
    wait_reset: fn(&mut T) -> io::Result<PeerReset>,
    respond_reset: fn(&mut T) -> io::Result<()>,
    write_packet: fn(&mut T, &[u8]) -> io::Result<()>,
    read_packet: fn(&mut T) -> io::Result<Vec<u8>>,
}

fn exchange_second_tls<T: Read + Write>(
    mut stream: StreamOwned<ClientConnection, T>,
    peer: &GoPeer,
    protocol: ProtocolVersion,
    transport: Transport,
    io: RekeyIo<T>,
) -> StreamOwned<ClientConnection, T> {
    stream.conn.complete_io(&mut stream.sock).unwrap();
    assert_eq!(stream.conn.protocol_version(), Some(protocol));
    let reset = (io.wait_reset)(&mut stream.sock).unwrap();
    assert_eq!(reset.key_id, 1);
    let old = b"retiring TLS payload";
    let mut payload = vec![0; old.len()];
    stream.read_exact(&mut payload).unwrap();
    assert_eq!(payload, old);
    let start = Instant::now();
    (io.respond_reset)(&mut stream.sock).unwrap();
    let mut fresh = StreamOwned::new(peer.tls_connection(), stream.sock);
    exchange_rekey_data(&mut fresh, reset, transport, &io);
    fresh.write_all(&[0x93; 4096]).unwrap();
    fresh.flush().unwrap();
    let mut response = [0; 4096];
    fresh.read_exact(&mut response).unwrap();
    assert_eq!(response, [0x8e; 4096]);
    assert_eq!(fresh.conn.protocol_version(), Some(protocol));
    if transport == Transport::Udp {
        assert!(start.elapsed() >= Duration::from_millis(850));
    }
    confirm_exchange(&mut fresh);
    fresh
}

fn exchange_rekey_data<T: Read + Write>(
    fresh: &mut StreamOwned<ClientConnection, T>,
    reset: PeerReset,
    transport: Transport,
    io: &RekeyIo<T>,
) {
    let (cipher, auth) = match transport {
        Transport::Tcp => (DataCipher::Aes192Gcm, "SHA256"),
        Transport::Udp => (DataCipher::Aes192Cbc, "SHA384"),
    };
    let prefix = "10.42.0.17/24".parse().unwrap();
    let cached = PushReply::parse(&format!(
        "PUSH_REPLY,ifconfig 10.42.0.17 255.255.255.0,peer-id 42,cipher {},auth-token old-token,auth-token-user Y2FjaGVkLXVzZXI=",
        cipher.name(),
    ))
    .unwrap();
    let options = install_options(transport, cipher, auth, false).unwrap();
    let peer_info = install_peer_info(cipher, &[] as &[DataCipher], false, &BTreeMap::new());
    let record = ClientRecord {
        pre_master: &[0x3f; 48],
        random: &RandomPair {
            first: [0x13; 32],
            second: [0x27; 32],
        },
        options: options.as_bytes(),
        username: b"original-user",
        password: b"original-password",
        peer_info: peer_info.as_bytes(),
    };
    let key = |value, digest| DirectionKeys {
        cipher: Zeroizing::new(vec![value; cipher.key_length()]),
        hmac: Zeroizing::new([digest; 64]),
    };
    let old_keys = SessionKeys {
        send: key(0x1e, 0x4e),
        receive: key(0x2e, 0x3e),
    };
    let old = DataChannel::new(&old_keys, cipher, auth, Some(42), 0).unwrap();
    let mut epochs = DataEpochs::new(old, DEFAULT_TRANSITION_WINDOW);
    epochs.prepare_rekey(reset.received_at).unwrap();

    let mut exchange = begin_rekey(
        fresh,
        &record,
        &cached,
        [1, 2, 3, 4, 5, 6, 7, 8],
        [8, 7, 6, 5, 4, 3, 2, 1],
    )
    .unwrap();
    if transport == Transport::Tcp {
        let mut buffer = [0; 512];
        while !exchange.has_push_update() {
            let count = fresh.read(&mut buffer).unwrap();
            assert_ne!(count, 0);
            exchange.input_control(&buffer[..count]).unwrap();
        }
    } else {
        assert!(!exchange.has_push_update());
    }
    let policy: CipherPolicy<'_> = CipherPolicy {
        primary: cipher,
        preferred: &[],
        fallback: None,
    };
    let new = exchange.finish(&policy, auth, reset.key_id).unwrap();
    assert_eq!(new.push.prefixes, [prefix]);
    assert_eq!(new.push.peer_id, 42);
    assert_eq!(new.auth_pending_timeout, Some(Duration::from_secs(75)));
    assert_eq!(new.cipher, cipher);
    let (token_user, token) = new.push.auth_token().unwrap();
    match transport {
        Transport::Tcp => {
            assert_eq!(token_user, b"rotated-user");
            assert_eq!(token, "new-token");
            assert_eq!(new.control_remainder, b"INFO");
        }
        Transport::Udp => {
            assert_eq!(token_user, b"cached-user");
            assert_eq!(token, "old-token");
            assert!(new.control_remainder.is_empty());
        }
    }
    epochs.install(new.data, Instant::now()).unwrap();
    let before = epochs
        .encrypt(b"client before activation", Instant::now())
        .unwrap();
    assert_eq!(before[0] & 7, 0);
    (io.write_packet)(&mut fresh.sock, &before).unwrap();
    for id in 0..=1 {
        let wire = (io.read_packet)(&mut fresh.sock).unwrap();
        assert_eq!(wire[0] & 7, id);
        let packet = epochs.decrypt(&wire, Instant::now()).unwrap();
        assert_eq!(packet, format!("server epoch {id}").as_bytes());
    }
    let after = epochs
        .encrypt(b"client after activation", Instant::now())
        .unwrap();
    assert_eq!(after[0] & 7, 1);
    (io.write_packet)(&mut fresh.sock, &after).unwrap();
}

fn exercise_exchange<T: Read + Write>(
    stream: &mut StreamOwned<ClientConnection, T>,
    transport: Transport,
    expected_cipher: DataCipher,
    auth: &str,
    comp_lzo: bool,
    write_packet: impl Fn(&mut T, &[u8]) -> io::Result<()>,
    read_packet: impl Fn(&mut T) -> io::Result<Vec<u8>>,
) {
    let mode = format!("{transport:?} {expected_cipher:?}");
    let secret = std::array::from_fn(|index| index as u8 + 1);
    let random = RandomPair {
        first: [0x11; 32],
        second: [0x37; 32],
    };
    let policy = CipherPolicy {
        primary: DataCipher::Aes128Gcm,
        preferred: &[DataCipher::Aes128Gcm, expected_cipher],
        fallback: None,
    };
    let options = install_options(transport, policy.primary, auth, comp_lzo).unwrap();
    let peer_info = install_peer_info(policy.primary, policy.preferred, comp_lzo, &BTreeMap::new());
    let record = ClientRecord {
        pre_master: &secret,
        random: &random,
        options: options.as_bytes(),
        username: b"fixture",
        password: b"fixture-password",
        peer_info: peer_info.as_bytes(),
    };
    let client = [1, 2, 3, 4, 5, 6, 7, 8];
    let server = [8, 7, 6, 5, 4, 3, 2, 1];
    let mut negotiated = if comp_lzo {
        negotiate_initial_with_options(
            stream,
            &record,
            &policy,
            NegotiationOptions { auth, comp_lzo },
            client,
            server,
        )
    } else if auth.is_empty() {
        negotiate_initial(stream, &record, &policy, client, server)
    } else {
        negotiate_initial_with_auth(stream, &record, &policy, auth, client, server)
    }
    .unwrap();
    assert_eq!(negotiated.cipher, expected_cipher, "{mode}");
    assert_eq!(negotiated.push.peer_id, 42, "{mode}");
    assert_eq!(
        negotiated.push.prefixes,
        ["10.42.0.17/24", "fd42::17/64"].map(|prefix| prefix.parse().unwrap()),
        "{mode}"
    );
    assert_eq!(
        negotiated.auth_pending_timeout,
        Some(Duration::from_secs(75)),
        "{mode}"
    );
    assert_eq!(negotiated.control_remainder, b"INFO", "{mode}");

    if comp_lzo {
        write_packet(&mut stream.sock, &negotiated.encrypt_ping().unwrap()).unwrap();
    }
    let wire = negotiated.encrypt_packet(b"client data key").unwrap();
    stream.write_all(b"client-control\0").unwrap();
    stream.flush().unwrap();
    write_packet(&mut stream.sock, &wire).unwrap();
    let server_body = if comp_lzo {
        let ping = read_packet(&mut stream.sock).unwrap();
        assert_eq!(negotiated.decrypt_packet(&ping).unwrap(), DataPayload::Ping);
        b"server data key".repeat(60)
    } else {
        b"server data key".to_vec()
    };
    let payload = read_packet(&mut stream.sock).unwrap();
    assert_eq!(
        negotiated.decrypt_packet(&payload).unwrap(),
        DataPayload::Ip(server_body),
        "{mode}"
    );
    let mut remaining_text = [0; 11];
    stream.read_exact(&mut remaining_text).unwrap();
    assert_eq!(&remaining_text, b"_continued\0", "{mode}");
    confirm_exchange(stream);
}

fn confirm_exchange(stream: &mut (impl Read + Write)) {
    stream.write_all(&[0x7f]).unwrap();
    stream.flush().unwrap();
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

fn connect(
    peer: &OsStr,
    args: &[&str],
    protection: Protection,
) -> (GoPeer, StreamOwned<ClientConnection, TcpControl<ShortIo>>) {
    let (go, connection, socket) = spawn_peer(peer, args);
    let socket = TcpStream::connect(socket).unwrap();
    socket.set_nodelay(true).unwrap();
    let timeout = Some(Duration::from_secs(5));
    socket.set_read_timeout(timeout).unwrap();
    socket.set_write_timeout(timeout).unwrap();
    let controller =
        ClientControl::new([1, 2, 3, 4, 5, 6, 7, 8], protection, 1_700_000_000).unwrap();
    let carrier = TcpControl::establish(ShortIo(socket), controller).unwrap();
    (go, StreamOwned::new(connection, carrier))
}

struct GoPeer {
    process: Child,
    output: BufReader<ChildStdout>,
    config: Arc<ClientConfig>,
}

impl GoPeer {
    fn tls_connection(&self) -> ClientConnection {
        ClientConnection::new(
            self.config.clone(),
            ServerName::try_from("openvpn.fixture.test").unwrap(),
        )
        .unwrap()
    }

    fn finished(mut self) -> bool {
        let mut line = String::new();
        self.output.read_line(&mut line).unwrap();
        self.process.wait().unwrap().success() && line.trim_end() == "confirmed"
    }
}

fn spawn_peer(peer: &OsStr, args: &[&str]) -> (GoPeer, ClientConnection, String) {
    let mut go = Command::new(peer)
        .args(args)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut startup = String::new();
    let mut output = BufReader::new(go.stdout.take().unwrap());
    output.read_line(&mut startup).unwrap();
    let (socket, root) = startup.trim_end().split_once('\t').unwrap();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(hex::decode(root).unwrap()))
        .unwrap();
    let mut config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    let peer = GoPeer {
        process: go,
        output,
        config: Arc::new(config),
    };
    let connection = peer.tls_connection();
    (peer, connection, socket.to_owned())
}

fn connect_udp(
    peer: &OsStr,
    args: &[&str],
    protection: Protection,
) -> (GoPeer, StreamOwned<ClientConnection, UdpControl>) {
    let (go, connection, addr) = spawn_peer(peer, args);
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(addr).unwrap();
    let controller =
        ClientControl::new([1, 2, 3, 4, 5, 6, 7, 8], protection, 1_700_000_000).unwrap();
    let carrier =
        UdpControl::establish(socket, controller, Instant::now() + Duration::from_secs(8)).unwrap();
    (go, StreamOwned::new(connection, carrier))
}

struct ShortIo(TcpStream);

impl Read for ShortIo {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = buffer.len().min(391);
        self.0.read(&mut buffer[..count])
    }
}

impl Write for ShortIo {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.write(&buffer[..buffer.len().min(83)])
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
