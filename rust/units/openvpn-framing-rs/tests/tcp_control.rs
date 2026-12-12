use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use openvpn_framing_rs::client_control::{ClientControl, Protection};
use openvpn_framing_rs::tcp_control::TcpControl;
use openvpn_framing_rs::tls_auth::TlsAuth;
use openvpn_framing_rs::tls_crypt::{Role, TlsCrypt};
use openvpn_framing_rs::tls_crypt_v2::TlsCryptV2;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, ProtocolVersion, RootCertStore, StreamOwned};

#[test]
#[ignore = "set OPENVPN_TCP_TLS_GO_PEER to the pinned TCP TLS peer"]
fn carries_a_verified_tls_stream_over_tcp_in_each_control_mode() {
    let peer = std::env::var_os("OPENVPN_TCP_TLS_GO_PEER").unwrap();
    let key = std::array::from_fn(|index| index as u8);
    let mut body = key.to_vec();
    body.extend_from_slice(b"wrapped-client-key-fixture");
    let pem = pem::encode(&pem::Pem::new("OpenVPN tls-crypt-v2 client key", body));
    for (version, protocol) in [
        ("12", ProtocolVersion::TLSv1_2),
        ("13", ProtocolVersion::TLSv1_3),
    ] {
        for (mode, protection) in [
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
        ] {
            let mut go = Command::new(&peer)
                .args([mode, version])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut startup = String::new();
            BufReader::new(go.stdout.take().unwrap())
                .read_line(&mut startup)
                .unwrap();
            let (socket, root) = startup.trim_end().split_once('\t').unwrap();
            let mut roots = RootCertStore::empty();
            roots
                .add(CertificateDer::from(hex::decode(root).unwrap()))
                .unwrap();
            let config = ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let connection = ClientConnection::new(
                Arc::new(config),
                ServerName::try_from("openvpn.fixture.test").unwrap(),
            )
            .unwrap();
            let socket = TcpStream::connect(socket).unwrap();
            socket.set_nodelay(true).unwrap();
            let timeout = Some(Duration::from_secs(5));
            socket.set_read_timeout(timeout).unwrap();
            socket.set_write_timeout(timeout).unwrap();
            let controller =
                ClientControl::new([1, 2, 3, 4, 5, 6, 7, 8], protection, 1_700_000_000).unwrap();
            let carrier = TcpControl::establish(ShortIo(socket), controller).unwrap();
            let mut stream = StreamOwned::new(connection, carrier);
            stream.write_all(&[0x12, 0x34, 0x56].repeat(4096)).unwrap();
            stream.flush().unwrap();
            assert_eq!(stream.conn.protocol_version(), Some(protocol), "{mode}");
            let mut output = vec![0; 3 * 4096];
            stream.read_exact(&mut output).unwrap();
            assert_eq!(output, [0x78, 0x9a, 0xbc].repeat(4096), "{mode}");
            stream.write_all(&[0x7f]).unwrap();
            stream.flush().unwrap();
            assert!(go.wait().unwrap().success(), "{mode} TLS {version}");
        }
    }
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
