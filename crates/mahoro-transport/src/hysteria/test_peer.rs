use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;

use quinn_jls::crypto::rustls::{QuicClientConfig, mihomo_quic_provider};
use quinn_jls::rustls::{self, pki_types::CertificateDer};
use quinn_jls::{
    ClientConfig, Connection, Endpoint, EndpointConfig, TokioRuntime, TransportConfig,
};
use quinn_proto_jls::congestion::ControllerSwitch;
use tokio::net::UdpSocket;

use super::udp::{ObfuscatedSocket, PacketCodec};

pub(super) const AUTH: &[u8] = b"h\0\xff";
pub(super) const SEND_BPS: u64 = 75_000_000;
pub(super) const RECEIVE_BPS: u64 = 120_000_000;

pub(crate) struct GoPeer {
    child: Child,
    pub address: SocketAddr,
    client: ClientConfig,
    pub controller: ControllerSwitch,
}

impl GoPeer {
    pub fn start(bind: &str, mode: &str, protocol: &str) -> Self {
        let executable = std::env::var_os("MAHORO_HYSTERIA_UDP_PEER").unwrap();
        let mut child = Command::new(&executable)
            .args([bind, mode, protocol])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let address: SocketAddr = lines.next().unwrap().unwrap().parse().unwrap();
        let certificate = hex::decode(lines.next().unwrap().unwrap()).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(certificate)).unwrap();
        let mut tls = rustls::ClientConfig::builder_with_provider(mihomo_quic_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![if matches!(mode, "salamander" | "gecko")
            || protocol.starts_with("hysteria2")
        {
            b"h3".to_vec()
        } else {
            b"hysteria".to_vec()
        }];
        let mut client = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
        let controller = ControllerSwitch::default();
        let mut transport = TransportConfig::default();
        transport.congestion_controller_switch(controller.clone());
        client.transport_config(Arc::new(transport));
        Self {
            child,
            address,
            client,
            controller,
        }
    }

    pub async fn connect(&self, bind: &str, mode: &str) -> (Endpoint, Connection) {
        let runtime = Arc::new(TokioRuntime);
        let config = EndpointConfig::default();
        let key = b"\0fixture\xff";
        #[cfg(all(
            feature = "proto-faketcp",
            any(target_os = "linux", target_os = "android")
        ))]
        if mode.starts_with("faketcp") {
            use super::faketcp::{QuicSocket, dial};
            let conn = dial(self.address, None).await.unwrap();
            let codec = (mode == "faketcp-xplus").then(|| PacketCodec::xplus(key));
            let socket = Box::new(QuicSocket::new(conn, codec));
            let endpoint =
                Endpoint::new_with_abstract_socket(config, None, socket, runtime).unwrap();
            let connection = endpoint
                .connect_with(self.client.clone(), self.address, "localhost")
                .unwrap()
                .await
                .unwrap();
            return (endpoint, connection);
        }
        let socket = UdpSocket::bind(bind).await.unwrap();
        let endpoint = if mode == "plain" {
            Endpoint::new(config, None, socket.into_std().unwrap(), runtime).unwrap()
        } else {
            let socket = match mode {
                "udp-xplus" => ObfuscatedSocket::xplus(socket, key),
                "wechat" => ObfuscatedSocket::wechat(socket, None),
                "wechat-xplus" => ObfuscatedSocket::wechat(socket, Some(key)),
                "salamander" => ObfuscatedSocket::new(socket, PacketCodec::salamander(key)),
                "gecko" => ObfuscatedSocket::new(
                    socket,
                    PacketCodec::gecko(key, crate::hysteria2::GeckoPacketSize::new(0, 0).unwrap()),
                ),
                _ => unreachable!(),
            };
            Endpoint::new_with_abstract_socket(config, None, Box::new(socket), runtime).unwrap()
        };
        let connection = endpoint
            .connect_with(self.client.clone(), self.address, "localhost")
            .unwrap()
            .await
            .unwrap();
        (endpoint, connection)
    }

    pub fn wait(&mut self) {
        assert!(self.child.wait().unwrap().success());
    }
}

impl Drop for GoPeer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
