//! Run the immediate same-port rebind check in a separate test binary. A
//! concurrent Go peer launch can inherit a UDP socket until the child execs.

use std::sync::Arc;
use std::time::Duration;

use mahoro_transport::hysteria2::{Obfuscation, Server, ServerOptions};
use quinn_jls::TransportConfig;
use quinn_jls::congestion::BbrProfile;
use quinn_jls::crypto::rustls::{QuicServerConfig, mihomo_quic_provider};
use quinn_jls::rustls::{self, ServerConfig as TlsConfig, pki_types::PrivatePkcs8KeyDer};
use tokio::net::UdpSocket;
use tokio::time::timeout;

#[tokio::test]
async fn shutdown_releases_plain_obfuscated_and_realm_listeners() {
    let identity = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der()).into();
    let mut tls = TlsConfig::builder_with_provider(mihomo_quic_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![identity.cert.der().clone()], key)
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let tls = Arc::new(QuicServerConfig::try_from(tls).unwrap());
    for (obfuscation, with_realm) in [
        (None, false),
        (Some(Obfuscation::Salamander(b"fixture".to_vec())), false),
        (None, true),
    ] {
        let mut socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        for _ in 0..4 {
            let options = ServerOptions {
                transport: TransportConfig::default(),
                obfuscation: obfuscation.clone(),
                send_bps: 0,
                receive_bps: 0,
                ignore_client_bandwidth: false,
                congestion_window: 0,
                bbr_profile: BbrProfile::Standard,
                udp: None,
                masquerade: None,
            };
            let (server, realm) = if with_realm {
                let (server, realm) =
                    Server::bind_realm(socket, tls.clone(), options, &[]).unwrap();
                (server, Some(realm))
            } else {
                (
                    Server::bind(socket, tls.clone(), options, &[]).unwrap(),
                    None,
                )
            };
            timeout(Duration::from_secs(3), server.close_and_release())
                .await
                .expect("QUIC socket release timed out");
            drop(realm);
            socket = UdpSocket::bind(address).await.unwrap();
        }
    }
}
