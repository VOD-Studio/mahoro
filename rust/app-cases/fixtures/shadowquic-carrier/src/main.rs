use std::error::Error;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use quinn_jls::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn_jls::{ClientConfig, Endpoint, EndpointConfig, ServerConfig, TokioRuntime, rustls};
use quinn_proto_jls::QUIC_VERSION_2;
use rustls::pki_types::PrivatePkcs8KeyDer;

const SNI: &str = "localhost";
const USER: &str = "loopback-user";
const PASSWORD: &str = "loopback-password";
const MESSAGE: &[u8] = b"shadowquic roundtrip";

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn endpoint(version: u32, server: Option<ServerConfig>) -> Result<Endpoint> {
    let mut config = EndpointConfig::default();
    config.supported_versions(vec![version]);
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    Ok(Endpoint::new(
        config,
        server,
        socket,
        Arc::new(TokioRuntime),
    )?)
}

fn connect_header(target_port: u16) -> [u8; 8] {
    let [high, low] = target_port.to_be_bytes();
    [1, 1, 127, 0, 0, 1, high, low]
}

async fn client(version: u32, peer: SocketAddr, target_port: u16, password: &str) -> Result<()> {
    let mut tls = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.jls_config = rustls::jls::JlsClientConfig::new(password, USER);
    let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.version(version);
    let endpoint = endpoint(version, None)?;
    let connection = endpoint.connect_with(config, peer, SNI)?.await?;
    assert_eq!(connection.is_jls(), Some(true));
    let (mut send, mut receive) = connection.open_bi().await?;
    send.write_all(&connect_header(target_port)).await?;
    send.write_all(MESSAGE).await?;
    send.finish()?;
    assert_eq!(receive.read_to_end(MESSAGE.len()).await?, MESSAGE);
    // Keep the endpoint alive while it sends the ACK for the response FIN.
    let _ = tokio::time::timeout(Duration::from_millis(200), connection.closed()).await;
    Ok(())
}

async fn listener(version: u32) -> Result<()> {
    let identity = rcgen::generate_simple_self_signed(vec![SNI.to_owned()])?;
    let certs = vec![identity.cert.der().clone()];
    let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(certs, key.into())?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.jls_config = Arc::new(rustls::jls::JlsServerConfig::new(
        PASSWORD.into(),
        USER.into(),
        None,
        Some(SNI.into()),
    ));
    let server = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    let endpoint = endpoint(version, Some(server))?;
    println!("{}", endpoint.local_addr()?.port());

    let first = endpoint.accept().await.ok_or("closed before Retry")?;
    assert!(!first.remote_address_validated());
    first.retry()?;
    let next = endpoint.accept().await.ok_or("closed after Retry")?;
    assert!(next.remote_address_validated());
    let connection = next.await?;
    assert_eq!(connection.jls_chosen_user().as_deref(), Some(USER));

    let (mut send, mut receive) = connection.accept_bi().await?;
    let mut data = [0; 8 + MESSAGE.len()];
    receive.read_exact(&mut data).await?;
    assert_eq!(&data[..8], &connect_header(8080));
    assert_eq!(&data[8..], MESSAGE);
    send.write_all(MESSAGE).await?;
    send.finish()?;
    send.stopped().await?;
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mode = args.next().ok_or("missing mode")?;
    let version = match args.next().as_deref() {
        Some("v1") => 1,
        Some("v2") => QUIC_VERSION_2,
        _ => return Err("expected v1 or v2".into()),
    };
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| "crypto provider already initialized")?;
    let run = async {
        match mode.as_str() {
            "client" => {
                client(
                    version,
                    args.next().ok_or("missing peer")?.parse()?,
                    args.next().ok_or("missing target port")?.parse()?,
                    &args.next().ok_or("missing password")?,
                )
                .await
            }
            "listener" => listener(version).await,
            _ => Err("expected client or listener".into()),
        }
    };
    tokio::time::timeout(Duration::from_secs(4), run).await?
}
