use std::error::Error;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use quinn_jls::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn_jls::{
    ClientConfig, Connection, Endpoint, EndpointConfig, ServerConfig, TokioRuntime, rustls,
};
use quinn_proto_jls::QUIC_VERSION_2;
use rustls::pki_types::PrivatePkcs8KeyDer;

const SNI: &str = "localhost";
const USER: &str = "loopback-user";
const PASSWORD: &str = "loopback-password";
const MESSAGE: &[u8] = b"shadowquic roundtrip";

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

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

async fn client(
    version: u32,
    peer: SocketAddr,
    target_port: u16,
    password: &str,
    check_stats: bool,
) -> Result<()> {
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
    let before = if check_stats {
        Some(connection_stats(&connection).await?)
    } else {
        None
    };
    let (mut send, mut receive) = connection.open_bi().await?;
    send.write_all(&connect_header(target_port)).await?;
    send.write_all(MESSAGE).await?;
    send.finish()?;
    assert_eq!(receive.read_to_end(MESSAGE.len()).await?, MESSAGE);
    if let Some(before) = before {
        assert!(connection_stats(&connection).await? > before);
        for (opcode, subcommand) in [(1, Some(1)), (2, Some(0)), (3, None)] {
            assert_eq!(extension(&connection, opcode, subcommand).await?, [1, 0]);
        }
    }
    // Keep the endpoint alive while it sends the ACK for the response FIN.
    let _ = tokio::time::timeout(Duration::from_millis(200), connection.closed()).await;
    Ok(())
}

async fn extension(conn: &Connection, opcode: u64, subcommand: Option<u8>) -> Result<Vec<u8>> {
    let (mut send, mut receive) = conn.open_bi().await?;
    let mut request = vec![0xff];
    request.extend_from_slice(&opcode.to_be_bytes());
    request.extend(subcommand);
    send.write_all(&request).await?;
    send.finish()?;
    Ok(receive.read_to_end(31).await?)
}

async fn connection_stats(conn: &Connection) -> Result<u64> {
    let response = extension(conn, 1, Some(0)).await?;
    assert_eq!(response.len(), 31);
    assert_eq!(&response[..5], &[0, 0, 0, 0, 26]);
    let lost = u64::from_be_bytes(response[5..13].try_into()?);
    let sent = u64::from_be_bytes(response[13..21].try_into()?);
    let rtt_ms = f64::from_be_bytes(response[21..29].try_into()?);
    let mtu = u16::from_be_bytes(response[29..31].try_into()?);
    assert!(sent > 0 && sent >= lost);
    assert!(rtt_ms.is_finite() && rtt_ms > 0.0);
    assert!((1200..=65527).contains(&mtu));
    Ok(sent)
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

async fn cover_listener(version: u32, certificate: &str) -> Result<()> {
    let identity = rcgen::generate_simple_self_signed(vec![SNI.to_owned()])?;
    let cert = identity.cert.der().clone();
    std::fs::write(certificate, &cert)?;
    let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let server = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    let endpoint = endpoint(version, Some(server))?;
    println!("{}", endpoint.local_addr()?.port());
    while let Some(incoming) = endpoint.accept().await {
        tokio::spawn(async move {
            let connection = incoming.await?;
            let (mut send, mut receive) = connection.accept_bi().await?;
            let payload = receive.read_to_end(256).await?;
            send.write_all(&payload).await?;
            send.finish()?;
            send.stopped().await?;
            Result::Ok(())
        });
    }
    Ok(())
}

async fn cover_client(
    version: u32,
    peer: SocketAddr,
    certificate: &str,
    password: Option<String>,
) -> Result<()> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(std::fs::read(certificate)?.into())?;
    let mut tls = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    if let Some(password) = password {
        tls.jls_config = rustls::jls::JlsClientConfig::new(&password, USER);
    }
    let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.version(version);
    let endpoint = endpoint(version, None)?;
    let connection = endpoint.connect_with(config, peer, SNI)?.await?;
    assert_ne!(connection.is_jls(), Some(true));
    let (mut send, mut receive) = connection.open_bi().await?;
    send.write_all(MESSAGE).await?;
    send.finish()?;
    assert_eq!(receive.read_to_end(MESSAGE.len()).await?, MESSAGE);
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
    if mode == "cover-listener" {
        return cover_listener(version, &args.next().ok_or("missing certificate path")?).await;
    }
    let run = async {
        match mode.as_str() {
            "client" | "stats" => {
                client(
                    version,
                    args.next().ok_or("missing peer")?.parse()?,
                    args.next().ok_or("missing target port")?.parse()?,
                    &args.next().ok_or("missing password")?,
                    mode == "stats",
                )
                .await
            }
            "listener" => listener(version).await,
            "cover-client" => {
                cover_client(
                    version,
                    args.next().ok_or("missing peer")?.parse()?,
                    &args.next().ok_or("missing certificate path")?,
                    args.next(),
                )
                .await
            }
            _ => Err("expected client, listener, cover-client, cover-listener, or stats".into()),
        }
    };
    tokio::time::timeout(Duration::from_secs(4), run).await?
}
