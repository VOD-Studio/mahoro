use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use mahoro_common::constant::TunnelMode;
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;
use mahoro_dns::resolver::{DnsResolver, ResolverConfig};
use mahoro_net::dialer::{DialOptions, Dialer};
use mahoro_tls::ca::{
    build_root_store, build_server_config, calculate_fingerprint, default_crypto_provider,
};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::{TlsAcceptor, TlsConnector};

pub(super) fn new_tunnel(mode: TunnelMode) -> Arc<Tunnel> {
    Arc::new(Tunnel::new(
        mode,
        Arc::new(DnsResolver::new(ResolverConfig::default())),
        Arc::new(Dialer::new(DialOptions::default())),
        ConnectionManager::new(),
        None,
    ))
}

pub(super) struct OriginServer {
    pub(super) addr: SocketAddr,
    pub(super) cert_pem: String,
    pub(super) fingerprint: String,
    _task: tokio::task::JoinHandle<()>,
}

impl Drop for OriginServer {
    fn drop(&mut self) {
        self._task.abort();
    }
}

pub(super) async fn spawn_https_origin(sans: &[&str], body: &'static str) -> OriginServer {
    let cert_key = rcgen::generate_simple_self_signed(
        sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
    )
    .expect("generate self-signed origin cert");
    let cert_pem = cert_key.cert.pem();
    let key_pem = cert_key.signing_key.serialize_pem();
    let fingerprint = calculate_fingerprint(cert_key.cert.der().as_ref());
    let server_config = build_server_config(
        cert_pem.as_bytes(),
        key_pem.as_bytes(),
        vec![b"http/1.1".to_vec()],
    )
    .expect("build origin ServerConfig");
    let acceptor = TlsAcceptor::from(server_config);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind origin");
    let addr = listener.local_addr().unwrap();

    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = vec![0u8; 4096];
                let Ok(n) = tls.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = tls.write_all(response.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });

    OriginServer {
        addr,
        cert_pem,
        fingerprint,
        _task: task,
    }
}

fn tls_connector_trusting(ca_pem: &str) -> TlsConnector {
    let roots = build_root_store(true, &[ca_pem.to_owned()]).expect("build trust store");
    let mut config = ClientConfig::builder_with_provider(default_crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(config))
}

pub(super) async fn https_get<IO>(
    stream: IO,
    sni: &str,
    path: &str,
    trusted_ca_pem: &str,
) -> io::Result<(String, String)>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let connector = tls_connector_trusting(trusted_ca_pem);
    let server_name = ServerName::try_from(sni.to_owned()).expect("valid SNI");
    let mut tls = connector.connect(server_name, stream).await?;
    let peer_fp = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|cert| calculate_fingerprint(cert.as_ref()))
        .expect("server presented certificate");
    let req = format!("GET {path} HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n");
    tls.write_all(req.as_bytes()).await?;
    tls.flush().await?;
    let mut resp = Vec::new();
    let _ = tls.read_to_end(&mut resp).await?;
    Ok((peer_fp, String::from_utf8_lossy(&resp).into_owned()))
}
