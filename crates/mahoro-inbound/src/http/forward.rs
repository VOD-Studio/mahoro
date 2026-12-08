use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};
use std::time::Duration;

use http_body_util::combinators::UnsyncBoxBody;
use hyper::Uri;
use hyper::body::Bytes;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use mahoro_common::metadata::Metadata;
use mahoro_core::tunnel::Tunnel;
use mahoro_tls::ca::default_crypto_provider;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tower_service::Service;

pub(super) type Body = UnsyncBoxBody<Bytes, hyper::Error>;
pub(super) type ForwardClient = Client<TunnelConnector, Body>;

pub(super) fn client(tunnel: Arc<Tunnel>, inbound: Metadata) -> ForwardClient {
    Client::builder(TokioExecutor::new())
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(Duration::from_secs(90))
        .pool_max_idle_per_host(2)
        .build(TunnelConnector { tunnel, inbound })
}

#[derive(Clone)]
pub(super) struct TunnelConnector {
    tunnel: Arc<Tunnel>,
    inbound: Metadata,
}

impl Service<Uri> for TunnelConnector {
    type Response = TokioIo<TunnelIo>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let mut metadata = self.inbound.clone();
        let tunnel = self.tunnel.clone();
        Box::pin(async move {
            let secure = uri.scheme_str() == Some("https");
            let host = uri
                .host()
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "missing upstream host")
                })?
                .trim_matches(['[', ']']);
            set_destination(
                &mut metadata,
                host,
                uri.port_u16().unwrap_or(if secure { 443 } else { 80 }),
            );
            let (client, server) = tokio::io::duplex(32 * 1024);
            tokio::spawn(async move {
                let _ = tunnel.handle_tcp(server, metadata).await;
            });
            let stream: Box<dyn Transport> = if secure {
                let name = ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
                let handshake = tls_connector()?.connect(name, client);
                Box::new(tokio::time::timeout(Duration::from_secs(10), handshake).await??)
            } else {
                Box::new(client)
            };
            Ok(TokioIo::new(TunnelIo(stream)))
        })
    }
}

pub(super) fn set_destination(metadata: &mut Metadata, host: &str, port: u16) {
    metadata.dst_port = port;
    metadata.dst_ip = host.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
    if metadata.dst_ip.is_none() {
        metadata.host = host.trim_end_matches('.').to_owned();
    } else {
        metadata.host.clear();
    }
}

fn tls_connector() -> io::Result<&'static TlsConnector> {
    static CONNECTOR: LazyLock<Result<TlsConnector, String>> = LazyLock::new(|| {
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        let config = ClientConfig::builder_with_provider(default_crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(|error| error.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(TlsConnector::from(Arc::new(config)))
    });
    CONNECTOR
        .as_ref()
        .map_err(|error| io::Error::other(error.clone()))
}

trait Transport: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Transport for T {}

pub(super) struct TunnelIo(Box<dyn Transport>);

impl Connection for TunnelIo {
    fn connected(&self) -> Connected {
        Connected::new()
    }
}

impl AsyncRead for TunnelIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for TunnelIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
