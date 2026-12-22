use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::future::BoxFuture;
use futures_util::stream::{FuturesUnordered, StreamExt};
use http_body_util::combinators::UnsyncBoxBody;
use hyper::Uri;
use hyper::body::Bytes;
use hyper::rt::Executor as _;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioIo, TokioTimer};
use mahoro_common::metadata::Metadata;
use mahoro_core::inner;
use mahoro_core::tunnel::Tunnel;
use mahoro_tls::ca::default_crypto_provider;
use mahoro_transport::http_connection::HttpConnection;
use mahoro_transport::sing_mux::MuxStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tower_service::Service;

pub(super) type Body = UnsyncBoxBody<Bytes, hyper::Error>;
pub(super) type ForwardClient = Client<TunnelConnector, Body>;

// 连接池、Hyper 驱动和路由管道都由下游连接轮询，断开时一起释放。
#[derive(Clone)]
pub(super) struct Executor(mpsc::UnboundedSender<BoxFuture<'static, ()>>);

impl<F: Future<Output = ()> + Send + 'static> hyper::rt::Executor<F> for Executor {
    fn execute(&self, task: F) {
        let _ = self.0.send(Box::pin(task));
    }
}

pub(super) fn executor() -> (Executor, impl Future<Output = std::convert::Infallible>) {
    let (tx, mut rx) = mpsc::unbounded_channel();
    (Executor(tx), async move {
        let mut tasks = FuturesUnordered::new();
        loop {
            tokio::select! {
                Some(task) = rx.recv() => tasks.push(task),
                _ = tasks.next(), if !tasks.is_empty() => {},
            }
        }
    })
}

pub(super) fn client(tunnel: Arc<Tunnel>, inbound: Metadata, executor: Executor) -> ForwardClient {
    Client::builder(executor.clone())
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(Duration::from_secs(90))
        .pool_max_idle_per_host(2)
        .build(TunnelConnector {
            tunnel,
            target: Target::Inbound(Arc::new(inbound), executor),
        })
}

#[derive(Clone)]
pub(crate) struct TunnelConnector {
    tunnel: Arc<Tunnel>,
    target: Target,
}

#[derive(Clone)]
enum Target {
    // Client clones share the routing template. Only an actual dial needs a copy.
    Inbound(Arc<Metadata>, Executor),
    Fixed(Uri, TlsConnector),
}

impl TunnelConnector {
    pub(crate) fn fixed(tunnel: Arc<Tunnel>, target: Uri, tls: TlsConnector) -> Self {
        Self {
            tunnel,
            target: Target::Fixed(target, tls),
        }
    }
}

impl Service<Uri> for TunnelConnector {
    type Response = TokioIo<HttpConnection<Box<dyn MuxStream>>>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let tunnel = self.tunnel.clone();
        let target = self.target.clone();
        Box::pin(async move {
            let uri = match &target {
                Target::Fixed(target, _) => target,
                Target::Inbound(..) => &uri,
            };
            let secure = uri.scheme_str() == Some("https");
            let host = uri
                .host()
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "missing upstream host")
                })?
                .trim_matches(['[', ']']);
            let port = uri.port_u16().unwrap_or(if secure { 443 } else { 80 });
            let client = match &target {
                Target::Inbound(template, executor) => {
                    let mut metadata = (**template).clone();
                    set_destination(&mut metadata, host, port);
                    let (client, relay) = tokio::io::duplex(32 * 1024);
                    executor.execute(async move {
                        let _ = tunnel.handle_tcp(relay, metadata).await;
                    });
                    client
                }
                Target::Fixed(..) => inner::connect_tcp(&tunnel, host, port, ""),
            };
            let (stream, h2): (Box<dyn MuxStream>, bool) = if secure {
                let name = ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
                let connector = match &target {
                    Target::Fixed(_, tls) => tls,
                    Target::Inbound(..) => tls_connector()?,
                };
                let handshake = connector.connect(name, client);
                let stream = tokio::time::timeout(Duration::from_secs(10), handshake).await??;
                let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
                (Box::new(stream), h2)
            } else {
                (Box::new(client), false)
            };
            Ok(TokioIo::new(HttpConnection::new(stream, h2)))
        })
    }
}

pub(super) fn set_destination(metadata: &mut Metadata, host: &str, port: u16) {
    let host = host.trim_end_matches('.');
    metadata.dst_port = port;
    metadata.dst_ip = host.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
    if metadata.dst_ip.is_none() {
        metadata.host = host.to_owned();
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
