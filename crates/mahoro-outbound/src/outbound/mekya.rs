use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::Uri;
use http_body_util::Full;
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use mahoro_common::metadata::Metadata;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_net::dialer::DEFAULT_TCP_TIMEOUT;
use mahoro_tls::client::TlsClientOptions;
use mahoro_transport::mekya::ClientOptions;
use mahoro_transport::mkcp;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tower_service::Service;

use super::{ClientKeyFiles, StreamTls, TlsLayer, VmessAdapter, dial_server_with_alpn};
use crate::adapter::{BoxedStream, DialContext, PooledDialContext, with_remote_ip};

pub(super) struct Client {
    options: ClientOptions,
    config: mkcp::Config,
    h2_pool_size: usize,
    pool: Mutex<Option<Arc<HttpPool>>>,
}

impl fmt::Debug for Client {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MekyaClient")
            .field("h2_pool_size", &self.h2_pool_size)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Client {
    pub(super) fn decode(
        fields: &StructureDecoder<'_>,
        server: &str,
        port: u16,
    ) -> Result<Self, String> {
        let empty = Default::default();
        let options = match fields.get("mekya-opts") {
            None | Some(DynValue::Null) => &empty,
            Some(DynValue::Map(options)) => options,
            Some(_) => return Err("'mekya-opts' is not a map".to_owned()),
        };
        let options = StructureDecoder::new_proxy_or_inbound(options);
        let integer = |key| {
            options
                .get_i64_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| format!("mekya-opts: {error}"))
        };
        let duration = |key| integer(key).map(|value| Duration::from_millis(value.max(0) as u64));
        let size =
            |key| integer(key).map(|value| usize::try_from(value.max(0)).unwrap_or(usize::MAX));
        for key in [
            "max-write-size",
            "max-write-duration-ms",
            "max-simultaneous-write-connection",
            "packet-writing-buffer",
        ] {
            integer(key)?;
        }
        let config = match options.get("kcp") {
            None | Some(DynValue::Null) => mkcp::Config::default(),
            Some(DynValue::Map(kcp)) => {
                mkcp::Config::decode(&StructureDecoder::new_proxy_or_inbound(kcp))
                    .map_err(|error| format!("mekya-opts.kcp: {error}"))?
            }
            Some(_) => return Err("'mekya-opts.kcp' is not a map".to_owned()),
        };
        config.validate().map_err(|error| error.to_string())?;
        let url = options
            .get_string_opt("url")
            .map_err(|error| format!("mekya-opts: {error}"))?
            .filter(|url| !url.is_empty())
            .unwrap_or_else(|| {
                let address = Metadata {
                    host: server.to_owned(),
                    dst_port: port,
                    ..Default::default()
                };
                format!("https://{}", address.remote_address())
            });
        Ok(Self {
            options: ClientOptions {
                url: normalize_url(&url)?,
                polling_interval: duration("polling-interval-initial")?,
                write_delay: duration("max-write-delay")?,
                max_request_size: size("max-request-size")?,
            },
            config,
            h2_pool_size: size("h2-pool-size")?.max(1),
            pool: Mutex::new(None),
        })
    }

    pub(super) fn connect(
        &self,
        adapter: &VmessAdapter,
        ctx: &DialContext,
    ) -> io::Result<BoxedStream> {
        let pool = if ctx.enrollment.is_some() {
            self.new_pool(adapter, ctx)
        } else {
            let mut cached = self.pool.lock().unwrap_or_else(|error| error.into_inner());
            if let Some(pool) = cached
                .as_ref()
                .filter(|pool| pool.connector.route.matches(ctx))
            {
                pool.clone()
            } else {
                let pool = self.new_pool(adapter, ctx);
                *cached = Some(pool.clone());
                pool
            }
        };
        let peer = *pool
            .connector
            .peer
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let address = SocketAddr::new(
            peer.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            adapter.port,
        );
        let stream = self
            .options
            .connect(address, &self.config, move |request| {
                let response = pool.client().request(request.map(Full::new));
                async move { response.await.map_err(io::Error::other) }
            })?;
        Ok(with_remote_ip(Box::new(stream), peer))
    }

    fn new_pool(&self, adapter: &VmessAdapter, ctx: &DialContext) -> Arc<HttpPool> {
        Arc::new(HttpPool {
            connector: Connector {
                route: PooledDialContext::new(ctx),
                server: Arc::from(adapter.server.as_str()),
                port: adapter.port,
                tls: adapter.tls.as_ref().map(|options| {
                    Arc::new(CarrierTls {
                        options: options.clone(),
                        layer: adapter.tls_layer.clone(),
                        files: adapter.client_key_files.clone(),
                    })
                }),
                peer: Arc::new(Mutex::new(adapter.server.parse().ok())),
                h2: Arc::new(AtomicBool::new(true)),
            },
            clients: Mutex::new(HashMap::new()),
            next: AtomicUsize::new(0),
            h2_pool_size: self.h2_pool_size,
        })
    }
}

fn normalize_url(url: &str) -> Result<Uri, String> {
    let url = url.split('#').next().unwrap_or_default();
    let endpoint = if let Some(endpoint) = url.strip_prefix("//") {
        endpoint
    } else {
        let Some((scheme, rest)) = url.split_once(':') else {
            return Err("mekya: empty url host".to_owned());
        };
        if !scheme.eq_ignore_ascii_case("https") {
            let scheme = scheme.to_ascii_lowercase();
            return Err(format!("mekya: unsupported url scheme {scheme:?}"));
        }
        rest.strip_prefix("//").unwrap_or_default()
    };
    if endpoint.is_empty() || endpoint.starts_with(['/', '?']) {
        return Err("mekya: empty url host".to_owned());
    }
    let url: Uri = format!("https://{endpoint}")
        .parse()
        .map_err(|error| format!("mekya: {error}"))?;
    if url.host().is_none_or(str::is_empty) {
        return Err("mekya: empty url host".to_owned());
    }
    Ok(url)
}

struct CarrierTls {
    options: TlsClientOptions,
    layer: Arc<TlsLayer>,
    files: Option<ClientKeyFiles>,
}

struct HttpPool {
    connector: Connector,
    clients: Mutex<HashMap<usize, HyperClient<Connector, Full<Bytes>>>>,
    next: AtomicUsize,
    h2_pool_size: usize,
}

impl HttpPool {
    fn client(&self) -> HyperClient<Connector, Full<Bytes>> {
        let index = if self.connector.h2.load(Ordering::Relaxed) {
            self.next.fetch_add(1, Ordering::Relaxed) % self.h2_pool_size
        } else {
            0
        };
        self.clients
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .entry(index)
            .or_insert_with(|| {
                HyperClient::builder(TokioExecutor::new())
                    .pool_timer(TokioTimer::new())
                    .build(self.connector.clone())
            })
            .clone()
    }
}

#[derive(Clone)]
struct Connector {
    route: PooledDialContext,
    server: Arc<str>,
    port: u16,
    tls: Option<Arc<CarrierTls>>,
    h2: Arc<AtomicBool>,
    peer: Arc<Mutex<Option<IpAddr>>>,
}

impl Service<Uri> for Connector {
    type Response = TokioIo<HttpConnection>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _url: Uri) -> Self::Future {
        let connector = self.clone();
        Box::pin(async move {
            let options = match &connector.tls {
                Some(tls) => {
                    Some(ClientKeyFiles::tls_options(&tls.options, tls.files.as_ref()).await?)
                }
                None => None,
            };
            let tls = connector
                .tls
                .as_ref()
                .zip(options.as_deref())
                .map(|(tls, options)| StreamTls {
                    options,
                    layer: &tls.layer,
                });
            let transport = tokio::time::timeout(
                DEFAULT_TCP_TIMEOUT,
                dial_server_with_alpn(
                    &connector.server,
                    connector.port,
                    tls,
                    false,
                    &connector.route.context(),
                ),
            )
            .await??;
            let h2 = transport.tls_h2.unwrap_or(true);
            connector.h2.store(h2, Ordering::Relaxed);
            if let Some(peer) = transport.peer {
                *connector
                    .peer
                    .lock()
                    .unwrap_or_else(|error| error.into_inner()) = Some(peer);
            }
            Ok(TokioIo::new(HttpConnection {
                stream: transport.stream,
                h2,
            }))
        })
    }
}

struct HttpConnection {
    stream: BoxedStream,
    h2: bool,
}

impl Connection for HttpConnection {
    fn connected(&self) -> Connected {
        let connection = Connected::new();
        if self.h2 {
            connection.negotiated_h2()
        } else {
            connection
        }
    }
}

impl AsyncRead for HttpConnection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buffer)
    }
}

impl AsyncWrite for HttpConnection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
