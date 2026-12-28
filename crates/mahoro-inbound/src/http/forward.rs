use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use futures_util::future::BoxFuture;
use futures_util::stream::{FuturesUnordered, StreamExt};
use http::uri::Authority;
use http_body_util::BodyExt;
use http_body_util::combinators::UnsyncBoxBody;
use hyper::Uri;
use hyper::body::{Body as HttpBody, Bytes, Frame, Incoming, SizeHint};
use hyper::rt::Executor as _;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioIo;
use lru::LruCache;
use mahoro_common::metadata::Metadata;
use mahoro_core::inner;
use mahoro_core::tunnel::Tunnel;
use mahoro_tls::ca::default_crypto_provider;
use mahoro_transport::http_connection::HttpConnection;
use mahoro_transport::sing_mux::MuxStream;
use tokio::sync::{Notify, mpsc};
use tokio::time::{Instant, sleep_until};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tower_service::Service;

pub(super) type Body = UnsyncBoxBody<Bytes, hyper::Error>;
type ForwardClient = Client<TunnelConnector, Body>;
type Origin = (bool, Authority);

// Like Mihomo's HTTP transport: 100 idle connections in total, not per host.
const MAX_IDLE: NonZeroUsize = NonZeroUsize::new(100).unwrap();
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);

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

// A downstream HTTP/1 connection services requests serially. Each idle origin
// needs at most one transport. Active responses and upgrades are never evicted.
pub(super) struct Pool {
    tunnel: Arc<Tunnel>,
    executor: Executor,
    state: Mutex<State>,
    ready: Notify,
}

struct State {
    template: Arc<Metadata>,
    idle: LruCache<Origin, (Instant, ForwardClient)>,
}

impl Pool {
    pub(super) fn new(tunnel: Arc<Tunnel>, inbound: &Metadata, executor: Executor) -> Arc<Self> {
        let pool = Arc::new(Self {
            tunnel,
            executor,
            state: Mutex::new(State {
                template: Arc::new(inbound.clone()),
                idle: LruCache::new(MAX_IDLE),
            }),
            ready: Notify::new(),
        });
        pool.executor.execute(pool.clone().expire());
        pool
    }

    pub(super) fn checkout(self: &Arc<Self>, user: String, origin: Origin) -> Checkout {
        let mut state = self.state.lock().expect("forward pool");
        if state.template.in_user != user {
            state.idle.clear();
            Arc::make_mut(&mut state.template).in_user = user;
        }
        let template = state.template.clone();
        let cached = state.idle.pop(&origin);
        drop(state);
        let inner = match cached {
            Some((deadline, client)) if deadline > Instant::now() => client,
            _ => Client::builder(self.executor.clone())
                .pool_idle_timeout(None)
                .pool_max_idle_per_host(1)
                .build(TunnelConnector {
                    tunnel: self.tunnel.clone(),
                    target: Target::Inbound(template.clone(), self.executor.clone()),
                }),
        };
        Checkout {
            pool: self.clone(),
            template,
            origin,
            inner,
        }
    }

    // One deadline per downstream, not one polling interval per origin.
    // Inserting an entry can only move the oldest deadline later.
    async fn expire(self: Arc<Self>) {
        loop {
            let deadline = {
                let mut state = self.state.lock().expect("forward pool");
                let now = Instant::now();
                while let Some((_, (deadline, _))) = state.idle.peek_lru() {
                    if *deadline > now {
                        break;
                    }
                    state.idle.pop_lru();
                }
                state.idle.peek_lru().map(|(_, (deadline, _))| *deadline)
            };
            match deadline {
                Some(deadline) => sleep_until(deadline).await,
                None => self.ready.notified().await,
            }
        }
    }
}

pub(super) struct Checkout {
    pool: Arc<Pool>,
    template: Arc<Metadata>,
    origin: Origin,
    pub(super) inner: ForwardClient,
}

impl Checkout {
    fn recycle(self) {
        let mut state = self.pool.state.lock().expect("forward pool");
        if Arc::ptr_eq(&state.template, &self.template) {
            let wake = state.idle.is_empty();
            state
                .idle
                .put(self.origin, (Instant::now() + IDLE_TIMEOUT, self.inner));
            if wake {
                self.pool.ready.notify_one();
            }
        }
    }

    pub(super) fn recycle_after(self, body: Incoming) -> Body {
        if body.is_end_stream() {
            self.recycle();
            return body.boxed_unsync();
        }
        ForwardBody {
            body,
            checkout: Some(self),
        }
        .boxed_unsync()
    }
}

struct ForwardBody {
    body: Incoming,
    checkout: Option<Checkout>,
}

impl HttpBody for ForwardBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let frame = ready!(Pin::new(&mut self.body).poll_frame(cx));
        let complete = match &frame {
            None => true,
            Some(Ok(frame)) => frame.is_trailers() || self.body.is_end_stream(),
            Some(Err(_)) => false,
        };
        if complete && let Some(checkout) = self.checkout.take() {
            checkout.recycle();
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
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
                    let (client, relay) = inner::scoped_tcp_relay(tunnel, metadata);
                    executor.execute(relay);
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
