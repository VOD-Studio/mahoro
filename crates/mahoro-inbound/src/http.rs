//! HTTP proxy listener supporting CONNECT and HTTP/1 forwarding through the tunnel.

pub(crate) mod forward;

use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use futures_util::future::BoxFuture;
use http_body_util::{BodyExt, Empty};
use hyper::body::{Body as _, Incoming};
use hyper::ext::ReasonPhrase;
use hyper::header::{self, HeaderName, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{HeaderMap, Method, Request, Response, StatusCode, Version};
use hyper_util::rt::TokioIo;
use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_core::tunnel::Tunnel;
use mahoro_net::auth::AuthStore;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};

use forward::{Body, ForwardClient, set_destination};

pub use crate::ProxyRoute as HttpRoute;

/// Handles an accepted HTTP connection from a default, standalone or mixed listener.
pub async fn handle_http_conn<IO>(
    stream: IO,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    inbound_name: &str,
    auth: Option<&AuthStore>,
    tunnel: Arc<Tunnel>,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    handle_http_route(
        stream,
        peer_addr,
        local_addr,
        inbound_name.into(),
        auth,
        tunnel,
    )
    .await
}

/// Handles an HTTP proxy connection with the named listener's routing overrides.
pub async fn handle_http_route<IO>(
    stream: IO,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    route: HttpRoute<'_>,
    auth: Option<&AuthStore>,
    tunnel: Arc<Tunnel>,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (executor, driver) = forward::executor();
    let proxy = Proxy {
        inbound: Metadata {
            network: Network::Tcp,
            inbound_type: InboundType::Http,
            src_ip: Some(peer_addr.ip().to_canonical()),
            src_port: peer_addr.port(),
            in_ip: Some(local_addr.ip().to_canonical()),
            in_port: local_addr.port(),
            raw_src_addr: Some(crate::canonical_socket_addr(peer_addr)),
            raw_dst_addr: Some(crate::canonical_socket_addr(local_addr)),
            in_name: route.name.to_owned(),
            special_proxy: route.proxy.to_owned(),
            special_rules: route.rule.to_owned(),
            ..Default::default()
        },
        tunnel,
        auth: auth.filter(|store| !store.is_empty()),
        session: Mutex::default(),
        executor,
    };
    let connection = async {
        http1::Builder::new()
            .auto_date_header(false)
            .title_case_headers(true)
            .max_buf_size(16 * 1024)
            .serve_connection(
                TokioIo::new(stream),
                service_fn(|request| async { Ok::<_, Infallible>(proxy.handle(request).await) }),
            )
            .with_upgrades()
            .await
            .map_err(io::Error::other)?;
        // Hyper 交出底层流后，原连接任务继续持有升级后的双向转发。
        let upgrade = proxy.session.lock().expect("session lock").upgrade.take();
        if let Some(upgrade) = upgrade {
            upgrade.await;
        }
        Ok(())
    };
    tokio::select! {
        result = connection => result,
        never = driver => match never {},
    }
}

struct Proxy<'a> {
    inbound: Metadata,
    tunnel: Arc<Tunnel>,
    auth: Option<&'a AuthStore>,
    session: Mutex<Session>,
    executor: forward::Executor,
}

#[derive(Default)]
struct Session {
    authenticated: bool,
    forward_client: Option<(String, ForwardClient)>,
    upgrade: Option<BoxFuture<'static, ()>>,
}

impl Proxy<'_> {
    async fn handle(&self, mut request: Request<Incoming>) -> Response<Body> {
        let version = request.version();
        let keep_alive = header_matches(request.headers(), "proxy-connection", "keep-alive");
        let user = match self.authenticate(request.headers()) {
            Ok(user) => user,
            Err(status) => return error_response(version, status, keep_alive),
        };
        if request.method() == Method::CONNECT {
            return self.connect(request, user);
        }
        let is_upgrade = connection_names(request.headers()).any(|name| name == header::UPGRADE);
        // Only absolute HTTP(S) addresses identify an origin for a forward proxy.
        let uri = request.uri();
        let Some(authority) = uri
            .authority()
            .filter(|_| matches!(uri.scheme_str(), Some("http" | "https")))
        else {
            return error_response(version, StatusCode::BAD_REQUEST, keep_alive);
        };
        let host_header = if authority.port_u16() == Some(80) {
            authority.host()
        } else {
            authority
                .as_str()
                .rsplit_once('@')
                .map_or(authority.as_str(), |(_, host)| host)
        };
        let host = HeaderValue::from_str(host_header).expect("authority is a valid header value");
        let upgrade = is_upgrade.then(|| hyper::upgrade::on(&mut request));
        prepare_request(request.headers_mut(), host, is_upgrade);

        let client = self.forward_client(user);
        match client.request(request.map(BodyExt::boxed_unsync)).await {
            Ok(mut response) => {
                if let Some(downstream) = upgrade
                    && response.status() == StatusCode::SWITCHING_PROTOCOLS
                {
                    let upstream = hyper::upgrade::on(&mut response);
                    strip_proxy_headers(response.headers_mut());
                    self.upgrade(async move {
                        if let Ok((client, server)) = tokio::try_join!(downstream, upstream) {
                            let _ = copy_bidirectional(
                                &mut TokioIo::new(client),
                                &mut TokioIo::new(server),
                            )
                            .await;
                        }
                    });
                    return response.map(BodyExt::boxed_unsync);
                }

                let origin_closed = header_matches(response.headers(), header::CONNECTION, "close")
                    || (response.version() == Version::HTTP_10
                        && !header_matches(response.headers(), header::CONNECTION, "keep-alive"));
                let has_length = response
                    .body()
                    .size_hint()
                    .exact()
                    .is_some_and(|length| length > 0);
                strip_hop_headers(response.headers_mut());
                response_connection(
                    response.headers_mut(),
                    keep_alive && (has_length || !origin_closed),
                );
                response.map(BodyExt::boxed_unsync)
            }
            Err(_) => error_response(version, StatusCode::BAD_GATEWAY, keep_alive),
        }
    }

    fn upgrade(&self, relay: impl Future<Output = ()> + Send + 'static) {
        self.session.lock().expect("session lock").upgrade = Some(Box::pin(relay));
    }

    fn authenticate(&self, headers: &HeaderMap) -> Result<String, StatusCode> {
        let encoded = headers
            .get(header::PROXY_AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(basic_credentials);
        let credentials = encoded.and_then(decode_basic_credentials);
        let Some(auth) = self.auth else {
            return Ok(credentials.map(|(user, _)| user).unwrap_or_default());
        };
        let mut session = self.session.lock().expect("session lock");
        if encoded.is_none_or(str::is_empty) {
            return session
                .authenticated
                .then(String::new)
                .ok_or(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        }
        let (user, _password) = credentials
            .filter(|(user, password)| auth.verify(user, password))
            .ok_or(StatusCode::FORBIDDEN)?;
        session.authenticated = true;
        Ok(user)
    }

    fn forward_client(&self, user: String) -> ForwardClient {
        let mut session = self.session.lock().expect("session lock");
        if let Some((name, client)) = &session.forward_client
            && name == &user
        {
            return client.clone();
        }
        // An upstream pool belongs to one identity so changing users reruns routing.
        let mut metadata = self.inbound.clone();
        metadata.in_user.clone_from(&user);
        let client = forward::client(self.tunnel.clone(), metadata, self.executor.clone());
        session.forward_client = Some((user, client.clone()));
        client
    }

    fn connect(&self, mut request: Request<Incoming>, user: String) -> Response<Body> {
        let Some(authority) = request.uri().authority() else {
            return error_response(request.version(), StatusCode::BAD_REQUEST, false);
        };
        let host = authority.host().trim_matches(['[', ']']);
        let mut metadata = self.inbound.clone();
        metadata.inbound_type = InboundType::Https;
        metadata.in_user = user;
        set_destination(&mut metadata, host, authority.port_u16().unwrap_or(80));
        let tunnel = self.tunnel.clone();
        let upgrade = hyper::upgrade::on(&mut request);
        self.upgrade(async move {
            if let Ok(stream) = upgrade.await {
                match stream.downcast::<TokioIo<TcpStream>>() {
                    Ok(parts) if parts.read_buf.is_empty() => {
                        let _ = tunnel
                            .handle_tcp_stream(parts.io.into_inner(), metadata)
                            .await;
                    }
                    Ok(parts) => {
                        let _ = tunnel
                            .handle_tcp(
                                PrefixedStream {
                                    prefix: parts.read_buf,
                                    inner: parts.io.into_inner(),
                                },
                                metadata,
                            )
                            .await;
                    }
                    Err(stream) => {
                        let _ = tunnel.handle_tcp(TokioIo::new(stream), metadata).await;
                    }
                }
            }
        });
        let mut response = empty_response(request.version(), StatusCode::OK);
        response
            .extensions_mut()
            .insert(ReasonPhrase::from_static(b"Connection established"));
        response
    }
}

struct PrefixedStream<IO> {
    prefix: hyper::body::Bytes,
    inner: IO,
}

impl<IO: AsyncRead + Unpin> AsyncRead for PrefixedStream<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = buf.remaining().min(self.prefix.len());
            let head = self.prefix.split_to(n);
            buf.put_slice(&head);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn basic_credentials(header: &str) -> Option<&str> {
    let (prefix, encoded) = header.split_at_checked(6)?;
    prefix.eq_ignore_ascii_case("Basic ").then_some(encoded)
}

fn decode_basic_credentials(encoded: &str) -> Option<(String, String)> {
    let bytes = BASE64_STD.decode(encoded).ok()?;
    let decoded = String::from_utf8(bytes).ok()?;
    let (user, pass) = decoded.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

fn header_matches(headers: &HeaderMap, name: impl header::AsHeaderName, value: &str) -> bool {
    headers
        .get(name)
        .and_then(|header| header.to_str().ok())
        .is_some_and(|header| header.eq_ignore_ascii_case(value))
}

fn connection_names(headers: &HeaderMap) -> impl Iterator<Item = HeaderName> + '_ {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
}

fn prepare_request(headers: &mut HeaderMap, host: HeaderValue, upgrade: bool) {
    if upgrade {
        strip_proxy_headers(headers);
    } else {
        strip_hop_headers(headers);
    }
    headers.insert(header::HOST, host);
    headers
        .entry(header::USER_AGENT)
        .or_insert(HeaderValue::from_static("Go-http-client/1.1"));
}

fn strip_proxy_headers(headers: &mut HeaderMap) {
    headers.remove(header::PROXY_AUTHORIZATION);
    headers.remove(header::PROXY_AUTHENTICATE);
    headers.remove("proxy-connection");
}

pub(crate) fn strip_hop_headers(headers: &mut HeaderMap) {
    let nominated: Vec<_> = connection_names(headers).collect();
    for name in nominated {
        headers.remove(name);
    }
    strip_proxy_headers(headers);
    for name in [
        header::CONNECTION,
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
        HeaderName::from_static("keep-alive"),
    ] {
        headers.remove(name);
    }
}

fn response_connection(headers: &mut HeaderMap, keep_alive: bool) {
    if keep_alive {
        headers.insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
        headers.insert("keep-alive", HeaderValue::from_static("timeout=4"));
        headers.insert("proxy-connection", HeaderValue::from_static("keep-alive"));
    } else {
        headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
}

fn empty_response(version: Version, status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Empty::new().map_err(|never| match never {}).boxed_unsync());
    *response.version_mut() = version;
    *response.status_mut() = status;
    response
}

fn error_response(version: Version, status: StatusCode, keep_alive: bool) -> Response<Body> {
    let mut response = empty_response(version, status);
    let headers = response.headers_mut();
    headers.insert(
        header::CONNECTION,
        HeaderValue::from_static(if keep_alive { "keep-alive" } else { "close" }),
    );
    if keep_alive {
        headers.insert("keep-alive", HeaderValue::from_static("timeout=4"));
    }
    if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        headers.insert(
            header::PROXY_AUTHENTICATE,
            HeaderValue::from_static("Basic"),
        );
    }
    if keep_alive {
        headers.insert("proxy-connection", HeaderValue::from_static("keep-alive"));
    }
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    response
}

/// Standalone HTTP proxy listener (`port:`).
pub struct HttpListener {
    listener: TcpListener,
    local_addr: SocketAddr,
    name: String,
    auth: Option<Arc<AuthStore>>,
    tunnel: Arc<Tunnel>,
}

impl HttpListener {
    /// Binds a new HTTP proxy listener on `bind_addr`.
    pub async fn bind(
        bind_addr: SocketAddr,
        name: String,
        auth: Option<Arc<AuthStore>>,
        tunnel: Arc<Tunnel>,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
            name,
            auth,
            tunnel,
        })
    }

    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// 启动监听，返回可等待关闭的句柄。
    #[cfg(feature = "embed")]
    pub fn start(self) -> crate::ListenerHandle {
        crate::ListenerHandle::start(self.serve())
    }

    /// Runs the accept loop until the listener is dropped or cancelled.
    pub async fn serve(self) -> io::Result<()> {
        let mut listener = mahoro_net::listener::TcpAcceptor::new(self.listener);
        crate::listener::serve(async {
            loop {
                let (stream, peer) = listener.accept().await?;
                let tunnel = Arc::clone(&self.tunnel);
                let auth = self.auth.clone();
                let local_addr = self.local_addr;
                let name = self.name.clone();
                crate::listener::spawn_connection(&self.tunnel, InboundType::Http, async move {
                    let _ =
                        handle_http_conn(stream, peer, local_addr, &name, auth.as_deref(), tunnel)
                            .await;
                });
            }
        })
        .await
    }
}
