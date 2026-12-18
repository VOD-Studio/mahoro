//! HTTP/1 upgrades for proxy listeners.

use std::collections::HashSet;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, NO_PAD};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{
    ALLOW, CONNECTION, CONTENT_TYPE, HOST, HeaderValue, LOCATION, SEC_WEBSOCKET_ACCEPT,
    SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_PROTOCOL, UPGRADE, X_CONTENT_TYPE_OPTIONS,
};
use hyper::http::uri::Authority;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use mahoro_common::http_path::escape_path;
use mahoro_transport::grpc;
use mahoro_transport::sing_mux::MuxStream;
use mahoro_transport::ws::{WsStream, compute_mihomo_ws_accept};
use percent_encoding::percent_decode_str;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::timeout;

use crate::brutal::Carrier;
use crate::{CurrentTunnel, PrefixedStream, ProxyConnection, ProxyRoute};

pub struct ProxyHttpOptions<'a> {
    pub websocket_path: &'a str,
    pub grpc_service: &'a str,
}

pub(crate) trait HttpListener: Send + Sync + 'static {
    fn grpc_carrier() -> Carrier {
        Carrier::grpc()
    }

    fn handle_stream(
        &self,
        stream: impl MuxStream,
        connection: ProxyConnection,
        route: ProxyRoute<'_>,
        current_tunnel: CurrentTunnel,
    ) -> impl Future<Output = io::Result<()>> + Send;
}

trait DynHttpListener: Send + Sync + 'static {
    fn grpc_carrier(&self) -> Carrier;

    fn handle_stream_boxed<'a>(
        &'a self,
        stream: &'a mut dyn MuxStream,
        connection: ProxyConnection,
        route: ProxyRoute<'a>,
        current_tunnel: CurrentTunnel,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;
}

impl<L: HttpListener> DynHttpListener for L {
    fn grpc_carrier(&self) -> Carrier {
        L::grpc_carrier()
    }

    fn handle_stream_boxed<'a>(
        &'a self,
        stream: &'a mut dyn MuxStream,
        connection: ProxyConnection,
        route: ProxyRoute<'a>,
        current_tunnel: CurrentTunnel,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(self.handle_stream(stream, connection, route, current_tunnel))
    }
}

// A single HTTP connection can carry several Gun requests. Resolve the current
// tunnel for each logical stream, including requests after a routing reload.
struct GunService {
    listener: Arc<dyn DynHttpListener>,
    connection: ProxyConnection,
    current_tunnel: CurrentTunnel,
    name: Box<str>,
    rule: Box<str>,
    proxy: Box<str>,
}

impl GunService {
    fn new(
        listener: &Arc<dyn DynHttpListener>,
        mut connection: ProxyConnection,
        route: ProxyRoute<'_>,
        current_tunnel: CurrentTunnel,
    ) -> Arc<Self> {
        connection.brutal = listener.grpc_carrier();
        Arc::new(Self {
            listener: listener.clone(),
            connection,
            current_tunnel,
            name: route.name.into(),
            rule: route.rule.into(),
            proxy: route.proxy.into(),
        })
    }

    async fn handle(self: Arc<Self>, mut stream: impl MuxStream) {
        let route = ProxyRoute {
            name: &self.name,
            rule: &self.rule,
            proxy: &self.proxy,
        };
        let _ = self
            .listener
            .handle_stream_boxed(
                &mut stream,
                self.connection.clone(),
                route,
                self.current_tunnel.clone(),
            )
            .await;
    }
}

pub(crate) async fn serve_grpc<L: HttpListener>(
    listener: &Arc<L>,
    mut io: impl MuxStream,
    connection: ProxyConnection,
    route: ProxyRoute<'_>,
    current_tunnel: CurrentTunnel,
    options: ProxyHttpOptions<'_>,
) -> io::Result<()> {
    let listener: Arc<dyn DynHttpListener> = listener.clone();
    serve_grpc_inner(
        &listener,
        &mut io,
        connection,
        route,
        current_tunnel,
        options,
    )
    .await
}

async fn serve_grpc_inner(
    listener: &Arc<dyn DynHttpListener>,
    io: &mut dyn MuxStream,
    connection: ProxyConnection,
    route: ProxyRoute<'_>,
    current_tunnel: CurrentTunnel,
    options: ProxyHttpOptions<'_>,
) -> io::Result<()> {
    let websocket = (!options.websocket_path.is_empty())
        .then(|| Pattern::parse(options.websocket_path))
        .transpose()?;
    let http2_alpn = connection.http2_alpn;
    let service = GunService::new(listener, connection, route, current_tunnel);
    grpc::serve_grpc_with_fallback(
        io,
        options.grpc_service,
        http2_alpn,
        |stream| service.clone().handle(stream),
        |request| Some(respond_http2(request, websocket.as_ref())),
    )
    .await
}

type UpgradedStream = PrefixedStream<Box<dyn MuxStream>>;

pub(crate) enum ProxyUpgrade {
    Raw(UpgradedStream),
    Framed(PrefixedStream<WsStream<UpgradedStream>>),
}

impl ProxyUpgrade {
    pub(crate) async fn finish(&mut self) {
        if let Self::Framed(stream) = self {
            let _ = timeout(Duration::from_secs(5), stream.shutdown()).await;
        }
    }
}

impl AsyncRead for ProxyUpgrade {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Raw(stream) => Pin::new(stream).poll_read(cx, buffer),
            Self::Framed(stream) => Pin::new(stream).poll_read(cx, buffer),
        }
    }
}

impl AsyncWrite for ProxyUpgrade {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Raw(stream) => Pin::new(stream).poll_write(cx, data),
            Self::Framed(stream) => Pin::new(stream).poll_write(cx, data),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Raw(stream) => Pin::new(stream).poll_flush(cx),
            Self::Framed(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Raw(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Framed(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

pub(crate) async fn serve<L: HttpListener>(
    listener: &Arc<L>,
    io: impl MuxStream + 'static,
    connection: ProxyConnection,
    route: ProxyRoute<'_>,
    current_tunnel: CurrentTunnel,
    options: ProxyHttpOptions<'_>,
) -> io::Result<()> {
    let listener: Arc<dyn DynHttpListener> = listener.clone();
    serve_inner(
        &listener,
        Box::new(io),
        connection,
        route,
        current_tunnel,
        options,
    )
    .await
}

async fn serve_inner(
    listener: &Arc<dyn DynHttpListener>,
    mut io: Box<dyn MuxStream>,
    connection: ProxyConnection,
    route: ProxyRoute<'_>,
    current_tunnel: CurrentTunnel,
    options: ProxyHttpOptions<'_>,
) -> io::Result<()> {
    let (h2, prefix) = if options.websocket_path.is_empty() {
        (true, Vec::new())
    } else if options.grpc_service.is_empty() {
        (false, Vec::new())
    } else if connection.http2_alpn {
        (true, Vec::new())
    } else {
        grpc::peek_http2(&mut io).await?
    };
    let mut stream = PrefixedStream::new(prefix, io);
    if h2 {
        return serve_grpc_inner(
            listener,
            &mut stream,
            connection,
            route,
            current_tunnel,
            options,
        )
        .await;
    }
    let websocket = Pattern::parse(options.websocket_path)?;
    let gun = (!options.grpc_service.is_empty()).then(|| {
        (
            grpc::service_path(options.grpc_service),
            GunService::new(listener, connection.clone(), route, current_tunnel.clone()),
        )
    });
    let upgrade = Mutex::new(None);
    // Gun wraps the WebSocket handler and checks the request, not the HTTP version.
    let http1::Parts { io, read_buf, .. } = grpc::http1::builder(Duration::from_secs(30))
        .serve_connection(
            TokioIo::new(stream),
            service_fn(|mut request| async {
                let response = if let Some(response) = grpc::http1::preflight(&mut request, || {
                    Full::new(Bytes::new())
                        .map_err(|never| match never {})
                        .boxed_unsync()
                })
                .await
                {
                    response
                } else if let Some((path, service)) = &gun
                    && grpc::matches_request(&request, path)
                {
                    grpc::handle_http_request(request, |stream| service.clone().handle(stream))
                        .await
                } else {
                    respond_http1(&request, Some(&websocket), &upgrade)
                        .map(|body| body.map_err(|never| match never {}).boxed_unsync())
                };
                Ok::<_, Infallible>(response)
            }),
        )
        .without_shutdown()
        .await
        .map_err(io::Error::other)?;
    let mut io = io.into_inner();
    let Some(pending) = upgrade.into_inner().unwrap() else {
        return io.shutdown().await;
    };
    let mut stream = upgraded(io, read_buf, pending);
    let result = listener
        .handle_stream_boxed(&mut stream, connection, route, current_tunnel)
        .await;
    stream.finish().await;
    result
}

pub(crate) fn upgraded(
    io: impl MuxStream + 'static,
    read_buf: Bytes,
    (framed, mut early_data): PendingUpgrade,
) -> ProxyUpgrade {
    let io: Box<dyn MuxStream> = Box::new(io);
    if framed {
        let stream = PrefixedStream::new(read_buf, io);
        let framed = WsStream::new(stream, false).with_close_on_shutdown();
        ProxyUpgrade::Framed(PrefixedStream::new(early_data, framed))
    } else {
        let prefix = if early_data.is_empty() {
            read_buf
        } else {
            early_data.extend_from_slice(&read_buf);
            early_data.into()
        };
        ProxyUpgrade::Raw(PrefixedStream::new(prefix, io))
    }
}

pub(crate) type PendingUpgrade = (bool, Vec<u8>);

pub(crate) fn respond_http1(
    request: &Request<Incoming>,
    route: Option<&Pattern>,
    upgrade: &Mutex<Option<PendingUpgrade>>,
) -> Response<Full<Bytes>> {
    if let Some(response) = route_response(request, route) {
        return response.map(Full::new);
    }
    let headers = request.headers();
    if !is_websocket_upgrade(headers) {
        return text_response(StatusCode::BAD_REQUEST, "Bad Request\n").map(Full::new);
    }
    let key = websocket_key(headers);
    let raw = key.is_empty();
    let accept = (!raw).then(|| websocket_accept(key));
    let early_data = headers
        .get(SEC_WEBSOCKET_PROTOCOL)
        .and_then(|header| header.to_str().ok())
        .map(|header| {
            let value = header.replace('+', "-").replace('/', "_").replace('=', "");
            EARLY_DATA.decode(value).unwrap_or_default()
        })
        .unwrap_or_default();
    *upgrade.lock().unwrap() = Some((accept.is_some(), early_data));
    let mut response = Response::new(Full::default());
    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let headers = response.headers_mut();
    headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
    headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
    if let Some(accept) = accept {
        headers.insert(SEC_WEBSOCKET_ACCEPT, accept);
    }
    response
}

pub(crate) fn respond_http2<T>(request: &Request<T>, route: Option<&Pattern>) -> Response<Bytes> {
    route_response(request, route).unwrap_or_else(|| {
        if !is_websocket_upgrade(request.headers()) {
            text_response(StatusCode::BAD_REQUEST, "Bad Request\n")
        } else {
            text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "invalid connection, maybe HTTP/2\n",
            )
        }
    })
}

fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get(UPGRADE)
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"websocket"))
}

fn not_found() -> Response<Bytes> {
    text_response(StatusCode::NOT_FOUND, "404 page not found\n")
}

fn websocket_key(headers: &HeaderMap) -> &[u8] {
    headers
        .get(SEC_WEBSOCKET_KEY)
        .map_or(&[][..], HeaderValue::as_bytes)
}

fn websocket_accept(key: &[u8]) -> HeaderValue {
    HeaderValue::from_str(&compute_mihomo_ws_accept(key)).unwrap()
}

fn route_response<T>(request: &Request<T>, route: Option<&Pattern>) -> Option<Response<Bytes>> {
    if request.uri() == "*" {
        let mut response = Response::new(Bytes::new());
        if request.method() != Method::OPTIONS {
            *response.status_mut() = StatusCode::BAD_REQUEST;
            if request.version() == hyper::Version::HTTP_11 {
                response
                    .headers_mut()
                    .insert(CONNECTION, HeaderValue::from_static("close"));
            }
        }
        return Some(response);
    }
    let original = request.uri().path();
    let connect = request.method() == Method::CONNECT;
    let path = if connect {
        original.to_owned()
    } else {
        clean_path(original)
    };
    let route = route.filter(|route| {
        if route.host.is_empty() {
            return true;
        }
        let host = request
            .uri()
            .authority()
            .cloned()
            .or_else(|| Authority::try_from(request.headers().get(HOST)?.as_bytes()).ok());
        host.is_some_and(|host| route.host == if connect { host.as_str() } else { host.host() })
    });
    let exact = route.is_some_and(|route| route.matches(&path));
    let trailing = !exact
        && !path.is_empty()
        && !path.ends_with('/')
        && route.is_some_and(|route| route.matches(&format!("{path}/")));
    let matches_method = route.is_some_and(|route| route.accepts(request.method()));
    // Even a Gun listener without WebSocket routes delegates misses to
    // an empty ServeMux, which still redirects non-canonical paths.
    if path != original || (trailing && matches_method) {
        let mut target = if trailing && matches_method {
            let decoded = percent_decode_str(original).decode_utf8_lossy();
            let mut target = clean_path(&decoded);
            target.push('/');
            escape_path(target.as_bytes()).to_string()
        } else {
            escape_path(path.as_bytes()).to_string()
        };
        if let Some(query) = request.uri().query().filter(|query| !query.is_empty()) {
            target.push('?');
            target.push_str(query);
        }
        return Some(redirect(target, request.method()));
    }
    let Some(route) = route.filter(|_| exact || trailing) else {
        return Some(not_found());
    };
    if !matches_method {
        let mut response = text_response(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed\n");
        let allow = match route.method.as_ref() {
            Some(&Method::GET) => HeaderValue::from_static("GET, HEAD"),
            Some(method) => HeaderValue::from_str(method.as_str()).unwrap(),
            None => unreachable!("unrestricted route always matches"),
        };
        response.headers_mut().insert(ALLOW, allow);
        return Some(response);
    }
    None
}

const EARLY_DATA: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    NO_PAD.with_decode_allow_trailing_bits(true),
);

fn text_response(status: StatusCode, body: &'static str) -> Response<Bytes> {
    let mut response = Response::new(Bytes::from_static(body.as_bytes()));
    *response.status_mut() = status;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
        .headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    response
}

fn redirect(path: String, method: &Method) -> Response<Bytes> {
    let mut response = Response::new(Bytes::new());
    *response.status_mut() = StatusCode::TEMPORARY_REDIRECT;
    if let Ok(location) = HeaderValue::from_str(&path) {
        response.headers_mut().insert(LOCATION, location);
    }
    if matches!(*method, Method::GET | Method::HEAD) {
        response.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
    }
    if *method == Method::GET {
        let href = path
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&#34;")
            .replace('\'', "&#39;");
        *response.body_mut() =
            Bytes::from(format!("<a href=\"{href}\">Temporary Redirect</a>.\n\n"));
    }
    response
}

#[derive(Debug)]
pub(crate) struct Pattern {
    method: Option<Method>,
    host: String,
    segments: Vec<Segment>,
}

#[derive(Debug)]
enum Segment {
    Literal(Vec<u8>),
    Single,
    Remainder,
}

impl Pattern {
    pub(crate) fn parse(pattern: &str) -> io::Result<Self> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid WebSocket listener path",
            )
        };
        let (method, pattern) = match pattern.split_once([' ', '\t']) {
            Some((method, rest)) => (
                Some(Method::from_bytes(method.as_bytes()).map_err(|_| invalid())?),
                rest.trim_start_matches([' ', '\t']),
            ),
            None => (None, pattern),
        };
        let (host, path) = pattern.split_once('/').ok_or_else(invalid)?;
        let mut names = HashSet::new();
        let mut parts = path.split('/').peekable();
        let mut segments = Vec::new();
        while let Some(part) = parts.next() {
            let last = parts.peek().is_none();
            let segment = if part == "{$}" && last {
                Segment::Literal(Vec::new())
            } else if let Some(wildcard) = part
                .strip_prefix('{')
                .and_then(|part| part.strip_suffix('}'))
            {
                let (name, rest) = wildcard
                    .strip_suffix("...")
                    .map_or((wildcard, false), |name| (name, true));
                let mut chars = name.chars();
                if !chars.next().is_some_and(|c| c.is_alphabetic() || c == '_')
                    || !chars.all(|c| c.is_alphanumeric() || c == '_')
                    || !names.insert(name)
                    || (rest && !last)
                {
                    return Err(invalid());
                }
                if rest {
                    Segment::Remainder
                } else {
                    Segment::Single
                }
            } else if part.contains('{') {
                return Err(invalid());
            } else if part.is_empty() && last {
                Segment::Remainder
            } else {
                Segment::Literal(percent_decode_str(part).collect())
            };
            segments.push(segment);
        }
        Ok(Self {
            method,
            host: host.to_owned(),
            segments,
        })
    }

    fn accepts(&self, method: &Method) -> bool {
        self.method.as_ref().is_none_or(|expected| {
            expected == method || (expected == Method::GET && method == Method::HEAD)
        })
    }

    fn matches(&self, path: &str) -> bool {
        let mut parts = path.strip_prefix('/').unwrap_or(path).split('/');
        for segment in &self.segments {
            let Some(part) = parts.next() else {
                return false;
            };
            match segment {
                Segment::Literal(literal)
                    if percent_decode_str(part).eq(literal.iter().copied()) => {}
                Segment::Single if !part.is_empty() => {}
                Segment::Remainder => return true,
                _ => return false,
            }
        }
        parts.next().is_none()
    }
}

fn clean_path(path: &str) -> String {
    let mut segments = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            part => segments.push(part),
        }
    }
    let mut clean = format!("/{}", segments.join("/"));
    if !segments.is_empty() && path.ends_with('/') {
        clean.push('/');
    }
    clean
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, duplex};

    use super::*;

    #[test]
    fn serve_mux_cleans_gun_misses_and_checks_methods_with_a_trailing_slash() {
        let route = Pattern::parse("GET /hub/").unwrap();
        let post = Request::post("/hub").body(()).unwrap();
        let response = respond_http2(&post, Some(&route));
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(response.headers()[ALLOW], "GET, HEAD");

        let get = Request::get("/h%75b?x=%2F").body(()).unwrap();
        let redirect = respond_http2(&get, Some(&route));
        assert_eq!(redirect.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(redirect.headers()[LOCATION], "/hub/?x=%2F");

        let get = Request::get("/other//a%20b?a=1&b=2").body(()).unwrap();
        let redirect = respond_http2(&get, None);
        assert_eq!(redirect.headers()[LOCATION], "/other/a%2520b?a=1&b=2");
        assert_eq!(
            redirect.body(),
            "<a href=\"/other/a%2520b?a=1&amp;b=2\">Temporary Redirect</a>.\n\n"
        );

        let plain = Request::get("/hub/").body(()).unwrap();
        let rejected = respond_http2(&plain, Some(&route));
        assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
        assert_eq!(rejected.body(), "Bad Request\n");

        let ws_h2 = Request::get("/hub/")
            .header(UPGRADE, "WebSocket")
            .body(())
            .unwrap();
        let failed = respond_http2(&ws_h2, Some(&route));
        assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(failed.body(), "invalid connection, maybe HTTP/2\n");
    }

    struct GunEcho;

    impl HttpListener for GunEcho {
        async fn handle_stream(
            &self,
            mut stream: impl MuxStream,
            connection: ProxyConnection,
            route: ProxyRoute<'_>,
            _: CurrentTunnel,
        ) -> io::Result<()> {
            assert_eq!(route.name, "fixture");
            assert!(matches!(
                connection.brutal,
                Carrier::Nested {
                    top: "*gun.Conn",
                    ..
                }
            ));
            if stream.read_u8().await? == b'X' {
                stream.write_all(b"Y").await?;
            }
            Ok(())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn http1_gun_waits_for_first_write_or_handler_return() {
        for message in *b"XZ" {
            let (mut client, server) = duplex(2048);
            let task = tokio::spawn(async move {
                let addr = "127.0.0.1:1234".parse().unwrap();
                serve(
                    &Arc::new(GunEcho),
                    server,
                    ProxyConnection::new(addr, addr, None),
                    "fixture".into(),
                    Arc::new(|| unreachable!()),
                    ProxyHttpOptions {
                        websocket_path: "GET /socket",
                        grpc_service: "Gun",
                    },
                )
                .await
            });
            client.write_all(
                b"POST /Gun/Tun HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/grpc\r\nContent-Length: 8\r\nConnection: close\r\n\r\n\x00\x00\x00\x00\x03\x0a\x01",
            ).await.unwrap();
            assert!(
                timeout(Duration::from_secs(1), client.read_u8())
                    .await
                    .is_err()
            );
            client.write_u8(message).await.unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            task.await.unwrap().unwrap();
            assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
            if message == b'X' {
                assert!(response.ends_with(b"\r\n8\r\n\x00\x00\x00\x00\x03\x0a\x01Y\r\n0\r\n\r\n"));
            } else {
                assert!(
                    String::from_utf8(response)
                        .unwrap()
                        .contains("\r\ncontent-length: 0\r\n")
                );
            }
        }
    }
}
