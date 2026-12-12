//! HTTP/1 upgrades for proxy listeners.

use std::collections::HashSet;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, NO_PAD};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::header::{
    ALLOW, CONNECTION, CONTENT_TYPE, HOST, HeaderValue, LOCATION, SEC_WEBSOCKET_ACCEPT,
    SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_PROTOCOL, UPGRADE, X_CONTENT_TYPE_OPTIONS,
};
use hyper::http::uri::Authority;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use mahoro_transport::grpc::{self, GrpcStream, H2_PREFACE};
use mahoro_transport::sing_mux::MuxStream;
use mahoro_transport::ws::{WsStream, compute_mihomo_ws_accept};
use percent_encoding::percent_decode_str;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::timeout;

use crate::PrefixedStream;

pub struct ProxyHttpOptions<'a> {
    pub websocket_path: &'a str,
    pub grpc_service: &'a str,
}

pub(crate) enum ProxyHttp<IO> {
    Grpc(PrefixedStream<IO>),
    Upgrade(ProxyUpgrade),
}

pub(crate) async fn serve_grpc<IO, Handle, Task>(
    io: IO,
    options: ProxyHttpOptions<'_>,
    handle: Handle,
) -> io::Result<()>
where
    IO: MuxStream,
    Handle: Fn(GrpcStream) -> Task,
    Task: Future<Output = ()> + Send + 'static,
{
    let route = (!options.websocket_path.is_empty())
        .then(|| Pattern::parse(options.websocket_path))
        .transpose()?;
    grpc::serve_grpc_with_fallback(io, options.grpc_service, handle, |request| {
        route.as_ref().map(|route| respond_http2(request, route))
    })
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

pub(crate) async fn accept<IO>(
    mut io: IO,
    options: &ProxyHttpOptions<'_>,
) -> io::Result<Option<ProxyHttp<IO>>>
where
    IO: MuxStream + 'static,
{
    let (h2, prefix) = if options.websocket_path.is_empty() {
        (true, Vec::new())
    } else if options.grpc_service.is_empty() {
        (false, Vec::new())
    } else {
        timeout(Duration::from_secs(30), peek_protocol(&mut io)).await??
    };
    let stream = PrefixedStream::new(prefix, io);
    if h2 {
        Ok(Some(ProxyHttp::Grpc(stream)))
    } else {
        serve(stream, options.websocket_path)
            .await
            .map(|upgrade| upgrade.map(ProxyHttp::Upgrade))
    }
}

pub(crate) async fn peek_protocol(
    io: &mut (impl AsyncRead + Unpin),
) -> io::Result<(bool, Vec<u8>)> {
    let mut prefix = [0; H2_PREFACE.len()];
    let mut count = 0;
    while count < prefix.len() {
        let read = io.read(&mut prefix[count..]).await?;
        if read == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        count += read;
        if !H2_PREFACE.starts_with(&prefix[..count]) {
            return Ok((false, prefix[..count].to_vec()));
        }
    }
    Ok((true, prefix.to_vec()))
}

async fn serve(io: impl MuxStream + 'static, pattern: &str) -> io::Result<Option<ProxyUpgrade>> {
    let route = Pattern::parse(pattern)?;
    let upgrade = Mutex::new(None);
    // Mihomo hijacks the connection on a matched route even without an Upgrade header.
    let http1::Parts { io, read_buf, .. } = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(30))
        .serve_connection(
            TokioIo::new(io),
            service_fn(|request| {
                let (route, upgrade) = (&route, &upgrade);
                async move { Ok::<_, Infallible>(respond_http1(&request, route, upgrade)) }
            }),
        )
        .without_shutdown()
        .await
        .map_err(io::Error::other)?;
    let mut io = io.into_inner();
    let Some(pending) = upgrade.into_inner().unwrap() else {
        io.shutdown().await?;
        return Ok(None);
    };
    Ok(Some(upgraded(io, read_buf, pending)))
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
    route: &Pattern,
    upgrade: &Mutex<Option<PendingUpgrade>>,
) -> Response<Full<Bytes>> {
    if let Some(response) = route_response(request, route) {
        return response.map(Full::new);
    }
    let headers = request.headers();
    let key = websocket_key(headers);
    let raw = headers
        .get(UPGRADE)
        .is_some_and(|value| value == "websocket")
        && key.is_empty();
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

pub(crate) fn respond_http2<T>(request: &Request<T>, route: &Pattern) -> Response<Bytes> {
    route_response(request, route).unwrap_or_else(|| {
        // Go's WebSocket handler writes an error body after HTTP/2 rejects hijacking.
        let mut response = Response::new(Bytes::from_static(b"invalid connection, maybe HTTP/2\n"));
        response.headers_mut().insert(
            SEC_WEBSOCKET_ACCEPT,
            websocket_accept(websocket_key(request.headers())),
        );
        response
    })
}

pub(crate) fn not_found() -> Response<Bytes> {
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

fn route_response<T>(request: &Request<T>, route: &Pattern) -> Option<Response<Bytes>> {
    let original = request.uri().path();
    let mut path = clean_path(original);
    let host = request
        .uri()
        .authority()
        .cloned()
        .or_else(|| Authority::try_from(request.headers().get(HOST)?.as_bytes()).ok());
    let host = host.as_ref().map_or("", Authority::host);
    let matches_host = route.host.is_empty() || route.host == host;
    let matches_method = route.accepts(request.method());
    if matches_host && matches_method && !path.ends_with('/') {
        let with_slash = format!("{path}/");
        if !route.matches(&path) && route.matches(&with_slash) {
            path = with_slash;
        }
    }
    if path != original {
        if let Some(query) = request.uri().query() {
            path.push('?');
            path.push_str(query);
        }
        return Some(redirect(path, request.method()));
    }
    if !matches_host || !route.matches(&path) {
        return Some(not_found());
    }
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
