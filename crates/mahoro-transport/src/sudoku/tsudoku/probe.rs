//! Handshake probing, HTTP request detection, and fallback address/reverse-proxy helpers.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::header::HOST;
use http::{HeaderValue, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};
use tokio_util::sync::CancellationToken;
use tower_service::Service;
use url::Url;

use crate::http_connection::{HttpConnection, HttpExecutor};
use crate::sing_mux::MuxStream;

use super::httpht::{FallbackHttpHandler, HttpDialFn};

const PROBE_FIRST: Duration = Duration::from_secs(1);
const PROBE_IDLE: Duration = Duration::from_secs(3);
const PROBE_MAX: Duration = Duration::from_secs(30);
const MAX_PROBE: usize = 16 << 10;

/// Records incoming bytes during a Sudoku v2 handshake while enforcing probe deadlines.
pub struct ProbeStream<IO> {
    inner: IO,
    sent: Vec<u8>,
    start: Instant,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl<IO> ProbeStream<IO> {
    pub fn new(inner: IO) -> Self {
        Self {
            inner,
            sent: Vec::new(),
            start: Instant::now(),
            sleep: None,
        }
    }

    pub fn into_parts(self) -> (IO, Vec<u8>) {
        (self.inner, self.sent)
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for ProbeStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.sent.len() >= MAX_PROBE {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sudoku: handshake too long",
            )));
        }
        let max_len = (MAX_PROBE - this.sent.len()).min(output.remaining());
        let mut slice = output.take(max_len);
        match Pin::new(&mut this.inner).poll_read(cx, &mut slice) {
            Poll::Ready(Ok(())) => {
                let filled = slice.filled();
                let n = filled.len();
                this.sent.extend_from_slice(filled);
                output.advance(n);
                this.sleep = None;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => {
                this.sleep = None;
                Poll::Ready(Err(err))
            }
            Poll::Pending => {
                let deadline = {
                    let next = if this.sent.is_empty() {
                        this.start + PROBE_FIRST
                    } else {
                        Instant::now() + PROBE_IDLE
                    };
                    next.min(this.start + PROBE_MAX)
                };
                let timer = this
                    .sleep
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
                if timer.as_mut().poll(cx).is_ready() {
                    this.sleep = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "sudoku: handshake probe timed out",
                    )));
                }
                Poll::Pending
            }
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for ProbeStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
];

/// Returns true if the recorded probe prefix starts with an HTTP request method.
pub fn is_http(bytes: &[u8]) -> bool {
    HTTP_METHODS.iter().any(|method| bytes.starts_with(method))
}

/// Parsed fallback target (`host:port` or `http(s)://...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackTarget {
    pub scheme: String,
    pub host_header: String,
    pub dial_addr: String,
    pub tls_server_name: String,
    pub base_path: String,
}

/// Parses a Sudoku v2 fallback specification (`host:port` or `http(s)://...`).
pub fn parse_fallback(spec: &str) -> Result<FallbackTarget, String> {
    const ERR: &str = "sudoku: fallback must be host:port or an http(s) URL";
    if !spec.contains("://") {
        let (host, port) = split_host_port(spec).ok_or_else(|| ERR.to_owned())?;
        if host.is_empty() || port.is_empty() {
            return Err(ERR.to_owned());
        }
        let scheme = if port == "443" { "https" } else { "http" };
        let host_header = if port == "80" || port == "443" {
            spec.strip_suffix(&format!(":{port}"))
                .unwrap_or(spec)
                .to_owned()
        } else {
            spec.to_owned()
        };
        return Ok(FallbackTarget {
            scheme: scheme.to_owned(),
            host_header,
            dial_addr: join_host_port(host, port),
            tls_server_name: host.to_owned(),
            base_path: String::new(),
        });
    }
    let parsed = Url::parse(spec).map_err(|_| ERR.to_owned())?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(ERR.to_owned());
    }
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| ERR.to_owned())?;
    let raw_host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let port = parsed
        .port()
        .map(|p| p.to_string())
        .unwrap_or_else(|| if scheme == "https" { "443" } else { "80" }.to_owned());
    let host_header = match parsed.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_owned(),
    };
    let base_path = parsed.path().trim_end_matches('/').to_owned();
    Ok(FallbackTarget {
        scheme: scheme.to_owned(),
        host_header,
        dial_addr: join_host_port(raw_host, &port),
        tls_server_name: raw_host.to_owned(),
        base_path,
    })
}

/// Returns the `host:port` dial address for a Sudoku v2 fallback specification.
pub fn fallback_address(spec: &str) -> Result<String, String> {
    parse_fallback(spec).map(|target| target.dial_addr)
}

/// Builds a reverse-proxy HTTP handler for non-`httpht` requests arriving on an `httpht` listener.
pub fn fallback_http_handler<F, Fut>(target: FallbackTarget, dial: F) -> FallbackHttpHandler
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = io::Result<(Box<dyn MuxStream>, bool)>> + Send + 'static,
{
    let dial: HttpDialFn = Arc::new(move || Box::pin(dial()));
    let cancel = CancellationToken::new();
    let client: HyperClient<FallbackConnector, Incoming> =
        HyperClient::builder(HttpExecutor(cancel)).build(FallbackConnector { dial });
    let target = Arc::new(target);

    Arc::new(move |mut req: Request<Incoming>| {
        let client = client.clone();
        let target = target.clone();
        Box::pin(async move {
            let path_and_query = req
                .uri()
                .path_and_query()
                .map(|pq| pq.as_str())
                .unwrap_or("/");
            let joined_path = if target.base_path.is_empty() {
                path_and_query.to_owned()
            } else {
                format!("{}{}", target.base_path, path_and_query)
            };
            let uri_str = format!("{}://{}{}", target.scheme, target.host_header, joined_path);
            let Ok(uri) = uri_str.parse::<Uri>() else {
                return bad_gateway();
            };
            *req.uri_mut() = uri;
            if let Ok(host_val) = HeaderValue::from_str(&target.host_header) {
                req.headers_mut().insert(HOST, host_val);
            }
            match client.request(req).await {
                Ok(resp) => resp.map(|body| body.map_err(io::Error::other).boxed()),
                Err(_) => bad_gateway(),
            }
        })
    })
}

#[derive(Clone)]
struct FallbackConnector {
    dial: HttpDialFn,
}

impl Service<Uri> for FallbackConnector {
    type Response = TokioIo<HttpConnection<Box<dyn MuxStream>>>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _uri: Uri) -> Self::Future {
        let dial = self.dial.clone();
        Box::pin(async move {
            let (stream, is_h2) = dial().await?;
            Ok(TokioIo::new(HttpConnection::new(stream, is_h2)))
        })
    }
}

fn bad_gateway() -> Response<http_body_util::combinators::BoxBody<Bytes, io::Error>> {
    Response::builder()
        .status(StatusCode::BAD_GATEWAY)
        .body(
            Full::new(Bytes::new())
                .map_err(|never| match never {})
                .boxed(),
        )
        .expect("valid 502")
}

fn split_host_port(addr: &str) -> Option<(&str, &str)> {
    if let Some(rest) = addr.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let port = rest[end + 1..].strip_prefix(':')?;
        Some((host, port))
    } else {
        let (host, port) = addr.rsplit_once(':')?;
        if host.contains(':') {
            return None;
        }
        Some((host, port))
    }
}

fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}
