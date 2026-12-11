use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::header::{ACCEPT_ENCODING, CONNECTION, CONTENT_TYPE, HOST, PROXY_AUTHORIZATION};
use http::uri::{Authority, Scheme};
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::capture_connection;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;
use tower_service::Service;

use crate::http_connection::{HttpConnection, HttpExecutor, captured_peer};
use crate::sing_mux::MuxStream;

use super::super::preconnect::PreparedSockets;
use super::super::split_authorize::parse_response;
use super::super::split_codec::SplitMode;
use super::REQUEST_TIMEOUT;
use super::request_written::{RequestWritten, response_timeout_is_transient};
use crate::sudoku::raw::{random_cover_headers, validate_legacy_path_root};

const CONTROL_BODY_LIMIT: usize = 4096;
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

pub struct SplitDialed {
    pub stream: Box<dyn MuxStream>,
    pub peer: Option<IpAddr>,
    pub http2: bool,
}

pub type SplitDial =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = io::Result<SplitDialed>> + Send>> + Send + Sync>;

#[derive(Clone)]
struct Connector {
    dial: SplitDial,
    forward_proxy: bool,
    prepared: Option<Arc<PreparedSockets<SplitDialed>>>,
}

impl Service<Uri> for Connector {
    type Response = TokioIo<HttpConnection<Box<dyn MuxStream>>>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _url: Uri) -> Self::Future {
        let connector = self.clone();
        Box::pin(async move {
            let prepared = if let Some(pool) = &connector.prepared {
                pool.take().await
            } else {
                None
            };
            let dialed = match prepared {
                Some(dialed) => dialed,
                None => (connector.dial)().await?,
            };
            Ok(TokioIo::new(
                HttpConnection::new(dialed.stream, dialed.http2)
                    .with_peer(dialed.peer)
                    .with_forward_proxy(connector.forward_proxy),
            ))
        })
    }
}

pub(super) struct Transport {
    pool: Mutex<Client<Connector, Full<Bytes>>>,
    connector: Connector,
    authority: Authority,
    host: HeaderValue,
    scheme: Scheme,
    forward_proxy: Option<ForwardProxy>,
    closed: CancellationToken,
}

struct ForwardProxy {
    authorization: Option<HeaderValue>,
}

impl Transport {
    pub(super) fn new(authority: &str, tls: bool, dial: SplitDial) -> io::Result<Self> {
        Self::with_host(authority, authority, tls, dial, None, false)
    }

    pub(super) fn new_reused(authority: &str, tls: bool, dial: SplitDial) -> io::Result<Self> {
        Self::with_host(authority, authority, tls, dial, None, true)
    }

    pub(super) fn new_forward_proxy(
        authority: &str,
        host: &str,
        authorization: Option<HeaderValue>,
        dial: SplitDial,
    ) -> io::Result<Self> {
        let authorization = authorization.map(|mut value| {
            value.set_sensitive(true);
            value
        });
        Self::with_host(
            authority,
            host,
            false,
            dial,
            Some(ForwardProxy { authorization }),
            false,
        )
    }

    fn with_host(
        authority: &str,
        host: &str,
        tls: bool,
        dial: SplitDial,
        forward_proxy: Option<ForwardProxy>,
        preconnect: bool,
    ) -> io::Result<Self> {
        let host = HeaderValue::from_str(host).map_err(invalid_input)?;
        let authority = authority.parse().map_err(invalid_input)?;
        let closed = CancellationToken::new();
        let connector = Connector {
            dial,
            forward_proxy: forward_proxy.is_some(),
            prepared: preconnect.then(|| Arc::new(PreparedSockets::new())),
        };
        let pool = Mutex::new(new_pool(connector.clone(), closed.clone()));
        Ok(Self {
            pool,
            connector,
            authority,
            host,
            scheme: if tls { Scheme::HTTPS } else { Scheme::HTTP },
            forward_proxy,
            closed,
        })
    }

    pub(super) fn clear_idle(&self) {
        if let Some(prepared) = &self.connector.prepared {
            prepared.clear_idle();
        }
        let mut pool = self
            .pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *pool = new_pool(self.connector.clone(), self.closed.clone());
    }

    pub(super) async fn authorize(
        &self,
        mode: SplitMode,
        path_root: &str,
        early: &[u8],
    ) -> io::Result<Authorized> {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let root = validate_legacy_path_root(path_root)?;
        let prefix = if root.is_empty() {
            String::new()
        } else {
            format!("/{root}")
        };
        let mut path = format!("{prefix}/session");
        if !early.is_empty() {
            path.push_str("?ed=");
            URL_SAFE_NO_PAD.encode_string(early, &mut path);
        }
        let _preparation = self.connector.prepared.as_ref().map(|prepared| {
            let dial = self.connector.dial.clone();
            prepared.start(None, move || dial())
        });
        let mut retry_delay = Duration::from_millis(50);
        let mut retries = 2;
        let (response, peer) = loop {
            match self.request(mode, Method::GET, &path, Bytes::new()).await {
                Ok(result) => break result,
                Err(error) if retries != 0 && is_transient(&error, false) => {
                    self.clear_idle();
                    sleep(retry_delay).await;
                    retry_delay *= 2;
                    retries -= 1;
                }
                Err(error) => return Err(error),
            }
        };
        let status = response.status();
        let body = read_control_body(response.into_body()).await?;
        let body = String::from_utf8_lossy(&body);
        if status != StatusCode::OK {
            return Err(io::Error::other(format!(
                "{} authorize bad status: {} ({})",
                mode.as_str(),
                status,
                body.trim(),
            )));
        }
        let authorization = parse_response(&body)?;
        Ok(Authorized {
            paths: SessionPaths::new(prefix, authorization.token),
            early: authorization.early,
            peer,
        })
    }

    pub(super) async fn request(
        &self,
        mode: SplitMode,
        method: Method,
        path: &str,
        payload: Bytes,
    ) -> io::Result<(Response<Incoming>, Option<IpAddr>)> {
        let upload = method == Method::POST && !payload.is_empty();
        let uri = Uri::builder()
            .scheme(self.scheme.clone())
            .authority(self.authority.clone())
            .path_and_query(path)
            .build()
            .map_err(invalid_input)?;
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .body(Full::new(payload))
            .map_err(invalid_input)?;
        let headers = req.headers_mut();
        headers.insert(HOST, self.host.clone());
        if let Some(authorization) = self
            .forward_proxy
            .as_ref()
            .and_then(|proxy| proxy.authorization.as_ref())
        {
            headers.insert(PROXY_AUTHORIZATION, authorization.clone());
        }
        for (name, value) in random_cover_headers() {
            let name = HeaderName::from_bytes(name.as_bytes()).expect("static HTTP cover header");
            if name != ACCEPT_ENCODING {
                headers.insert(name, HeaderValue::from_static(value));
            }
        }
        headers.insert("cache-control", HeaderValue::from_static("no-cache"));
        headers.insert("pragma", HeaderValue::from_static("no-cache"));
        headers.insert(CONNECTION, HeaderValue::from_static("keep-alive"));
        headers.insert("x-sudoku-tunnel", HeaderValue::from_static(mode.as_str()));
        if upload {
            headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_static(mode.upload_content_type()),
            );
        }
        let mut capture = capture_connection(&mut req);
        let pool = self
            .pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let written = RequestWritten::arm(&mut req);
        let response = written
            .wait_for_headers(pool.request(req), REQUEST_TIMEOUT)
            .await?;
        let peer = capture
            .wait_for_connection_metadata()
            .await
            .as_ref()
            .and_then(captured_peer);
        Ok((response, peer))
    }

    pub(super) async fn control(&self, mode: SplitMode, path: &str) -> io::Result<()> {
        timeout(CLOSE_TIMEOUT, async {
            let mut retry_delay = Duration::from_millis(50);
            for attempt in 0..3 {
                let result = async {
                    let (response, _) =
                        self.request(mode, Method::POST, path, Bytes::new()).await?;
                    let status = response.status();
                    let _ = read_control_body(response.into_body()).await;
                    match status {
                        StatusCode::FORBIDDEN | StatusCode::NOT_FOUND | StatusCode::GONE => Ok(()),
                        _ => check_status(status),
                    }
                }
                .await;
                match result {
                    Err(error) if attempt < 2 && is_transient(&error, true) => {
                        sleep(retry_delay).await;
                        retry_delay *= 2;
                    }
                    result => return result,
                }
            }
            unreachable!("three HTTP control attempts either return or retry")
        })
        .await?
    }
}

impl Drop for Transport {
    fn drop(&mut self) {
        if let Some(prepared) = &self.connector.prepared {
            prepared.close();
        }
        self.closed.cancel();
    }
}

fn new_pool(connector: Connector, closed: CancellationToken) -> Client<Connector, Full<Bytes>> {
    Client::builder(HttpExecutor(closed))
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(Duration::from_secs(30))
        .pool_max_idle_per_host(32)
        .build(connector)
}

pub(super) struct Authorized {
    pub paths: SessionPaths,
    pub early: Vec<u8>,
    pub peer: Option<IpAddr>,
}

pub(super) struct SessionPaths {
    pub pull: String,
    pub upload: String,
    pub fin: String,
    pub close: String,
}

impl SessionPaths {
    fn new(prefix: String, token: &str) -> Self {
        let upload = format!("{prefix}/api/v1/upload?token={token}");
        Self {
            pull: format!("{prefix}/stream?token={token}"),
            fin: format!("{upload}&fin=1"),
            close: format!("{upload}&close=1"),
            upload,
        }
    }
}

pub(super) fn check_status(status: StatusCode) -> io::Result<()> {
    if status == StatusCode::OK {
        Ok(())
    } else {
        Err(io::Error::other(StatusError(status)))
    }
}

#[derive(Debug)]
struct StatusError(StatusCode);

impl std::fmt::Display for StatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "bad HTTP status: {}", self.0)
    }
}

impl std::error::Error for StatusError {}

pub(super) fn is_transient(error: &io::Error, retry_dial: bool) -> bool {
    if let Some(transient) = response_timeout_is_transient(error) {
        return transient;
    }
    let mut error: &(dyn std::error::Error + 'static) = error;
    loop {
        if let Some(status) = error.downcast_ref::<StatusError>() {
            return status.0.as_u16() >= 500
                || matches!(
                    status.0,
                    StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_MANY_REQUESTS
                );
        }
        if let Some(error) = error.downcast_ref::<hyper::Error>()
            && (error.is_closed() || error.is_incomplete_message() || error.is_timeout())
        {
            return true;
        }
        if let Some(error) = error.downcast_ref::<io::Error>()
            && (matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::TimedOut
            ) || (retry_dial
                && matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::HostUnreachable
                        | io::ErrorKind::NetworkUnreachable
                        | io::ErrorKind::NotConnected
                )))
        {
            return true;
        }
        let source = error
            .downcast_ref::<io::Error>()
            .and_then(io::Error::get_ref)
            .map(|inner| inner as &(dyn std::error::Error + 'static))
            .or_else(|| error.source());
        let Some(source) = source else {
            return false;
        };
        error = source;
    }
}

pub(super) async fn read_control_body(mut body: Incoming) -> io::Result<Bytes> {
    let mut bytes = BytesMut::new();
    while bytes.len() < CONTROL_BODY_LIMIT {
        let Some(frame) = body.frame().await else {
            break;
        };
        let frame = frame.map_err(io::Error::other)?;
        if let Ok(data) = frame.into_data() {
            bytes.extend_from_slice(&data[..data.len().min(CONTROL_BODY_LIMIT - bytes.len())]);
        }
    }
    Ok(bytes.freeze())
}

fn invalid_input(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::time::Duration;

    use http::{HeaderValue, StatusCode};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::sync::Barrier;
    use tokio::time::timeout;

    use super::{SplitDial, SplitDialed, SplitMode, Transport, check_status, is_transient};

    #[tokio::test]
    async fn authorize_and_finish_use_the_split_session_http_routes() {
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let dial: SplitDial = Arc::new(move || {
            let (io, server) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let mut server = BufReader::new(server);
                let mut request = String::new();
                let mut line = String::new();
                loop {
                    line.clear();
                    assert_ne!(server.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    request.push_str(&line);
                }
                let lower = request.to_ascii_lowercase();
                assert!(lower.contains("\r\nhost: disguise.test\r\n"));
                assert!(lower.contains("\r\nx-sudoku-tunnel: poll\r\n"));
                assert!(!lower.contains("\r\naccept-encoding:"));
                assert!(!lower.contains("\r\nproxy-authorization:"));
                let first = request.lines().next().unwrap();
                let (status, body) = match first {
                    "GET /cover/session?ed=YWJj HTTP/1.1" => {
                        ("200 OK", "token=key_1\ned=ZGVm\ncap=upload-seq")
                    }
                    "POST /cover/api/v1/upload?token=key_1&fin=1 HTTP/1.1" => ("200 OK", "OK"),
                    "POST /cover/api/v1/upload?token=key_1&close=1 HTTP/1.1" => {
                        ("410 Gone", "gone")
                    }
                    "POST /cover/api/v1/upload?token=key_1&close=1&status=403 HTTP/1.1" => {
                        ("403 Forbidden", "forbidden")
                    }
                    "POST /cover/api/v1/upload?token=key_1&close=1&status=404 HTTP/1.1" => {
                        ("404 Not Found", "not found")
                    }
                    _ => panic!("unexpected request {first:?}"),
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                server
                    .get_mut()
                    .write_all(response.as_bytes())
                    .await
                    .unwrap();
            });
            Box::pin(async move {
                Ok(SplitDialed {
                    stream: Box::new(io),
                    peer: Some(peer),
                    http2: false,
                })
            })
        });
        let http = Transport::new("disguise.test", false, dial).unwrap();
        let auth = timeout(
            Duration::from_secs(1),
            http.authorize(SplitMode::Poll, "/cover/", b"abc"),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(auth.peer, Some(peer));
        assert_eq!(auth.early, b"def");
        assert_eq!(auth.paths.pull, "/cover/stream?token=key_1");
        assert_eq!(auth.paths.upload, "/cover/api/v1/upload?token=key_1");
        assert_eq!(auth.paths.close, "/cover/api/v1/upload?token=key_1&close=1");
        http.control(SplitMode::Poll, &auth.paths.fin)
            .await
            .unwrap();
        http.control(SplitMode::Poll, &auth.paths.close)
            .await
            .unwrap();
        for status in [403, 404] {
            http.control(
                SplitMode::Poll,
                &format!("{}&status={status}", auth.paths.close),
            )
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn forward_proxy_uses_absolute_form_and_keeps_the_canonical_host() {
        let dial: SplitDial = Arc::new(|| {
            let (client, server) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let mut server = BufReader::new(server);
                let mut line = String::new();
                server.read_line(&mut line).await.unwrap();
                assert_eq!(
                    line,
                    "GET http://disguise.test:80/cover/session HTTP/1.1\r\n"
                );
                let mut headers = Vec::new();
                loop {
                    line.clear();
                    assert_ne!(server.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    headers.push(line.clone());
                }
                assert!(headers.iter().any(|line| line == "host: disguise.test\r\n"));
                assert!(
                    headers
                        .iter()
                        .any(|line| { line == "proxy-authorization: Basic dGVzdDp0ZXN0\r\n" })
                );
                let body = "token=key_1\ncap=upload-seq";
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len(),
                );
                server.write_all(response.as_bytes()).await.unwrap();
            });
            Box::pin(async move {
                Ok(SplitDialed {
                    stream: Box::new(client),
                    peer: None,
                    http2: false,
                })
            })
        });
        let transport = Transport::new_forward_proxy(
            "disguise.test:80",
            "disguise.test",
            Some(HeaderValue::from_static("Basic dGVzdDp0ZXN0")),
            dial,
        )
        .unwrap();
        let authorized = transport
            .authorize(SplitMode::Stream, "cover", &[])
            .await
            .unwrap();
        assert_eq!(authorized.paths.pull, "/cover/stream?token=key_1");
    }

    #[tokio::test]
    async fn reused_authorization_prepares_three_carriers_before_the_first_response() {
        let dials = Arc::new(Barrier::new(3));
        let dial: SplitDial = Arc::new(move || {
            let dials = dials.clone();
            Box::pin(async move {
                dials.wait().await;
                let (client, server) = tokio::io::duplex(4096);
                tokio::spawn(async move {
                    let mut server = BufReader::new(server);
                    let mut line = String::new();
                    if server.read_line(&mut line).await.unwrap() == 0 {
                        return;
                    }
                    assert_eq!(line, "GET /session HTTP/1.1\r\n");
                    loop {
                        line.clear();
                        assert_ne!(server.read_line(&mut line).await.unwrap(), 0);
                        if line == "\r\n" {
                            break;
                        }
                    }
                    let body = "token=ready\ncap=upload-seq";
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len(),
                    );
                    server.write_all(response.as_bytes()).await.unwrap();
                });
                Ok(SplitDialed {
                    stream: Box::new(client),
                    peer: None,
                    http2: false,
                })
            })
        });
        let transport = Transport::new_reused("disguise.test", false, dial).unwrap();
        let authorized = timeout(
            Duration::from_secs(1),
            transport.authorize(SplitMode::Stream, "", &[]),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(authorized.paths.pull, "/stream?token=ready");
    }

    #[test]
    fn status_retries_keep_client_errors_terminal() {
        for status in [
            StatusCode::REQUEST_TIMEOUT,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::BAD_GATEWAY,
        ] {
            assert!(is_transient(&check_status(status).unwrap_err(), true));
        }
        for status in [
            StatusCode::FORBIDDEN,
            StatusCode::GONE,
            StatusCode::CONFLICT,
        ] {
            assert!(!is_transient(&check_status(status).unwrap_err(), true));
        }
    }
}
