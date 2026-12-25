//! NaiveProxy HTTP/1.1, HTTP/2, and HTTP/3 CONNECT request handling.
//!
//! Ported from `reference/mihomo/listener/naive/handler.go`.

mod h3;

pub use h3::serve_h3;

use std::future::{Future, poll_fn};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http::header::{
    CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, DATE, HeaderName, HeaderValue, PROXY_AUTHENTICATE,
    PROXY_AUTHORIZATION, TRANSFER_ENCODING,
};
use http::{HeaderMap, Method, Request, Response, StatusCode, Version};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};

use crate::h2stream::Http2Stream;
use crate::sing_mux::MuxStream;
use crate::socks5::SocksAddr;
use crate::sudoku::raw::PrefixedIo;

use super::padding::{HEADER_PADDING, HEADER_PADDING_TYPE_REPLY, PaddingStream, negotiate_padding};

pub(crate) const MAX_HEADER_BYTES: usize = 64 << 10;
pub(crate) const IDLE_TIMEOUT: Duration = Duration::from_secs(180);
const READ_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const NOT_FOUND_BODY: &[u8] = b"404 page not found\n";
const PROXY_AUTH_REALM: &str = "Basic realm=\"Naive\"";
const X_CONTENT_TYPE_OPTIONS: HeaderName = HeaderName::from_static("x-content-type-options");

pub type Relay<'a> = Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;

/// Authenticates users and relays accepted Naive CONNECT streams.
pub trait Handler: Send + Sync + 'static {
    fn verify_user(&self, username: &[u8], password: &[u8]) -> Option<String>;

    fn relay<'a>(
        &'a self,
        target: SocksAddr,
        user: String,
        stream: &'a mut dyn MuxStream,
    ) -> Relay<'a>;
}

pub(crate) enum Dispatch {
    Reply {
        status: StatusCode,
        headers: HeaderMap,
        body: &'static [u8],
        close: bool,
    },
    Tunnel {
        target: SocksAddr,
        user: String,
        padded: bool,
        headers: HeaderMap,
    },
}

fn authenticate(handler: &dyn Handler, headers: &HeaderMap) -> Option<String> {
    let mut values = headers.get_all(PROXY_AUTHORIZATION).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let raw = first.as_bytes();
    let (scheme, token) = raw.split_at_checked(6)?;
    if !scheme.eq_ignore_ascii_case(b"Basic ") {
        return None;
    }
    let decoded = STANDARD.decode(token).ok()?;
    let sep = decoded.iter().position(|&b| b == b':')?;
    handler.verify_user(&decoded[..sep], &decoded[sep + 1..])
}

/// Parses a CONNECT `:authority` / `Host` value matching Go's `socks5.ParseAddr`
/// plus NaiveProxy's strict domain-name validation.
pub(crate) fn parse_connect_authority(authority: &str) -> Option<SocksAddr> {
    let colon = authority.rfind(':')?;
    let port_str = &authority[colon + 1..];
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    let host_part = &authority[..colon];
    if host_part.starts_with('[') {
        let inner = host_part.strip_prefix('[')?.strip_suffix(']')?;
        if inner.contains('[') || inner.contains(']') {
            return None;
        }
        let ip: IpAddr = inner.parse().ok()?;
        return Some(match ip {
            IpAddr::V4(v4) => SocksAddr::Ipv4(v4, port),
            IpAddr::V6(v6) => SocksAddr::Ipv6(v6, port),
        });
    }
    if host_part.is_empty() || host_part.contains(':') {
        return None;
    }
    if let Ok(v4) = host_part.parse::<Ipv4Addr>() {
        return Some(SocksAddr::Ipv4(v4, port));
    }
    if host_part.len() > 255
        || authority.bytes().any(|b| {
            matches!(
                b,
                b'[' | b']' | b' ' | b'\t' | b'/' | b'\\' | b'?' | b'#' | b'@'
            )
        })
    {
        return None;
    }
    Some(SocksAddr::Domain(host_part.to_owned(), port))
}

fn has_nonzero_body_headers(headers: &HeaderMap) -> Result<bool, ()> {
    if headers.contains_key(TRANSFER_ENCODING) {
        return Ok(true);
    }
    let mut lengths = headers.get_all(CONTENT_LENGTH).iter();
    let Some(first) = lengths.next() else {
        return Ok(false);
    };
    let first_bytes = first.as_bytes().trim_ascii();
    for other in lengths {
        if other.as_bytes().trim_ascii() != first_bytes {
            return Err(());
        }
    }
    let text = std::str::from_utf8(first_bytes).map_err(|_| ())?;
    let length = text.parse::<u64>().map_err(|_| ())?;
    if i64::try_from(length).is_err() {
        return Err(());
    }
    Ok(length > 0)
}

pub(crate) fn dispatch_h2_or_h3(handler: &dyn Handler, request: &Request<impl Sized>) -> Dispatch {
    if request.method() != Method::CONNECT {
        return not_found_reply(request.method() == Method::HEAD, false);
    }
    let Some(user) = authenticate(handler, request.headers()) else {
        return auth_required_reply(false);
    };
    let uri = request.uri();
    if uri.scheme().is_some()
        || uri.path_and_query().is_some()
        || !matches!(has_nonzero_body_headers(request.headers()), Ok(false))
    {
        return bad_request_reply(false);
    }
    let authority = uri.authority().map_or("", http::uri::Authority::as_str);
    let Some(target) = parse_connect_authority(authority) else {
        return bad_request_reply(false);
    };
    let mut resp_headers = HeaderMap::new();
    let Some(padded) = negotiate_padding(request.headers(), &mut resp_headers) else {
        return bad_request_reply(false);
    };
    Dispatch::Tunnel {
        target,
        user,
        padded,
        headers: resp_headers,
    }
}

fn dispatch_h1(handler: &dyn Handler, head: &H1RequestHead) -> Dispatch {
    if head.has_body_or_invalid_length {
        return bad_request_reply(true);
    }
    if head.method != Method::CONNECT {
        return not_found_reply(head.method == Method::HEAD, head.close);
    }
    let Some(user) = authenticate(handler, &head.headers) else {
        return auth_required_reply(head.close);
    };
    if head.request_target.contains("://")
        || head.request_target.contains('?')
        || head.request_target.contains('#')
        || head.request_target.contains('@')
        || head.request_target.starts_with('/')
    {
        return bad_request_reply(head.close);
    }
    let Some(target) = parse_connect_authority(&head.request_target) else {
        return bad_request_reply(head.close);
    };
    let mut resp_headers = HeaderMap::new();
    let Some(padded) = negotiate_padding(&head.headers, &mut resp_headers) else {
        return bad_request_reply(head.close);
    };
    if head.request_target == "preamble:0" {
        return Dispatch::Reply {
            status: StatusCode::OK,
            headers: resp_headers,
            body: b"",
            close: true,
        };
    }
    Dispatch::Tunnel {
        target,
        user,
        padded,
        headers: resp_headers,
    }
}

fn not_found_reply(is_head: bool, close: bool) -> Dispatch {
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    Dispatch::Reply {
        status: StatusCode::NOT_FOUND,
        headers,
        body: if is_head { b"" } else { NOT_FOUND_BODY },
        close,
    }
}

fn auth_required_reply(close: bool) -> Dispatch {
    let mut headers = HeaderMap::new();
    headers.insert(
        PROXY_AUTHENTICATE,
        HeaderValue::from_static(PROXY_AUTH_REALM),
    );
    Dispatch::Reply {
        status: StatusCode::PROXY_AUTHENTICATION_REQUIRED,
        headers,
        body: b"",
        close,
    }
}

fn bad_request_reply(close: bool) -> Dispatch {
    Dispatch::Reply {
        status: StatusCode::BAD_REQUEST,
        headers: HeaderMap::new(),
        body: b"",
        close,
    }
}

pub async fn serve(
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    handler: Arc<impl Handler>,
) -> io::Result<()> {
    serve_until(io, handler, std::future::pending()).await
}

/// Serves HTTP/1.1 or HTTP/2 NaiveProxy requests on `io` until EOF or `shutdown`.
pub async fn serve_until(
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    handler: Arc<impl Handler>,
    shutdown: impl Future<Output = ()> + Send,
) -> io::Result<()> {
    let handler: Arc<dyn Handler> = handler;
    let mut shutdown = std::pin::pin!(shutdown);
    serve_until_inner(Box::new(io), handler, shutdown.as_mut()).await
}

async fn serve_until_inner(
    mut io: Box<dyn MuxStream>,
    handler: Arc<dyn Handler>,
    mut shutdown: Pin<&mut (dyn Future<Output = ()> + Send)>,
) -> io::Result<()> {
    let mut prefix = Vec::with_capacity(HTTP2_PREFACE.len());
    for &expected in HTTP2_PREFACE {
        let mut byte = [0];
        let read = tokio::select! {
            biased;
            () = &mut shutdown => return Ok(()),
            res = timeout(READ_HEADER_TIMEOUT, io.read(&mut byte)) => match res {
                Ok(res) => res?,
                Err(_) => return Ok(()),
            },
        };
        if read == 0 {
            return Ok(());
        }
        prefix.push(byte[0]);
        if byte[0] != expected {
            return serve_h1(PrefixedIo::new(io, prefix), handler.as_ref(), shutdown).await;
        }
    }
    serve_h2(PrefixedIo::new(io, prefix), handler, shutdown).await
}

struct H1RequestHead {
    method: Method,
    request_target: String,
    version: Version,
    headers: HeaderMap,
    close: bool,
    has_body_or_invalid_length: bool,
}

enum HeadRead {
    Eof,
    TooLarge,
    Malformed,
    Ready(H1RequestHead),
}

async fn read_h1_head<R: AsyncBufReadExt + Unpin>(reader: &mut R) -> io::Result<HeadRead> {
    let mut raw = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(if raw.is_empty() {
                HeadRead::Eof
            } else {
                HeadRead::Malformed
            });
        }
        let saved = raw.len();
        let remaining = MAX_HEADER_BYTES.saturating_sub(saved);
        if remaining == 0 {
            return Ok(HeadRead::TooLarge);
        }
        let count = available.len().min(remaining);
        raw.extend_from_slice(&available[..count]);
        let restart = saved.saturating_sub(3);
        if let Some(end) = raw[restart..]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|pos| restart + pos + 4)
        {
            reader.consume(end - saved);
            raw.truncate(end);
            return Ok(match parse_h1_head(&raw) {
                Ok(head) => HeadRead::Ready(head),
                Err(()) => HeadRead::Malformed,
            });
        }
        reader.consume(count);
        if raw.len() >= MAX_HEADER_BYTES {
            return Ok(HeadRead::TooLarge);
        }
    }
}

fn parse_h1_head(raw: &[u8]) -> Result<H1RequestHead, ()> {
    let header_count = raw
        .iter()
        .filter(|&&byte| byte == b'\n')
        .count()
        .saturating_sub(2);
    let mut inline = [httparse::EMPTY_HEADER; 32];
    let mut overflow;
    let slots = if header_count <= inline.len() {
        &mut inline[..]
    } else {
        overflow = vec![httparse::EMPTY_HEADER; header_count];
        &mut overflow[..]
    };
    let mut req = httparse::Request::new(slots);
    if req.parse(raw).map_err(|_| ())?.is_partial() {
        return Err(());
    }
    let method = req.method.ok_or(())?.parse::<Method>().map_err(|_| ())?;
    let request_target = req.path.ok_or(())?.to_owned();
    let version = match req.version {
        Some(0) => Version::HTTP_10,
        Some(1) => Version::HTTP_11,
        _ => return Err(()),
    };
    let mut headers = HeaderMap::with_capacity(req.headers.len());
    for header in req.headers {
        let name = HeaderName::from_bytes(header.name.as_bytes()).map_err(|_| ())?;
        let value = HeaderValue::from_bytes(header.value).map_err(|_| ())?;
        headers.append(name, value);
    }
    let has_connection_token = |token: &[u8]| {
        headers
            .get_all(CONNECTION)
            .iter()
            .flat_map(|v| v.as_bytes().split(|&b| b == b','))
            .any(|part| part.trim_ascii().eq_ignore_ascii_case(token))
    };
    let close = has_connection_token(b"close")
        || (version == Version::HTTP_10 && !has_connection_token(b"keep-alive"));
    let has_body_or_invalid_length = !matches!(has_nonzero_body_headers(&headers), Ok(false));
    Ok(H1RequestHead {
        method,
        request_target,
        version,
        headers,
        close,
        has_body_or_invalid_length,
    })
}

async fn write_h1_reply<W: AsyncWrite + Unpin>(
    writer: &mut W,
    version: Version,
    status: StatusCode,
    headers: &HeaderMap,
    body: &[u8],
    close: bool,
) -> io::Result<()> {
    let proto = match version {
        Version::HTTP_10 => "HTTP/1.0",
        _ => "HTTP/1.1",
    };
    let reason = status.canonical_reason().unwrap_or("");
    let date = httpdate::fmt_http_date(SystemTime::now());
    let mut buf = format!("{proto} {} {reason}\r\nDate: {date}\r\n", status.as_u16());
    for (name, value) in headers {
        if let Ok(text) = value.to_str() {
            let display_name = canonical_header_name(name.as_str());
            buf.push_str(&format!("{display_name}: {text}\r\n"));
        }
    }
    buf.push_str(&format!("Content-Length: {}\r\n", body.len()));
    if close {
        buf.push_str("Connection: close\r\n");
    } else if version == Version::HTTP_10 {
        buf.push_str("Connection: keep-alive\r\n");
    }
    buf.push_str("\r\n");
    writer.write_all(buf.as_bytes()).await?;
    if !body.is_empty() {
        writer.write_all(body).await?;
    }
    writer.flush().await
}

fn canonical_header_name(name: &str) -> &str {
    match name {
        "padding" => "Padding",
        "padding-type-reply" => "Padding-Type-Reply",
        "proxy-authenticate" => "Proxy-Authenticate",
        "content-type" => "Content-Type",
        "x-content-type-options" => "X-Content-Type-Options",
        other => other,
    }
}

async fn serve_h1(
    io: PrefixedIo<Box<dyn MuxStream>>,
    handler: &dyn Handler,
    mut shutdown: Pin<&mut (dyn Future<Output = ()> + Send)>,
) -> io::Result<()> {
    let mut reader = BufReader::new(io);
    let mut first_request = true;
    loop {
        if !first_request {
            let ready = tokio::select! {
                biased;
                () = &mut shutdown => return reader.shutdown().await,
                res = timeout(IDLE_TIMEOUT, reader.fill_buf()) => match res {
                    Ok(Ok(buf)) => !buf.is_empty(),
                    Ok(Err(err)) => return Err(err),
                    Err(_) => return reader.shutdown().await,
                },
            };
            if !ready {
                return reader.shutdown().await;
            }
        }
        first_request = false;
        let head = tokio::select! {
            biased;
            () = &mut shutdown => return reader.shutdown().await,
            res = timeout(READ_HEADER_TIMEOUT, read_h1_head(&mut reader)) => match res {
                Ok(res) => res?,
                Err(_) => return reader.shutdown().await,
            },
        };
        let head = match head {
            HeadRead::Eof => return reader.shutdown().await,
            HeadRead::TooLarge => {
                let _ = write_h1_reply(
                    &mut reader,
                    Version::HTTP_11,
                    StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                    &HeaderMap::new(),
                    b"",
                    true,
                )
                .await;
                return reader.shutdown().await;
            }
            HeadRead::Malformed => {
                let _ = write_h1_reply(
                    &mut reader,
                    Version::HTTP_11,
                    StatusCode::BAD_REQUEST,
                    &HeaderMap::new(),
                    b"",
                    true,
                )
                .await;
                return reader.shutdown().await;
            }
            HeadRead::Ready(head) => head,
        };
        match dispatch_h1(handler, &head) {
            Dispatch::Reply {
                status,
                headers,
                body,
                close,
            } => {
                write_h1_reply(&mut reader, head.version, status, &headers, body, close).await?;
                if close {
                    return reader.shutdown().await;
                }
            }
            Dispatch::Tunnel {
                target,
                user,
                padded,
                headers,
            } => {
                let mut resp = String::from("HTTP/1.1 200 OK\r\n");
                if let Some(reply) = headers
                    .get(&HEADER_PADDING_TYPE_REPLY)
                    .and_then(|v| v.to_str().ok())
                {
                    resp.push_str(&format!("Padding-Type-Reply: {reply}\r\n"));
                }
                if let Some(pad) = headers.get(&HEADER_PADDING).and_then(|v| v.to_str().ok()) {
                    resp.push_str(&format!("Padding: {pad}\r\n"));
                }
                resp.push_str("\r\n");
                reader.write_all(resp.as_bytes()).await?;
                reader.flush().await?;

                if padded {
                    let mut stream = PaddingStream::new(reader);
                    tokio::select! {
                        biased;
                        () = &mut shutdown => {}
                        _ = handler.relay(target, user, &mut stream) => {
                            let _ = stream.shutdown().await;
                        }
                    }
                } else {
                    tokio::select! {
                        biased;
                        () = &mut shutdown => {}
                        _ = handler.relay(target, user, &mut reader) => {
                            let _ = reader.shutdown().await;
                        }
                    }
                }
                return Ok(());
            }
        }
    }
}

async fn serve_h2(
    io: PrefixedIo<Box<dyn MuxStream>>,
    handler: Arc<dyn Handler>,
    mut shutdown: Pin<&mut (dyn Future<Output = ()> + Send)>,
) -> io::Result<()> {
    const WINDOW_SIZE: u32 = 1 << 20;
    let mut connection = h2::server::Builder::new()
        .max_concurrent_streams(250)
        .initial_window_size(WINDOW_SIZE)
        .initial_connection_window_size(WINDOW_SIZE)
        .max_frame_size(1 << 20)
        .max_header_list_size(MAX_HEADER_BYTES as u32)
        .header_table_size(4096)
        .handshake(io)
        .await
        .map_err(io::Error::other)?;
    let mut streams = JoinSet::new();
    let idle = sleep(IDLE_TIMEOUT);
    let mut draining = false;
    tokio::pin!(idle);
    loop {
        tokio::select! {
            () = &mut shutdown, if !draining => {
                draining = true;
                connection.graceful_shutdown();
            }
            incoming = connection.accept() => {
                let Some((request, response)) = incoming.transpose().map_err(io::Error::other)? else {
                    return Ok(());
                };
                let handler = handler.clone();
                streams.spawn(async move {
                    let _ = serve_h2_request(request, response, handler.as_ref()).await;
                });
            }
            _ = streams.join_next(), if !streams.is_empty() => {
                if streams.is_empty() {
                    idle.as_mut().reset(Instant::now() + IDLE_TIMEOUT);
                }
            }
            () = &mut idle, if streams.is_empty() => {
                connection.graceful_shutdown();
                let _ = timeout(Duration::from_secs(1), poll_fn(|cx| connection.poll_closed(cx))).await;
                return Ok(());
            }
        }
    }
}

async fn serve_h2_request(
    request: Request<h2::RecvStream>,
    mut sender: h2::server::SendResponse<Bytes>,
    handler: &dyn Handler,
) -> io::Result<()> {
    match dispatch_h2_or_h3(handler, &request) {
        Dispatch::Reply {
            status,
            headers,
            body,
            ..
        } => {
            let mut builder = Response::builder()
                .status(status)
                .header(DATE, httpdate::fmt_http_date(SystemTime::now()))
                .header(CONTENT_LENGTH, body.len().to_string());
            for (name, value) in &headers {
                builder = builder.header(name, value);
            }
            let response = builder.body(()).map_err(io::Error::other)?;
            let end_stream = body.is_empty();
            let mut send = sender
                .send_response(response, end_stream)
                .map_err(io::Error::other)?;
            if !end_stream {
                send.send_data(Bytes::from_static(body), true)
                    .map_err(io::Error::other)?;
            }
            Ok(())
        }
        Dispatch::Tunnel {
            target,
            user,
            padded,
            headers,
        } => {
            let mut builder = Response::builder()
                .status(StatusCode::OK)
                .header(DATE, httpdate::fmt_http_date(SystemTime::now()));
            for (name, value) in &headers {
                builder = builder.header(name, value);
            }
            let response = builder.body(()).map_err(io::Error::other)?;
            let send = sender
                .send_response(response, false)
                .map_err(io::Error::other)?;
            let stream = Http2Stream::from_bodies(send, request.into_body());
            if padded {
                let mut stream = PaddingStream::new(stream);
                let _ = handler.relay(target, user, &mut stream).await;
                stream.shutdown().await?;
            } else {
                let mut stream = stream;
                let _ = handler.relay(target, user, &mut stream).await;
                stream.shutdown().await?;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot;

    struct TestHandler {
        on_relay: Arc<dyn Fn(SocksAddr, String, Vec<u8>) + Send + Sync>,
    }

    impl Handler for TestHandler {
        fn verify_user(&self, username: &[u8], password: &[u8]) -> Option<String> {
            (username == b"alice" && password == b"pass:word").then(|| "alice".to_owned())
        }

        fn relay<'a>(
            &'a self,
            target: SocksAddr,
            user: String,
            stream: &'a mut dyn MuxStream,
        ) -> Relay<'a> {
            Box::pin(async move {
                let mut data = Vec::new();
                stream.read_to_end(&mut data).await?;
                (self.on_relay)(target, user, data.clone());
                stream.write_all(&data).await?;
                stream.flush().await
            })
        }
    }

    fn basic_auth(creds: &str) -> String {
        format!("Basic {}", STANDARD.encode(creds.as_bytes()))
    }

    #[test]
    fn connect_authority_validation_matches_reference_cases() {
        assert_eq!(
            parse_connect_authority("target.example:443"),
            Some(SocksAddr::Domain("target.example".into(), 443))
        );
        assert_eq!(
            parse_connect_authority("target_1.example.:443"),
            Some(SocksAddr::Domain("target_1.example.".into(), 443))
        );
        assert_eq!(
            parse_connect_authority("[2001:db8::1]:8443"),
            Some(SocksAddr::Ipv6("2001:db8::1".parse().unwrap(), 8443))
        );
        assert_eq!(
            parse_connect_authority("preamble:0"),
            Some(SocksAddr::Domain("preamble".into(), 0))
        );
        for invalid in [
            "target.example:65536",
            ":443",
            "[target.example]:443",
            "target.example/path:443",
            "target.example\\path:443",
            "target.example?q:443",
            "user@target.example:443",
            "2001:db8::1:8443",
            "target.example",
            "",
        ] {
            assert_eq!(parse_connect_authority(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn connect_header_validation_matches_reference_cases() {
        let handler = TestHandler {
            on_relay: Arc::new(|_, _, _| {}),
        };
        let auth = basic_auth("alice:pass:word");
        let make_head = || H1RequestHead {
            method: Method::CONNECT,
            request_target: "target.example:443".to_owned(),
            version: Version::HTTP_11,
            headers: {
                let mut h = HeaderMap::new();
                h.insert(PROXY_AUTHORIZATION, HeaderValue::from_str(&auth).unwrap());
                h.insert(HEADER_PADDING, HeaderValue::from_static("legacy"));
                h
            },
            close: false,
            has_body_or_invalid_length: false,
        };

        // Origin Authorization instead of Proxy-Authorization -> 407
        let mut h = make_head();
        h.headers.remove(PROXY_AUTHORIZATION);
        h.headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&auth).unwrap(),
        );
        match dispatch_h1(&handler, &h) {
            Dispatch::Reply {
                status, headers, ..
            } => {
                assert_eq!(status, StatusCode::PROXY_AUTHENTICATION_REQUIRED);
                assert!(headers.contains_key(PROXY_AUTHENTICATE));
                assert!(!headers.contains_key(&HEADER_PADDING));
            }
            Dispatch::Tunnel { .. } => panic!("expected 407"),
        }

        // Duplicate Proxy-Authorization -> 407
        let mut h = make_head();
        h.headers
            .append(PROXY_AUTHORIZATION, HeaderValue::from_str(&auth).unwrap());
        assert!(matches!(
            dispatch_h1(&handler, &h),
            Dispatch::Reply {
                status: StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                ..
            }
        ));

        // Unsupported padding -> 400 with no padding headers
        let mut h = make_head();
        h.headers.insert(
            super::super::padding::HEADER_PADDING_TYPE_REQUEST,
            HeaderValue::from_static("7"),
        );
        match dispatch_h1(&handler, &h) {
            Dispatch::Reply {
                status, headers, ..
            } => {
                assert_eq!(status, StatusCode::BAD_REQUEST);
                assert!(!headers.contains_key(&HEADER_PADDING));
                assert!(!headers.contains_key(&HEADER_PADDING_TYPE_REPLY));
            }
            Dispatch::Tunnel { .. } => panic!("expected 400"),
        }

        // Preamble on HTTP/1 -> 200 close with padding header
        let mut h = make_head();
        h.request_target = "preamble:0".to_owned();
        match dispatch_h1(&handler, &h) {
            Dispatch::Reply {
                status,
                headers,
                close,
                ..
            } => {
                assert_eq!(status, StatusCode::OK);
                assert!(close);
                assert!(headers.contains_key(&HEADER_PADDING));
            }
            Dispatch::Tunnel { .. } => panic!("expected 200 reply for preamble"),
        }

        // Non-CONNECT -> 404 without auth
        let mut h = make_head();
        h.method = Method::GET;
        h.headers.clear();
        match dispatch_h1(&handler, &h) {
            Dispatch::Reply { status, body, .. } => {
                assert_eq!(status, StatusCode::NOT_FOUND);
                assert_eq!(body, NOT_FOUND_BODY);
            }
            Dispatch::Tunnel { .. } => panic!("expected 404"),
        }
    }

    #[tokio::test]
    async fn http1_early_data_and_padding_work_end_to_end() {
        let (tx, rx) = oneshot::channel();
        let tx = Arc::new(std::sync::Mutex::new(Some(tx)));
        let handler = Arc::new(TestHandler {
            on_relay: Arc::new(move |target, user, data| {
                if let Some(tx) = tx.lock().unwrap().take() {
                    let _ = tx.send((target, user, data));
                }
            }),
        });
        let (mut client, server) = tokio::io::duplex(4096);
        let serving = tokio::spawn(serve(server, handler));
        let auth = basic_auth("alice:pass:word");
        // Send CONNECT request + first padded frame in a single write
        let mut req = format!(
            "CONNECT [2001:db8::1]:8443 HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\nProxy-Authorization: {auth}\r\nPadding: legacy\r\n\r\n"
        )
        .into_bytes();
        req.extend_from_slice(b"\x00\x04\x02ping\x00\x00");
        client.write_all(&req).await.unwrap();
        client.shutdown().await.unwrap();

        let mut reader = BufReader::new(client);
        let mut header_bytes = Vec::new();
        while !header_bytes.ends_with(b"\r\n\r\n") {
            let mut b = [0u8; 1];
            reader.read_exact(&mut b).await.unwrap();
            header_bytes.push(b[0]);
        }
        let header_str = std::str::from_utf8(&header_bytes).unwrap();
        assert!(header_str.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(header_str.contains("Padding: "));

        let mut padded_reply = PaddingStream::new(reader);
        let mut echoed = Vec::new();
        padded_reply.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"ping");

        let (target, user, data) = rx.await.unwrap();
        assert_eq!(user, "alice");
        assert_eq!(
            target,
            SocksAddr::Ipv6("2001:db8::1".parse().unwrap(), 8443)
        );
        assert_eq!(data, b"ping");
        serving.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn http2_home_probe_and_connect_stream_work_on_same_connection() {
        let handler = Arc::new(TestHandler {
            on_relay: Arc::new(|_, _, _| {}),
        });
        let (client, server) = tokio::io::duplex(8192);
        let serving = tokio::spawn(serve(server, handler));
        timeout(Duration::from_secs(2), async {
            let (mut client, driver) = h2::client::handshake(client).await.unwrap();
            let driver = tokio::spawn(driver);

            // 1. Unauthenticated GET / -> 404
            let req = Request::get("https://proxy.example/").body(()).unwrap();
            let (resp, _) = client.send_request(req, true).unwrap();
            let resp = resp.await.unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
            {
                let mut body = resp.into_body();
                let mut data = Vec::new();
                while let Some(chunk) = body.data().await {
                    data.extend_from_slice(&chunk.unwrap());
                }
                assert_eq!(data, NOT_FOUND_BODY);
            }

            // 2. Authenticated CONNECT with Padding-Type-Request: 0, 1
            let req = Request::connect("target_1.example.:443")
                .header(PROXY_AUTHORIZATION, basic_auth("alice:pass:word"))
                .header("padding-type-request", "0, 1")
                .body(())
                .unwrap();
            let (resp, mut send) = client.send_request(req, false).unwrap();
            let resp = resp.await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(
                resp.headers()
                    .get(&HEADER_PADDING_TYPE_REPLY)
                    .and_then(|v| v.to_str().ok()),
                Some("0")
            );
            assert!(resp.headers().get(&HEADER_PADDING).is_none());
            send.send_data(Bytes::from_static(b"bye"), true).unwrap();
            drop(send);
            {
                let mut body = resp.into_body();
                let mut data = Vec::new();
                while let Some(chunk) = body.data().await {
                    data.extend_from_slice(&chunk.unwrap());
                }
                assert_eq!(data, b"bye");
            }

            drop(client);
            driver.await.unwrap().unwrap();
            serving.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }
}
