//! Sudoku's WebSocket and split HTTPMask carriers and their early handshake.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::future::Future;
use std::io;
use std::time::Duration;

use ::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rand::RngExt as _;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::sing_mux::MuxStream;
use crate::ws::{WsStream, compute_mihomo_ws_accept, compute_ws_accept};

use super::raw::{PrefixedIo, random_cover_headers, validate_legacy_path_root};

mod auth;
pub mod env_proxy;
mod http;
mod preconnect;
pub mod proxy_tunnel;
mod split_authorize;
pub mod split_client;
pub mod split_codec;
mod split_server;
pub mod split_session;

use self::http::{Head, header, invalid_http, request_line, strip_line_end};
use self::split_codec::SplitMode;
use self::split_server::{SplitAccept, SplitServer, accept_split};
use self::split_session::SplitSessions;

const HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const WS_PATH: &str = "/ws";
const EARLY_HEADER: &str = "X-Sudoku-Early";

pub enum WebSocketAccept<IO, S> {
    Upgraded {
        stream: WsStream<PrefixedIo<IO>>,
        early: Option<S>,
    },
    PassThrough {
        stream: PrefixedIo<IO>,
        rejected: bool,
    },
    Done,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TunnelMode {
    WebSocket,
    Stream,
    Poll,
    Auto,
}

pub enum TunnelAccept<IO, S> {
    Upgraded {
        stream: Box<dyn MuxStream>,
        early: Option<S>,
    },
    PassThrough {
        stream: PrefixedIo<IO>,
        rejected: bool,
    },
    Done,
}

/// The HTTPMask modes and split sessions owned by one Sudoku listener.
pub struct TunnelServer {
    mode: TunnelMode,
    path_root: String,
    websocket_path: String,
    fallback: bool,
    sessions: SplitSessions,
}

impl TunnelServer {
    pub fn new(mode: TunnelMode, path_root: &str, fallback: bool) -> io::Result<Self> {
        let path_root = validate_legacy_path_root(path_root)?.to_owned();
        Ok(Self {
            mode,
            websocket_path: websocket_path(&path_root),
            path_root,
            fallback,
            sessions: SplitSessions::new(Duration::ZERO),
        })
    }

    pub async fn accept<IO, S, Prepare, Fut>(
        &self,
        mut io: IO,
        seed: &str,
        prepare: Prepare,
    ) -> io::Result<TunnelAccept<IO, S>>
    where
        IO: MuxStream + 'static,
        Prepare: FnOnce(Vec<u8>) -> Fut,
        Fut: Future<Output = io::Result<(Vec<u8>, S)>>,
    {
        let (head, end) = probe_request(&mut io).await?;
        let request = end.and_then(|end| Request::parse(&head.bytes[..end]).map(|req| (end, req)));
        let Some((end, request)) = request else {
            return Ok(pass_through(io, head.bytes, false).into());
        };
        let mode = request.tunnel_mode();
        if mode.is_empty() {
            return Ok(pass_through(io, head.bytes, false).into());
        }
        let accepts = |requested| self.mode == TunnelMode::Auto || self.mode == requested;
        if mode.eq_ignore_ascii_case("ws") && accepts(TunnelMode::WebSocket) {
            return accept_websocket_request(
                io,
                head,
                end,
                &self.websocket_path,
                seed,
                self.fallback,
                prepare,
            )
            .await
            .map(Into::into);
        }
        let mode = if mode.eq_ignore_ascii_case("stream") && accepts(TunnelMode::Stream) {
            SplitMode::Stream
        } else if mode.eq_ignore_ascii_case("poll") && accepts(TunnelMode::Poll) {
            SplitMode::Poll
        } else {
            return Ok(reject(io, head, self.fallback, StatusCode::NOT_FOUND)
                .await
                .into());
        };
        let accepted = accept_split(
            io,
            head,
            end,
            SplitServer {
                mode,
                path_root: &self.path_root,
                fallback: self.fallback,
                sessions: &self.sessions,
            },
            prepare,
        )
        .await?;
        Ok(match accepted {
            SplitAccept::Authorized { stream, early } => TunnelAccept::Upgraded {
                stream: Box::new(stream),
                early,
            },
            SplitAccept::FullDuplex { stream } => TunnelAccept::Upgraded {
                stream: Box::new(stream),
                early: None,
            },
            SplitAccept::PassThrough { stream, rejected } => {
                TunnelAccept::PassThrough { stream, rejected }
            }
            SplitAccept::Done => TunnelAccept::Done,
        })
    }
}

impl<IO: MuxStream + 'static, S> From<WebSocketAccept<IO, S>> for TunnelAccept<IO, S> {
    fn from(accepted: WebSocketAccept<IO, S>) -> Self {
        match accepted {
            WebSocketAccept::Upgraded { stream, early } => Self::Upgraded {
                stream: Box::new(stream),
                early,
            },
            WebSocketAccept::PassThrough { stream, rejected } => {
                Self::PassThrough { stream, rejected }
            }
            WebSocketAccept::Done => Self::Done,
        }
    }
}

/// Open the WS carrier; the caller negotiates Sudoku on it if no early response arrived.
pub async fn connect_websocket<IO: AsyncRead + AsyncWrite + Unpin>(
    mut io: IO,
    host_header: &str,
    path_root: &str,
    seed: &str,
    early_request: &[u8],
) -> io::Result<(WsStream<PrefixedIo<IO>>, Option<Vec<u8>>)> {
    let path = configured_path(path_root)?;
    let mut nonce = [0u8; 16];
    rand::rng().fill(&mut nonce);
    let key = STANDARD.encode(nonce);
    let token = auth::token(seed, auth::now());
    let request = upgrade_request(host_header, &path, &key, token.as_deref(), early_request);
    io.write_all(request.as_bytes()).await?;
    io.flush().await?;

    let mut head = Head::default();
    let early = read_upgrade_response(&mut io, &mut head, &key, !early_request.is_empty()).await?;
    let ws = WsStream::new(PrefixedIo::new(io, head.take_read_ahead()), true)
        .with_strict_frame_headers()
        .with_flush_only_shutdown();
    Ok((ws, early))
}

/// Inspect the carrier and accept a WS tunnel or replay the sniffed bytes.
pub async fn accept_websocket<IO, S, Prepare, Fut>(
    mut io: IO,
    path_root: &str,
    seed: &str,
    fallback: bool,
    prepare: Prepare,
) -> io::Result<WebSocketAccept<IO, S>>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    Prepare: FnOnce(Vec<u8>) -> Fut,
    Fut: Future<Output = io::Result<(Vec<u8>, S)>>,
{
    let path = configured_path(path_root)?;
    let (head, end) = probe_request(&mut io).await?;
    let request = end.and_then(|end| Request::parse(&head.bytes[..end]).map(|req| (end, req)));
    let Some((end, request)) = request else {
        return Ok(pass_through(io, head.bytes, false));
    };
    let mode = request.tunnel_mode();
    if mode.is_empty() {
        return Ok(pass_through(io, head.bytes, false));
    }
    if !mode.eq_ignore_ascii_case("ws") {
        return Ok(reject(io, head, fallback, StatusCode::NOT_FOUND).await);
    }
    accept_websocket_request(io, head, end, &path, seed, fallback, prepare).await
}

async fn probe_request(io: &mut (impl AsyncRead + Unpin)) -> io::Result<(Head, Option<usize>)> {
    let mut head = Head::default();
    let end = match tokio::time::timeout(HEADER_TIMEOUT, head.request(io)).await {
        Ok(Ok(end)) => end,
        Ok(Err(error)) if head.bytes.is_empty() => return Err(error),
        Err(_) if head.bytes.is_empty() => return Err(io::ErrorKind::TimedOut.into()),
        _ => None,
    };
    Ok((head, end))
}

async fn accept_websocket_request<IO, S, Prepare, Fut>(
    mut io: IO,
    head: Head,
    header_end: usize,
    path: &str,
    seed: &str,
    fallback: bool,
    prepare: Prepare,
) -> io::Result<WebSocketAccept<IO, S>>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    Prepare: FnOnce(Vec<u8>) -> Fut,
    Fut: Future<Output = io::Result<(Vec<u8>, S)>>,
{
    let Some(request) = Request::parse(&head.bytes[..header_end]) else {
        return Ok(pass_through(io, head.bytes, false));
    };
    let Some((target, query)) = target_parts(request.target) else {
        return Ok(reject(io, head, fallback, StatusCode::BAD_REQUEST).await);
    };
    if target != path.as_bytes() {
        return Ok(reject(io, head, fallback, StatusCode::NOT_FOUND).await);
    }
    if !request.method.eq_ignore_ascii_case(b"GET") || !request.is_websocket() {
        return Ok(reject(io, head, fallback, StatusCode::BAD_REQUEST).await);
    }

    let header = request.field("Authorization");
    let auth_value = if header.is_empty() {
        query_value(query, "auth")
    } else {
        header
    };
    if !auth::verify(seed, &auth_value, auth::now()) {
        return Ok(reject(io, head, fallback, StatusCode::NOT_FOUND).await);
    }
    let early = query_value(query, "ed");
    let mut response_data = None;
    let mut early_state = None;
    if !early.trim().is_empty() {
        let Ok(payload) = auth::decode_base64(early.trim()) else {
            return Ok(reject(io, head, fallback, StatusCode::BAD_REQUEST).await);
        };
        if !payload.is_empty() {
            let Ok((data, state)) = prepare(payload).await else {
                return Ok(reject(io, head, fallback, StatusCode::NOT_FOUND).await);
            };
            response_data = Some(data);
            early_state = Some(state);
        }
    }

    let Some(version) = http::version(request.protocol) else {
        // gobwas exits before it can write an HTTP response to a malformed request line.
        return Ok(WebSocketAccept::Done);
    };
    let key = match request.upgrade_key(version) {
        Ok(key) => key,
        Err(error) => {
            reply_upgrade_error(io, &error).await;
            return Ok(WebSocketAccept::Done);
        }
    };
    let accept = compute_mihomo_ws_accept(key);
    let mut response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n"
    );
    if let Some(data) = response_data.filter(|data| !data.is_empty()) {
        let _ = write!(
            response,
            "{EARLY_HEADER}: {}\r\n",
            URL_SAFE_NO_PAD.encode(data)
        );
    }
    response.push_str("\r\n");
    if io.write_all(response.as_bytes()).await.is_err() || io.flush().await.is_err() {
        return Ok(WebSocketAccept::Done);
    }
    let prefetch = head.take_after_server_upgrade(header_end);
    let stream = WsStream::new(PrefixedIo::new(io, prefetch), false)
        .with_strict_frame_headers()
        .with_flush_only_shutdown();
    Ok(WebSocketAccept::Upgraded {
        stream,
        early: early_state,
    })
}

fn configured_path(root: &str) -> io::Result<String> {
    Ok(websocket_path(validate_legacy_path_root(root)?))
}

fn websocket_path(root: &str) -> String {
    if root.is_empty() {
        WS_PATH.to_owned()
    } else {
        format!("/{root}{WS_PATH}")
    }
}

fn upgrade_request(host: &str, path: &str, key: &str, token: Option<&str>, early: &[u8]) -> String {
    let mut target = path.to_owned();
    if let Some(token) = token {
        let _ = write!(target, "?auth={token}");
    }
    if !early.is_empty() {
        let separator = if token.is_some() { '&' } else { '?' };
        let _ = write!(target, "{separator}ed={}", URL_SAFE_NO_PAD.encode(early));
    }
    let mut request = format!(
        "GET {target} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n"
    );
    // The Go writer emits additional http.Header fields in sorted name order.
    let mut fields = random_cover_headers();
    fields.sort_unstable_by_key(|&(name, _)| name);
    for &(name, value) in &fields[..3] {
        let _ = write!(request, "{name}: {value}\r\n");
    }
    if let Some(token) = token {
        let _ = write!(request, "Authorization: Bearer {token}\r\n");
    }
    let (_, user_agent) = fields[3];
    let _ = write!(
        request,
        "Cache-Control: no-cache\r\nPragma: no-cache\r\nUser-Agent: {user_agent}\r\n\
         X-Sudoku-Tunnel: ws\r\nX-Sudoku-Version: 1\r\n\r\n"
    );
    request
}

async fn read_upgrade_response(
    io: &mut (impl AsyncRead + Unpin),
    head: &mut Head,
    key: &str,
    receive_early: bool,
) -> io::Result<Option<Vec<u8>>> {
    let line = head.line(io, usize::MAX).await?;
    let (protocol, status, _) = request_line(strip_line_end(&head.bytes[line]))
        .ok_or_else(|| invalid_http("malformed HTTP response"))?;
    let (major, minor) =
        http::version(protocol).ok_or_else(|| invalid_http("malformed HTTP response"))?;
    if major != 1 || minor < 1 {
        return Err(invalid_http("handshake error: bad HTTP protocol version"));
    }
    let status: u16 = str::from_utf8(status)
        .ok()
        .and_then(|status| status.parse().ok())
        .ok_or_else(|| invalid_http("malformed HTTP response"))?;
    if status != StatusCode::SWITCHING_PROTOCOLS.as_u16() {
        return Err(invalid_http(format!(
            "unexpected HTTP response status: {status}"
        )));
    }

    let expected = compute_ws_accept(key);
    let mut seen = [false; 3];
    let mut early = None;
    loop {
        let line = head.line(io, usize::MAX).await?;
        let line = strip_line_end(&head.bytes[line]);
        if line.is_empty() {
            break;
        }
        let (name, value) = header(line).ok_or_else(|| invalid_http("malformed HTTP response"))?;
        for (index, (field, valid)) in [
            ("Upgrade", value.eq_ignore_ascii_case(b"websocket")),
            ("Connection", value.eq_ignore_ascii_case(b"upgrade")),
            ("Sec-WebSocket-Accept", value == expected.as_bytes()),
        ]
        .into_iter()
        .enumerate()
        {
            if name.eq_ignore_ascii_case(field.as_bytes()) {
                if !valid {
                    return Err(invalid_http(bad_header(field)));
                }
                seen[index] = true;
            }
        }
        if name.eq_ignore_ascii_case(b"Sec-WebSocket-Protocol") {
            return Err(invalid_http(
                "unexpected protocol in \"Sec-WebSocket-Protocol\" header",
            ));
        }
        if name.eq_ignore_ascii_case(b"Sec-WebSocket-Extensions") && !value.is_empty() {
            return Err(invalid_http(
                "unexpected extensions in \"Sec-WebSocket-Protocol\" header",
            ));
        }
        if receive_early && name.eq_ignore_ascii_case(EARLY_HEADER.as_bytes()) {
            let value = str::from_utf8(value).map_err(invalid_http_display)?;
            early = Some(auth::decode_base64(value.trim())?);
        }
    }
    for (index, field) in ["Upgrade", "Connection", "Sec-WebSocket-Accept"]
        .into_iter()
        .enumerate()
    {
        if !seen[index] {
            return Err(invalid_http(bad_header(field)));
        }
    }
    Ok(early)
}

fn invalid_http_display(error: impl std::fmt::Display) -> io::Error {
    invalid_http(error.to_string())
}

fn bad_header(field: &str) -> String {
    format!("handshake error: bad {field:?} header")
}

struct Request<'a> {
    method: &'a [u8],
    target: &'a [u8],
    protocol: &'a [u8],
    fields: &'a [u8],
}

impl<'a> Request<'a> {
    fn parse(head: &'a [u8]) -> Option<Self> {
        let end = head.iter().position(|&byte| byte == b'\n')? + 1;
        let (line, fields) = head.split_at(end);
        let (method, target, protocol) = request_line(strip_line_end(line))?;
        Some(Self {
            method,
            target,
            protocol,
            fields,
        })
    }

    fn fields(&self) -> impl Iterator<Item = &'a [u8]> {
        self.fields
            .split_inclusive(|&byte| byte == b'\n')
            .map(strip_line_end)
            .take_while(|line| !line.is_empty())
    }

    fn field(&self, name: &str) -> Cow<'a, str> {
        for line in self.fields() {
            let Some((header, value)) = header(line) else {
                continue;
            };
            if str::from_utf8(header).is_ok_and(|header| header.trim().eq_ignore_ascii_case(name)) {
                return match String::from_utf8_lossy(value) {
                    Cow::Borrowed(value) => Cow::Borrowed(value.trim()),
                    Cow::Owned(value) => Cow::Owned(value.trim().to_owned()),
                };
            }
        }
        Cow::Borrowed("")
    }

    fn is_websocket(&self) -> bool {
        self.field("Upgrade").eq_ignore_ascii_case("websocket")
            && has_upgrade_token(self.field("Connection").as_bytes())
    }

    fn tunnel_mode(&self) -> Cow<'a, str> {
        if self.is_websocket() {
            Cow::Borrowed("ws")
        } else {
            self.field("X-Sudoku-Tunnel")
        }
    }

    fn upgrade_key(&self, (major, minor): (u32, u32)) -> Result<&'a [u8], UpgradeError> {
        if major != 1 || minor < 1 {
            return Err(UpgradeError::new(
                StatusCode::HTTP_VERSION_NOT_SUPPORTED,
                "handshake error: bad HTTP protocol version",
            ));
        }
        if self.method != b"GET" {
            return Err(UpgradeError::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "handshake error: bad HTTP request method",
            ));
        }

        let mut host = false;
        let mut upgrade = false;
        let mut connection = false;
        let mut version = false;
        let mut key = None;
        for line in self.fields() {
            let (name, value) = header(line).ok_or_else(|| {
                UpgradeError::new(StatusCode::BAD_REQUEST, "malformed HTTP request")
            })?;
            if name.eq_ignore_ascii_case(b"Host") {
                host = true;
            } else if name.eq_ignore_ascii_case(b"Upgrade") {
                if !value.eq_ignore_ascii_case(b"websocket") {
                    return Err(UpgradeError::bad_header("Upgrade"));
                }
                upgrade = true;
            } else if name.eq_ignore_ascii_case(b"Connection") {
                if !has_upgrade_token(value) {
                    return Err(UpgradeError::bad_header("Connection"));
                }
                connection = true;
            } else if name.eq_ignore_ascii_case(b"Sec-WebSocket-Version") {
                if value != b"13" {
                    return Err(UpgradeError::new(
                        StatusCode::UPGRADE_REQUIRED,
                        bad_header("Sec-WebSocket-Version"),
                    ));
                }
                version = true;
            } else if name.eq_ignore_ascii_case(b"Sec-WebSocket-Key") {
                if value.len() != 24 {
                    return Err(UpgradeError::bad_header("Sec-WebSocket-Key"));
                }
                key = Some(value);
            }
        }
        for (seen, name) in [
            (host, "Host"),
            (upgrade, "Upgrade"),
            (connection, "Connection"),
            (version, "Sec-WebSocket-Version"),
        ] {
            if !seen {
                return Err(UpgradeError::bad_header(name));
            }
        }
        key.ok_or_else(|| UpgradeError::bad_header("Sec-WebSocket-Key"))
    }
}

fn has_upgrade_token(value: &[u8]) -> bool {
    value
        .split(|&byte| byte == b',')
        .any(|part| part.trim_ascii().eq_ignore_ascii_case(b"upgrade"))
}

fn target_parts(target: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    if target.iter().any(u8::is_ascii_control) {
        return None;
    }
    if target == b"*" {
        return Some((target.to_vec(), b""));
    }
    let mut parts = target.splitn(2, |&byte| byte == b'?');
    let path = parts.next()?;
    let query = parts.next().unwrap_or_default();
    let path = if path.starts_with(b"/") {
        path
    } else {
        let scheme_end = path.iter().position(|&byte| byte == b':')?;
        let (scheme, rest) = path.split_at(scheme_end);
        if !scheme.first().is_some_and(u8::is_ascii_alphabetic)
            || !scheme
                .iter()
                .all(|&byte| byte.is_ascii_alphanumeric() || b"+-.".contains(&byte))
        {
            return None;
        }
        let rest = &rest[1..];
        if let Some(authority) = rest.strip_prefix(b"//") {
            let end = authority
                .iter()
                .position(|&byte| byte == b'/')
                .unwrap_or(authority.len());
            let (authority, path) = authority.split_at(end);
            if !valid_request_authority(authority, scheme) {
                return None;
            }
            path
        } else if rest.starts_with(b"/") {
            rest
        } else {
            // Go treats a scheme followed by a rootless path as opaque.
            b""
        }
    };
    if !valid_url_escapes(path) {
        return None;
    }
    Some((percent_encoding::percent_decode(path).collect(), query))
}

fn valid_request_authority(authority: &[u8], scheme: &[u8]) -> bool {
    let mut parts = authority.rsplitn(2, |&byte| byte == b'@');
    let host = parts.next().unwrap_or_default();
    if let Some(user) = parts.next()
        && (!valid_url_escapes(user)
            || !user
                .iter()
                .all(|&byte| byte.is_ascii_alphanumeric() || b"-._:~!$&'()*+,;=%@".contains(&byte)))
    {
        return false;
    }
    if let Some(literal) = host.strip_prefix(b"[") {
        let Some(end) = literal.iter().rposition(|&byte| byte == b']') else {
            return false;
        };
        let (address, port) = literal.split_at(end);
        let zone = address.windows(3).position(|bytes| bytes == b"%25");
        let (address, zone) = address.split_at(zone.unwrap_or(address.len()));
        return valid_request_port(&port[1..])
            && str::from_utf8(address)
                .is_ok_and(|address| address.parse::<std::net::Ipv6Addr>().is_ok())
            && (zone.is_empty() || (zone.len() > 3 && valid_host_escapes(zone, true)));
    }
    let colon = |&byte: &u8| byte == b':';
    let port = if scheme.eq_ignore_ascii_case(b"http") || scheme.eq_ignore_ascii_case(b"https") {
        host.iter().position(colon)
    } else {
        host.iter().rposition(colon)
    };
    !host.contains(&b'[')
        && port.is_none_or(|port| valid_request_port(&host[port..]))
        && valid_host_escapes(host, false)
}

fn valid_request_port(port: &[u8]) -> bool {
    port.is_empty()
        || port
            .strip_prefix(b":")
            .is_some_and(|port| port.iter().all(u8::is_ascii_digit))
}

fn valid_host_byte(byte: u8) -> bool {
    !byte.is_ascii() || byte.is_ascii_alphanumeric() || b"!$&'()*+,;=:[]<>\"-_.~".contains(&byte)
}

fn valid_host_escapes(bytes: &[u8], zone: bool) -> bool {
    valid_url_escapes(bytes)
        && bytes.iter().enumerate().all(|(offset, &byte)| {
            if byte == b'%' {
                let escaped = &bytes[offset..offset + 3];
                if zone {
                    percent_encoding::percent_decode(escaped)
                        .next()
                        .is_some_and(|value| {
                            value == b'%' || value == b' ' || valid_host_byte(value)
                        })
                } else {
                    escaped[1] >= b'8' || escaped == b"%25"
                }
            } else {
                valid_host_byte(byte)
            }
        })
}

fn valid_url_escapes(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .enumerate()
        .filter(|&(_, &byte)| byte == b'%')
        .all(|(i, _)| {
            bytes
                .get(i + 1..i + 3)
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
        })
}

fn query_value<'a>(query: &'a [u8], key: &str) -> Cow<'a, str> {
    query
        .split(|&byte| byte == b'&')
        .filter(|pair| !pair.contains(&b';') && valid_url_escapes(pair))
        .flat_map(form_urlencoded::parse)
        .find_map(|(field, value)| (field == key).then_some(value))
        .unwrap_or_default()
}

fn pass_through<IO, S>(io: IO, prefix: Vec<u8>, rejected: bool) -> WebSocketAccept<IO, S> {
    WebSocketAccept::PassThrough {
        stream: PrefixedIo::new(io, prefix),
        rejected,
    }
}

async fn reject<IO: AsyncWrite + Unpin, S>(
    mut io: IO,
    head: Head,
    fallback: bool,
    status: StatusCode,
) -> WebSocketAccept<IO, S> {
    if fallback {
        return pass_through(io, head.bytes, true);
    }
    let body = match status {
        StatusCode::NOT_FOUND => "not found",
        _ => "bad request",
    };
    let body_len = body.len();
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {body_len}\r\n\
         Connection: close\r\n\r\n{body}"
    );
    let _ = io.write_all(response.as_bytes()).await;
    let _ = io.flush().await;
    WebSocketAccept::Done
}

struct UpgradeError {
    status: StatusCode,
    body: String,
}

impl UpgradeError {
    fn new(status: StatusCode, body: impl Into<String>) -> Self {
        Self {
            status,
            body: body.into(),
        }
    }

    fn bad_header(field: &str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, bad_header(field))
    }
}

async fn reply_upgrade_error(mut io: impl AsyncWrite + Unpin, error: &UpgradeError) {
    let version = if error.status == StatusCode::UPGRADE_REQUIRED {
        "Sec-WebSocket-Version: 13\r\n"
    } else {
        ""
    };
    let response = format!(
        "HTTP/1.1 {}\r\nContent-Type: text/plain; charset=utf-8\r\n\
         {version}Content-Length: {}\r\n\r\n{}",
        error.status,
        error.body.len(),
        error.body
    );
    let _ = io.write_all(response.as_bytes()).await;
    let _ = io.flush().await;
}

#[cfg(test)]
mod tests;
