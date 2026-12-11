//! Sudoku's WebSocket HTTPMask carrier and its optional early handshake.

use std::fmt::Write as _;
use std::future::Future;
use std::io;
use std::time::Duration;

use ::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rand::RngExt as _;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::ws::{WsStream, compute_mihomo_ws_accept, compute_ws_accept};

use super::raw::{PrefixedIo, random_cover_headers, validate_legacy_path_root};

mod auth;
mod http;
pub mod split_codec;
pub mod split_session;

use self::http::{Head, header, invalid_http, request_line, strip_line_end};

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
    let mut head = Head::default();
    let header_end = match tokio::time::timeout(HEADER_TIMEOUT, head.request(&mut io)).await {
        Ok(Ok(Some(end))) => end,
        Ok(Err(error)) if head.bytes.is_empty() => return Err(error),
        Err(_) if head.bytes.is_empty() => return Err(io::ErrorKind::TimedOut.into()),
        _ => return Ok(pass_through(io, head.bytes, false)),
    };
    let request = Request::parse(&head.bytes[..header_end]);
    let Some(request) = request else {
        return Ok(pass_through(io, head.bytes, false));
    };
    let upgrade = request.is_websocket();
    let mode = request.field("X-Sudoku-Tunnel");
    if !upgrade && mode.is_empty() {
        return Ok(pass_through(io, head.bytes, false));
    }
    if !upgrade && !mode.eq_ignore_ascii_case("ws") {
        return Ok(reject(io, head, fallback, StatusCode::NOT_FOUND).await);
    }

    let Some((target, query)) = target_parts(request.target) else {
        return Ok(reject(io, head, fallback, StatusCode::BAD_REQUEST).await);
    };
    if target != path.as_bytes() {
        return Ok(reject(io, head, fallback, StatusCode::NOT_FOUND).await);
    }
    if !request.method.eq_ignore_ascii_case(b"GET") || !upgrade {
        return Ok(reject(io, head, fallback, StatusCode::BAD_REQUEST).await);
    }

    let header = request.field("Authorization");
    let auth_value = if header.is_empty() {
        query_value(query, "auth")
    } else {
        header.into()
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
    let root = validate_legacy_path_root(root)?;
    Ok(if root.is_empty() {
        WS_PATH.to_owned()
    } else {
        format!("/{root}{WS_PATH}")
    })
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

    fn field(&self, name: &str) -> &'a str {
        for line in self.fields() {
            let Some((header, value)) = header(line) else {
                continue;
            };
            if str::from_utf8(header).is_ok_and(|header| header.trim().eq_ignore_ascii_case(name)) {
                return str::from_utf8(value).unwrap_or_default().trim();
            }
        }
        ""
    }

    fn is_websocket(&self) -> bool {
        self.field("Upgrade").eq_ignore_ascii_case("websocket")
            && has_upgrade_token(self.field("Connection").as_bytes())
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

fn target_parts(target: &[u8]) -> Option<(Vec<u8>, &str)> {
    if target.iter().any(u8::is_ascii_control) {
        return None;
    }
    let text = str::from_utf8(target).ok()?;
    let (path, query) = text.split_once('?').unwrap_or((text, ""));
    let uri;
    let path = if path.starts_with('/') || path == "*" {
        path
    } else {
        uri = text.parse::<::http::Uri>().ok()?;
        uri.scheme()?;
        uri.path()
    };
    if !valid_url_escapes(path) {
        return None;
    }
    Some((percent_encoding::percent_decode_str(path).collect(), query))
}

fn valid_url_escapes(value: &str) -> bool {
    let bytes = value.as_bytes();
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

fn query_value<'a>(query: &'a str, key: &str) -> std::borrow::Cow<'a, str> {
    query
        .split('&')
        .filter(|pair| !pair.contains(';') && valid_url_escapes(pair))
        .flat_map(|pair| form_urlencoded::parse(pair.as_bytes()))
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
