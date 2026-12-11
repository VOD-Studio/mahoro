//! Proxy handshakes for a connected HTTPMask carrier.

use std::io;
use std::net::IpAddr;
use std::time::Duration;

use ::http::header::{CONTENT_LENGTH, HeaderName, HeaderValue, TRAILER, TRANSFER_ENCODING};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use crate::socks5::{ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, CMD_CONNECT, SocksAddr, VERSION};

use super::http::{invalid_http, strip_line_end, version};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
const RESPONSE_LIMIT: u64 = 10 << 20;

/// Encode proxy URL user information for an HTTP Proxy-Authorization header.
pub fn basic_authorization(username: &[u8], password: &[u8]) -> String {
    let mut credentials = Vec::with_capacity(username.len() + password.len() + 1);
    credentials.extend_from_slice(username);
    credentials.push(b':');
    credentials.extend_from_slice(password);
    let mut value = String::from("Basic ");
    STANDARD.encode_string(credentials, &mut value);
    value
}

/// Open an HTTPS destination through an HTTP proxy on the connected carrier.
pub async fn connect_http<IO: AsyncRead + AsyncWrite + Unpin>(
    mut io: IO,
    authority: &str,
    credentials: Option<(&[u8], &[u8])>,
) -> io::Result<IO> {
    if authority.is_empty()
        || authority
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid HTTP proxy CONNECT authority",
        ));
    }
    let host = remove_zone(authority);
    let mut request = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Go-http-client/1.1\r\n"
    );
    if let Some((username, password)) = credentials {
        request.push_str("Proxy-Authorization: ");
        request.push_str(&basic_authorization(username, password));
        request.push_str("\r\n");
    }
    request.push_str("\r\n");

    tokio::time::timeout(CONNECT_TIMEOUT, async {
        io.write_all(request.as_bytes()).await?;
        io.flush().await?;
        read_connect_response(&mut io).await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP proxy CONNECT timed out"))??;
    Ok(io)
}

fn remove_zone(authority: &str) -> std::borrow::Cow<'_, str> {
    if authority.starts_with('[')
        && let Some(end) = authority.rfind(']')
        && let Some(zone) = authority[..end].rfind('%')
    {
        return format!("{}{}", &authority[..zone], &authority[end..]).into();
    }
    authority.into()
}

async fn read_connect_response(io: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    // Go discards the reader's read-ahead before starting TLS to the destination.
    let mut response = BufReader::with_capacity(4096, io.take(RESPONSE_LIMIT));
    let mut line = Vec::new();
    response.read_until(b'\n', &mut line).await?;
    let first = strip_line_end(&line);
    let (proto, status) = split_at_first(first, b' ')
        .ok_or_else(|| invalid_http("malformed HTTP proxy CONNECT response"))?;
    let proto = version(proto)
        .filter(|_| proto.len() == 8)
        .ok_or_else(|| invalid_http("malformed HTTP proxy CONNECT version"))?;
    let leading_spaces = status.iter().take_while(|&&byte| byte == b' ').count();
    let status = &status[leading_spaces..];
    let (code, reason) =
        split_at_first(status, b' ').map_or((status, None), |(code, reason)| (code, Some(reason)));
    let status_code = str::from_utf8(code)
        .ok()
        .filter(|code| code.len() == 3)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| invalid_http("malformed HTTP proxy CONNECT status"))?;
    let reason = reason.map(|reason| String::from_utf8_lossy(reason).into_owned());

    let mut framing = Vec::new();
    let mut previous = None::<(HeaderName, Vec<u8>)>;
    loop {
        line.clear();
        if response.read_until(b'\n', &mut line).await? == 0 || !line.ends_with(b"\n") {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let header = strip_line_end(&line);
        if header.starts_with(b" ") || header.starts_with(b"\t") {
            let (_, value) = previous
                .as_mut()
                .ok_or_else(|| invalid_http("unexpected continuation in HTTP proxy response"))?;
            let continuation = header_value(header)?;
            value.push(b' ');
            value.extend_from_slice(continuation);
            continue;
        }
        if let Some((field, value)) = previous.take()
            && [CONTENT_LENGTH, TRANSFER_ENCODING, TRAILER].contains(&field)
        {
            framing.push((field, value.trim_ascii().to_vec()));
        }
        if header.is_empty() {
            break;
        }
        let (name, value) = split_at_first(header, b':')
            .ok_or_else(|| invalid_http("malformed HTTP proxy response header"))?;
        let name = HeaderName::from_bytes(name)
            .map_err(|_| invalid_http("invalid HTTP proxy response header name"))?;
        previous = Some((name, header_value(value)?.to_vec()));
    }
    validate_framing(proto, &framing)?;

    if status_code != 200 {
        return Err(io::Error::other(
            reason.unwrap_or_else(|| "unknown status code".to_owned()),
        ));
    }
    Ok(())
}

fn split_at_first(bytes: &[u8], delimiter: u8) -> Option<(&[u8], &[u8])> {
    let split = bytes.iter().position(|&byte| byte == delimiter)?;
    Some((&bytes[..split], &bytes[split + 1..]))
}

fn header_value(value: &[u8]) -> io::Result<&[u8]> {
    HeaderValue::from_bytes(value)
        .map_err(|_| invalid_http("invalid HTTP proxy response header value"))?;
    Ok(value.trim_ascii())
}

fn validate_framing(proto: (u32, u32), fields: &[(HeaderName, Vec<u8>)]) -> io::Result<()> {
    let values = |name| {
        fields
            .iter()
            .filter(move |(field, _)| *field == name)
            .map(|(_, value)| value.as_slice())
    };
    let mut encodings = values(TRANSFER_ENCODING);
    let chunked = if proto >= (1, 1) || proto == (0, 0) {
        if let Some(encoding) = encodings.next() {
            if !encoding.eq_ignore_ascii_case(b"chunked") || encodings.next().is_some() {
                return Err(invalid_http(
                    "unsupported HTTP proxy response transfer encoding",
                ));
            }
            true
        } else {
            false
        }
    } else {
        false
    };
    let mut lengths = values(CONTENT_LENGTH);
    if let Some(length) = lengths.next()
        && (!length.iter().all(u8::is_ascii_digit)
            || !str::from_utf8(length).is_ok_and(|length| length.parse::<i64>().is_ok())
            || lengths.any(|other| length != other))
    {
        return Err(invalid_http("invalid HTTP proxy response Content-Length"));
    }
    if chunked
        && values(TRAILER)
            .flat_map(|value| value.split(|&byte| byte == b','))
            .map(<[u8]>::trim_ascii)
            .any(|field| {
                field.eq_ignore_ascii_case(b"content-length")
                    || field.eq_ignore_ascii_case(b"transfer-encoding")
                    || field.eq_ignore_ascii_case(b"trailer")
            })
    {
        return Err(invalid_http("invalid HTTP proxy response trailer"));
    }
    Ok(())
}

/// Ask SOCKS5 or SOCKS5h to connect to the logical destination without local DNS.
pub async fn connect_socks5<IO: AsyncRead + AsyncWrite + Unpin>(
    mut io: IO,
    host: &str,
    port: u16,
    credentials: Option<(&[u8], &[u8])>,
) -> io::Result<IO> {
    if port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SOCKS5 destination port is out of range",
        ));
    }
    let methods: &[u8] = if credentials.is_some() {
        &[VERSION, 2, 0, 2]
    } else {
        &[VERSION, 1, 0]
    };
    io.write_all(methods).await?;
    io.flush().await?;
    let mut response = [0; 2];
    io.read_exact(&mut response).await?;
    check_socks_version(response[0])?;
    if response[1] == 0xff {
        return Err(auth_error("no acceptable authentication methods"));
    }
    if let Some(credentials) = credentials {
        match response[1] {
            0 => {}
            2 => authenticate(&mut io, credentials).await?,
            method => {
                return Err(auth_error(format!(
                    "unsupported authentication method {method}"
                )));
            }
        }
    }

    let mut request = vec![VERSION, CMD_CONNECT, 0];
    let target = match host.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(IpAddr::V4(ip)) => SocksAddr::Ipv4(ip, port),
        Ok(IpAddr::V6(ip)) => SocksAddr::Ipv6(ip, port),
        Err(_) => SocksAddr::Domain(host.to_owned(), port),
    };
    target.encode(&mut request)?;
    io.write_all(&request).await?;
    io.flush().await?;
    consume_socks_reply(&mut io).await?;
    Ok(io)
}

async fn authenticate(
    io: &mut (impl AsyncRead + AsyncWrite + Unpin),
    (username, password): (&[u8], &[u8]),
) -> io::Result<()> {
    let (Ok(username_len), Ok(password_len)) =
        (u8::try_from(username.len()), u8::try_from(password.len()))
    else {
        return Err(auth_error("invalid username/password"));
    };
    if username_len == 0 {
        return Err(auth_error("invalid username/password"));
    }
    let mut request = Vec::with_capacity(username.len() + password.len() + 3);
    request.extend_from_slice(&[1, username_len]);
    request.extend_from_slice(username);
    request.push(password_len);
    request.extend_from_slice(password);
    io.write_all(&request).await?;
    io.flush().await?;

    let mut response = [0; 2];
    io.read_exact(&mut response).await?;
    match response {
        [1, 0] => Ok(()),
        [1, _] => Err(auth_error("username/password authentication failed")),
        _ => Err(auth_error("invalid username/password version")),
    }
}

async fn consume_socks_reply(io: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    let mut header = [0; 4];
    io.read_exact(&mut header).await?;
    check_socks_version(header[0])?;
    if header[1] != 0 {
        let reason = match header[1] {
            1 => "general SOCKS server failure",
            2 => "connection not allowed by ruleset",
            3 => "network unreachable",
            4 => "host unreachable",
            5 => "connection refused",
            6 => "TTL expired",
            7 => "command not supported",
            8 => "address type not supported",
            code => {
                return Err(io::Error::other(format!(
                    "unknown error unknown code: {code}"
                )));
            }
        };
        return Err(io::Error::other(format!("unknown error {reason}")));
    }
    if header[2] != 0 {
        return Err(invalid_http("non-zero reserved field"));
    }
    let address_len = match header[3] {
        ATYP_IPV4 => 4,
        ATYP_IPV6 => 16,
        ATYP_DOMAIN => usize::from(io.read_u8().await?),
        atyp => return Err(invalid_http(format!("unknown address type {atyp}"))),
    };
    // The proxy's bind address is never used, and its name can contain arbitrary bytes.
    io.read_exact(&mut [0; 257][..address_len + 2]).await?;
    Ok(())
}

fn check_socks_version(version: u8) -> io::Result<()> {
    if version == VERSION {
        Ok(())
    } else {
        Err(invalid_http(format!(
            "unexpected protocol version {version}"
        )))
    }
}

fn auth_error(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message.into())
}

#[cfg(test)]
mod tests;
