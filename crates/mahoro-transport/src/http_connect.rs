//! HTTP CONNECT response heads shared by conventional and environment proxies.

use std::io;

use http::header::{CONTENT_LENGTH, HeaderName, HeaderValue, TRAILER, TRANSFER_ENCODING};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

const RESPONSE_LIMIT: u64 = 10 << 20;

/// The HTTP status returned by a CONNECT relay.
pub struct ConnectResponse {
    pub status_code: u16,
    pub reason: Option<String>,
}

/// Reads one HTTP CONNECT response head of up to 10 MiB, leaving the following bytes in the reader.
pub async fn read_response(
    reader: &mut (impl AsyncBufRead + Unpin),
) -> io::Result<ConnectResponse> {
    let mut response = reader.take(RESPONSE_LIMIT);
    let mut line = Vec::new();
    response.read_until(b'\n', &mut line).await?;
    let first = strip_line_end(&line);
    let (proto, status) = split_at_first(first, b' ')
        .ok_or_else(|| invalid_http("malformed HTTP proxy CONNECT response"))?;
    let proto = match proto {
        [
            b'H',
            b'T',
            b'T',
            b'P',
            b'/',
            major @ b'0'..=b'9',
            b'.',
            minor @ b'0'..=b'9',
        ] => (major - b'0', minor - b'0'),
        _ => return Err(invalid_http("malformed HTTP proxy CONNECT version")),
    };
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

    Ok(ConnectResponse {
        status_code,
        reason,
    })
}

fn strip_line_end(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

fn invalid_http(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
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

fn validate_framing(proto: (u8, u8), fields: &[(HeaderName, Vec<u8>)]) -> io::Result<()> {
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
