// Opt-in request validation and the fixed, close-delimited replies written
// before net/http creates a response writer. Never echo parser input.
use crate::error::{Header, Kind, Parse};
use crate::proto::{MessageHead, RequestLine};
use http::{header, Method, Version};

pub(super) fn check(head: &MessageHead<RequestLine>) -> Result<(), Parse> {
    let RequestLine(method, uri) = &head.subject;
    if uri
        .path()
        .as_bytes()
        .split(|&b| b == b'%')
        .skip(1)
        .any(|part| part.len() < 2 || !part[..2].iter().all(u8::is_ascii_hexdigit))
    {
        return Err(Parse::Uri);
    }
    let mut hosts = head.headers.get_all(header::HOST).iter();
    let host = hosts.next();
    if hosts.next().is_some() {
        return Err(Parse::Header(Header::Token));
    }
    if let Some(host) = host {
        // Match httpguts.ValidHostHeader, which allows an empty value, an
        // explicit port and percent-encoded IPv6 zone identifiers.
        if !host
            .as_bytes()
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"!$%&'()*+,-.:;=[]_~".contains(b))
        {
            return Err(Parse::Header(Header::MalformedHost));
        }
    } else if head.version == Version::HTTP_11 && method != Method::CONNECT {
        return Err(Parse::Header(Header::MissingHost));
    }
    let mut encodings = head.headers.get_all(header::TRANSFER_ENCODING).iter();
    if let Some(value) = encodings.next() {
        if encodings.next().is_some() || !value.as_bytes().eq_ignore_ascii_case(b"chunked") {
            return Err(Parse::transfer_encoding_invalid());
        }
    }
    Ok(())
}

pub(super) fn error_response(err: &crate::Error, buf: &[u8]) -> Option<&'static [u8]> {
    macro_rules! reply {
        ($status:literal) => {
            reply!($status, $status)
        };
        ($status:literal, $body:literal) => {
            concat!(
                "HTTP/1.1 ",
                $status,
                "\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n",
                $body
            )
            .as_bytes()
        };
    }
    let result = match *err.kind() {
        Kind::Parse(Parse::Header(Header::MissingHost)) => {
            reply!("400 Bad Request: missing required Host header")
        }
        Kind::Parse(Parse::Header(Header::MalformedHost)) => {
            reply!("400 Bad Request: malformed Host header")
        }
        Kind::Parse(Parse::TooLarge) => reply!("431 Request Header Fields Too Large"),
        Kind::Parse(Parse::Header(Header::TransferEncodingInvalid)) => {
            reply!("501 Not Implemented", "Unsupported transfer encoding")
        }
        Kind::Parse(Parse::Version) if unsupported_version(buf) => {
            reply!("505 HTTP Version Not Supported: unsupported protocol version")
        }
        Kind::Parse(Parse::Header(Header::Token)) if invalid_field_name(buf) => {
            reply!("400 Bad Request: invalid header name")
        }
        Kind::Parse(
            Parse::Method | Parse::Uri | Parse::UriTooLong | Parse::Version | Parse::Header(_),
        ) => reply!("400 Bad Request"),
        _ => return None,
    };
    Some(result)
}

fn unsupported_version(buf: &[u8]) -> bool {
    let line = buf.split(|&b| b == b'\n').next().unwrap_or_default();
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let token = line.rsplit(|&b| b == b' ').next().unwrap_or_default();
    matches!(token, [b'H', b'T', b'T', b'P', b'/', major, b'.', minor] if *major != b'1' && major.is_ascii_digit() && minor.is_ascii_digit())
}

fn invalid_field_name(buf: &[u8]) -> bool {
    buf.split(|&b| b == b'\n')
        .skip(1)
        .take_while(|line| !line.is_empty() && *line != b"\r")
        .any(|line| {
            if let Some(end) = line.iter().position(|&b| b == b':') {
                end > 0 && header::HeaderName::from_bytes(&line[..end]).is_err()
            } else {
                false
            }
        })
}
