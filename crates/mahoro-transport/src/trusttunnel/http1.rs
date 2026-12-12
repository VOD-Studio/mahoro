//! Request and response framing for the TrustTunnel HTTP/1 carrier.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::SystemTime;

use http::uri::Authority;
use http::{HeaderValue, Method, StatusCode, Uri, Version};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf,
};

use crate::sudoku::httpmask::split_codec::{BodyReader, ChunkedReader, append_chunk};

const MAX_HEAD_BYTES: usize = 1 << 20;
const WRITE_CHUNK: usize = 16 * 1024;
const END_CHUNK: &[u8] = b"0\r\n\r\n";

pub(super) struct RequestHead {
    pub method: Method,
    pub authority: Option<Authority>,
    pub proxy_auth: Option<HeaderValue>,
    pub version: Version,
    pub close: bool,
    pub expect_continue: bool,
    pub unsupported_expectation: bool,
    pub body: Body,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Body {
    Fixed(u64),
    Chunked,
}

impl Body {
    pub(super) fn reader<R: AsyncBufRead>(self, reader: R) -> BodyReader<R> {
        match self {
            Self::Fixed(length) => BodyReader::Fixed(reader.take(length)),
            Self::Chunked => BodyReader::Chunked(ChunkedReader::with_trailers(reader)),
        }
    }
}

/// Reads only the head, retaining any buffered body and subsequent requests.
pub(super) async fn read_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> io::Result<Option<RequestHead>> {
    let mut head = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return if head.is_empty() {
                Ok(None)
            } else {
                Err(io::ErrorKind::UnexpectedEof.into())
            };
        }
        let saved = head.len();
        let count = available.len().min(MAX_HEAD_BYTES - saved);
        head.extend_from_slice(&available[..count]);
        let restart = saved.saturating_sub(3);
        if let Some(end) = head[restart..]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|position| restart + position + 4)
        {
            reader.consume(end - saved);
            head.truncate(end);
            return parse_head(&head).map(Some);
        }
        reader.consume(count);
        if head.len() == MAX_HEAD_BYTES {
            return Err(invalid("TrustTunnel HTTP/1 request headers too large"));
        }
    }
}

fn parse_head(head: &[u8]) -> io::Result<RequestHead> {
    let header_count = head
        .iter()
        .filter(|&&byte| byte == b'\n')
        .count()
        .saturating_sub(2);
    let mut inline = [httparse::EMPTY_HEADER; 32];
    let mut overflow;
    let headers = if header_count <= inline.len() {
        &mut inline[..]
    } else {
        overflow = vec![httparse::EMPTY_HEADER; header_count];
        &mut overflow[..]
    };
    let mut request = httparse::Request::new(headers);
    if request.parse(head).map_err(io::Error::other)?.is_partial() {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let method = request
        .method
        .unwrap_or_default()
        .parse::<Method>()
        .map_err(io::Error::other)?;
    let version = match request.version {
        Some(0) => Version::HTTP_10,
        Some(1) => Version::HTTP_11,
        _ => return Err(invalid("invalid TrustTunnel HTTP/1 request version")),
    };
    let headers = request.headers;
    let first = |name: &str| {
        headers
            .iter()
            .find(|header| header.name.eq_ignore_ascii_case(name))
            .map(|header| header.value)
    };
    let request_target = request.path.unwrap_or_default();
    let authority = if method == Method::CONNECT {
        Some(
            request_target
                .parse::<Authority>()
                .map_err(io::Error::other)?,
        )
    } else {
        let uri = request_target.parse::<Uri>().map_err(io::Error::other)?;
        match uri.authority() {
            Some(authority) => Some(authority.clone()),
            None => first("host")
                .map(Authority::try_from)
                .transpose()
                .map_err(io::Error::other)?,
        }
    };
    let proxy_auth = first("proxy-authorization")
        .map(|value| {
            let mut value = HeaderValue::from_bytes(value)?;
            value.set_sensitive(true);
            Ok::<_, http::header::InvalidHeaderValue>(value)
        })
        .transpose()
        .map_err(io::Error::other)?;
    let has_connection_token = |token: &[u8]| {
        headers
            .iter()
            .filter(|header| header.name.eq_ignore_ascii_case("connection"))
            .flat_map(|header| header.value.split(|&byte| byte == b','))
            .any(|value| value.trim_ascii().eq_ignore_ascii_case(token))
    };
    let body = request_body(version, headers)?;
    let close = has_connection_token(b"close")
        || (version == Version::HTTP_10 && !has_connection_token(b"keep-alive"));
    let expect = first("expect").filter(|value| !value.is_empty());
    let supports_expectation = expect.is_some_and(|value| {
        value
            .split(|&byte| byte == b',')
            .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"100-continue"))
    });
    Ok(RequestHead {
        method,
        authority,
        proxy_auth,
        version,
        close,
        expect_continue: supports_expectation
            && version == Version::HTTP_11
            && body != Body::Fixed(0),
        unsupported_expectation: expect.is_some() && !supports_expectation,
        body,
    })
}

fn request_body(version: Version, headers: &[httparse::Header<'_>]) -> io::Result<Body> {
    if version == Version::HTTP_11 {
        let mut encodings = headers
            .iter()
            .filter(|header| header.name.eq_ignore_ascii_case("transfer-encoding"));
        if let Some(encoding) = encodings.next() {
            if encodings.next().is_none()
                && encoding.value.trim_ascii().eq_ignore_ascii_case(b"chunked")
            {
                return Ok(Body::Chunked);
            }
            return Err(invalid("unsupported TrustTunnel HTTP/1 transfer-encoding"));
        }
    }
    let mut lengths = headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("content-length"))
        .map(|header| header.value.trim_ascii());
    let Some(length) = lengths.next() else {
        return Ok(Body::Fixed(0));
    };
    if lengths.any(|value| value != length) {
        return Err(invalid("conflicting TrustTunnel HTTP/1 content-length"));
    }
    let length = std::str::from_utf8(length)
        .ok()
        .and_then(|length| length.parse::<u64>().ok())
        .filter(|length| i64::try_from(*length).is_ok())
        .ok_or_else(|| invalid("invalid TrustTunnel HTTP/1 content-length"))?;
    Ok(Body::Fixed(length))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ResponseBody {
    Empty,
    Head,
    Streaming,
}

/// Flushes the response head before any forwarded payload is read or written.
pub(super) async fn write_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    version: Version,
    status: StatusCode,
    close: bool,
    body: ResponseBody,
) -> io::Result<()> {
    let protocol = match version {
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_11 => "HTTP/1.1",
        _ => return Err(invalid("invalid TrustTunnel HTTP/1 response version")),
    };
    let date = httpdate::fmt_http_date(SystemTime::now());
    let reason = status.canonical_reason().unwrap_or("status code");
    let content_length = if body == ResponseBody::Empty {
        "Content-Length: 0\r\n"
    } else {
        ""
    };
    let connection = match (version, body, close) {
        (Version::HTTP_11, _, true) => "Connection: close\r\n",
        (Version::HTTP_10, ResponseBody::Empty | ResponseBody::Head, false) => {
            "Connection: keep-alive\r\n"
        }
        _ => "",
    };
    let transfer_encoding = if version == Version::HTTP_11 && body == ResponseBody::Streaming {
        "Transfer-Encoding: chunked\r\n"
    } else {
        ""
    };
    let head = format!(
        "{protocol} {} {reason}\r\nDate: {date}\r\n{content_length}{connection}{transfer_encoding}\r\n",
        status.as_u16()
    );
    writer.write_all(head.as_bytes()).await?;
    writer.flush().await
}

/// The decoded request and framed response for one request on the carrier.
pub(super) struct BodyStream<R, W> {
    reader: R,
    writer: W,
    chunked: bool,
    pending: Vec<u8>,
    written: usize,
    finished: bool,
}

impl<R, W> BodyStream<R, W> {
    pub(super) fn new(reader: R, writer: W, version: Version) -> Self {
        Self {
            reader,
            writer,
            chunked: version == Version::HTTP_11,
            pending: Vec::new(),
            written: 0,
            finished: false,
        }
    }

    #[cfg(test)]
    fn into_inner(self) -> (R, W) {
        (self.reader, self.writer)
    }
}

impl<R: AsyncRead + Unpin, W: Unpin> AsyncRead for BodyStream<R, W> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().reader).poll_read(cx, out)
    }
}

impl<R, W: AsyncWrite + Unpin> BodyStream<R, W> {
    fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.written < self.pending.len() {
            let count =
                ready!(Pin::new(&mut self.writer).poll_write(cx, &self.pending[self.written..]))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += count;
        }
        self.written = 0;
        self.pending.clear();
        Poll::Ready(Ok(()))
    }
}

impl<R: Unpin, W: AsyncWrite + Unpin> AsyncWrite for BodyStream<R, W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.finished {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if !this.chunked {
            return Pin::new(&mut this.writer).poll_write(cx, input);
        }
        ready!(this.poll_pending(cx))?;
        let length = input.len().min(WRITE_CHUNK);
        append_chunk(&mut this.pending, &input[..length]);
        if let Poll::Ready(result) = this.poll_pending(cx) {
            result?;
        }
        Poll::Ready(Ok(length))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_pending(cx))?;
        Pin::new(&mut this.writer).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.finished {
            ready!(this.poll_pending(cx))?;
            if this.chunked {
                this.pending.extend_from_slice(END_CHUNK);
            }
            this.finished = true;
        }
        // Finish this body without closing a potentially reusable HTTP carrier.
        ready!(this.poll_pending(cx))?;
        Pin::new(&mut this.writer).poll_flush(cx)
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{BufReader, duplex, empty};

    #[tokio::test]
    async fn fixed_and_chunked_requests_leave_the_next_head_available() {
        let input = b"CONNECT 127.0.0.1:8080 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\
            Proxy-Authorization: Basic dXNlcjpwYXNz\r\nContent-Length: 7\r\n\r\ntest123\
            CONNECT [::1]:8080 HTTP/1.1\r\nHost: [::1]:8080\r\nTransfer-Encoding: chunked\r\n\
            Trailer: X-Checksum\r\n\r\n4\r\ntest\r\n3\r\n123\r\n0\r\nX-Checksum: ready\r\n\r\n\
            CONNECT _check HTTP/1.1\r\nHost: _check\r\nConnection: close\r\n\r\n";
        let mut reader = BufReader::with_capacity(19, input.as_slice());
        for (authority, body) in [
            ("127.0.0.1:8080", Body::Fixed(7)),
            ("[::1]:8080", Body::Chunked),
        ] {
            let head = read_head(&mut reader).await.unwrap().unwrap();
            assert_eq!(head.method, Method::CONNECT);
            assert_eq!(head.authority.unwrap(), authority);
            assert_eq!(head.body, body);
            assert_eq!(head.version, Version::HTTP_11);
            assert!(!head.close && !head.expect_continue);
            if body == Body::Fixed(7) {
                let auth = head.proxy_auth.unwrap();
                assert_eq!(auth, "Basic dXNlcjpwYXNz");
                assert!(auth.is_sensitive());
            }
            let mut decoded = Vec::new();
            head.body
                .reader(&mut reader)
                .read_to_end(&mut decoded)
                .await
                .unwrap();
            assert_eq!(decoded, b"test123");
        }
        let head = read_head(&mut reader).await.unwrap().unwrap();
        assert_eq!(head.authority.unwrap(), "_check");
        assert_eq!(head.body, Body::Fixed(0));
        assert!(head.close);
        assert!(read_head(&mut reader).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn chunked_response_finishes_without_closing_carrier() {
        let (mut carrier, mut peer) = duplex(5);
        let sender = async move {
            write_response(
                &mut carrier,
                Version::HTTP_11,
                StatusCode::OK,
                false,
                ResponseBody::Streaming,
            )
            .await
            .unwrap();
            let mut stream = BodyStream::new(empty(), carrier, Version::HTTP_11);
            let mut upstream = Vec::new();
            stream.read_to_end(&mut upstream).await.unwrap();
            assert!(upstream.is_empty());
            stream.write_all(b"test123").await.unwrap();
            stream.flush().await.unwrap();
            stream.shutdown().await.unwrap();
            stream.shutdown().await.unwrap();
            let (_, mut carrier) = stream.into_inner();
            write_response(
                &mut carrier,
                Version::HTTP_11,
                StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                true,
                ResponseBody::Empty,
            )
            .await
            .unwrap();
        };
        let reader = async move {
            let mut wire = String::new();
            peer.read_to_string(&mut wire).await.unwrap();
            wire
        };
        let (_, wire) = tokio::join!(sender, reader);
        let (first, rest) = wire.split_once("\r\n\r\n").unwrap();
        assert!(first.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(first.ends_with("\r\nTransfer-Encoding: chunked"));
        assert!(rest.starts_with(
            "7\r\ntest123\r\n0\r\n\r\nHTTP/1.1 407 Proxy Authentication Required\r\n"
        ));
        assert!(rest.ends_with("Content-Length: 0\r\nConnection: close\r\n\r\n"));
    }

    #[tokio::test]
    async fn http_10_streaming_response_is_close_delimited() {
        let mut request = BufReader::new(&b"CONNECT 127.0.0.1:8080 HTTP/1.0\r\n\r\n"[..]);
        let head = read_head(&mut request).await.unwrap().unwrap();
        assert_eq!(head.version, Version::HTTP_10);
        assert!(head.close);
        let mut writer = Vec::new();
        write_response(
            &mut writer,
            head.version,
            StatusCode::OK,
            head.close,
            ResponseBody::Streaming,
        )
        .await
        .unwrap();
        let mut stream = BodyStream::new(head.body.reader(request), writer, head.version);
        stream.write_all(b"test123").await.unwrap();
        stream.shutdown().await.unwrap();
        let (_, wire) = stream.into_inner();
        let wire = std::str::from_utf8(&wire).unwrap();
        let (head, body) = wire.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.0 200 OK\r\nDate: "));
        assert_eq!(head.lines().count(), 2);
        assert_eq!(body, "test123");
    }
}
