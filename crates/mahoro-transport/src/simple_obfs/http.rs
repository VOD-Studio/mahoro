//! Simple-obfs HTTP prefaces for Shadowsocks TCP streams.

use std::io;
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll, ready};
use std::time::SystemTime;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE;
use bytes::{Buf, Bytes};
use rand::RngExt;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, BufReader, ReadBuf,
};

use crate::http1stream::{Http1Options, Http1Stream};

pub fn client<IO: AsyncRead>(io: IO, host: &str, port: u16) -> io::Result<Http1Stream<IO>> {
    let authority = if port == 80 {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    };
    let mut rng = rand::rng();
    let options = Http1Options {
        headers: vec![
            (
                "User-Agent".to_owned(),
                vec![format!(
                    "curl/7.{}.{}",
                    rng.random_range(0..54),
                    rng.random_range(0..2)
                )],
            ),
            ("Upgrade".to_owned(), vec!["websocket".to_owned()]),
            ("Connection".to_owned(), vec!["Upgrade".to_owned()]),
            (
                "Sec-WebSocket-Key".to_owned(),
                vec![URL_SAFE.encode(rng.random::<[u8; 16]>())],
            ),
        ],
        ..Http1Options::default()
    };
    Http1Stream::new(io, &authority, &options)
}

pub struct HttpObfsServer<IO> {
    io: BufReader<IO>,
    body: Bytes,
    response: Response,
}

enum Response {
    Pending,
    Sending(Bytes),
    Sent,
}

enum RequestBody {
    Fixed(u64),
    Chunked,
}

pub async fn server<IO: AsyncRead + AsyncWrite + Unpin>(io: IO) -> io::Result<HttpObfsServer<IO>> {
    let mut io = BufReader::new(io);
    let mut header = Vec::new();
    let lines = read_header(&mut io, &mut header).await?;
    let mut body = Vec::new();
    match request_body(&header, lines)? {
        RequestBody::Fixed(length) => read_body_bytes(&mut io, &mut body, length).await?,
        RequestBody::Chunked => read_chunked_body(&mut io, &mut body).await?,
    }
    Ok(HttpObfsServer {
        io,
        body: body.into(),
        response: Response::Pending,
    })
}

async fn read_header(
    io: &mut (impl AsyncBufRead + Unpin),
    header: &mut Vec<u8>,
) -> io::Result<usize> {
    let mut lines = 0;
    loop {
        let start = header.len();
        io.read_until(b'\n', header).await?;
        let line = &header[start..];
        if line == b"\r\n" || line == b"\n" {
            return Ok(lines);
        }
        if !line.ends_with(b"\n") {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        lines += 1;
    }
}

fn request_body(header: &[u8], lines: usize) -> io::Result<RequestBody> {
    let mut fields = vec![httparse::EMPTY_HEADER; lines];
    let mut request = httparse::Request::new(&mut fields);
    if !request
        .parse(header)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
        .is_complete()
    {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let values = |name: &'static str| {
        request
            .headers
            .iter()
            .filter(move |field| field.name.eq_ignore_ascii_case(name))
            .map(|field| field.value)
    };
    if request.method != Some("GET") || values("Connection").next() != Some(b"Upgrade") {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let target = request.path.unwrap_or_default();
    let uri = target.parse::<http::Uri>().map_err(|_| invalid_request())?;
    if (!target.starts_with('/') && target != "*" && uri.scheme().is_none())
        || values("Host").nth(1).is_some()
    {
        return Err(invalid_request());
    }

    let mut lengths = values("Content-Length");
    let length = if let Some(first) = lengths.next() {
        if lengths.any(|other| other != first) || !first.iter().all(u8::is_ascii_digit) {
            return Err(invalid_request());
        }
        let parsed = std::str::from_utf8(first)
            .ok()
            .and_then(|value| value.parse::<i64>().ok())
            .ok_or_else(invalid_request)?;
        parsed as u64
    } else {
        0
    };
    let mut encodings = values("Transfer-Encoding");
    if request.version == Some(1)
        && let Some(encoding) = encodings.next()
    {
        if !encoding.eq_ignore_ascii_case(b"chunked") || encodings.next().is_some() {
            return Err(invalid_request());
        }
        return Ok(RequestBody::Chunked);
    }
    Ok(RequestBody::Fixed(length))
}

async fn read_body_bytes(
    io: &mut (impl AsyncRead + Unpin),
    body: &mut Vec<u8>,
    length: u64,
) -> io::Result<()> {
    if io.take(length).read_to_end(body).await? as u64 != length {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

async fn read_chunked_body(
    io: &mut (impl AsyncBufRead + Unpin),
    body: &mut Vec<u8>,
) -> io::Result<()> {
    const CHUNK_LINE_LIMIT: u64 = 4096;
    let mut excess = 0_u64;
    let mut line = Vec::new();
    loop {
        line.clear();
        (&mut *io)
            .take(CHUNK_LINE_LIMIT)
            .read_until(b'\n', &mut line)
            .await?;
        let chunk = line.strip_suffix(b"\r\n").ok_or_else(invalid_request)?;
        if chunk.contains(&b'\r') {
            return Err(invalid_request());
        }
        let chunk = chunk.trim_ascii_end();
        let size = chunk.split(|&byte| byte == b';').next().unwrap_or_default();
        if size.len() > 16 || !size.iter().all(u8::is_ascii_hexdigit) {
            return Err(invalid_request());
        }
        let length = std::str::from_utf8(size)
            .ok()
            .and_then(|value| u64::from_str_radix(value, 16).ok())
            .ok_or_else(invalid_request)?;
        if length == 0 {
            line.clear();
            let lines = read_header(&mut (&mut *io).take(CHUNK_LINE_LIMIT), &mut line).await?;
            let mut trailers = vec![httparse::EMPTY_HEADER; lines];
            httparse::parse_headers(&line, &mut trailers).map_err(|_| invalid_request())?;
            return Ok(());
        }
        // Match the HTTP reader's allowance of 16 bytes per chunk plus twice its data length.
        excess = (excess + line.len() as u64 + 2)
            .saturating_sub(16)
            .saturating_sub(length.saturating_mul(2));
        if excess > 16 * 1024 {
            return Err(invalid_request());
        }
        read_body_bytes(io, body, length).await?;
        let mut separator = [0; 2];
        io.read_exact(&mut separator).await?;
        if &separator != b"\r\n" {
            return Err(invalid_request());
        }
    }
}

fn invalid_request() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid simple-obfs HTTP request",
    )
}

fn response_header() -> Bytes {
    static VERSION: OnceLock<(u8, u8)> = OnceLock::new();
    let mut rng = rand::rng();
    let (major, minor) = VERSION.get_or_init(|| (rng.random_range(0..11), rng.random_range(0..12)));
    let date = httpdate::fmt_http_date(SystemTime::now());
    // In simple-obfs the accept value is random and independent of the request key.
    let accept = URL_SAFE.encode(rng.random::<[u8; 16]>());
    Bytes::from(format!(
        "HTTP/1.1 101 Switching Protocols\r\nServer: nginx/1.{major}.{minor}\r\nDate: {date}\r\n\
         Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    ))
}

impl<IO: AsyncRead + Unpin> AsyncRead for HttpObfsServer<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.body.is_empty() {
            return Pin::new(&mut this.io).poll_read(cx, output);
        }
        let count = this.body.len().min(output.remaining());
        output.put_slice(&this.body[..count]);
        this.body.advance(count);
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for HttpObfsServer<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if matches!(this.response, Response::Pending) {
            this.response = Response::Sending(response_header());
        }
        let mut io = Pin::new(this.io.get_mut());
        if let Response::Sending(header) = &mut this.response {
            while !header.is_empty() {
                let written = ready!(io.as_mut().poll_write(cx, header))?;
                if written == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                header.advance(written);
            }
            this.response = Response::Sent;
        }
        io.poll_write(cx, input)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.get_mut().io.get_mut()).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.get_mut().io.get_mut()).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncWriteExt, duplex};

    #[tokio::test]
    async fn client_sends_one_get_and_strips_the_fragmented_response() {
        let (local, peer) = duplex(128);
        let mut client = client(local, "example.test", 8443).unwrap();
        let peer = tokio::spawn(async move {
            let mut io = BufReader::new(peer);
            let mut request = Vec::new();
            read_header(&mut io, &mut request).await.unwrap();
            let request = std::str::from_utf8(&request).unwrap();
            assert!(request.starts_with("GET / HTTP/1.1\r\nHost: example.test:8443\r\n"));
            assert!(request.contains("\r\nUser-Agent: curl/7."));
            assert!(request.contains("\r\nContent-Length: 3\r\nConnection: Upgrade\r\n"));
            let key = request
                .lines()
                .find_map(|line| line.strip_prefix("Sec-Websocket-Key: "))
                .unwrap();
            assert_eq!(URL_SAFE.decode(key).unwrap().len(), 16);
            let mut raw = [0; 6];
            io.read_exact(&mut raw).await.unwrap();
            assert_eq!(&raw, b"onetwo");
            for part in [
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r".as_slice(),
                b"\n\r".as_slice(),
                b"\nreply".as_slice(),
            ] {
                io.write_all(part).await.unwrap();
                tokio::task::yield_now().await;
            }
        });
        client.write_all(b"one").await.unwrap();
        client.write_all(b"two").await.unwrap();
        let mut response = [0; 5];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"reply");
        peer.await.unwrap();
    }

    #[tokio::test]
    async fn server_delivers_the_first_body_and_raw_spillover_then_writes_one_response() {
        for request in [
            b"GET / HTTP/1.1\r\nConnection: Upgrade\r\nContent-Length: 3\r\n\r\nabcraw".as_slice(),
            b"GET / HTTP/1.1\r\nConnection: Upgrade\r\nTransfer-Encoding: chunked\r\n\r\n1;x=y\r\na\r\n2\r\nbc\r\n0\r\nX-Result: yes\r\n\r\nraw".as_slice(),
            b"GET / HTTP/1.1\r\nConnection: Upgrade\r\n\r\nabcraw".as_slice(),
        ] {
            let (local, mut peer) = duplex(128);
            let peer = tokio::spawn(async move {
                let split = request.len() - 6;
                peer.write_all(&request[..split]).await.unwrap();
                tokio::task::yield_now().await;
                peer.write_all(&request[split..]).await.unwrap();
                let mut io = BufReader::new(peer);
                let mut response = Vec::new();
                read_header(&mut io, &mut response).await.unwrap();
                let response = std::str::from_utf8(&response).unwrap();
                assert!(response.starts_with("HTTP/1.1 101 Switching Protocols\r\nServer: nginx/1."));
                assert!(response.contains("\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"));
                let date = response
                    .lines()
                    .find_map(|line| line.strip_prefix("Date: "))
                    .unwrap();
                assert!(httpdate::parse_http_date(date).is_ok());
                let accept = response
                    .lines()
                    .find_map(|line| line.strip_prefix("Sec-WebSocket-Accept: "))
                    .unwrap();
                assert_eq!(URL_SAFE.decode(accept).unwrap().len(), 16);
                let mut raw = [0; 6];
                io.read_exact(&mut raw).await.unwrap();
                assert_eq!(&raw, b"onetwo");
            });
            let mut server = server(local).await.unwrap();
            let mut raw = [0; 6];
            server.read_exact(&mut raw).await.unwrap();
            assert_eq!(&raw, b"abcraw");
            server.write_all(b"one").await.unwrap();
            server.write_all(b"two").await.unwrap();
            peer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn server_requires_get_and_the_exact_first_connection_value() {
        for request in [
            b"POST / HTTP/1.1\r\nConnection: Upgrade\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nConnection: upgrade\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nConnection: keep-alive, Upgrade\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nConnection: close\r\nConnection: Upgrade\r\n\r\n".as_slice(),
        ] {
            let (local, mut peer) = duplex(128);
            peer.write_all(request).await.unwrap();
            assert_eq!(
                server(local).await.err().unwrap().kind(),
                io::ErrorKind::UnexpectedEof
            );
        }
    }
}
