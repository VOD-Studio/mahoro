//! ShadowsocksR HTTP cover for the first TCP write.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use rand::RngExt;
use rand::seq::IndexedRandom;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::shadowsocks::shadowstream::LegacyCipher;

const RESPONSE_READ_SIZE: usize = 32 * 1024;
const HEX: &[u8; 16] = b"0123456789abcdef";
const BOUNDARY_ALPHABET: &[u8; 62] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
// Preserve the UA distribution from the pinned mihomo transport/ssr/obfs/http_simple.go.
const USER_AGENT_LIST: &str = include_str!("http_user_agents.txt");

#[derive(Clone, Copy, Debug)]
pub enum HttpMode {
    Get,
    Post,
}

impl HttpMode {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "http_simple" => Some(Self::Get),
            "http_post" => Some(Self::Post),
            _ => None,
        }
    }
}

pub struct HttpObfs {
    mode: HttpMode,
    hosts: Vec<Vec<u8>>,
    port_suffix: Vec<u8>,
    headers: Vec<u8>,
    iv_len: usize,
}

impl fmt::Debug for HttpObfs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpObfs")
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

impl HttpObfs {
    pub fn new(
        mode: HttpMode,
        server: &str,
        port: u16,
        param: &[u8],
        cipher: Option<&LegacyCipher>,
    ) -> Self {
        let mut fields = param.splitn(2, |&byte| byte == b'#');
        let host = if param.is_empty() {
            server.as_bytes()
        } else {
            fields.next().unwrap_or_default()
        };
        let hosts = host
            .split(|&byte| byte == b',')
            .map(<[u8]>::to_vec)
            .collect();
        let headers = custom_headers(fields.next().unwrap_or_default());
        let port_suffix = if port == 80 {
            Vec::new()
        } else {
            format!(":{port}").into_bytes()
        };
        Self {
            mode,
            hosts,
            port_suffix,
            headers,
            iv_len: cipher.map_or(0, LegacyCipher::iv_len),
        }
    }

    pub fn wrap<IO>(self: &Arc<Self>, io: IO) -> HttpObfsStream<IO> {
        HttpObfsStream {
            io,
            request: Request::Unsent(self.clone()),
            response: Some(Vec::new()),
            payload: Bytes::new(),
        }
    }

    fn request(&self, input: &[u8]) -> Bytes {
        let mut rng = rand::rng();
        // Go's stream cipher writes its IV before any ciphertext. Treat a bundled
        // IV and ciphertext in the same way when the native cipher writes both.
        let head_len = if self.iv_len != 0 {
            input.len().min(self.iv_len)
        } else if input.len() > 30 + 64 {
            30 + rng.random_range(0..=64)
        } else {
            input.len()
        };
        let (head, tail) = input.split_at(head_len);
        let host = self
            .hosts
            .choose(&mut rng)
            .expect("even an empty host yields one choice");
        let method: &[u8] = match self.mode {
            HttpMode::Get => b"GET /",
            HttpMode::Post => b"POST /",
        };
        let mut request = Vec::with_capacity(
            input.len() + 2 * head.len() + host.len() + self.headers.len() + 420,
        );
        request.extend_from_slice(method);
        for &byte in head {
            request.extend_from_slice(&[
                b'%',
                HEX[(byte >> 4) as usize],
                HEX[(byte & 15) as usize],
            ]);
        }
        request.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        request.extend_from_slice(host);
        request.extend_from_slice(&self.port_suffix);
        request.extend_from_slice(b"\r\n");
        if self.headers.is_empty() {
            static USER_AGENTS: OnceLock<Vec<&str>> = OnceLock::new();
            let agents = USER_AGENTS.get_or_init(|| USER_AGENT_LIST.lines().collect());
            let agent = agents
                .choose(&mut rng)
                .expect("catalogue contains user agents");
            request.extend_from_slice(b"User-Agent: ");
            request.extend_from_slice(agent.as_bytes());
            request.extend_from_slice(
                b"\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n\
                  Accept-Language: en-US,en;q=0.8\r\nAccept-Encoding: gzip, deflate\r\n",
            );
            if matches!(self.mode, HttpMode::Post) {
                request.extend_from_slice(b"Content-Type: multipart/form-data; boundary=");
                request.extend((0..32).map(|_| BOUNDARY_ALPHABET[rng.random_range(0..62)]));
                request.extend_from_slice(b"\r\n");
            }
            request.extend_from_slice(b"DNT: 1\r\nConnection: keep-alive");
        } else {
            request.extend_from_slice(&self.headers);
        }
        request.extend_from_slice(b"\r\n\r\n");
        request.extend_from_slice(tail);
        request.into()
    }
}

fn custom_headers(mut bytes: &[u8]) -> Vec<u8> {
    let mut headers = Vec::with_capacity(bytes.len());
    while let Some((&byte, rest)) = bytes.split_first() {
        match (byte, rest) {
            (b'\\', [b'n', remaining @ ..]) => {
                headers.extend_from_slice(b"\r\n");
                bytes = remaining;
            }
            (b'\n', _) => {
                headers.extend_from_slice(b"\r\n");
                bytes = rest;
            }
            _ => {
                headers.push(byte);
                bytes = rest;
            }
        }
    }
    headers
}

pub struct HttpObfsStream<IO> {
    io: IO,
    request: Request,
    response: Option<Vec<u8>>,
    payload: Bytes,
}

enum Request {
    Unsent(Arc<HttpObfs>),
    Sending(Bytes),
    Sent,
}

impl<IO: AsyncRead + Unpin> AsyncRead for HttpObfsStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(header) = &mut stream.response {
            header.resize(RESPONSE_READ_SIZE, 0);
            let mut input = ReadBuf::new(header);
            ready!(Pin::new(&mut stream.io).poll_read(cx, &mut input))?;
            let data = input.filled();
            // Match mihomo's EOF when the first underlying read has no full delimiter.
            let Some(end) = data.windows(4).position(|window| window == b"\r\n\r\n") else {
                return Poll::Ready(Ok(()));
            };
            let len = data.len();
            header.truncate(len);
            stream.payload = Bytes::from(stream.response.take().expect("response buffer exists"));
            stream.payload.advance(end + 4);
        }
        if stream.payload.is_empty() {
            stream.payload = Bytes::new();
            return Pin::new(&mut stream.io).poll_read(cx, output);
        }
        let count = stream.payload.len().min(output.remaining());
        output.put_slice(&stream.payload[..count]);
        stream.payload.advance(count);
        if stream.payload.is_empty() {
            stream.payload = Bytes::new();
        }
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin> HttpObfsStream<IO> {
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Request::Sending(request) = &mut self.request {
            while !request.is_empty() {
                let written = ready!(Pin::new(&mut self.io).poll_write(cx, request))?;
                if written == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                request.advance(written);
            }
            self.request = Request::Sent;
        }
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for HttpObfsStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream = self.get_mut();
        ready!(stream.poll_send(cx))?;
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Request::Unsent(obfs) = &stream.request {
            stream.request = Request::Sending(obfs.request(input));
            if let Poll::Ready(result) = stream.poll_send(cx) {
                result?;
            }
            return Poll::Ready(Ok(input.len()));
        }
        Pin::new(&mut stream.io).poll_write(cx, input)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        ready!(stream.poll_send(cx))?;
        Pin::new(&mut stream.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        ready!(stream.poll_send(cx))?;
        Pin::new(&mut stream.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn first_read_without_the_cover_terminator_returns_eof() {
        let (client, mut server) = tokio::io::duplex(128);
        let obfs = Arc::new(HttpObfs::new(HttpMode::Get, "localhost", 80, b"", None));
        let mut stream = obfs.wrap(client);
        server
            .write_all(b"HTTP/1.1 200 OK\r\nServer: loopback\r\n")
            .await
            .unwrap();
        assert_eq!(stream.read(&mut [0; 16]).await.unwrap(), 0);
    }
}
