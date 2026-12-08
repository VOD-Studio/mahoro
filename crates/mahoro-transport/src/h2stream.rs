//! HTTP/2 duplex streams for VMess and VLESS use a PUT request.

use std::borrow::Cow;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use h2::{RecvStream, SendStream};
use http::header::{ACCEPT_ENCODING, USER_AGENT};
use http::{Method, Request, Uri, Version};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use rand::seq::IndexedRandom;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinSet;

// Go's url.URL{Path: ...} escapes percent signs and question marks as path data.
const PATH_ESCAPE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b'$')
    .remove(b'&')
    .remove(b'+')
    .remove(b',')
    .remove(b'/')
    .remove(b':')
    .remove(b';')
    .remove(b'=')
    .remove(b'@');
const WRITE_CHUNK: usize = 16 * 1024;

/// Configuration from the outbound's `h2-opts` section.
#[derive(Debug, Clone, Default)]
pub struct Http2Options {
    pub hosts: Vec<String>,
    pub path: String,
}

impl Http2Options {
    fn request(&self) -> io::Result<Request<()>> {
        let host = self
            .hosts
            .choose(&mut rand::rng())
            .map_or("www.example.com", String::as_str);
        let path: Cow<'_, str> = match self.path.as_str() {
            "" => "/".into(),
            "*" => "*".into(),
            path if path.starts_with('/') => utf8_percent_encode(path, PATH_ESCAPE).into(),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid HTTP/2 path",
                ));
            }
        };
        let uri = Uri::builder()
            .scheme("https")
            .authority(host)
            .path_and_query(path.as_ref());
        Request::builder()
            .method(Method::PUT)
            .version(Version::HTTP_2)
            .uri(uri.build().map_err(io::Error::other)?)
            .header(ACCEPT_ENCODING, "identity")
            .header(USER_AGENT, "Go-http-client/2.0")
            .body(())
            .map_err(io::Error::other)
    }
}

/// Opens an HTTP/2 request on an already-connected TCP or TLS stream.
pub async fn connect_http2(
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    options: &Http2Options,
) -> io::Result<Http2Stream> {
    let request = options.request()?;
    let (client, connection) = h2::client::handshake(io).await.map_err(io::Error::other)?;
    let mut driver = JoinSet::new();
    driver.spawn(async move {
        let _ = connection.await;
    });
    let mut client = client.ready().await.map_err(io::Error::other)?;
    let (response, send) = client
        .send_request(request, false)
        .map_err(io::Error::other)?;
    let response = response.await.map_err(io::Error::other)?;
    if !response.status().is_success() {
        return Err(io::Error::other(format!(
            "HTTP/2 proxy request returned {}",
            response.status()
        )));
    }
    let recv = response.into_body();
    Ok(Http2Stream {
        send,
        recv,
        pending: Bytes::new(),
        shutdown: false,
        _driver: driver,
    })
}

/// An open request body (writes) and response body (reads) on one HTTP/2 connection.
pub struct Http2Stream {
    send: SendStream<Bytes>,
    recv: RecvStream,
    pending: Bytes,
    shutdown: bool,
    _driver: JoinSet<()>,
}

impl AsyncRead for Http2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.pending.is_empty() {
            let Some(frame) = ready!(self.recv.poll_data(cx)) else {
                return Poll::Ready(Ok(()));
            };
            self.pending = frame.map_err(io::Error::other)?;
        }

        let length = out.remaining().min(self.pending.len());
        self.recv
            .flow_control()
            .release_capacity(length)
            .map_err(io::Error::other)?;
        out.put_slice(&self.pending[..length]);
        self.pending.advance(length);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Http2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.shutdown {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let wanted = input.len().min(WRITE_CHUNK);
        self.send.reserve_capacity(wanted);
        let mut capacity = self.send.capacity();
        if capacity == 0 {
            capacity = ready!(self.send.poll_capacity(cx))
                .ok_or(io::ErrorKind::BrokenPipe)?
                .map_err(io::Error::other)?;
        }
        let length = wanted.min(capacity);
        self.send
            .send_data(Bytes::copy_from_slice(&input[..length]), false)
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(length))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The connection driver flushes DATA frames queued by poll_write.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.shutdown {
            self.send
                .send_data(Bytes::new(), true)
                .map_err(io::Error::other)?;
            self.shutdown = true;
        }
        Poll::Ready(Ok(()))
    }
}
