//! HTTP/2 request and response bodies used as bidirectional byte streams.

pub(crate) mod pool;

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Buf, Bytes};
use h2::client::ResponseFuture;
use h2::{RecvStream, SendStream};
use http::header::{ACCEPT_ENCODING, USER_AGENT};
use http::{Method, Request, Response, StatusCode, Uri, Version};
use rand::seq::IndexedRandom;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinSet;
use tokio::time::{Sleep, sleep};

use crate::http_path::request_path;
use pool::{Lease, PendingStream};

pub(crate) const WRITE_CHUNK: usize = 16 * 1024;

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
        if !self.path.is_empty() && self.path != "*" && !self.path.starts_with('/') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid HTTP/2 path",
            ));
        }
        let path = request_path(&self.path);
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
    let (status, stream) = connect_request(io, request).await?;
    if !status.is_success() {
        return Err(io::Error::other(format!(
            "HTTP/2 proxy request returned {status}"
        )));
    }
    Ok(stream)
}

/// Opens and closes an HTTP/2 connection without sending an HTTP request.
pub async fn close_empty_http2(io: impl AsyncRead + AsyncWrite + Unpin + Send) -> io::Result<()> {
    let mut io = io;
    close_empty_http2_inner(&mut io).await
}

async fn close_empty_http2_inner(io: &mut dyn crate::sing_mux::MuxStream) -> io::Result<()> {
    let (client, connection) = h2::client::handshake(io).await.map_err(io::Error::other)?;
    drop(client);
    connection.await.map_err(io::Error::other)
}

pub(crate) async fn connect_request(
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    request: Request<()>,
) -> io::Result<(StatusCode, Http2Stream)> {
    connect_request_inner(Box::new(io), request).await
}

async fn connect_request_inner(
    io: Box<dyn crate::sing_mux::MuxStream>,
    request: Request<()>,
) -> io::Result<(StatusCode, Http2Stream)> {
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
    Ok((
        response.status(),
        Http2Stream {
            send,
            read: ResponseBody::Reading(ReceiveBody::new(response.into_body())),
            shutdown: false,
            _driver: Some(driver),
            _lease: None,
        },
    ))
}

/// An open request body (writes) and response body (reads) on one HTTP/2 connection.
pub struct Http2Stream {
    send: SendStream<Bytes>,
    read: ResponseBody,
    shutdown: bool,
    _driver: Option<JoinSet<()>>,
    _lease: Option<Lease>,
}

enum ResponseBody {
    Waiting {
        response: PendingResponse,
        deadline: Option<Pin<Box<Sleep>>>,
    },
    Reading(ReceiveBody),
    Ended,
}

enum PendingResponse {
    Inline(ResponseFuture),
    Background(JoinSet<io::Result<Response<RecvStream>>>),
}

impl PendingResponse {
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Response<RecvStream>>> {
        match self {
            Self::Inline(response) => Pin::new(response).poll(cx).map_err(io::Error::other),
            Self::Background(tasks) => match ready!(tasks.poll_join_next(cx)) {
                Some(result) => Poll::Ready(result.map_err(io::Error::other)?),
                None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            },
        }
    }
}

impl Http2Stream {
    pub(crate) fn from_bodies(send: SendStream<Bytes>, receive: RecvStream) -> Self {
        Self {
            send,
            read: ResponseBody::Reading(ReceiveBody::new(receive)),
            shutdown: false,
            _driver: None,
            _lease: None,
        }
    }

    pub(crate) fn from_pending(stream: PendingStream, timeout: Option<Duration>) -> Self {
        Self {
            send: stream.send,
            read: ResponseBody::Waiting {
                response: PendingResponse::Inline(stream.response),
                deadline: timeout.map(|timeout| Box::pin(sleep(timeout))),
            },
            shutdown: false,
            _driver: None,
            _lease: Some(stream.lease),
        }
    }

    pub(crate) fn from_pending_with_observer(
        stream: PendingStream,
        observer: impl FnOnce(StatusCode) + Send + 'static,
    ) -> Self {
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let response = stream.response.await.map_err(io::Error::other)?;
            observer(response.status());
            Ok(response)
        });
        Self {
            send: stream.send,
            read: ResponseBody::Waiting {
                response: PendingResponse::Background(tasks),
                deadline: None,
            },
            shutdown: false,
            _driver: None,
            _lease: Some(stream.lease),
        }
    }
}

pub(crate) struct ReceiveBody {
    stream: RecvStream,
    pending: Bytes,
}

impl ReceiveBody {
    pub(crate) fn new(stream: RecvStream) -> Self {
        Self {
            stream,
            pending: Bytes::new(),
        }
    }

    pub(crate) fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_read_limit(cx, out, out.remaining())
    }

    pub(crate) fn poll_read_limit(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
        limit: usize,
    ) -> Poll<io::Result<()>> {
        let limit = out.remaining().min(limit);
        if limit == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.pending.is_empty() {
            let Some(frame) = ready!(self.stream.poll_data(cx)) else {
                return Poll::Ready(Ok(()));
            };
            self.pending = frame.map_err(io::Error::other)?;
        }

        let length = limit.min(self.pending.len());
        self.stream
            .flow_control()
            .release_capacity(length)
            .map_err(io::Error::other)?;
        out.put_slice(&self.pending[..length]);
        self.pending.advance(length);
        Poll::Ready(Ok(()))
    }

    pub(crate) fn poll_trailers(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<Option<http::HeaderMap>>> {
        self.stream.poll_trailers(cx).map_err(io::Error::other)
    }
}

pub(crate) fn poll_send_capacity(
    send: &mut SendStream<Bytes>,
    cx: &mut Context<'_>,
    wanted: usize,
) -> Poll<io::Result<usize>> {
    send.reserve_capacity(wanted);
    let capacity = send.capacity();
    if capacity == 0 {
        send.poll_capacity(cx).map(|result| {
            result
                .ok_or(io::ErrorKind::BrokenPipe)?
                .map_err(io::Error::other)
        })
    } else {
        Poll::Ready(Ok(capacity))
    }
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
        if let ResponseBody::Waiting { response, deadline } = &mut self.read {
            let result = match response.poll(cx) {
                Poll::Ready(response) => response,
                Poll::Pending
                    if deadline
                        .as_mut()
                        .is_some_and(|deadline| deadline.as_mut().poll(cx).is_ready()) =>
                {
                    self.send.send_reset(h2::Reason::CANCEL);
                    Err(io::ErrorKind::TimedOut.into())
                }
                Poll::Pending => return Poll::Pending,
            };
            self.read = ResponseBody::Ended;
            let response = result?;
            if response.status() != StatusCode::OK {
                return Poll::Ready(Err(io::Error::other(format!(
                    "unexpected status: {} {}",
                    response.status().as_u16(),
                    response.status(),
                ))));
            }
            self.read = ResponseBody::Reading(ReceiveBody::new(response.into_body()));
        }
        match &mut self.read {
            ResponseBody::Reading(body) => body.poll_read(cx, out),
            _ => Poll::Ready(Ok(())),
        }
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
        let capacity = ready!(poll_send_capacity(&mut self.send, cx, wanted))?;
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
