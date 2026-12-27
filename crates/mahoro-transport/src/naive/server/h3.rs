//! NaiveProxy HTTP/3 CONNECT request handling over QUIC.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::SystemTime;

use bytes::{Buf, Bytes};
use h3::error::Code;
use h3::server::{self, RequestResolver, RequestStream};
use http::Response;
use http::header::{CONTENT_LENGTH, DATE};
use quinn_jls::{Connection, VarInt};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep};

use crate::hysteria2::http3::{Bidi, Http3Connection};

use super::super::padding::PaddingStream;
use super::{Dispatch, Handler, IDLE_TIMEOUT, MAX_HEADER_BYTES, dispatch_h2_or_h3};

const WRITE_CHUNK: usize = 16 * 1024;

/// Serves one accepted QUIC HTTP/3 connection for NaiveProxy.
pub async fn serve_h3(connection: Connection, handler: Arc<impl Handler>) -> io::Result<()> {
    let mut http = server::builder()
        .max_field_section_size(MAX_HEADER_BYTES as u64)
        .enable_extended_connect(true)
        .build(Http3Connection::new(connection.clone()))
        .await
        .map_err(io::Error::other)?;
    let mut requests = JoinSet::new();
    let mut opened = 0;
    let mut completed = 0;
    let idle = sleep(IDLE_TIMEOUT);
    tokio::pin!(idle);

    loop {
        tokio::select! {
            biased;
            _ = requests.join_next(), if !requests.is_empty() => {
                completed += 1;
                if opened == completed {
                    idle.as_mut().reset(Instant::now() + IDLE_TIMEOUT);
                }
            }
            incoming = http.accept() => {
                let request = match incoming {
                    Ok(Some(request)) => request,
                    Ok(None) => return Ok(()),
                    Err(error) if error.is_h3_no_error() => return Ok(()),
                    Err(error) => return Err(io::Error::other(error)),
                };
                opened = opened.max(request.frame_stream.id().index() + 1);
                let handler = handler.clone();
                requests.spawn(async move {
                    let _ = serve_request(request, handler.as_ref()).await;
                });
            }
            () = &mut idle, if opened == completed => {
                connection.close(
                    VarInt::from_u32(Code::H3_NO_ERROR.value() as u32),
                    b"idle timeout",
                );
                return Ok(());
            }
        }
    }
}

async fn serve_request(
    request: RequestResolver<Http3Connection, Bytes>,
    handler: &impl Handler,
) -> io::Result<()> {
    let (request, mut stream) = request.resolve_request().await.map_err(io::Error::other)?;
    match dispatch_h2_or_h3(handler, &request) {
        Dispatch::Reply {
            status,
            headers,
            body,
            ..
        } => {
            let mut builder = Response::builder()
                .status(status)
                .header(DATE, httpdate::fmt_http_date(SystemTime::now()))
                .header(CONTENT_LENGTH, body.len().to_string());
            for (name, value) in &headers {
                builder = builder.header(name, value);
            }
            let response = builder.body(()).map_err(io::Error::other)?;
            stream
                .send_response(response)
                .await
                .map_err(io::Error::other)?;
            if !body.is_empty() {
                stream
                    .send_data(Bytes::from_static(body))
                    .await
                    .map_err(io::Error::other)?;
            }
            stream.finish().await.map_err(io::Error::other)
        }
        Dispatch::Tunnel {
            target,
            user,
            padded,
            headers,
        } => {
            let mut builder = Response::builder()
                .status(http::StatusCode::OK)
                .header(DATE, httpdate::fmt_http_date(SystemTime::now()));
            for (name, value) in &headers {
                builder = builder.header(name, value);
            }
            let response = builder.body(()).map_err(io::Error::other)?;
            stream
                .send_response(response)
                .await
                .map_err(io::Error::other)?;

            let body = BodyStream::new(stream);
            if padded {
                let mut stream = PaddingStream::new(body);
                let _ = handler.relay(target, user, &mut stream).await;
                stream.shutdown().await
            } else {
                let mut stream = body;
                let _ = handler.relay(target, user, &mut stream).await;
                stream.shutdown().await
            }
        }
    }
}

struct BodyStream {
    stream: RequestStream<Bidi, Bytes>,
    buffered: Bytes,
    read_finished: bool,
    write_finished: bool,
}

impl BodyStream {
    fn new(stream: RequestStream<Bidi, Bytes>) -> Self {
        Self {
            stream,
            buffered: Bytes::new(),
            read_finished: false,
            write_finished: false,
        }
    }
}

impl AsyncRead for BodyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_finished || out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.buffered.is_empty() {
            let Some(mut data) =
                ready!(self.stream.poll_recv_data(cx)).map_err(io::Error::other)?
            else {
                self.read_finished = true;
                return Poll::Ready(Ok(()));
            };
            self.buffered = data.copy_to_bytes(data.remaining());
        }
        let count = out.remaining().min(self.buffered.len());
        out.put_slice(&self.buffered.split_to(count));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for BodyStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_finished {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(self.stream.poll_send_ready(cx)).map_err(io::Error::other)?;
        let count = input.len().min(WRITE_CHUNK);
        self.stream
            .start_send_data(Bytes::copy_from_slice(&input[..count]))
            .map_err(io::Error::other)?;
        if let Poll::Ready(result) = self.stream.poll_send_ready(cx) {
            result.map_err(io::Error::other)?;
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.poll_send_ready(cx).map_err(io::Error::other)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_finished {
            ready!(self.stream.poll_finish(cx)).map_err(io::Error::other)?;
            self.write_finished = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for BodyStream {
    fn drop(&mut self) {
        if !self.read_finished {
            self.stream.stop_sending(Code::H3_NO_ERROR);
        }
        if !self.write_finished {
            self.stream.stop_stream(Code::H3_REQUEST_CANCELLED);
        }
    }
}
