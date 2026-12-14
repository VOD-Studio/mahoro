//! TrustTunnel requests over a QUIC HTTP/3 connection.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::SystemTime;

use bytes::{Buf, Bytes};
use h3::error::Code;
use h3::server::{self, RequestResolver, RequestStream};
use http::Response;
use http::header::{CONTENT_LENGTH, DATE, PROXY_AUTHORIZATION};
use quinn_jls::{Connection, VarInt};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep};

use crate::hysteria2::http3::{Bidi, Http3Connection};

use super::{Dispatch, Handler, IDLE_TIMEOUT, dispatch};

const MAX_FIELD_SECTION_SIZE: u64 = 1 << 20;
const WRITE_CHUNK: usize = 16 * 1024;

/// Serves one accepted QUIC connection, with the endpoint owned by the caller.
pub async fn serve_h3(connection: Connection, handler: Arc<impl Handler>) -> io::Result<()> {
    let mut http = server::builder()
        .max_field_section_size(MAX_FIELD_SECTION_SIZE)
        .enable_extended_connect(true)
        .build(Http3Connection::new(connection.clone()))
        .await
        .map_err(io::Error::other)?;
    let mut requests = JoinSet::new();
    // A request on index N implicitly opens 0..N, even if their headers are
    // delayed. Count those streams as active without spawning placeholder tasks.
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
                connection.close(VarInt::from_u32(Code::H3_NO_ERROR.value() as u32), b"idle timeout");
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
    let authority = request
        .uri()
        .authority()
        .map_or("", http::uri::Authority::as_str);
    let result = dispatch(
        handler,
        request.method(),
        authority,
        request.headers().get(PROXY_AUTHORIZATION),
    );
    let mut response = Response::builder()
        .status(result.status())
        .header(DATE, httpdate::fmt_http_date(SystemTime::now()));
    if matches!(&result, Dispatch::Reply { flush: false, .. }) {
        response = response.header(CONTENT_LENGTH, "0");
    }
    let response = response.body(()).map_err(io::Error::other)?;
    stream
        .send_response(response)
        .await
        .map_err(io::Error::other)?;

    let mut stream = BodyStream::new(stream);
    result.relay(handler, &mut stream).await;
    stream.shutdown().await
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
