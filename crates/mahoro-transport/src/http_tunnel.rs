//! HTTP/2 and HTTP/3 CONNECT carriers shared by NaiveProxy and TrustTunnel.

pub(crate) mod client_h3;
pub(crate) mod quic;

use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Buf, Bytes};
use futures_util::FutureExt;
use h3::error::Code;
use h3::server::{self, RequestResolver, RequestStream};
use http::Request;
use quinn_jls::{Connection, VarInt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};

use crate::hysteria2::http3::{Bidi, Http3Connection};
use crate::sing_mux::MuxStream;
use crate::sudoku::raw::PrefixedIo;

pub(crate) const HTTP2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const WRITE_CHUNK: usize = 16 * 1024;

pub(crate) async fn serve_h2<F>(
    io: PrefixedIo<Box<dyn MuxStream>>,
    mut shutdown: Pin<&mut (dyn Future<Output = ()> + Send)>,
    max_header_list_size: u32,
    idle_timeout: Duration,
    serve_request: impl Fn(Request<h2::RecvStream>, h2::server::SendResponse<Bytes>) -> F,
) -> io::Result<()>
where
    F: Future<Output = io::Result<()>> + Send + 'static,
{
    const WINDOW_SIZE: u32 = 1 << 20;
    let mut connection = h2::server::Builder::new()
        .max_concurrent_streams(250)
        .initial_window_size(WINDOW_SIZE)
        .initial_connection_window_size(WINDOW_SIZE)
        .max_frame_size(1 << 20)
        .max_header_list_size(max_header_list_size)
        .header_table_size(4096)
        .handshake(io)
        .await
        .map_err(io::Error::other)?;
    let mut streams = JoinSet::new();
    let idle = sleep(idle_timeout);
    let mut draining = false;
    tokio::pin!(idle);
    loop {
        tokio::select! {
            () = &mut shutdown, if !draining => {
                draining = true;
                connection.graceful_shutdown();
            }
            incoming = connection.accept() => {
                let Some((request, response)) = incoming.transpose().map_err(io::Error::other)? else {
                    return Ok(());
                };
                streams.spawn(serve_request(request, response).map(drop));
            }
            _ = streams.join_next(), if !streams.is_empty() => {
                if streams.is_empty() {
                    idle.as_mut().reset(Instant::now() + idle_timeout);
                }
            }
            () = &mut idle, if streams.is_empty() => {
                connection.graceful_shutdown();
                let _ = timeout(Duration::from_secs(1), poll_fn(|cx| connection.poll_closed(cx))).await;
                return Ok(());
            }
        }
    }
}

pub(crate) type H3Request = RequestResolver<Http3Connection, Bytes>;

pub(crate) async fn serve_h3<F>(
    connection: Connection,
    max_field_section_size: u64,
    idle_timeout: Duration,
    serve_request: impl Fn(H3Request) -> F,
) -> io::Result<()>
where
    F: Future<Output = io::Result<()>> + Send + 'static,
{
    let mut http = server::builder()
        .max_field_section_size(max_field_section_size)
        .enable_extended_connect(true)
        .build(Http3Connection::new(connection.clone()))
        .await
        .map_err(io::Error::other)?;
    let mut requests = JoinSet::new();
    // A request on index N implicitly opens 0..N, even if their headers are
    // delayed. Count those streams as active without spawning placeholder tasks.
    let mut opened = 0;
    let mut completed = 0;
    let idle = sleep(idle_timeout);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            biased;
            _ = requests.join_next(), if !requests.is_empty() => {
                completed += 1;
                if opened == completed {
                    idle.as_mut().reset(Instant::now() + idle_timeout);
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
                requests.spawn(serve_request(request).map(drop));
            }
            () = &mut idle, if opened == completed => {
                connection.close(VarInt::from_u32(Code::H3_NO_ERROR.value() as u32), b"idle timeout");
                return Ok(());
            }
        }
    }
}

pub(crate) struct H3BodyStream {
    stream: RequestStream<Bidi, Bytes>,
    buffered: Bytes,
    read_finished: bool,
    write_finished: bool,
}

impl H3BodyStream {
    pub(crate) fn new(stream: RequestStream<Bidi, Bytes>) -> Self {
        Self {
            stream,
            buffered: Bytes::new(),
            read_finished: false,
            write_finished: false,
        }
    }
}

impl AsyncRead for H3BodyStream {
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

impl AsyncWrite for H3BodyStream {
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

impl Drop for H3BodyStream {
    fn drop(&mut self) {
        if !self.read_finished {
            self.stream.stop_sending(Code::H3_NO_ERROR);
        }
        if !self.write_finished {
            self.stream.stop_stream(Code::H3_REQUEST_CANCELLED);
        }
    }
}
