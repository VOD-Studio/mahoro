//! sing-mux session negotiation and per-stream framing.

mod brutal;
mod client;
mod padding;
mod yamux_client;
mod yamux_keepalive;

use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use h2::server;
use http::Response;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

use crate::h2stream::Http2Stream;
use crate::packet_stream::PacketMode;
use crate::socks5::SocksAddr;
use padding::PaddingStream;

pub use brutal::{BrutalRates, exchange_brutal};
pub use client::{ClientStream, MuxCarrier, MuxClient, MuxDatagrams};

pub const DESTINATION: &str = "sp.mux.sing-box.arpa";
pub const DESTINATION_PORT: u16 = 444;
pub const BRUTAL_EXCHANGE: &str = "_BrutalBwExchange";
const H2MUX_ID: u8 = 2;
const SMUX_ID: u8 = 0;
const YAMUX_ID: u8 = 1;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Smux,
    Yamux,
    H2Mux,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MuxOptions {
    pub padding: bool,
    pub brutal: Option<BrutalRates>,
}

pub struct Session {
    pub protocol: Protocol,
    pub padded: bool,
}

pub trait MuxStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> MuxStream for T {}

/// Negotiates the session before accepting individual proxy streams.
pub async fn serve<IO, Handle, Task>(
    mut io: IO,
    require_padding: bool,
    handle: Handle,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    Handle: Fn(Box<dyn MuxStream>, Session) -> Task,
    Task: Future<Output = ()> + Send + 'static,
{
    let version = io.read_u8().await?;
    if version > 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported sing-mux version",
        ));
    }
    let protocol = io.read_u8().await?;
    let padded = version == 1 && io.read_u8().await? != 0;
    if padded {
        let length = u64::from(io.read_u16().await?);
        let discarded =
            tokio::io::copy(&mut (&mut io).take(length), &mut tokio::io::sink()).await?;
        if discarded != length {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    } else if require_padding {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "non-padded connection rejected",
        ));
    }
    if padded {
        serve_protocol(PaddingStream::new(io), protocol, padded, handle).await
    } else {
        serve_protocol(io, protocol, padded, handle).await
    }
}

async fn serve_protocol<IO, Handle, Task>(
    io: IO,
    protocol: u8,
    padded: bool,
    handle: Handle,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    Handle: Fn(Box<dyn MuxStream>, Session) -> Task,
    Task: Future<Output = ()> + Send + 'static,
{
    match protocol {
        SMUX_ID => {
            crate::smux::serve(io, |stream| {
                handle(
                    Box::new(stream),
                    Session {
                        protocol: Protocol::Smux,
                        padded,
                    },
                )
            })
            .await
        }
        YAMUX_ID => {
            serve_yamux(io, |stream| {
                handle(
                    stream,
                    Session {
                        protocol: Protocol::Yamux,
                        padded,
                    },
                )
            })
            .await
        }
        H2MUX_ID => {
            serve_h2mux(io, |stream| {
                handle(
                    Box::new(stream),
                    Session {
                        protocol: Protocol::H2Mux,
                        padded,
                    },
                )
            })
            .await
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported sing-mux protocol",
        )),
    }
}

async fn serve_yamux<IO, Handle, Task>(io: IO, handle: Handle) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    Handle: Fn(Box<dyn MuxStream>) -> Task,
    Task: Future<Output = ()> + Send + 'static,
{
    const MAX_STREAMS: usize = 1000;
    let mut config = yamux::Config::default();
    // One spare slot lets us reset a single overflow stream without closing the session.
    config.set_max_num_streams(MAX_STREAMS + 1);
    let io = yamux_keepalive::KeepaliveIo::new(io);
    let mut connection = yamux::Connection::new(io.compat(), config, yamux::Mode::Server);
    let mut streams = JoinSet::new();
    // Polling the session also drives reads and writes for its active children.
    let result = loop {
        let accepted = tokio::select! {
            biased;
            _ = streams.join_next(), if !streams.is_empty() => continue,
            stream = poll_fn(|cx| connection.poll_next_inbound(cx)) => stream,
        };
        match accepted {
            Some(Ok(stream)) if streams.len() < MAX_STREAMS => {
                streams.spawn(handle(Box::new(stream.compat())));
            }
            Some(Ok(_)) => {}
            Some(Err(error)) => break Err(io::Error::other(error)),
            None => break Ok(()),
        }
    };
    streams.detach_all();
    result
}

async fn serve_h2mux<IO, Handle, Task>(io: IO, handle: Handle) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    Handle: Fn(Http2Stream) -> Task,
    Task: Future<Output = ()> + Send + 'static,
{
    let idle = Duration::from_secs(30);
    let mut connection: server::Connection<_, Bytes> = timeout(
        idle,
        server::Builder::new()
            .max_concurrent_streams(250)
            .max_frame_size(32 * 1024)
            .initial_window_size(1024 * 1024)
            .initial_connection_window_size(1024 * 1024)
            .handshake(io),
    )
    .await?
    .map_err(io::Error::other)?;
    let mut streams = JoinSet::new();
    let result = loop {
        let accepted = tokio::select! {
            request = connection.accept() => request,
            _ = streams.join_next(), if !streams.is_empty() => continue,
            () = sleep(idle), if streams.is_empty() => {
                connection.graceful_shutdown();
                let _ = timeout(
                    Duration::from_secs(1),
                    poll_fn(|cx| connection.poll_closed(cx)),
                ).await;
                break Ok(());
            }
        };
        let (request, mut reply) = match accepted {
            Some(Ok(request)) => request,
            Some(Err(error)) => break Err(io::Error::other(error)),
            None => break Ok(()),
        };
        if let Ok(send) = reply.send_response(Response::new(()), false) {
            streams.spawn(handle(Http2Stream::from_bodies(send, request.into_body())));
        }
    };
    streams.detach_all();
    result
}

pub enum StreamRequest {
    Tcp(SocksAddr),
    Udp(PacketMode),
}

impl StreamRequest {
    pub async fn read(io: &mut (impl AsyncRead + Unpin)) -> io::Result<Self> {
        let flags = io.read_u16().await?;
        let destination = SocksAddr::read_async(io).await?;
        Ok(if flags & 1 == 0 {
            Self::Tcp(destination)
        } else if flags & 2 == 0 {
            Self::Udp(PacketMode::fixed(destination))
        } else {
            Self::Udp(PacketMode::socks5(&destination))
        })
    }
}

/// Writes the success status immediately before the first application response.
pub struct ReplyStream<IO> {
    inner: IO,
    started: bool,
}

impl<IO> ReplyStream<IO> {
    pub fn new(inner: IO) -> Self {
        Self {
            inner,
            started: false,
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for ReplyStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buffer)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for ReplyStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream = self.get_mut();
        let mut inner = Pin::new(&mut stream.inner);
        if !stream.started && !data.is_empty() {
            let size = ready!(inner.as_mut().poll_write(cx, &[0]))?;
            if size == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            stream.started = true;
        }
        inner.poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
