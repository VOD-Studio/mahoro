//! sing-mux session negotiation and per-stream framing.

mod padding;

use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use h2::server;
use http::Response;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

use crate::h2stream::Http2Stream;
use crate::packet_stream::{PacketFrame, PacketReader};
use crate::socks5::SocksAddr;
use padding::PaddingStream;

pub const DESTINATION: &str = "sp.mux.sing-box.arpa";
pub const BRUTAL_EXCHANGE: &str = "_BrutalBwExchange";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Smux,
    Yamux,
    H2Mux,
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
    Handle: Fn(Box<dyn MuxStream>, Protocol) -> Task,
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
        serve_protocol(PaddingStream::new(io), protocol, handle).await
    } else {
        serve_protocol(io, protocol, handle).await
    }
}

async fn serve_protocol<IO, Handle, Task>(io: IO, protocol: u8, handle: Handle) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    Handle: Fn(Box<dyn MuxStream>, Protocol) -> Task,
    Task: Future<Output = ()> + Send + 'static,
{
    match protocol {
        0 => crate::smux::serve(io, |stream| handle(Box::new(stream), Protocol::Smux)).await,
        1 => serve_yamux(io, |stream| handle(stream, Protocol::Yamux)).await,
        2 => serve_h2mux(io, |stream| handle(Box::new(stream), Protocol::H2Mux)).await,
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
            Self::Udp(PacketMode::Fixed(destination))
        } else {
            Self::Udp(PacketMode::Addressed)
        })
    }
}

pub enum PacketMode {
    Fixed(SocksAddr),
    Addressed,
}

impl PacketMode {
    pub fn reader<IO: AsyncRead + Unpin>(&self, io: IO) -> UdpReader<'_, IO> {
        UdpReader {
            mode: self,
            reader: PacketReader::new(io),
        }
    }

    pub async fn write(
        &self,
        io: &mut (impl AsyncWrite + Unpin),
        source: &SocksAddr,
        payload: &[u8],
    ) -> io::Result<()> {
        let length = u16::try_from(payload.len()).map_err(io::Error::other)?;
        let mut frame = Vec::with_capacity(payload.len() + 2);
        if matches!(self, Self::Addressed) {
            source.encode(&mut frame)?;
        }
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(payload);
        io.write_all(&frame).await
    }
}

pub struct UdpReader<'a, IO> {
    mode: &'a PacketMode,
    reader: PacketReader<IO>,
}

impl<IO: AsyncRead + Unpin> UdpReader<'_, IO> {
    pub async fn read(&mut self, buffer: &mut [u8]) -> io::Result<(usize, SocksAddr)> {
        self.reader
            .receive(buffer, |data| decode_datagram(self.mode, data))
            .await
    }
}

fn decode_datagram<'a>(
    mode: &PacketMode,
    data: &'a [u8],
) -> io::Result<Option<PacketFrame<'a, SocksAddr>>> {
    let (target, address_len) = match mode {
        PacketMode::Fixed(target) => (target.clone(), 0),
        PacketMode::Addressed => match SocksAddr::decode_slice(data) {
            Ok(address) => address,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(error) => return Err(error),
        },
    };
    let header_len = address_len + 2;
    let Some(length) = data.get(address_len..header_len) else {
        return Ok(None);
    };
    let frame_len = header_len + usize::from(u16::from_be_bytes([length[0], length[1]]));
    Ok(data
        .get(header_len..frame_len)
        .map(|payload| PacketFrame::Datagram {
            source: target,
            payload,
            frame_len,
        }))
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
