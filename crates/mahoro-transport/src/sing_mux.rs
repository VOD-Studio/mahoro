//! sing-mux session negotiation and per-stream framing.

mod padding;

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::packet_stream::{PacketFrame, PacketReader};
use crate::smux::{self, SmuxStream};
use crate::socks5::SocksAddr;
use padding::PaddingStream;

pub const DESTINATION: &str = "sp.mux.sing-box.arpa";
pub const BRUTAL_EXCHANGE: &str = "_BrutalBwExchange";

/// Negotiates the session before accepting individual proxy streams.
pub async fn serve<IO, Handle, Task>(
    mut io: IO,
    require_padding: bool,
    handle: Handle,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    Handle: Fn(SmuxStream) -> Task,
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
    if protocol != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported sing-mux protocol",
        ));
    }
    if padded {
        smux::serve(PaddingStream::new(io), handle).await
    } else {
        smux::serve(io, handle).await
    }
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
