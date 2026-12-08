use std::io;
use std::net::SocketAddr;

use tokio::io::{AsyncRead, AsyncReadExt};

pub(crate) struct PacketFrame<'a> {
    pub source: SocketAddr,
    pub payload: &'a [u8],
    pub frame_len: usize,
}

/// Buffers partial packets across cancelled receive futures on a byte stream.
pub(crate) struct PacketReader<R> {
    stream: R,
    buffer: Vec<u8>,
}

impl<R: AsyncRead + Unpin> PacketReader<R> {
    pub(crate) fn new(stream: R) -> Self {
        Self {
            stream,
            buffer: Vec::with_capacity(4096),
        }
    }

    pub(crate) async fn receive(
        &mut self,
        output: &mut [u8],
        decode: impl for<'a> Fn(&'a [u8]) -> io::Result<Option<PacketFrame<'a>>>,
    ) -> io::Result<(usize, SocketAddr)> {
        loop {
            if let Some(PacketFrame {
                source,
                payload,
                frame_len,
            }) = decode(&self.buffer)?
            {
                let size = payload.len();
                output
                    .get_mut(..size)
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "packet read buffer too small")
                    })?
                    .copy_from_slice(payload);
                self.buffer.drain(..frame_len);
                return Ok((size, source));
            }
            if self.stream.read_buf(&mut self.buffer).await? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "packet stream closed",
                ));
            }
        }
    }
}
