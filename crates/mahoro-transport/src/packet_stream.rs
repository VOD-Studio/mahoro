use std::io;
use std::net::SocketAddr;

use tokio::io::{AsyncRead, AsyncReadExt};

pub(crate) enum PacketFrame<'a, Address = SocketAddr> {
    Datagram {
        source: Address,
        payload: &'a [u8],
        frame_len: usize,
    },
    Skip(usize),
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

    pub(crate) async fn receive<Address>(
        &mut self,
        output: &mut [u8],
        decode: impl for<'a> Fn(&'a [u8]) -> io::Result<Option<PacketFrame<'a, Address>>>,
    ) -> io::Result<(usize, Address)> {
        loop {
            match decode(&self.buffer)? {
                Some(PacketFrame::Datagram {
                    source,
                    payload,
                    frame_len,
                }) => {
                    let size = payload.len();
                    output
                        .get_mut(..size)
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "packet read buffer too small",
                            )
                        })?
                        .copy_from_slice(payload);
                    self.buffer.drain(..frame_len);
                    return Ok((size, source));
                }
                Some(PacketFrame::Skip(frame_len)) => {
                    self.buffer.drain(..frame_len);
                    continue;
                }
                None => {}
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
