//! The single TCP session carried by the Shadowsocks v2ray-plugin connection.

pub mod server;

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const OPEN: &[u8] = &[0, 12, 0, 0, 1, 0, 1, 0, 0, 1, 127, 0, 0, 1];
const DATA: &[u8] = &[0, 4, 0, 0, 2, 1];
const END: &[u8] = &[0, 4, 0, 0, 3, 0];
const MAX_METADATA: usize = 512;

pub struct V2rayMux<IO> {
    io: IO,
    input: BytesMut,
    payload: Bytes,
    output: Vec<u8>,
    sent: usize,
    opened: bool,
    ended: bool,
}

impl<IO> V2rayMux<IO> {
    pub fn new(io: IO) -> Self {
        Self {
            io,
            input: BytesMut::new(),
            payload: Bytes::new(),
            output: Vec::new(),
            sent: 0,
            opened: false,
            ended: false,
        }
    }

    fn next_frame(&mut self) -> io::Result<bool> {
        if self.input.len() < 2 {
            return Ok(false);
        }
        let length = usize::from(u16::from_be_bytes([self.input[0], self.input[1]]));
        if !(4..=MAX_METADATA).contains(&length) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid v2ray mux metadata length",
            ));
        }
        let metadata_end = 2 + length;
        if self.input.len() < metadata_end {
            return Ok(false);
        }
        let (status, options) = (self.input[4], self.input[5]);
        if status == 4 || options != 1 {
            self.input.advance(metadata_end);
            return Ok(true);
        }
        let payload_start = metadata_end + 2;
        if self.input.len() < payload_start {
            return Ok(false);
        }
        let size = usize::from(u16::from_be_bytes([
            self.input[metadata_end],
            self.input[metadata_end + 1],
        ]));
        let frame_end = payload_start + size;
        if self.input.len() < frame_end {
            return Ok(false);
        }
        self.payload = self
            .input
            .split_to(frame_end)
            .freeze()
            .slice(payload_start..);
        Ok(true)
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for V2rayMux<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        while this.payload.is_empty() {
            if this.next_frame()? {
                continue;
            }
            let mut chunk = [0; 4096];
            let mut read = ReadBuf::new(&mut chunk);
            ready!(Pin::new(&mut this.io).poll_read(cx, &mut read))?;
            if read.filled().is_empty() {
                return Poll::Ready(if this.input.is_empty() {
                    Ok(())
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
            this.input.extend_from_slice(read.filled());
        }
        let count = buf.remaining().min(this.payload.len());
        buf.put_slice(&this.payload.split_to(count));
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin> V2rayMux<IO> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.output.len() {
            let count = ready!(Pin::new(&mut self.io).poll_write(cx, &self.output[self.sent..]))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += count;
        }
        self.output.clear();
        self.sent = 0;
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for V2rayMux<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.ended {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Combine the session metadata and first data frame in the same transport write.
        ready!(this.poll_drain(cx))?;
        if !this.opened {
            this.output.extend_from_slice(OPEN);
            this.opened = true;
        }
        let count = input.len().min(usize::from(u16::MAX));
        this.output.extend_from_slice(DATA);
        this.output.extend_from_slice(&(count as u16).to_be_bytes());
        this.output.extend_from_slice(&input[..count]);
        let _ = this.poll_drain(cx)?;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.ended {
            ready!(this.poll_drain(cx))?;
            this.output.extend_from_slice(END);
            this.ended = true;
        }
        ready!(this.poll_drain(cx))?;
        ready!(Pin::new(&mut this.io).poll_flush(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    #[tokio::test]
    async fn partial_writes_preserve_the_open_data_and_end_frames() {
        let (client, mut server) = duplex(7);
        let mut stream = V2rayMux::new(client);
        let (_, data) = tokio::join!(
            async {
                stream.write_all(b"abc").await.unwrap();
                stream.shutdown().await.unwrap();
            },
            async {
                let mut data = Vec::new();
                server.read_to_end(&mut data).await.unwrap();
                data
            },
        );
        let expected = [OPEN, DATA, b"\0\x03abc", END].concat();
        assert_eq!(data, expected);
    }
}
