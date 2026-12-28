//! The single TCP session carried by the Shadowsocks v2ray-plugin connection.

pub mod server;

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const STATUS_END: u8 = 3;
const STATUS_KEEP_ALIVE: u8 = 4;
const OPTION_DATA: u8 = 1;
const OPTION_ERROR: u8 = 2;
const OPEN: &[u8] = &[0, 12, 0, 0, 1, 0, 1, 0, 0, 1, 127, 0, 0, 1];
const DATA: &[u8] = &[0, 4, 0, 0, 2, OPTION_DATA];
const END: &[u8] = &[0, 4, 0, 0, STATUS_END, 0];
const MAX_METADATA: usize = 512;

enum ReadState {
    Open,
    Ended,
    Failed,
}

pub struct V2rayMux<IO> {
    io: IO,
    input: BytesMut,
    payload: Bytes,
    read_state: ReadState,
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
            read_state: ReadState::Open,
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
        if options & OPTION_DATA != 0 {
            let Some(size) = self.input[metadata_end..].first_chunk::<2>() else {
                return Ok(false);
            };
            let payload_start = metadata_end + 2;
            let frame_end = payload_start + usize::from(u16::from_be_bytes(*size));
            if self.input.len() < frame_end {
                return Ok(false);
            }
            let frame = self.input.split_to(frame_end);
            if status != STATUS_KEEP_ALIVE {
                self.payload = frame.freeze().slice(payload_start..);
            }
        } else {
            self.input.advance(metadata_end);
        }
        if status == STATUS_END {
            self.read_state = if options & OPTION_ERROR != 0 {
                ReadState::Failed
            } else {
                ReadState::Ended
            };
        }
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
            match this.read_state {
                ReadState::Open => {}
                ReadState::Ended => return Poll::Ready(Ok(())),
                ReadState::Failed => {
                    return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
                }
            }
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
        if this.ended || matches!(this.read_state, ReadState::Failed) {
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
    use futures_util::FutureExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    #[tokio::test]
    async fn logical_end_is_eof_while_the_carrier_stays_open() {
        let (io, mut peer) = duplex(64);
        let mut stream = V2rayMux::new(io);
        peer.write_all(&[DATA, b"\0\x02ok", END].concat())
            .await
            .unwrap();
        let mut received = Vec::new();
        stream
            .read_to_end(&mut received)
            .now_or_never()
            .unwrap()
            .unwrap();
        assert_eq!(received, b"ok");

        peer.write_all(&[DATA, b"\0\x01x"].concat()).await.unwrap();
        assert_eq!(stream.read(&mut [0]).now_or_never().unwrap().unwrap(), 0);
    }

    #[tokio::test]
    async fn fragmented_end_data_drains_before_eof() {
        let (io, mut peer) = duplex(64);
        let mut stream = V2rayMux::new(io);
        peer.write_all(&[0, 4, 0, 0, 3, 1, 0, 2, b'a'])
            .await
            .unwrap();
        assert!(stream.read_u8().now_or_never().is_none());
        peer.write_u8(b'b').await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), b'a');
        assert_eq!(stream.read_u8().await.unwrap(), b'b');
        assert_eq!(stream.read(&mut [0]).now_or_never().unwrap().unwrap(), 0);
    }

    #[tokio::test]
    async fn error_end_resets_the_logical_stream() {
        let (io, mut peer) = duplex(64);
        let mut stream = V2rayMux::new(io);
        peer.write_all(&[0, 4, 0, 0, 3, 2]).await.unwrap();
        for _ in 0..2 {
            let error = stream.read_u8().now_or_never().unwrap().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        }
        assert_eq!(
            stream.write(b"x").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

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
