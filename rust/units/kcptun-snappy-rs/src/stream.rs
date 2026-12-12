use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{Decoder, Encoder};

/// A bidirectional Snappy framed stream over an async carrier.
///
/// Each accepted write forms its own sequence of Snappy blocks. Flush drains
/// the current encoded write. Shutdown drains it before closing the carrier's
/// write half.
pub struct SnappyIo<IO> {
    inner: IO,
    encoder: Encoder,
    decoder: Decoder,
    incoming: Vec<u8>,
    decoded: Vec<u8>,
    read_offset: usize,
    outgoing: Vec<u8>,
    write_offset: usize,
    write_state: WriteState,
}

enum WriteState {
    Open,
    ShuttingDown,
    Closed,
}

impl<IO> SnappyIo<IO> {
    pub fn new(inner: IO) -> Self {
        Self {
            inner,
            encoder: Encoder::default(),
            decoder: Decoder::default(),
            incoming: Vec::new(),
            decoded: Vec::new(),
            read_offset: 0,
            outgoing: Vec::new(),
            write_offset: 0,
            write_state: WriteState::Open,
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for SnappyIo<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        loop {
            let decoded = &this.decoded[this.read_offset..];
            if !decoded.is_empty() {
                let size = decoded.len().min(output.remaining());
                output.put_slice(&decoded[..size]);
                this.read_offset += size;
                return Poll::Ready(Ok(()));
            }
            this.decoded.clear();
            this.read_offset = 0;

            let mut wire = this.incoming.as_slice();
            if this
                .decoder
                .decode_chunk(&mut wire, &mut this.decoded)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
            {
                let consumed = this.incoming.len() - wire.len();
                this.incoming.drain(..consumed);
                continue;
            }

            let mut buffer = [0; 8192];
            let mut read = ReadBuf::new(&mut buffer);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read))?;
            if read.filled().is_empty() {
                return Poll::Ready(if this.incoming.is_empty() {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "incomplete Snappy frame",
                    ))
                });
            }
            this.incoming.extend_from_slice(read.filled());
        }
    }
}

impl<IO: AsyncWrite + Unpin> SnappyIo<IO> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_offset < self.outgoing.len() {
            let size = ready!(
                Pin::new(&mut self.inner).poll_write(cx, &self.outgoing[self.write_offset..])
            )?;
            if size == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.write_offset += size;
        }
        self.outgoing.clear();
        self.write_offset = 0;
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for SnappyIo<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if !matches!(this.write_state, WriteState::Open) {
            return Poll::Ready(if input.is_empty() {
                Ok(0)
            } else {
                Err(io::ErrorKind::BrokenPipe.into())
            });
        }
        ready!(this.poll_drain(cx))?;
        this.encoder.encode_write(input, &mut this.outgoing);
        Poll::Ready(Ok(input.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if matches!(this.write_state, WriteState::Closed) {
            return Poll::Ready(Ok(()));
        }
        ready!(this.poll_drain(cx))?;
        this.write_state = WriteState::ShuttingDown;
        ready!(Pin::new(&mut this.inner).poll_shutdown(cx))?;
        this.write_state = WriteState::Closed;
        Poll::Ready(Ok(()))
    }
}
