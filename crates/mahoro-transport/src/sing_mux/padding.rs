use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use rand::RngExt;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const PADDED_WRITES: usize = 16;

pub(super) struct PaddingStream<IO> {
    inner: IO,
    read_frames: usize,
    read_header: [u8; 4],
    header_received: usize,
    data_remaining: usize,
    padding_remaining: usize,
    write_frames: usize,
    write_buffer: Vec<u8>,
    sent: usize,
}

impl<IO> PaddingStream<IO> {
    pub(super) fn new(inner: IO) -> Self {
        Self {
            inner,
            read_frames: 0,
            read_header: [0; 4],
            header_received: 0,
            data_remaining: 0,
            padding_remaining: 0,
            write_frames: 0,
            write_buffer: Vec::new(),
            sent: 0,
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for PaddingStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if stream.data_remaining > 0 {
                let limit = output.remaining().min(stream.data_remaining);
                let mut payload = ReadBuf::new(output.initialize_unfilled_to(limit));
                let size = ready!(poll_read_fragment(&mut stream.inner, cx, &mut payload))?;
                stream.data_remaining -= size;
                output.advance(size);
                return Poll::Ready(Ok(()));
            }
            while stream.padding_remaining > 0 {
                let mut discarded = [0; 1024];
                let limit = discarded.len().min(stream.padding_remaining);
                let mut buffer = ReadBuf::new(&mut discarded[..limit]);
                let size = ready!(poll_read_fragment(&mut stream.inner, cx, &mut buffer))?;
                stream.padding_remaining -= size;
            }
            if stream.read_frames == PADDED_WRITES {
                return Pin::new(&mut stream.inner).poll_read(cx, output);
            }
            while stream.header_received < stream.read_header.len() {
                let mut header = ReadBuf::new(&mut stream.read_header[stream.header_received..]);
                ready!(Pin::new(&mut stream.inner).poll_read(cx, &mut header))?;
                if header.filled().is_empty() {
                    return Poll::Ready(if stream.header_received == 0 {
                        Ok(())
                    } else {
                        Err(io::ErrorKind::UnexpectedEof.into())
                    });
                }
                stream.header_received += header.filled().len();
            }
            let [data_high, data_low, padding_high, padding_low] = stream.read_header;
            stream.data_remaining = usize::from(u16::from_be_bytes([data_high, data_low]));
            stream.padding_remaining = usize::from(u16::from_be_bytes([padding_high, padding_low]));
            stream.header_received = 0;
            stream.read_frames += 1;
        }
    }
}

fn poll_read_fragment(
    inner: &mut (impl AsyncRead + Unpin),
    cx: &mut Context<'_>,
    buffer: &mut ReadBuf<'_>,
) -> Poll<io::Result<usize>> {
    ready!(Pin::new(inner).poll_read(cx, buffer))?;
    let size = buffer.filled().len();
    Poll::Ready(if size == 0 {
        Err(io::ErrorKind::UnexpectedEof.into())
    } else {
        Ok(size)
    })
}

impl<IO: AsyncWrite + Unpin> PaddingStream<IO> {
    fn poll_send_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.write_buffer.len() {
            let sent =
                ready!(Pin::new(&mut self.inner).poll_write(cx, &self.write_buffer[self.sent..]))?;
            if sent == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += sent;
        }
        self.write_buffer.clear();
        self.sent = 0;
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for PaddingStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream = self.get_mut();
        ready!(stream.poll_send_pending(cx))?;
        if stream.write_frames == PADDED_WRITES || input.is_empty() {
            return Pin::new(&mut stream.inner).poll_write(cx, input);
        }
        let length = input.len().min(usize::from(u16::MAX)) as u16;
        let padding = rand::rng().random_range(256u16..768);
        let data = &input[..usize::from(length)];
        stream.write_buffer.extend_from_slice(&length.to_be_bytes());
        stream
            .write_buffer
            .extend_from_slice(&padding.to_be_bytes());
        stream.write_buffer.extend_from_slice(data);
        stream
            .write_buffer
            .resize(4 + data.len() + usize::from(padding), 0);
        stream.write_frames += 1;
        if let Poll::Ready(sent) = stream.poll_send_pending(cx) {
            sent?;
        }
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        ready!(stream.poll_send_pending(cx))?;
        Pin::new(&mut stream.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        ready!(stream.poll_send_pending(cx))?;
        Pin::new(&mut stream.inner).poll_shutdown(cx)
    }
}
