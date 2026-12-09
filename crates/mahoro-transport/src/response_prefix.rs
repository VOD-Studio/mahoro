use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Sends a protocol header immediately before the first nonempty response write.
pub struct ResponsePrefix<IO, const N: usize> {
    inner: IO,
    header: [u8; N],
    written: usize,
}

impl<IO, const N: usize> ResponsePrefix<IO, N> {
    pub fn with_header(inner: IO, header: [u8; N]) -> Self {
        Self {
            inner,
            header,
            written: 0,
        }
    }
}

impl<IO> ResponsePrefix<IO, 1> {
    pub fn new(inner: IO) -> Self {
        Self::with_header(inner, [0])
    }
}

impl<IO: AsyncRead + Unpin, const N: usize> AsyncRead for ResponsePrefix<IO, N> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buffer)
    }
}

impl<IO: AsyncWrite + Unpin, const N: usize> AsyncWrite for ResponsePrefix<IO, N> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream = self.get_mut();
        let mut inner = Pin::new(&mut stream.inner);
        if !data.is_empty() {
            while stream.written < N {
                let size = ready!(
                    inner
                        .as_mut()
                        .poll_write(cx, &stream.header[stream.written..])
                )?;
                if size == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                stream.written += size;
            }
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
