//! Tokio I/O for the opt-in shaped TLS client.

use std::future::poll_fn;
use std::io::{self, Read as _, Write as _};
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use rustls_shaped::ClientConnection;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub struct ShapedStream<IO> {
    carrier: IO,
    connection: ClientConnection,
    closing: bool,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> ShapedStream<IO> {
    pub(crate) async fn connect(
        carrier: IO,
        mut connection: ClientConnection,
    ) -> Result<Self, (io::Error, IO)> {
        connection.set_buffer_limit(Some(64 * 1024));
        let mut stream = Self {
            carrier,
            connection,
            closing: false,
        };
        let result = poll_fn(|cx| {
            while stream.connection.is_handshaking() {
                ready!(stream.drive(cx))?;
            }
            stream.flush_tls(cx)
        })
        .await;
        match result {
            Ok(()) => Ok(stream),
            Err(error) => Err((error, stream.carrier)),
        }
    }

    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.connection.alpn_protocol()
    }

    fn drive(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut io = PollIo {
            carrier: &mut self.carrier,
            cx,
        };
        match self.connection.complete_io(&mut io) {
            Ok(_) => Poll::Ready(Ok(())),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    fn flush_tls(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.connection.wants_write() {
            let mut io = PollIo {
                carrier: &mut self.carrier,
                cx,
            };
            match self.connection.write_tls(&mut io) {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(_) => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
        Pin::new(&mut self.carrier).poll_flush(cx)
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for ShapedStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let stream = self.get_mut();
        loop {
            match stream
                .connection
                .reader()
                .read(buffer.initialize_unfilled())
            {
                Ok(count) => {
                    buffer.advance(count);
                    return Poll::Ready(Ok(()));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Poll::Ready(Err(error)),
            }
            ready!(stream.drive(cx))?;
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ShapedStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream = self.get_mut();
        if stream.closing {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(stream.flush_tls(cx))?;
        Poll::Ready(stream.connection.writer().write(data))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().flush_tls(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if !stream.closing {
            stream.connection.send_close_notify();
            stream.closing = true;
        }
        ready!(stream.flush_tls(cx))?;
        Pin::new(&mut stream.carrier).poll_shutdown(cx)
    }
}

struct PollIo<'a, 'b, IO> {
    carrier: &'a mut IO,
    cx: &'a mut Context<'b>,
}

impl<IO: AsyncRead + Unpin> io::Read for PollIo<'_, '_, IO> {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        let mut buffer = ReadBuf::new(data);
        synchronous(Pin::new(&mut self.carrier).poll_read(self.cx, &mut buffer))?;
        Ok(buffer.filled().len())
    }
}

impl<IO: AsyncWrite + Unpin> io::Write for PollIo<'_, '_, IO> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        synchronous(Pin::new(&mut self.carrier).poll_write(self.cx, data))
    }

    fn flush(&mut self) -> io::Result<()> {
        synchronous(Pin::new(&mut self.carrier).poll_flush(self.cx))
    }
}

fn synchronous<T>(poll: Poll<io::Result<T>>) -> io::Result<T> {
    match poll {
        Poll::Ready(result) => result,
        Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
    }
}
