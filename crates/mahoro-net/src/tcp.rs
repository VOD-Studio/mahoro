use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

#[cfg(any(target_os = "linux", target_os = "android"))]
use std::{future::Future, task::Waker, time::Duration};
#[cfg(any(target_os = "linux", target_os = "android"))]
use tokio::{io::Interest, time::Sleep};

/// A dialed TCP transport, including Fast Open sockets whose SYN awaits the first write.
#[derive(Debug)]
pub struct TcpConnection {
    stream: TcpStream,
    peer: SocketAddr,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    deferred: bool,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    first_read_wait: Option<(Pin<Box<Sleep>>, Waker)>,
}

impl TcpConnection {
    pub(crate) fn new(stream: TcpStream, peer: SocketAddr, fast_open: bool) -> Self {
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let _ = fast_open;
        Self {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            deferred: fast_open && stream.peer_addr().is_err(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            first_read_wait: None,
            stream,
            peer,
        }
    }

    #[must_use]
    pub const fn peer_addr(&self) -> SocketAddr {
        self.peer
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.stream.local_addr()
    }

    pub fn capture_brutal_socket(&self) -> io::Result<crate::tcp_brutal::BrutalSocket> {
        crate::tcp_brutal::BrutalSocket::capture(&self.stream)
    }

    #[must_use]
    pub const fn needs_handshake(&self) -> bool {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        return self.deferred;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        false
    }

    /// Returns the underlying Tokio [`TcpStream`] once any deferred Fast Open handshake is done.
    #[must_use]
    pub fn as_tcp_stream(&self) -> Option<&TcpStream> {
        if self.needs_handshake() {
            None
        } else {
            Some(&self.stream)
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn send_first(&mut self, data: &[u8]) -> io::Result<usize> {
        self.deferred = false;
        if let Some((_, reader)) = self.first_read_wait.take() {
            reader.wake();
        }
        self.stream.try_io(Interest::WRITABLE, || {
            socket2::SockRef::from(&self.stream)
                .send_with_flags(data, libc::MSG_NOSIGNAL)
                .map_err(|error| {
                    // A SYN was sent without data. Wait for writability again.
                    if error.raw_os_error() == Some(libc::EINPROGRESS) {
                        io::ErrorKind::WouldBlock.into()
                    } else {
                        error
                    }
                })
        })
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn start_without_data(&mut self) -> io::Result<()> {
        match self.send_first(&[]) {
            Ok(_) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(()),
            Err(error) => Err(error),
        }
    }
}

impl AsyncRead for TcpConnection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if self.deferred && buf.remaining() > 0 {
            // Match the reference tunnel's first-payload window. A server-first
            // protocol must still connect when the client has nothing to send.
            let (wait, reader) = self.first_read_wait.get_or_insert_with(|| {
                (
                    Box::pin(tokio::time::sleep(Duration::from_millis(200))),
                    cx.waker().clone(),
                )
            });
            reader.clone_from(cx.waker());
            std::task::ready!(wait.as_mut().poll(cx));
            self.start_without_data()?;
        }
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for TcpConnection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if self.deferred {
            if data.is_empty() {
                self.start_without_data()?;
            } else {
                match self.send_first(data) {
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    result => return Poll::Ready(result),
                }
            }
        }
        Pin::new(&mut self.stream).poll_write(cx, data)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if self.deferred {
            let first = bufs
                .iter()
                .find(|slice| !slice.is_empty())
                .map_or(&[][..], |slice| &**slice);
            if first.is_empty() {
                self.start_without_data()?;
            } else {
                match self.send_first(first) {
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    result => return Poll::Ready(result),
                }
            }
        }
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if self.deferred {
            self.start_without_data()?;
        }
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::io::IoSlice;

    use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::TcpConnection;

    #[tokio::test]
    async fn tcp_connection_forwards_vectored_writes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (c, s) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let mut conn = TcpConnection::new(c.unwrap(), addr, false);
        let (mut server, _) = s.unwrap();
        assert!(conn.is_write_vectored());

        let slices = [IoSlice::new(b"hello "), IoSlice::new(b"vectored")];
        let written = conn.write_vectored(&slices).await.unwrap();
        assert!(written > 0);
        if written < 14 {
            conn.write_all(&b"hello vectored"[written..]).await.unwrap();
        }
        conn.shutdown().await.unwrap();

        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"hello vectored");
    }
}
