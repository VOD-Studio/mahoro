use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use axum_server::accept::Accept;
use mahoro_transport::vless::vision::{ERR_NOT_TLS13, VisionCarrier};
use openssl::ssl::{Ssl, SslContext, SslVersion};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_openssl::SslStream;

#[derive(Clone)]
pub(crate) struct EchAcceptor {
    context: Arc<RwLock<SslContext>>,
    handshake_timeout: Option<Duration>,
}

impl EchAcceptor {
    pub(crate) fn new(context: SslContext, handshake_timeout: Option<Duration>) -> Self {
        Self {
            context: Arc::new(RwLock::new(context)),
            handshake_timeout,
        }
    }

    pub(crate) fn replace_context(&self, context: SslContext) {
        *self
            .context
            .write()
            .unwrap_or_else(|error| error.into_inner()) = context;
    }

    pub(crate) async fn accept_vision<IO>(&self, transport: IO) -> io::Result<EchVisionStream<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (stream, ()) = self.accept(RecordGatedIo::new(transport), ()).await?;
        Ok(EchVisionStream {
            stream,
            read_direct: false,
            write_direct: false,
        })
    }
}

impl<IO, S> Accept<IO, S> for EchAcceptor
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: Send + 'static,
{
    type Stream = SslStream<IO>;
    type Service = S;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, S)>> + Send>>;

    fn accept(&self, transport: IO, service: S) -> Self::Future {
        let context = self
            .context
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let timeout = self.handshake_timeout;
        Box::pin(async move {
            let mut ssl = Ssl::new(&context).map_err(io::Error::other)?;
            if mahoro_common::ntp::offset() != 0 {
                let time = chrono::DateTime::<chrono::Utc>::from(mahoro_common::ntp::now());
                ssl.param_mut().set_time(time.timestamp() as _);
            }
            let mut stream = SslStream::new(ssl, transport).map_err(io::Error::other)?;
            let handshake = Pin::new(&mut stream).accept();
            let result = if let Some(timeout) = timeout {
                tokio::time::timeout(timeout, handshake)
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out")
                    })?
            } else {
                handshake.await
            };
            result.map_err(io::Error::other)?;
            Ok((stream, service))
        })
    }
}

enum GatedState {
    Header { buf: [u8; 5], filled: usize },
    Body { remaining: usize },
    Passthrough,
}

/// Transport adapter that feeds OpenSSL strictly one TLS record at a time so no
/// post-Direct raw bytes are ever over-read into OpenSSL's BIO buffer.
pub(crate) struct RecordGatedIo<IO> {
    io: IO,
    state: GatedState,
    block_writes: bool,
}

impl<IO> RecordGatedIo<IO> {
    fn new(io: IO) -> Self {
        Self {
            io,
            state: GatedState::Header {
                buf: [0; 5],
                filled: 0,
            },
            block_writes: false,
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for RecordGatedIo<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        match &mut this.state {
            GatedState::Header { buf: hdr, filled } => {
                let limit = (5 - *filled).min(buf.remaining());
                let mut limited = ReadBuf::new(&mut buf.initialize_unfilled()[..limit]);
                ready!(Pin::new(&mut this.io).poll_read(cx, &mut limited))?;
                let n = limited.filled().len();
                hdr[*filled..*filled + n].copy_from_slice(limited.filled());
                buf.advance(n);
                *filled += n;
                if *filled == 5 {
                    let content_type = hdr[0];
                    let major = hdr[1];
                    let minor = hdr[2];
                    let payload_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
                    if (20..=23).contains(&content_type)
                        && major == 3
                        && minor <= 4
                        && payload_len <= 16 * 1024 + 2048
                    {
                        if payload_len > 0 {
                            this.state = GatedState::Body {
                                remaining: payload_len,
                            };
                        } else {
                            *filled = 0;
                        }
                    } else {
                        this.state = GatedState::Passthrough;
                    }
                }
                Poll::Ready(Ok(()))
            }
            GatedState::Body { remaining } => {
                let limit = (*remaining).min(buf.remaining());
                let mut limited = ReadBuf::new(&mut buf.initialize_unfilled()[..limit]);
                ready!(Pin::new(&mut this.io).poll_read(cx, &mut limited))?;
                let n = limited.filled().len();
                buf.advance(n);
                *remaining -= n;
                if *remaining == 0 {
                    this.state = GatedState::Header {
                        buf: [0; 5],
                        filled: 0,
                    };
                }
                Poll::Ready(Ok(()))
            }
            GatedState::Passthrough => Pin::new(&mut this.io).poll_read(cx, buf),
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for RecordGatedIo<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.block_writes {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut this.io).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.block_writes {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.block_writes {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

/// OpenSSL ECH server stream supporting independent Vision direct-copy handoff.
pub(crate) struct EchVisionStream<IO> {
    stream: SslStream<RecordGatedIo<IO>>,
    read_direct: bool,
    write_direct: bool,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for EchVisionStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.read_direct {
            return Pin::new(&mut this.stream.get_mut().io).poll_read(cx, buf);
        }
        Pin::new(&mut this.stream).poll_read(cx, buf)
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for EchVisionStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_direct {
            return Pin::new(&mut this.stream.get_mut().io).poll_write(cx, buf);
        }
        Pin::new(&mut this.stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_direct {
            return Pin::new(&mut this.stream.get_mut().io).poll_flush(cx);
        }
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_direct || this.read_direct {
            if !this.write_direct {
                ready!(Pin::new(&mut this.stream).poll_flush(cx))?;
            }
            return Pin::new(&mut this.stream.get_mut().io).poll_shutdown(cx);
        }
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin + Send> VisionCarrier for EchVisionStream<IO> {
    fn check_vision_supported(&self) -> io::Result<()> {
        if self.stream.ssl().version2() != Some(SslVersion::TLS1_3) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, ERR_NOT_TLS13));
        }
        Ok(())
    }

    fn drain_tls_plaintext(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        let pending = self.stream.ssl().pending();
        if pending == 0 || dst.is_empty() || self.read_direct {
            return Ok(0);
        }
        let limit = dst.len().min(pending);
        let mut rbuf = ReadBuf::new(&mut dst[..limit]);
        let mut cx = Context::from_waker(Waker::noop());
        match Pin::new(&mut self.stream).poll_read(&mut cx, &mut rbuf) {
            Poll::Ready(Ok(())) => Ok(rbuf.filled().len()),
            Poll::Ready(Err(err)) => Err(err),
            Poll::Pending => Ok(0),
        }
    }

    fn enable_direct_read(&mut self) {
        self.read_direct = true;
    }

    fn poll_enable_direct_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_direct {
            return Poll::Ready(Ok(()));
        }
        ready!(Pin::new(&mut self.stream).poll_flush(cx))?;
        self.write_direct = true;
        self.stream.get_mut().block_writes = true;
        Poll::Ready(Ok(()))
    }

    fn enable_bulk_tls(&mut self) {
        if matches!(
            self.stream.get_ref().state,
            GatedState::Header { filled: 0, .. }
        ) {
            self.stream.get_mut().state = GatedState::Passthrough;
        }
    }
}
