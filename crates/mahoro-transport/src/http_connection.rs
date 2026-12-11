use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use http::Extensions;
use hyper::rt::Executor;
use hyper_util::client::legacy::connect::{Connected, Connection, HttpInfo};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;

/// The address supplied by the connection selected for this request, including pooled reuse.
pub fn captured_peer(connection: &Connected) -> Option<IpAddr> {
    let mut extras = Extensions::new();
    connection.get_extras(&mut extras);
    extras.get::<IpAddr>().copied().or_else(|| {
        extras
            .get::<HttpInfo>()
            .map(|address| address.remote_addr().ip().to_canonical())
    })
}

/// Gives a transport ownership of its Hyper connection tasks, including active HTTP/2 carriers.
#[derive(Clone)]
pub struct HttpExecutor(pub CancellationToken);

impl<F: Future<Output = ()> + Send + 'static> Executor<F> for HttpExecutor {
    fn execute(&self, task: F) {
        let closed = self.0.clone();
        tokio::spawn(async move {
            tokio::select! {
                biased;
                () = closed.cancelled() => {}
                () = task => {}
            }
        });
    }
}

pub struct HttpConnection<S> {
    stream: S,
    h2: bool,
    peer: Option<IpAddr>,
    forward_proxy: bool,
}

impl<S> HttpConnection<S> {
    pub fn new(stream: S, h2: bool) -> Self {
        Self {
            stream,
            h2,
            peer: None,
            forward_proxy: false,
        }
    }

    pub fn with_peer(mut self, peer: Option<IpAddr>) -> Self {
        self.peer = peer;
        self
    }

    /// Marks an HTTP/1 connection whose requests use absolute-form targets.
    pub fn with_forward_proxy(mut self, enabled: bool) -> Self {
        self.forward_proxy = enabled;
        self
    }
}

impl<S> Connection for HttpConnection<S> {
    fn connected(&self) -> Connected {
        let mut connection = Connected::new().proxy(self.forward_proxy);
        if let Some(peer) = self.peer {
            connection = connection.extra(peer);
        }
        if self.h2 {
            connection.negotiated_h2()
        } else {
            connection
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for HttpConnection<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HttpConnection<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
