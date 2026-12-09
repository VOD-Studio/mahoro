use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum_server::accept::Accept;
use openssl::ssl::{Ssl, SslContext};
use tokio::io::{AsyncRead, AsyncWrite};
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
