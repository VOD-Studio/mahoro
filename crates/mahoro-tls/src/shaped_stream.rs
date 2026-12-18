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
        connection.set_buffer_limit(Some(128 * 1024));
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
            Err(error) => {
                // complete_io attempts a single write on failure. A preceding
                // record or a short write can leave the fatal alert queued.
                let _ = poll_fn(|cx| stream.flush_tls(cx)).await;
                Err((error, stream.carrier))
            }
        }
    }

    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.connection.alpn_protocol()
    }

    pub(crate) fn protocol_version(&self) -> Option<rustls_shaped::ProtocolVersion> {
        self.connection.protocol_version()
    }

    /// Returns the carrier and TLS state for protocols that switch record formats.
    pub fn into_inner(self) -> (IO, ClientConnection) {
        (self.carrier, self.connection)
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

    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        synchronous(Pin::new(&mut self.carrier).poll_write_vectored(self.cx, bufs))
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;
    use crate::ca::{default_crypto_provider, parse_pem_keypair};
    use crate::client::TlsClientOptions;
    use crate::client_hello::shaped_client_config;

    #[tokio::test]
    async fn sends_the_fatal_alert_after_queued_compatibility_ccs() {
        let authority = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let (certificates, key) = parse_pem_keypair(
            authority.cert.pem().as_bytes(),
            authority.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap();
        // This fixture collects one server flight. Share X25519 in the initial
        // hello so the server sends its certificate in that flight.
        let mut server_provider = (*default_crypto_provider()).clone();
        server_provider
            .kx_groups
            .retain(|group| group.name() == rustls::NamedGroup::X25519);
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(server_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certificates, key)
            .unwrap();
        let mut server = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        let options = TlsClientOptions {
            fingerprint: Some("00".repeat(32)),
            ..Default::default()
        };
        let mut client_provider = rustls_shaped::crypto::ring::default_provider();
        client_provider
            .kx_groups
            .retain(|group| group.name() == rustls_shaped::NamedGroup::X25519);
        let config = shaped_client_config(
            &options,
            Arc::new(client_provider),
            &[&rustls_shaped::version::TLS13],
        )
        .unwrap();
        let client =
            ClientConnection::new(Arc::new(config), "localhost".try_into().unwrap()).unwrap();
        let (client_io, mut server_io) = duplex(64 * 1024);

        let client = async {
            let Err((error, mut io)) = ShapedStream::connect(client_io, client).await else {
                panic!("the wrong certificate pin was accepted");
            };
            assert!(
                error
                    .to_string()
                    .contains("certificate fingerprints do not match")
            );
            io.shutdown().await.unwrap();
        };
        let server = async {
            let mut header = [0; 5];
            server_io.read_exact(&mut header).await.unwrap();
            let mut hello = header.to_vec();
            hello.resize(
                5 + usize::from(u16::from_be_bytes([header[3], header[4]])),
                0,
            );
            server_io.read_exact(&mut hello[5..]).await.unwrap();
            server.read_tls(&mut hello.as_slice()).unwrap();
            server.process_new_packets().unwrap();

            // Coalesce ServerHello and CertificateVerify so the CCS and fatal
            // alert are both queued before the client's next write.
            let mut flight = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut flight).unwrap();
            }
            server_io.write_all(&flight).await.unwrap();
            let mut records = Vec::new();
            server_io.read_to_end(&mut records).await.unwrap();
            let mut records = records.as_slice();
            while !records.is_empty() {
                server.read_tls(&mut records).unwrap();
            }
            assert_eq!(
                server.process_new_packets().unwrap_err(),
                rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure),
            );
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(client, server);
        })
        .await
        .expect("the TLS peer did not receive the pin rejection");
    }
}
