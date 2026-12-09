use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{BufMut, BytesMut};
use quinn_jls::{Connection, Endpoint, RecvStream, SendStream};
use quinn_proto_jls::congestion::{BrutalConfig, ControllerSwitch};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::time::timeout;

use super::datagrams::{Association, Datagrams};

const PROTOCOL_VERSION: u8 = 3;
const OPEN_CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
const PROTOCOL_ERROR: u32 = 1;
const AUTH_ERROR: u32 = 2;

/// Client side of an authenticated Hysteria 1 QUIC connection.
pub struct Session {
    _endpoint: Endpoint,
    pub(super) connection: Connection,
    _control_stream: (SendStream, RecvStream),
    peer_receive_bps: u64,
    datagrams: OnceLock<Arc<Datagrams>>,
}

impl Session {
    /// Authenticate the session and select Brutal with the server's receive rate.
    ///
    /// `controller` must be the switch installed on this connection's transport config.
    pub async fn authenticate(
        endpoint: Endpoint,
        connection: Connection,
        controller: &ControllerSwitch,
        send_bps: u64,
        receive_bps: u64,
        auth: &[u8],
    ) -> io::Result<Arc<Self>> {
        let response = async {
            let hello = client_hello(send_bps, receive_bps, auth)?;
            let (mut send, mut receive) = timeout(OPEN_CONTROL_TIMEOUT, connection.open_bi())
                .await?
                .map_err(io::Error::other)?;
            send.write_all(&hello).await.map_err(io::Error::other)?;

            let mut reply = [0; 1 + 8 + 8];
            AsyncReadExt::read_exact(&mut receive, &mut reply).await?;
            let accepted = reply[0] == 1;
            let peer_receive_bps = u64::from_be_bytes(reply[9..].try_into().expect("8 bytes"));
            let message = read_message(&mut receive).await?;
            Ok::<_, io::Error>((send, receive, accepted, peer_receive_bps, message))
        }
        .await;
        let (send, receive, accepted, peer_receive_bps, message) = match response {
            Ok(result) => result,
            Err(error) => {
                connection.close(PROTOCOL_ERROR.into(), b"protocol error");
                return Err(error);
            }
        };
        if !accepted {
            connection.close(AUTH_ERROR.into(), b"auth error");
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("auth error: {}", String::from_utf8_lossy(&message)),
            ));
        }
        if let Some(rate) = NonZeroU64::new(peer_receive_bps) {
            controller.select(Arc::new(BrutalConfig::hysteria(rate)));
        }
        // Keep the control stream alive for the lifetime of the session.
        Ok(Arc::new(Self {
            _endpoint: endpoint,
            connection,
            _control_stream: (send, receive),
            peer_receive_bps,
            datagrams: OnceLock::new(),
        }))
    }

    #[must_use]
    pub fn peer_receive_bps(&self) -> u64 {
        self.peer_receive_bps
    }

    #[must_use]
    pub fn remote_addr(&self) -> SocketAddr {
        self.connection.remote_address()
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.connection.close_reason().is_some()
    }

    pub async fn connect(
        self: &Arc<Self>,
        host: &str,
        port: u16,
        fast_open: bool,
    ) -> io::Result<Stream> {
        let (send, receive) = self.request(false, host, port).await?;
        let receive = if fast_open {
            Response::Pending(Box::pin(tcp_response(receive)))
        } else {
            Response::Ready(tcp_response(receive).await?)
        };
        Ok(Stream {
            _session: self.clone(),
            send,
            receive,
        })
    }

    pub async fn associate(self: &Arc<Self>) -> io::Result<Association> {
        let datagrams = self
            .datagrams
            .get_or_init(|| Datagrams::new(&self.connection));
        let (send, mut receive) = self.request(true, "", 0).await?;
        let id = read_response(&mut receive).await?;
        datagrams.register(self, id, send, receive)
    }

    async fn request(
        &self,
        udp: bool,
        host: &str,
        port: u16,
    ) -> io::Result<(SendStream, RecvStream)> {
        let len = wire_len(host.len(), "host")?;
        let mut request = BytesMut::with_capacity(5 + usize::from(len));
        request.put_u8(u8::from(udp));
        request.put_u16(len);
        request.put_slice(host.as_bytes());
        request.put_u16(port);
        let (mut send, receive) = self.connection.open_bi().await.map_err(io::Error::other)?;
        send.write_all(&request).await.map_err(io::Error::other)?;
        Ok((send, receive))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"");
    }
}

pub(super) fn wire_len(len: usize, field: &str) -> io::Result<u16> {
    u16::try_from(len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Hysteria {field} exceeds 65535 bytes"),
        )
    })
}

fn client_hello(send_bps: u64, receive_bps: u64, auth: &[u8]) -> io::Result<BytesMut> {
    let len = wire_len(auth.len(), "auth")?;
    let mut hello = BytesMut::with_capacity(19 + usize::from(len));
    hello.put_u8(PROTOCOL_VERSION);
    hello.put_u64(send_bps);
    hello.put_u64(receive_bps);
    hello.put_u16(len);
    hello.put_slice(auth);
    Ok(hello)
}

async fn read_message(receive: &mut RecvStream) -> io::Result<Vec<u8>> {
    let len = receive.read_u16().await?;
    let mut message = vec![0; usize::from(len)];
    AsyncReadExt::read_exact(receive, &mut message).await?;
    Ok(message)
}

async fn tcp_response(mut receive: RecvStream) -> io::Result<RecvStream> {
    read_response(&mut receive).await?;
    Ok(receive)
}

async fn read_response(receive: &mut RecvStream) -> io::Result<u32> {
    let mut header = [0; 1 + 4];
    AsyncReadExt::read_exact(receive, &mut header).await?;
    let message = read_message(receive).await?;
    if header[0] == 1 {
        Ok(u32::from_be_bytes(header[1..].try_into().expect("4 bytes")))
    } else {
        Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("connection rejected: {}", String::from_utf8_lossy(&message)),
        ))
    }
}

type PendingResponse = Pin<Box<dyn Future<Output = io::Result<RecvStream>> + Send>>;

enum Response {
    Pending(PendingResponse),
    Ready(RecvStream),
    Failed,
}

pub struct Stream {
    _session: Arc<Session>,
    send: SendStream,
    receive: Response,
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Response::Pending(response) = &mut stream.receive {
            match ready!(response.as_mut().poll(cx)) {
                Ok(receive) => stream.receive = Response::Ready(receive),
                Err(error) => {
                    stream.receive = Response::Failed;
                    let _ = stream.send.finish();
                    return Poll::Ready(Err(error));
                }
            }
        }
        match &mut stream.receive {
            Response::Ready(receive) => Pin::new(receive).poll_read(cx, buffer),
            Response::Failed => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Response::Pending(_) => unreachable!(),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.get_mut().send), cx, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests;
