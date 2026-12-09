//! ShadowQUIC commands and association framing over an authenticated JLS QUIC connection.

mod datagrams;
mod server;

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use quinn_jls::{Connection, Endpoint, RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, Join, ReadBuf};

use crate::socks5::SocksAddr;
pub use datagrams::Association;
use datagrams::Datagrams;
pub use server::{FallbackFlow, Server, ServerOptions};

const CONNECT: u8 = 1;
const ASSOCIATE_DATAGRAM: u8 = 3;
const ASSOCIATE_STREAM: u8 = 4;

pub fn parse_version(value: &str) -> Result<u32, String> {
    match value.trim().to_ascii_lowercase().replace('_', "-").as_str() {
        "v1" | "1" | "rfc9000" | "rfc-9000" => Ok(1),
        "v2" | "2" | "rfc9369" | "rfc-9369" => Ok(quinn_proto_jls::QUIC_VERSION_2),
        _ => Err(format!(
            "unsupported QUIC version {value:?} (supported: v1, v2)"
        )),
    }
}

/// A multiplexed connection. Active client streams retain their dialing endpoint.
pub struct Session {
    _endpoint: Option<Endpoint>,
    connection: Connection,
    datagrams: Arc<Datagrams>,
}

pub enum Request {
    Connect(SocksAddr, Stream),
    Associate(Association),
}

impl Session {
    pub fn client(endpoint: Endpoint, connection: Connection) -> Self {
        Self::new(Some(endpoint), connection)
    }

    fn new(endpoint: Option<Endpoint>, connection: Connection) -> Self {
        Self {
            _endpoint: endpoint,
            datagrams: Datagrams::new(&connection),
            connection,
        }
    }

    pub fn is_closed(&self) -> bool {
        self.connection.close_reason().is_some()
    }

    pub fn peer_ip(&self) -> IpAddr {
        self.connection.remote_address().ip().to_canonical()
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.connection.remote_address()
    }

    pub fn local_ip(&self) -> Option<IpAddr> {
        self.connection.local_ip()
    }

    pub async fn accept_stream(&self) -> io::Result<(SendStream, RecvStream)> {
        self.connection.accept_bi().await.map_err(io::Error::other)
    }

    pub async fn read_request(
        self: &Arc<Self>,
        send: SendStream,
        mut receive: RecvStream,
    ) -> io::Result<Request> {
        let command = receive.read_u8().await?;
        match command {
            CONNECT => {
                let target = SocksAddr::read_async(&mut receive).await?;
                Ok(Request::Connect(target, self.stream(send, receive)))
            }
            ASSOCIATE_DATAGRAM | ASSOCIATE_STREAM => {
                SocksAddr::read_async(&mut receive).await?;
                Ok(Request::Associate(Association::new(
                    self,
                    send,
                    receive,
                    command == ASSOCIATE_STREAM,
                )))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unknown ShadowQUIC command",
            )),
        }
    }

    pub async fn connect(self: &Arc<Self>, target: &SocksAddr) -> io::Result<Stream> {
        let (send, receive) = self.command(CONNECT, target).await?;
        Ok(self.stream(send, receive))
    }

    fn stream(self: &Arc<Self>, send: SendStream, receive: RecvStream) -> Stream {
        Stream {
            io: tokio::io::join(receive, send),
            _session: self.clone(),
        }
    }

    pub async fn associate(self: &Arc<Self>, over_stream: bool) -> io::Result<Association> {
        let command = if over_stream {
            ASSOCIATE_STREAM
        } else {
            ASSOCIATE_DATAGRAM
        };
        let (send, receive) = self
            .command(command, &SocksAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0))
            .await?;
        Ok(Association::new(self, send, receive, over_stream))
    }

    async fn command(
        &self,
        command: u8,
        target: &SocksAddr,
    ) -> io::Result<(SendStream, RecvStream)> {
        let mut header = vec![command];
        target.encode(&mut header)?;
        let (mut send, receive) = self.connection.open_bi().await.map_err(io::Error::other)?;
        send.write_all(&header).await.map_err(io::Error::other)?;
        Ok((send, receive))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"");
    }
}

pub struct Stream {
    io: Join<RecvStream, SendStream>,
    _session: Arc<Session>,
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
