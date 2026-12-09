//! ShadowQUIC commands and association framing over an authenticated JLS QUIC connection.

mod datagrams;

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use quinn_jls::{Connection, Endpoint, RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, Join, ReadBuf};

use crate::socks5::SocksAddr;
pub use datagrams::Association;
use datagrams::Datagrams;

const CONNECT: u8 = 1;
const ASSOCIATE_DATAGRAM: u8 = 3;
const ASSOCIATE_STREAM: u8 = 4;

/// A single multiplexed client connection. Active streams retain their endpoint.
pub struct Client {
    _endpoint: Endpoint,
    connection: Connection,
    datagrams: Arc<Datagrams>,
}

impl Client {
    pub fn new(endpoint: Endpoint, connection: Connection) -> Self {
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

    pub async fn connect(self: &Arc<Self>, target: &SocksAddr) -> io::Result<Stream> {
        let (send, receive) = self.command(CONNECT, target).await?;
        Ok(Stream {
            io: tokio::io::join(receive, send),
            _client: self.clone(),
        })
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

impl Drop for Client {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"client closed");
    }
}

pub struct Stream {
    io: Join<RecvStream, SendStream>,
    _client: Arc<Client>,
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
