// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, UdpSocket};

use crate::config::relay_address;

pub trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

/// One physical shared socket or a proxy connection to a single endpoint.
#[async_trait]
pub trait Datagram: Send + Sync {
    fn local_addr(&self) -> io::Result<SocketAddr>;
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
    async fn send_to(&self, packet: &[u8], remote: SocketAddr) -> io::Result<usize>;
    fn set_read_buffer(&self, _bytes: usize) -> io::Result<()> {
        Ok(())
    }
    fn set_write_buffer(&self, _bytes: usize) -> io::Result<()> {
        Ok(())
    }
}

/// Dropping a pending dial must release its resources on cancellation.
#[async_trait]
pub trait Dialer: Send + Sync {
    async fn listen_packet(&self, local: SocketAddr) -> io::Result<Arc<dyn Datagram>>;
    async fn connect_udp(&self, remote: SocketAddr) -> io::Result<Arc<dyn Datagram>>;
    async fn dial_tcp(&self, address: &str) -> io::Result<Box<dyn Stream>>;
}

/// The node may call back into the transport while processing a packet.
#[async_trait]
pub trait Node: Send + Sync {
    fn online(&self) -> bool;
    async fn process_wire_packet(
        &self,
        local_socket: i64,
        remote: SocketAddr,
        packet: &[u8],
        now: Instant,
    ) -> io::Result<()>;
}

#[derive(Clone, Copy, Default)]
pub struct NetDialer;

#[async_trait]
impl Dialer for NetDialer {
    async fn listen_packet(&self, local: SocketAddr) -> io::Result<Arc<dyn Datagram>> {
        let socket = Socket::new(Domain::for_address(local), Type::DGRAM, Some(Protocol::UDP))?;
        if local.is_ipv6() {
            socket.set_only_v6(true)?;
        }
        socket.set_nonblocking(true)?;
        socket.bind(&local.into())?;
        Ok(Arc::new(UdpSocket::from_std(socket.into())?))
    }

    async fn connect_udp(&self, remote: SocketAddr) -> io::Result<Arc<dyn Datagram>> {
        let socket = UdpSocket::bind(if remote.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .await?;
        socket.connect(remote).await?;
        Ok(Arc::new(Connected { socket, remote }))
    }

    async fn dial_tcp(&self, address: &str) -> io::Result<Box<dyn Stream>> {
        let stream = TcpStream::connect(relay_address(address)?).await?;
        stream.set_nodelay(true)?;
        Ok(Box::new(stream))
    }
}

#[async_trait]
impl Datagram for UdpSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.local_addr()
    }
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.recv_from(buf).await
    }
    async fn send_to(&self, packet: &[u8], remote: SocketAddr) -> io::Result<usize> {
        self.send_to(packet, remote).await
    }
    fn set_read_buffer(&self, bytes: usize) -> io::Result<()> {
        SockRef::from(self).set_recv_buffer_size(bytes)
    }
    fn set_write_buffer(&self, bytes: usize) -> io::Result<()> {
        SockRef::from(self).set_send_buffer_size(bytes)
    }
}

struct Connected {
    socket: UdpSocket,
    remote: SocketAddr,
}

#[async_trait]
impl Datagram for Connected {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        Ok((self.socket.recv(buf).await?, self.remote))
    }
    async fn send_to(&self, packet: &[u8], _remote: SocketAddr) -> io::Result<usize> {
        self.socket.send(packet).await
    }
    fn set_read_buffer(&self, bytes: usize) -> io::Result<()> {
        self.socket.set_read_buffer(bytes)
    }
    fn set_write_buffer(&self, bytes: usize) -> io::Result<()> {
        self.socket.set_write_buffer(bytes)
    }
}
