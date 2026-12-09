use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll, ready};

use mahoro_net::datagram_queue::{ConnectedDatagram, DatagramIo, DatagramQueue, wildcard_addr};
use quinn_jls::udp::{RecvMeta, Transmit};
use quinn_jls::{AsyncUdpSocket, UdpSender};
use tokio_util::sync::PollSender;

use crate::adapter::DatagramSocket;

struct ConnectedProxy {
    socket: Box<dyn DatagramSocket>,
    peer: SocketAddr,
}

impl ConnectedDatagram for ConnectedProxy {
    fn peer(&self) -> SocketAddr {
        self.peer
    }

    fn send<'a>(&'a self, packet: &'a [u8]) -> DatagramIo<'a, ()> {
        Box::pin(async move {
            if self.socket.send_to(packet, self.peer).await? != packet.len() {
                return Err(io::ErrorKind::WriteZero.into());
            }
            Ok(())
        })
    }

    fn recv<'a>(&'a self, packet: &'a mut [u8]) -> DatagramIo<'a, usize> {
        Box::pin(async move {
            loop {
                let (size, peer) = self.socket.recv_from(packet).await?;
                if peer.ip().to_canonical() == self.peer.ip().to_canonical()
                    && peer.port() == self.peer.port()
                {
                    return Ok(size);
                }
            }
        })
    }
}

#[derive(Debug)]
pub(super) struct RoutedSocket(DatagramQueue);

impl RoutedSocket {
    pub(super) fn new(socket: Box<dyn DatagramSocket>, peer: SocketAddr) -> Self {
        Self(DatagramQueue::new(Box::new(ConnectedProxy {
            socket,
            peer,
        })))
    }
}

impl AsyncUdpSocket for RoutedSocket {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        Box::pin(RoutedSender {
            sender: Mutex::new(PollSender::new(self.0.sender())),
            peer: self.0.peer(),
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let len = ready!(self.0.poll_recv(cx, &mut bufs[0]))?;
        let metadata = &mut meta[0];
        *metadata = RecvMeta::default();
        metadata.addr = self.0.peer();
        metadata.len = len;
        metadata.stride = len;
        Poll::Ready(Ok(1))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(wildcard_addr(self.0.peer()))
    }
}

#[derive(Debug)]
struct RoutedSender {
    sender: Mutex<PollSender<Vec<u8>>>,
    peer: SocketAddr,
}

impl UdpSender for RoutedSender {
    fn poll_send(
        mut self: Pin<&mut Self>,
        transmit: &Transmit<'_>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if transmit.destination != self.peer {
            return Poll::Ready(Err(io::Error::other(
                "QUIC packet targets a different UDP peer",
            )));
        }
        let sender = self.sender.get_mut().expect("ShadowQUIC UDP writer lock");
        ready!(sender.poll_reserve(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
        sender
            .send_item(transmit.contents.to_vec())
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Poll::Ready(Ok(()))
    }
}
