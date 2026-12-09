use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use mahoro_net::datagram_queue::{ConnectedDatagram, DatagramIo, DatagramQueue, wildcard_addr};
use mahoro_net::dialer::DialOptions;
use mahoro_transport::hysteria::udp::{ObfuscatedSocket, PacketCodec};
use quinn_jls::udp::{RecvMeta, Transmit};
use quinn_jls::{AsyncUdpSocket, Endpoint, EndpointConfig, TokioRuntime, UdpSender};
use tokio_util::sync::PollSender;

use crate::adapter::{DatagramSocket, DialContext};

pub(super) async fn open_endpoint(
    context: &DialContext,
    peer: SocketAddr,
    options: &DialOptions,
    codec: Option<PacketCodec>,
) -> io::Result<Endpoint> {
    let config = EndpointConfig::default();
    let runtime = Arc::new(TokioRuntime);
    if let Some(socket) = context.dial_datagram_via_proxy(peer).await? {
        return Endpoint::new_with_abstract_socket(
            config,
            None,
            Box::new(RoutedSocket::with_codec(socket, peer, codec)),
            runtime,
        );
    }
    let socket = context
        .dialer
        .bind_udp(wildcard_addr(peer), Some(options))?;
    if let Some(codec) = codec {
        Endpoint::new_with_abstract_socket(
            config,
            None,
            Box::new(ObfuscatedSocket::new(socket, codec)),
            runtime,
        )
    } else {
        Endpoint::new(config, None, socket.into_std()?, runtime)
    }
}

pub(super) struct ConnectedProxy {
    socket: Box<dyn DatagramSocket>,
    peer: SocketAddr,
    restrict_peer: bool,
}

impl ConnectedProxy {
    pub(super) fn new(
        socket: Box<dyn DatagramSocket>,
        peer: SocketAddr,
        restrict_peer: bool,
    ) -> Self {
        Self {
            socket,
            peer,
            restrict_peer,
        }
    }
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
                if !self.restrict_peer
                    || (peer.ip().to_canonical() == self.peer.ip().to_canonical()
                        && peer.port() == self.peer.port())
                {
                    return Ok(size);
                }
            }
        })
    }
}

pub(super) struct RoutedSocket {
    queue: DatagramQueue,
    codec: Option<Arc<PacketCodec>>,
}

impl fmt::Debug for RoutedSocket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RoutedSocket")
            .field("queue", &self.queue)
            .finish_non_exhaustive()
    }
}

impl RoutedSocket {
    pub(super) fn new(socket: Box<dyn DatagramSocket>, peer: SocketAddr) -> Self {
        Self::with_codec(socket, peer, None)
    }

    pub(super) fn with_codec(
        socket: Box<dyn DatagramSocket>,
        peer: SocketAddr,
        codec: Option<PacketCodec>,
    ) -> Self {
        Self::from_queue(
            DatagramQueue::new(Box::new(ConnectedProxy::new(socket, peer, true))),
            codec,
        )
    }

    pub(super) fn from_queue(queue: DatagramQueue, codec: Option<PacketCodec>) -> Self {
        Self {
            queue,
            codec: codec.map(Arc::new),
        }
    }
}

impl AsyncUdpSocket for RoutedSocket {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        Box::pin(RoutedSender {
            sender: Mutex::new(PollSender::new(self.queue.sender())),
            peer: self.queue.peer(),
            codec: self.codec.clone(),
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let (Some(buffer), Some(metadata)) = (bufs.first_mut(), meta.first_mut()) else {
            return Poll::Ready(Ok(0));
        };
        let len = if let Some(codec) = &self.codec {
            let mut received = None;
            for _ in 0..32 {
                let mut packet = ready!(self.queue.poll_recv_packet(cx))?;
                if let Some(payload) = codec.decode(&mut packet)
                    && let Some(out) = buffer.get_mut(..payload.len())
                {
                    out.copy_from_slice(payload);
                    received = Some(payload.len());
                    break;
                }
            }
            let Some(len) = received else {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            };
            len
        } else {
            ready!(self.queue.poll_recv(cx, buffer))?
        };
        *metadata = RecvMeta::default();
        metadata.addr = self.queue.peer();
        metadata.len = len;
        metadata.stride = len;
        Poll::Ready(Ok(1))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(wildcard_addr(self.queue.peer()))
    }
}

struct RoutedSender {
    sender: Mutex<PollSender<Vec<u8>>>,
    peer: SocketAddr,
    codec: Option<Arc<PacketCodec>>,
}

impl fmt::Debug for RoutedSender {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RoutedSender")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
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
        let this = self.as_mut().get_mut();
        let sender = this.sender.get_mut().expect("routed QUIC writer lock");
        ready!(sender.poll_reserve(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
        let packet = if let Some(codec) = &this.codec {
            let mut packet = Vec::new();
            if let Err(error) = codec.encode(transmit.contents, &mut packet) {
                sender.abort_send();
                return Poll::Ready(Err(error));
            }
            packet
        } else {
            transmit.contents.to_vec()
        };
        sender
            .send_item(packet)
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Poll::Ready(Ok(()))
    }
}
