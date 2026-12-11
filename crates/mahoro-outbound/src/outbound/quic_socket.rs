use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use mahoro_net::datagram_queue::{ConnectedDatagram, DatagramIo, DatagramQueue, wildcard_addr};
use mahoro_net::dialer::DialOptions;
use mahoro_transport::hysteria::udp::{ObfuscatedSocket, PacketBatch, PacketCodec};
use quinn_jls::udp::{RecvMeta, Transmit};
use quinn_jls::{AsyncUdpSocket, Endpoint, EndpointConfig, TokioRuntime, UdpSender};
use tokio::net::UdpSocket;
use tokio_util::sync::PollSender;

use crate::adapter::{DatagramSocket, DialContext};

pub(super) async fn open_endpoint(
    context: &DialContext,
    peer: SocketAddr,
    options: &DialOptions,
    codec: Option<PacketCodec>,
) -> io::Result<Endpoint> {
    open_endpoint_config(
        context,
        peer,
        options,
        codec,
        EndpointConfig::default(),
        false,
    )
    .await
}

pub(super) async fn open_endpoint_config(
    context: &DialContext,
    peer: SocketAddr,
    options: &DialOptions,
    codec: Option<PacketCodec>,
    config: EndpointConfig,
    discover_routed_mtu: bool,
) -> io::Result<Endpoint> {
    if let Some(socket) = context.dial_datagram_via_proxy(peer).await? {
        return new_routed_endpoint(socket, peer, codec, config, discover_routed_mtu);
    }
    let socket = context
        .dialer
        .bind_udp_for(wildcard_addr(peer), peer, Some(options))?;
    new_bound_endpoint(socket, codec, config)
}

pub(super) fn bound_endpoint(
    socket: UdpSocket,
    codec: Option<PacketCodec>,
) -> io::Result<Endpoint> {
    new_bound_endpoint(socket, codec, EndpointConfig::default())
}

fn new_bound_endpoint(
    socket: UdpSocket,
    codec: Option<PacketCodec>,
    config: EndpointConfig,
) -> io::Result<Endpoint> {
    let runtime = Arc::new(TokioRuntime);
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

pub(super) fn routed_endpoint(
    socket: Box<dyn DatagramSocket>,
    peer: SocketAddr,
    codec: Option<PacketCodec>,
) -> io::Result<Endpoint> {
    new_routed_endpoint(socket, peer, codec, EndpointConfig::default(), false)
}

fn new_routed_endpoint(
    socket: Box<dyn DatagramSocket>,
    peer: SocketAddr,
    codec: Option<PacketCodec>,
    config: EndpointConfig,
    discover_mtu: bool,
) -> io::Result<Endpoint> {
    let mut socket = RoutedSocket::with_codec(socket, peer, codec);
    socket.discover_mtu = discover_mtu;
    Endpoint::new_with_abstract_socket(config, None, Box::new(socket), Arc::new(TokioRuntime))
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
    discover_mtu: bool,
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
            discover_mtu: false,
        }
    }
}

impl AsyncUdpSocket for RoutedSocket {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        Box::pin(RoutedSender {
            sender: Mutex::new(PollSender::new(self.queue.sender())),
            peer: self.queue.peer(),
            codec: self.codec.clone(),
            batch: PacketBatch::default(),
            pending_payload: None,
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
                if let Some(len) = codec.decode(&mut packet, self.queue.peer(), buffer) {
                    received = Some(len);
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

    fn may_fragment(&self) -> bool {
        // CONNECT-IP needs to probe the effective datagram limit of the entire relay path.
        !self.discover_mtu
    }
}

struct RoutedSender {
    sender: Mutex<PollSender<Vec<u8>>>,
    peer: SocketAddr,
    codec: Option<Arc<PacketCodec>>,
    batch: PacketBatch,
    pending_payload: Option<Vec<u8>>,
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
        if let Some(codec) = &this.codec {
            if this.pending_payload.as_deref() != Some(transmit.contents) {
                this.pending_payload = None;
                codec.encode(transmit.contents, &mut this.batch)?;
            }
            while this.batch.current().is_some() {
                match sender.poll_reserve(cx) {
                    Poll::Pending => {
                        this.pending_payload
                            .get_or_insert_with(|| transmit.contents.to_vec());
                        return Poll::Pending;
                    }
                    Poll::Ready(result) => result.map_err(|_| io::ErrorKind::BrokenPipe)?,
                }
                sender
                    .send_item(this.batch.take_current())
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
            }
            this.pending_payload = None;
        } else {
            ready!(sender.poll_reserve(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
            sender
                .send_item(transmit.contents.to_vec())
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use std::task::Waker;

    use mahoro_transport::hysteria2::GeckoPacketSize;
    use tokio::sync::mpsc;

    use super::*;

    #[test]
    fn a_new_transmit_replaces_fragments_left_by_a_blocked_send() {
        let peer = "127.0.0.1:1234".parse().unwrap();
        let (sender, mut outgoing) = mpsc::channel(1);
        let mut socket = RoutedSender {
            sender: Mutex::new(PollSender::new(sender)),
            peer,
            codec: Some(Arc::new(PacketCodec::gecko(
                b"fixture",
                GeckoPacketSize::new(740, 740).unwrap(),
            ))),
            batch: PacketBatch::default(),
            pending_payload: None,
        };
        let first = Transmit {
            destination: peer,
            ecn: None,
            contents: &[0xc0; 1200],
            segment_size: None,
            src_ip: None,
        };
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            Pin::new(&mut socket)
                .poll_send(&first, &mut cx)
                .is_pending()
        );
        assert_eq!(outgoing.try_recv().unwrap().len(), 740);

        let second = Transmit {
            contents: b"@new packet",
            ..first
        };
        assert!(matches!(
            Pin::new(&mut socket).poll_send(&second, &mut cx),
            Poll::Ready(Ok(()))
        ));
        let mut wire = outgoing.try_recv().unwrap();
        let mut decoded = [0; 64];
        let len = PacketCodec::salamander(b"fixture")
            .decode(&mut wire, peer, &mut decoded)
            .unwrap();
        assert_eq!(&decoded[..len], second.contents);
        assert!(outgoing.try_recv().is_err());
    }
}
