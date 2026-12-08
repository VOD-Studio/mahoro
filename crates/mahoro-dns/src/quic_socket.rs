//! QUIC UDP endpoints for direct sockets and configured proxy routes.

use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use mahoro_net::dialer::Dialer;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Endpoint, EndpointConfig, TokioRuntime, UdpPoller};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio_util::sync::PollSender;

use crate::upstream::DnsDatagram;

const QUEUE_CAPACITY: usize = 64;

pub(crate) fn direct_endpoint(dialer: &Dialer, peer: SocketAddr) -> io::Result<Endpoint> {
    let socket = dialer.bind_udp(wildcard_addr(peer), None)?.into_std()?;
    Endpoint::new(
        EndpointConfig::default(),
        None,
        socket,
        Arc::new(TokioRuntime),
    )
}

pub(crate) fn routed_endpoint(socket: Box<dyn DnsDatagram>) -> io::Result<Endpoint> {
    Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        None,
        Arc::new(RoutedUdpSocket::new(socket)),
        Arc::new(TokioRuntime),
    )
}

#[derive(Debug)]
struct RoutedUdpSocket {
    peer: SocketAddr,
    outgoing: mpsc::Sender<Vec<u8>>,
    incoming: Mutex<mpsc::Receiver<io::Result<Vec<u8>>>>,
    _driver: JoinSet<()>,
}

impl RoutedUdpSocket {
    fn new(socket: Box<dyn DnsDatagram>) -> Self {
        let peer = socket.peer();
        let (outgoing, mut packets) = mpsc::channel::<Vec<u8>>(QUEUE_CAPACITY);
        let (responses, incoming) = mpsc::channel(QUEUE_CAPACITY);
        let mut driver = JoinSet::new();
        driver.spawn(async move {
            let writer = async {
                while let Some(packet) = packets.recv().await {
                    socket.send(&packet).await?;
                }
                Ok::<_, io::Error>(())
            };
            let reader = async {
                let mut buffer = vec![0; usize::from(u16::MAX)];
                loop {
                    let size = socket.recv(&mut buffer).await?;
                    if size == 0 {
                        continue;
                    }
                    let packet = buffer.get(..size).ok_or(io::ErrorKind::InvalidData)?;
                    if responses.send(Ok(packet.to_vec())).await.is_err() {
                        return Ok(());
                    }
                }
            };
            let result = tokio::select! {
                result = writer => result,
                result = reader => result,
            };
            if let Err(error) = result {
                let _ = responses.send(Err(error)).await;
            }
        });
        Self {
            peer,
            outgoing,
            incoming: Mutex::new(incoming),
            _driver: driver,
        }
    }
}

impl AsyncUdpSocket for RoutedUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(RoutedUdpPoller(Mutex::new(PollSender::new(
            self.outgoing.clone(),
        ))))
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if transmit.destination != self.peer {
            return Err(io::Error::other("QUIC packet targets a different UDP peer"));
        }
        match self.outgoing.try_reserve() {
            Ok(permit) => {
                permit.send(transmit.contents.to_vec());
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(())) => Err(io::ErrorKind::WouldBlock.into()),
            Err(mpsc::error::TrySendError::Closed(())) => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut incoming = self.incoming.lock().expect("QUIC UDP reader lock");
        loop {
            let packet = ready!(incoming.poll_recv(cx)).ok_or(io::ErrorKind::BrokenPipe)??;
            if let Some(out) = bufs[0].get_mut(..packet.len()) {
                out.copy_from_slice(&packet);
                meta[0] = RecvMeta {
                    addr: self.peer,
                    len: packet.len(),
                    stride: packet.len(),
                    ecn: None,
                    dst_ip: None,
                };
                return Poll::Ready(Ok(1));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(wildcard_addr(self.peer))
    }
}

#[derive(Debug)]
struct RoutedUdpPoller(Mutex<PollSender<Vec<u8>>>);

impl UdpPoller for RoutedUdpPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let sender = self.0.get_mut().expect("QUIC UDP writer lock");
        ready!(sender.poll_reserve(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
        // Release the capacity reservation so try_send can enqueue the datagram itself.
        sender.abort_send();
        Poll::Ready(Ok(()))
    }
}

fn wildcard_addr(peer: SocketAddr) -> SocketAddr {
    match peer {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    }
}
