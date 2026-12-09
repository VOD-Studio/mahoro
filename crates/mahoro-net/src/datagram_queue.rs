//! Drive routed asynchronous datagrams for QUIC socket implementations.

use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll, ready};

use tokio::sync::mpsc;
use tokio::task::JoinSet;

const QUEUE_CAPACITY: usize = 64;

pub type DatagramIo<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

/// A routed UDP socket for a single upstream peer.
pub trait ConnectedDatagram: Send + Sync {
    fn peer(&self) -> SocketAddr;
    fn send<'a>(&'a self, packet: &'a [u8]) -> DatagramIo<'a, ()>;
    fn recv<'a>(&'a self, packet: &'a mut [u8]) -> DatagramIo<'a, usize>;
}

#[derive(Debug)]
pub struct DatagramQueue {
    peer: SocketAddr,
    outgoing: mpsc::Sender<Vec<u8>>,
    incoming: Mutex<mpsc::Receiver<io::Result<Vec<u8>>>>,
    _driver: JoinSet<()>,
}

impl DatagramQueue {
    pub fn new(socket: Box<dyn ConnectedDatagram>) -> Self {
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

    pub fn peer(&self) -> SocketAddr {
        self.peer
    }

    pub fn sender(&self) -> mpsc::Sender<Vec<u8>> {
        self.outgoing.clone()
    }

    pub fn try_send(&self, packet: &[u8]) -> io::Result<()> {
        match self.outgoing.try_reserve() {
            Ok(permit) => {
                permit.send(packet.to_vec());
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(())) => Err(io::ErrorKind::WouldBlock.into()),
            Err(mpsc::error::TrySendError::Closed(())) => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }

    pub fn poll_recv(&self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut incoming = self.incoming.lock().expect("routed UDP reader lock");
        loop {
            let packet = ready!(incoming.poll_recv(cx)).ok_or(io::ErrorKind::BrokenPipe)??;
            if let Some(out) = buffer.get_mut(..packet.len()) {
                out.copy_from_slice(&packet);
                return Poll::Ready(Ok(packet.len()));
            }
        }
    }
}

pub fn wildcard_addr(peer: SocketAddr) -> SocketAddr {
    match peer {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    }
}
