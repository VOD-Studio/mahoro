use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use quinn_jls::udp::{RecvMeta, Transmit};
use quinn_jls::{AsyncUdpSocket, UdpSender};
use tokio::sync::oneshot;

pub(super) fn track_release(
    socket: Box<dyn AsyncUdpSocket>,
) -> (Box<dyn AsyncUdpSocket>, oneshot::Receiver<()>) {
    let (release, released) = oneshot::channel();
    (
        Box::new(TrackedSocket {
            socket,
            release: Arc::new(release),
        }),
        released,
    )
}

#[derive(Debug)]
struct TrackedSocket {
    socket: Box<dyn AsyncUdpSocket>,
    release: Arc<oneshot::Sender<()>>,
}

impl AsyncUdpSocket for TrackedSocket {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        Box::pin(TrackedSender {
            sender: self.socket.create_sender(),
            _release: self.release.clone(),
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.socket.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn max_receive_segments(&self) -> usize {
        self.socket.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.socket.may_fragment()
    }
}

#[derive(Debug)]
struct TrackedSender {
    sender: Pin<Box<dyn UdpSender>>,
    // The socket and all senders release their I/O handles before this channel closes.
    _release: Arc<oneshot::Sender<()>>,
}

impl UdpSender for TrackedSender {
    fn poll_send(
        mut self: Pin<&mut Self>,
        transmit: &Transmit<'_>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.sender.as_mut().poll_send(transmit, cx)
    }

    fn max_transmit_segments(&self) -> usize {
        self.sender.max_transmit_segments()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, UdpSocket};

    use quinn_jls::{Runtime, TokioRuntime};
    use tokio::sync::oneshot::error::TryRecvError;

    use super::track_release;

    #[tokio::test]
    async fn releasing_the_final_sender_allows_same_port_rebind() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = socket.local_addr().unwrap();
        socket.set_nonblocking(true).unwrap();
        let (socket, mut released) = track_release(TokioRuntime.wrap_udp_socket(socket).unwrap());
        let first = socket.create_sender();
        let second = socket.create_sender();

        drop(socket);
        assert_eq!(released.try_recv(), Err(TryRecvError::Empty));
        drop(first);
        assert_eq!(released.try_recv(), Err(TryRecvError::Empty));
        assert!(UdpSocket::bind(address).is_err());

        drop(second);
        assert_eq!(released.try_recv(), Err(TryRecvError::Closed));
        UdpSocket::bind(address).unwrap();
    }
}
