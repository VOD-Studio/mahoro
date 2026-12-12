use std::future::Future;
use std::io;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::SessionId;
pub use crate::async_control::CarrierEvent;
use crate::async_tcp_control::AsyncTcpControl;
use crate::async_udp_control::{AsyncUdpControl, ConnectedDatagrams};
use crate::client_control::PeerReset;

pub trait Carrier: Send {
    fn session_ids(&self) -> (SessionId, SessionId);
    fn pending_peer_reset(&self) -> Option<PeerReset>;
    /// Takes a buffered control payload without reading the carrier.
    fn take_control(&mut self) -> Option<CarrierEvent> {
        None
    }
    fn respond_to_peer_reset(&mut self) -> impl Future<Output = io::Result<()>> + Send;
    fn next_event(&mut self) -> impl Future<Output = io::Result<Option<CarrierEvent>>> + Send;
    fn send_pending_ack(&mut self) -> impl Future<Output = io::Result<()>> + Send;
    fn send_control(&mut self, bytes: Vec<u8>) -> impl Future<Output = io::Result<()>> + Send;
    fn send_data(&mut self, packet: Bytes) -> impl Future<Output = io::Result<()>> + Send;
}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> Carrier for AsyncTcpControl<T> {
    fn session_ids(&self) -> (SessionId, SessionId) {
        (self.local_session(), self.remote_session())
    }

    fn pending_peer_reset(&self) -> Option<PeerReset> {
        AsyncTcpControl::pending_peer_reset(self)
    }

    fn take_control(&mut self) -> Option<CarrierEvent> {
        self.pop_control()
    }

    async fn respond_to_peer_reset(&mut self) -> io::Result<()> {
        AsyncTcpControl::respond_to_peer_reset(self).await
    }

    async fn next_event(&mut self) -> io::Result<Option<CarrierEvent>> {
        AsyncTcpControl::next_event(self).await
    }

    async fn send_pending_ack(&mut self) -> io::Result<()> {
        AsyncTcpControl::send_pending_ack(self).await
    }

    async fn send_control(&mut self, bytes: Vec<u8>) -> io::Result<()> {
        AsyncTcpControl::send_control(self, bytes).await
    }

    async fn send_data(&mut self, packet: Bytes) -> io::Result<()> {
        AsyncTcpControl::send_data(self, packet).await
    }
}

impl<D: ConnectedDatagrams> Carrier for AsyncUdpControl<D> {
    fn session_ids(&self) -> (SessionId, SessionId) {
        (self.local_session(), self.remote_session())
    }

    fn pending_peer_reset(&self) -> Option<PeerReset> {
        AsyncUdpControl::pending_peer_reset(self)
    }

    fn take_control(&mut self) -> Option<CarrierEvent> {
        self.pop_control()
    }

    async fn respond_to_peer_reset(&mut self) -> io::Result<()> {
        AsyncUdpControl::respond_to_peer_reset(self).await
    }

    async fn next_event(&mut self) -> io::Result<Option<CarrierEvent>> {
        AsyncUdpControl::next_event(self).await.map(Some)
    }

    async fn send_pending_ack(&mut self) -> io::Result<()> {
        AsyncUdpControl::send_pending_ack(self).await
    }

    async fn send_control(&mut self, bytes: Vec<u8>) -> io::Result<()> {
        AsyncUdpControl::send_control(self, bytes).await
    }

    async fn send_data(&mut self, packet: Bytes) -> io::Result<()> {
        AsyncUdpControl::send_data(self, &packet).await
    }
}
