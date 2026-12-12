//! An event-driven OpenVPN carrier over connected asynchronous datagrams.

use std::future::{Future, pending};
use std::io;

use bytes::Bytes;
use tokio::net::UdpSocket;
use tokio::time::{Instant, sleep_until};

use crate::SessionId;
pub use crate::async_control::CarrierEvent as UdpEvent;
use crate::async_control::{ControlEvents, input_control};
use crate::client_control::{ClientControl, Event, PeerReset};
use crate::data_epoch::is_data_packet;
use crate::udp_control::RETRANSMIT_INTERVAL;

/// Datagram I/O bound to one peer. Receive calls preserve packet boundaries
/// and remain cancellation-safe when the retransmission timer wakes first.
pub trait ConnectedDatagrams: Send {
    fn receive<'a>(
        &'a mut self,
        buffer: &'a mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a;

    fn send<'a>(
        &'a mut self,
        packet: &'a [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a;
}

impl ConnectedDatagrams for UdpSocket {
    async fn receive(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.recv(buffer).await
    }

    async fn send(&mut self, packet: &[u8]) -> io::Result<usize> {
        UdpSocket::send(self, packet).await
    }
}

pub struct AsyncUdpControl<D> {
    io: D,
    events: ControlEvents,
    remote: SessionId,
    receive_buffer: Vec<u8>,
    retry_at: Option<Instant>,
}

impl<D: ConnectedDatagrams> AsyncUdpControl<D> {
    pub async fn establish(io: D, mut client: ClientControl) -> io::Result<Self> {
        let reset = client.send_reset()?;
        let mut carrier = Self {
            io,
            events: ControlEvents::new(client),
            remote: [0; 8],
            receive_buffer: vec![0; 65_536],
            retry_at: None,
        };
        carrier.send_reliable(&reset).await?;
        loop {
            let size = carrier.receive().await?;
            let packet = &carrier.receive_buffer[..size];
            if !is_data_packet(packet) {
                input_control(
                    &mut carrier.events.client,
                    packet,
                    Instant::now().into_std(),
                )?;
                carrier.clear_retry();
            }
            if let Some(Event::ServerReset(remote)) = carrier.events.client.pop_event() {
                carrier.remote = remote;
                carrier.send_pending_ack().await?;
                return Ok(carrier);
            }
        }
    }

    pub fn local_session(&self) -> SessionId {
        self.events.client.local_session()
    }

    pub fn pending_peer_reset(&self) -> Option<PeerReset> {
        self.events.client.pending_peer_reset()
    }

    pub fn remote_session(&self) -> SessionId {
        self.remote
    }

    /// Drives receive I/O and any due reliable retransmissions.
    /// Send pending acknowledgments after observing control progress.
    pub async fn next_event(&mut self) -> io::Result<UdpEvent> {
        if let Some(event) = self.pop_control() {
            return Ok(event);
        }
        let size = self.receive().await?;
        let packet = &self.receive_buffer[..size];
        if is_data_packet(packet) {
            return Ok(UdpEvent::Data(Bytes::copy_from_slice(packet)));
        }
        let event = self.events.receive(packet, Instant::now().into_std())?;
        self.clear_retry();
        Ok(event)
    }

    pub(crate) fn pop_control(&mut self) -> Option<UdpEvent> {
        self.events.pop_control()
    }

    pub async fn send_pending_ack(&mut self) -> io::Result<()> {
        if let Some(ack) = self.events.client.take_ack()? {
            send(&mut self.io, &ack).await?;
        }
        Ok(())
    }

    pub async fn send_control(&mut self, payload: Vec<u8>) -> io::Result<()> {
        let packet = self.events.client.send_control(payload)?;
        self.send_reliable(&packet).await
    }

    pub async fn send_data(&mut self, packet: &[u8]) -> io::Result<()> {
        if !is_data_packet(packet) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not an OpenVPN data packet",
            ));
        }
        send(&mut self.io, packet).await
    }

    /// Adopts the observed peer reset after the caller drains the retiring TLS data.
    pub async fn respond_to_peer_reset(&mut self) -> io::Result<()> {
        if self.events.client.has_ready_payload() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "OpenVPN previous control payload is still ready",
            ));
        }
        let packet = self.events.client.respond_to_peer_reset()?;
        self.retry_at = None;
        self.send_reliable(&packet).await
    }

    async fn receive(&mut self) -> io::Result<usize> {
        loop {
            tokio::select! {
                biased;
                () = wait_for_retry(self.retry_at) => self.retransmit().await?,
                received = self.io.receive(&mut self.receive_buffer) => {
                    let size = received?;
                    if size > self.receive_buffer.len() {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    if size != 0 {
                        return Ok(size);
                    }
                }
            }
        }
    }

    async fn send_reliable(&mut self, packet: &[u8]) -> io::Result<()> {
        self.retry_at
            .get_or_insert_with(|| Instant::now() + RETRANSMIT_INTERVAL);
        send(&mut self.io, packet).await
    }

    async fn retransmit(&mut self) -> io::Result<()> {
        let packets = self.events.client.retransmit()?;
        let resend = !packets.is_empty();
        for packet in packets {
            send(&mut self.io, &packet).await?;
        }
        self.retry_at = resend.then(|| Instant::now() + RETRANSMIT_INTERVAL);
        Ok(())
    }

    fn clear_retry(&mut self) {
        if self.events.client.pending_messages() == 0 {
            self.retry_at = None;
        }
    }
}

async fn send(io: &mut impl ConnectedDatagrams, packet: &[u8]) -> io::Result<()> {
    if io.send(packet).await? != packet.len() {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}

async fn wait_for_retry(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => sleep_until(deadline).await,
        None => pending().await,
    }
}
