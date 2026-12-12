//! An event-driven OpenVPN control and data carrier over asynchronous TCP.

use std::io;
use std::time::Instant;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::codec::{Framed, LengthDelimitedCodec};

pub use crate::async_control::CarrierEvent as TcpEvent;
use crate::async_control::{ControlEvents, input_control};
use crate::client_control::{ClientControl, Event, PeerReset};
use crate::data_epoch::is_data_packet;
use crate::{SessionId, invalid};

pub struct AsyncTcpControl<T> {
    io: Framed<T, LengthDelimitedCodec>,
    events: ControlEvents,
    remote: SessionId,
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncTcpControl<T> {
    pub async fn establish(io: T, mut client: ClientControl) -> io::Result<Self> {
        let mut io = LengthDelimitedCodec::builder()
            .length_field_length(2)
            .max_frame_length(u16::MAX as usize)
            .new_framed(io);
        io.send(Bytes::from(client.send_reset()?)).await?;
        while let Some(packet) = io.next().await.transpose()? {
            if packet.is_empty() {
                return Err(invalid("empty openvpn TCP packet"));
            }
            if !is_data_packet(&packet) {
                input_control(&mut client, &packet, Instant::now())?;
            }
            if let Some(Event::ServerReset(remote)) = client.pop_event() {
                let mut carrier = Self {
                    io,
                    events: ControlEvents::new(client),
                    remote,
                };
                carrier.send_pending_ack().await?;
                return Ok(carrier);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "OpenVPN server closed before the initial reset",
        ))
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

    /// Receives a complete frame or a queued control event.
    /// A caller can select on this read while staying responsive to local I/O.
    /// Send pending acknowledgments after observing control progress.
    pub async fn next_event(&mut self) -> io::Result<Option<TcpEvent>> {
        if let Some(event) = self.pop_control() {
            return Ok(Some(event));
        }
        let Some(packet) = self.io.next().await.transpose()? else {
            return Ok(None);
        };
        if packet.is_empty() {
            return Err(invalid("empty openvpn TCP packet"));
        }
        if is_data_packet(&packet) {
            return Ok(Some(TcpEvent::Data(packet.freeze())));
        }
        self.events.receive(&packet, Instant::now()).map(Some)
    }

    pub(crate) fn pop_control(&mut self) -> Option<TcpEvent> {
        self.events.pop_control()
    }

    pub async fn send_pending_ack(&mut self) -> io::Result<()> {
        if let Some(ack) = self.events.client.take_ack()? {
            self.io.send(Bytes::from(ack)).await?;
        }
        Ok(())
    }

    pub async fn send_control(&mut self, payload: Vec<u8>) -> io::Result<()> {
        let packet = self.events.client.send_control(payload)?;
        self.io.send(Bytes::from(packet)).await
    }

    pub async fn send_data(&mut self, packet: Bytes) -> io::Result<()> {
        if !is_data_packet(&packet) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not an OpenVPN data packet",
            ));
        }
        self.io.send(packet).await
    }

    /// Adopts the observed peer reset after the caller drains the retiring TLS data.
    pub async fn respond_to_peer_reset(&mut self) -> io::Result<()> {
        if self.events.client.has_ready_payload() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "OpenVPN previous control payload is still ready",
            ));
        }
        let response = self.events.client.respond_to_peer_reset()?;
        self.io.send(Bytes::from(response)).await
    }
}
