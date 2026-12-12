//! An event-driven OpenVPN control and data carrier over asynchronous TCP.

use std::io;
use std::time::Instant;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::codec::{Framed, LengthDelimitedCodec};

use crate::client_control::{ClientControl, Event, PeerReset};
use crate::data_epoch::is_data_packet;
use crate::{SessionId, invalid};

pub enum TcpEvent {
    Control(Vec<u8>),
    Data(Bytes),
    PeerReset(PeerReset),
    ControlProgress,
}

pub struct AsyncTcpControl<T> {
    io: Framed<T, LengthDelimitedCodec>,
    client: ClientControl,
    remote: SessionId,
    announced_reset: Option<PeerReset>,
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
                input_control(&mut client, &packet)?;
            }
            if let Some(Event::ServerReset(remote)) = client.pop_event() {
                let mut carrier = Self {
                    io,
                    client,
                    remote,
                    announced_reset: None,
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

    pub fn remote_session(&self) -> SessionId {
        self.remote
    }

    /// Receives a complete frame or a queued control event.
    /// A caller can select on this read while staying responsive to local I/O.
    /// Send pending acknowledgments after observing control progress.
    pub async fn next_event(&mut self) -> io::Result<Option<TcpEvent>> {
        if let Some(Event::Payload(payload)) = self.client.pop_event() {
            return Ok(Some(TcpEvent::Control(payload)));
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
        input_control(&mut self.client, &packet)?;
        if let Some(reset) = self.client.pending_peer_reset()
            && self.announced_reset != Some(reset)
        {
            self.announced_reset = Some(reset);
            return Ok(Some(TcpEvent::PeerReset(reset)));
        }
        match self.client.pop_event() {
            Some(Event::Payload(payload)) => Ok(Some(TcpEvent::Control(payload))),
            _ => Ok(Some(TcpEvent::ControlProgress)),
        }
    }

    pub async fn send_pending_ack(&mut self) -> io::Result<()> {
        if let Some(ack) = self.client.take_ack()? {
            self.io.send(Bytes::from(ack)).await?;
        }
        Ok(())
    }

    pub async fn send_control(&mut self, payload: Vec<u8>) -> io::Result<()> {
        let packet = self.client.send_control(payload)?;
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
        if self.client.has_ready_payload() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "OpenVPN previous control payload is still ready",
            ));
        }
        let response = self.client.respond_to_peer_reset()?;
        self.io.send(Bytes::from(response)).await
    }
}

fn input_control(client: &mut ClientControl, packet: &[u8]) -> io::Result<()> {
    match client.input(packet, Instant::now()) {
        Err(error) if error.kind() == io::ErrorKind::InvalidData => Ok(()),
        result => result,
    }
}
