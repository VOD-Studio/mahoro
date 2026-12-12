use std::io;
use std::time::Instant;

use bytes::Bytes;

use crate::client_control::{ClientControl, Event, PeerReset};

pub enum CarrierEvent {
    Control(Vec<u8>),
    Data(Bytes),
    PeerReset(PeerReset),
    ControlProgress,
}

pub(crate) struct ControlEvents {
    pub(crate) client: ClientControl,
    announced_reset: Option<PeerReset>,
}

impl ControlEvents {
    pub(crate) fn new(client: ClientControl) -> Self {
        Self {
            client,
            announced_reset: None,
        }
    }

    pub(crate) fn pop_control(&mut self) -> Option<CarrierEvent> {
        match self.client.pop_event() {
            Some(Event::Payload(payload)) => Some(CarrierEvent::Control(payload)),
            _ => None,
        }
    }

    pub(crate) fn receive(&mut self, packet: &[u8], now: Instant) -> io::Result<CarrierEvent> {
        input_control(&mut self.client, packet, now)?;
        if let Some(reset) = self.client.pending_peer_reset()
            && self.announced_reset != Some(reset)
        {
            self.announced_reset = Some(reset);
            return Ok(CarrierEvent::PeerReset(reset));
        }
        Ok(self.pop_control().unwrap_or(CarrierEvent::ControlProgress))
    }
}

pub(crate) fn input_control(
    client: &mut ClientControl,
    packet: &[u8],
    now: Instant,
) -> io::Result<()> {
    match client.input(packet, now) {
        Err(error) if error.kind() == io::ErrorKind::InvalidData => Ok(()),
        result => result,
    }
}
