//! An I/O-independent KCP byte stream carried in plaintext UDP packets.

use std::io;

use crate::fec::{DATA_OVERHEAD, Packet as FecPacket, Receiver, Sender};
use crate::packet::PlaintextEnvelope;
use crate::session::{FlushMode, Session};

pub struct PacketSession {
    session: Session,
    outbound: OutboundPackets,
    receive_fec: Option<Receiver>,
}

struct OutboundPackets {
    envelope: PlaintextEnvelope,
    fec: Option<Sender>,
}

impl PacketSession {
    /// Create a packet stream with an optional fixed `(data, parity)` FEC ratio.
    pub fn new(
        conversation: u32,
        udp_mtu: u16,
        send_window: u16,
        receive_window: u16,
        envelope: PlaintextEnvelope,
        fec: Option<(usize, usize)>,
    ) -> io::Result<Self> {
        let fec_overhead = if fec.is_some() { DATA_OVERHEAD } else { 0 };
        let kcp_mtu = envelope
            .kcp_mtu(udp_mtu)
            .and_then(|mtu| mtu.checked_sub(fec_overhead))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid KCP UDP MTU"))?;
        let session = Session::new(conversation, kcp_mtu, send_window, receive_window)?;
        let (send_fec, receive_fec) = match fec {
            Some((data, parity)) => (
                Some(Sender::new(data, parity)?),
                Some(Receiver::new(data, parity)?),
            ),
            None => (None, None),
        };
        Ok(Self {
            session,
            outbound: OutboundPackets {
                envelope,
                fec: send_fec,
            },
            receive_fec,
        })
    }

    pub fn set_ack_no_delay(&mut self, enabled: bool) {
        self.session.set_ack_no_delay(enabled);
    }

    pub fn write(&mut self, input: &[u8]) -> usize {
        self.session.write(input)
    }

    pub fn read(&mut self, output: &mut [u8]) -> usize {
        self.session.read(output)
    }

    pub fn pending_segments(&self) -> usize {
        self.session.pending_segments()
    }

    /// Process one UDP datagram and return the immediate outgoing packets in wire order.
    pub fn input(&mut self, now_ms: u64, packet: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        let datagram = self.outbound.envelope.decode(packet).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid KCP UDP envelope")
        })?;
        let mut output = Vec::new();
        if let Some(receiver) = &mut self.receive_fec
            && FecPacket::decode(datagram).is_some()
        {
            let mut original_result = Ok(());
            let recovered = receiver.input(datagram, |original| {
                original_result = self
                    .session
                    .input(now_ms as u32, original)
                    .and_then(|mode| {
                        self.outbound
                            .flush(&mut self.session, now_ms, mode, &mut output)
                    });
            })?;
            original_result?;
            for packet in recovered {
                let mode = self
                    .session
                    .input_recovered(now_ms as u32, &packet.datagram)?;
                self.outbound
                    .flush(&mut self.session, now_ms, mode, &mut output)?;
            }
        } else {
            let mode = self.session.input(now_ms as u32, datagram)?;
            self.outbound
                .flush(&mut self.session, now_ms, mode, &mut output)?;
        }
        Ok(output)
    }

    /// Run a full KCP flush using the same monotonic millisecond clock as `input`.
    pub fn flush(&mut self, now_ms: u64) -> io::Result<Vec<Vec<u8>>> {
        let mut output = Vec::new();
        self.outbound.flush(
            &mut self.session,
            now_ms,
            Some(FlushMode::Full),
            &mut output,
        )?;
        Ok(output)
    }
}

impl OutboundPackets {
    fn flush(
        &mut self,
        session: &mut Session,
        now_ms: u64,
        mode: Option<FlushMode>,
        output: &mut Vec<Vec<u8>>,
    ) -> io::Result<()> {
        let Some(mode) = mode else {
            return Ok(());
        };
        for datagram in session.flush_with_mode(now_ms as u32, mode) {
            if let Some(sender) = &mut self.fec {
                let encoded = sender.push(now_ms, &datagram)?;
                self.append(encoded.data, output)?;
                for parity in encoded.parity {
                    self.append(parity, output)?;
                }
            } else {
                self.append(datagram, output)?;
            }
        }
        Ok(())
    }

    fn append(&self, datagram: Vec<u8>, output: &mut Vec<Vec<u8>>) -> io::Result<()> {
        if self.envelope == PlaintextEnvelope::Null {
            output.push(datagram);
        } else {
            let mut wire = Vec::with_capacity(datagram.len() + self.envelope.overhead());
            self.envelope.encode(&datagram, &mut wire)?;
            output.push(wire);
        }
        Ok(())
    }
}
