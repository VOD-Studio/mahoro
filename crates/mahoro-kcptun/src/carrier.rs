//! An I/O-independent KCP byte stream carried in UDP packets.

use std::io;

use crate::fec::{DATA_OVERHEAD, MAX_SEND_SHARDS, Packet as FecPacket, Receiver, Sender};
use crate::packet::{MAX_UDP_MTU, MIN_KCP_MTU, PacketEnvelope, overhead_for_crypt};
use crate::session::{FlushMode, Session, SessionSettings};

const DEFAULT_SESSION_UDP_MTU: u16 = 1400;

/// Check an explicit KCP send window and limit it to the peer's advertised credit.
pub fn effective_send_window(configured: i64) -> Option<u16> {
    let window = u32::try_from(if configured <= 0 { 32 } else { configured }).ok()?;
    Some(window.min(u32::from(u16::MAX)) as u16)
}

/// Check an explicit KCP receive window. Only its wire advertisement is 16-bit.
pub fn effective_receive_window(configured: i64) -> Option<u32> {
    u32::try_from(if configured <= 0 { 32 } else { configured }).ok()
}

/// Resolve the UDP MTU from a default-filled Kcptun configuration.
/// The pinned carrier retains its constructor MTU when it rejects a smaller request.
pub fn effective_udp_mtu(crypt: &str, configured_mtu: i64, fec: bool) -> Option<u16> {
    let fec_overhead = if fec { DATA_OVERHEAD } else { 0 };
    let minimum = usize::from(MIN_KCP_MTU + fec_overhead) + overhead_for_crypt(crypt)?;
    let requested = u16::try_from(configured_mtu.min(i64::from(MAX_UDP_MTU))).ok();
    Some(
        requested
            .filter(|&mtu| usize::from(mtu) >= minimum)
            .unwrap_or(DEFAULT_SESSION_UDP_MTU),
    )
}

/// kcp-go uses an unwrapped KCP datagram if either count is disabled or
/// the Reed-Solomon constructor rejects the ratio. Decide before subtracting
/// header sizes so even the minimum acceptable UDP MTU matches that path.
pub fn configured_fec_shards(data_shards: i64, parity_shards: i64) -> Option<(usize, usize)> {
    let data = usize::try_from(data_shards).ok()?;
    let parity = usize::try_from(parity_shards).ok()?;
    (data > 0 && parity > 0 && data.saturating_add(parity) <= MAX_SEND_SHARDS)
        .then_some((data, parity))
}

/// Validate an enabled FEC ratio for the effective UDP MTU and chosen packet envelope.
pub fn effective_fec_shards(
    crypt: &str,
    udp_mtu: u16,
    data_shards: i64,
    parity_shards: i64,
) -> Option<(usize, usize)> {
    let (data, parity) = configured_fec_shards(data_shards, parity_shards)?;
    let datagram_limit = kcp_datagram_mtu(PacketEnvelope::kcp_mtu_for_crypt(crypt, udp_mtu), true)
        .filter(|&mtu| mtu >= MIN_KCP_MTU)?;
    Sender::validate_datagram_limit(data, parity, usize::from(datagram_limit)).ok()?;
    Some((data, parity))
}

fn kcp_datagram_mtu(envelope_mtu: Option<u16>, fec: bool) -> Option<u16> {
    envelope_mtu?.checked_sub(if fec { DATA_OVERHEAD } else { 0 })
}

pub struct PacketSession {
    session: Session,
    outbound: OutboundPackets,
    receive_fec: Option<Receiver>,
    adaptive_receive_fec: bool,
    receive_buffer: Vec<u8>,
}

struct OutboundPackets {
    envelope: PacketEnvelope,
    fec: Option<Sender>,
}

impl PacketSession {
    /// Create a packet stream with an optional fixed `(data, parity)` FEC ratio.
    pub fn new(
        conversation: u32,
        udp_mtu: u16,
        send_window: u16,
        receive_window: u16,
        envelope: impl Into<PacketEnvelope>,
        fec: Option<(usize, usize)>,
    ) -> io::Result<Self> {
        Self::new_with_receive_window(
            conversation,
            udp_mtu,
            send_window,
            u32::from(receive_window),
            envelope,
            fec,
        )
    }

    /// Create a packet stream with a 32-bit receive window and lazily allocated queues.
    /// The peer still sees a 16-bit window, which can wrap for large local windows.
    pub fn new_with_receive_window(
        conversation: u32,
        udp_mtu: u16,
        send_window: u16,
        receive_window: u32,
        envelope: impl Into<PacketEnvelope>,
        fec: Option<(usize, usize)>,
    ) -> io::Result<Self> {
        Self::with_settings(
            conversation,
            udp_mtu,
            SessionSettings::explicit(send_window, receive_window)?,
            envelope,
            fec,
        )
    }

    /// Create a Kcptun packet stream with the pinned session settings.
    pub fn with_settings(
        conversation: u32,
        udp_mtu: u16,
        settings: SessionSettings,
        envelope: impl Into<PacketEnvelope>,
        fec: Option<(usize, usize)>,
    ) -> io::Result<Self> {
        let envelope = envelope.into();
        let kcp_mtu = kcp_datagram_mtu(envelope.kcp_mtu(udp_mtu), fec.is_some())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid KCP UDP MTU"))?;
        let session = Session::with_settings(conversation, kcp_mtu, settings)?;
        let (send_fec, receive_fec, adaptive_receive_fec) = match fec {
            Some((data, parity)) => {
                let sender = Sender::with_datagram_limit(data, parity, usize::from(kcp_mtu))?;
                if sender.is_wide() {
                    // The pinned receiver starts at 1+1 on the first shard of a wide profile.
                    (Some(sender), None, true)
                } else {
                    (Some(sender), Some(Receiver::new(data, parity)?), false)
                }
            }
            None => (None, None, false),
        };
        Ok(Self {
            session,
            outbound: OutboundPackets {
                envelope,
                fec: send_fec,
            },
            receive_fec,
            adaptive_receive_fec,
            receive_buffer: Vec::new(),
        })
    }

    pub fn set_ack_no_delay(&mut self, enabled: bool) {
        self.session.set_ack_no_delay(enabled);
    }

    /// Observe a peer's FEC ratio. Select this before delivering incoming datagrams.
    /// A carrier without send FEC starts a 1+1 decoder on its first received FEC datagram.
    pub fn enable_receive_fec_adaptation(&mut self) {
        self.adaptive_receive_fec = true;
        if let Some(receiver) = &mut self.receive_fec {
            receiver.enable_ratio_detection();
        }
    }

    pub fn set_congestion_control(&mut self, enabled: bool) {
        self.session.set_congestion_control(enabled);
    }

    /// Configure the KCP delay mode, interval, and fast ACK threshold.
    pub fn tune_retransmission(&mut self, no_delay: bool, interval_ms: u32, fast_resend: u32) {
        self.session
            .tune_retransmission(no_delay, interval_ms, fast_resend);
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

    pub(crate) fn send_offsets(&self) -> (u64, u64) {
        self.session.send_offsets()
    }

    /// Process one UDP datagram and return the immediate outgoing packets in wire order.
    pub fn input(&mut self, now_ms: u64, packet: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        self.input_packets(now_ms, packet)?.collect()
    }

    pub(crate) fn input_packets(
        &mut self,
        now_ms: u64,
        packet: &[u8],
    ) -> io::Result<WirePackets<'_>> {
        let mut buffer = std::mem::take(&mut self.receive_buffer);
        let result = self
            .outbound
            .envelope
            .decode(packet, &mut buffer)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid KCP UDP envelope"))
            .and_then(|datagram| self.input_raw(now_ms, datagram));
        self.receive_buffer = buffer;
        Ok(self.packets(now_ms, result?))
    }

    pub(crate) fn input_datagram(
        &mut self,
        now_ms: u64,
        datagram: &[u8],
    ) -> io::Result<WirePackets<'_>> {
        let output = self.input_raw(now_ms, datagram)?;
        Ok(self.packets(now_ms, output))
    }

    fn input_raw(&mut self, now_ms: u64, datagram: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        let mut output = Vec::new();
        let mut flush = |session: &mut Session, mode: Option<FlushMode>| {
            if let Some(mode) = mode {
                output.extend(session.flush_with_mode(now_ms as u32, mode));
            }
        };
        if (self.receive_fec.is_some() || self.adaptive_receive_fec)
            && FecPacket::decode(datagram).is_some()
        {
            let receiver = match &mut self.receive_fec {
                Some(receiver) => receiver,
                slot => {
                    let mut receiver = Receiver::new(1, 1)?;
                    receiver.enable_ratio_detection();
                    slot.insert(receiver)
                }
            };
            let mut original_result = Ok(());
            let recovered = receiver.input(datagram, |original| {
                original_result = self
                    .session
                    .input(now_ms as u32, original)
                    .map(|mode| flush(&mut self.session, mode));
            })?;
            original_result?;
            for packet in recovered {
                let mode = self
                    .session
                    .input_recovered(now_ms as u32, &packet.datagram)?;
                flush(&mut self.session, mode);
            }
        } else {
            let mode = self.session.input(now_ms as u32, datagram)?;
            flush(&mut self.session, mode);
        }
        Ok(output)
    }

    /// Run a full KCP flush using the same monotonic millisecond clock as `input`.
    pub fn flush(&mut self, now_ms: u64) -> io::Result<Vec<Vec<u8>>> {
        self.flush_packets(now_ms).collect()
    }

    pub(crate) fn flush_packets(&mut self, now_ms: u64) -> WirePackets<'_> {
        let output = self.session.flush(now_ms as u32);
        self.packets(now_ms, output)
    }

    fn packets(&mut self, now_ms: u64, datagrams: Vec<Vec<u8>>) -> WirePackets<'_> {
        WirePackets {
            now_ms,
            datagrams: datagrams.into_iter(),
            outbound: &mut self.outbound,
            transmitted: self.session.send_offsets().1,
        }
    }
}

/// Keep KCP's original datagrams queued and produce parity as the endpoint
/// accepts packets. One KCP flush can span many large FEC groups.
pub(crate) struct WirePackets<'a> {
    now_ms: u64,
    datagrams: std::vec::IntoIter<Vec<u8>>,
    outbound: &'a mut OutboundPackets,
    pub(crate) transmitted: u64,
}

impl WirePackets<'_> {
    pub(crate) fn is_empty(&self) -> bool {
        self.datagrams.len() == 0
            && self
                .outbound
                .fec
                .as_ref()
                .is_none_or(|sender| sender.pending_parity() == 0)
    }
}

impl Iterator for WirePackets<'_> {
    type Item = io::Result<Vec<u8>>;

    fn next(&mut self) -> Option<Self::Item> {
        let datagram = if let Some(sender) = &mut self.outbound.fec {
            if let Some(packet) = sender.next_parity() {
                packet
            } else {
                match sender.push_data(self.now_ms, &self.datagrams.next()?) {
                    Ok(packet) => packet,
                    Err(error) => return Some(Err(error)),
                }
            }
        } else {
            self.datagrams.next()?
        };
        Some(self.outbound.envelope.encode_packet(datagram))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::PlaintextEnvelope;

    #[test]
    fn one_batch_does_not_expand_later_fec_groups_in_a_kcp_flight() {
        let mut session =
            PacketSession::new(7, 70, 32, 32, PlaintextEnvelope::Null, Some((1, 32768))).unwrap();
        assert_eq!(session.write(&[0x42; 38 * 32]), 38 * 32);
        let mut packets = session.flush_packets(11);
        assert_eq!(packets.datagrams.len(), 32);
        let batch = packets
            .by_ref()
            .take(64)
            .collect::<io::Result<Vec<_>>>()
            .unwrap();
        // The initial group reserves parity because no previous packet exists.
        assert_eq!(FecPacket::decode(&batch[0]).unwrap().sequence, 0);
        assert_eq!(FecPacket::decode(&batch[1]).unwrap().sequence, 32769);
        assert_eq!(FecPacket::decode(&batch[63]).unwrap().sequence, 32831);
        assert_eq!(packets.datagrams.len(), 30);
        assert_eq!(
            packets.outbound.fec.as_ref().unwrap().pending_parity(),
            32768 - 62
        );
    }
}
