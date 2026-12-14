use std::io;

use super::{
    GroupCodec, MAX_DATA_DATAGRAM, MAX_SEND_SHARDS, MAX_SHARDS, data_packet, valid_datagram,
    wide::WideEncoder,
};

const MAX_ENCODE_LATENCY_MS: u64 = 500;

pub struct Encoded {
    pub data: Vec<u8>,
    pub parity: Vec<Vec<u8>>,
}

/// Sequences outgoing datagrams into fixed-ratio FEC groups.
pub struct Sender {
    encoder: ParityEncoder,
    data_shards: usize,
    parity_shards: u32,
    datagram_limit: usize,
    sequence_limit: u32,
    next_sequence: u32,
    group_count: usize,
    previous_at: Option<u64>,
}

enum ParityEncoder {
    Standard {
        codec: Box<GroupCodec>,
        pending: Vec<Vec<u8>>,
        ready: std::vec::IntoIter<Vec<u8>>,
    },
    Wide(Box<WideEncoder>),
}

impl Sender {
    pub fn new(data_shards: usize, parity_shards: usize) -> io::Result<Self> {
        Self::with_datagram_limit(data_shards, parity_shards, MAX_DATA_DATAGRAM)
    }

    /// Limit each outgoing KCP datagram and size the wide encoder to the carrier MTU.
    pub fn with_datagram_limit(
        data_shards: usize,
        parity_shards: usize,
        datagram_limit: usize,
    ) -> io::Result<Self> {
        let total = Self::validate_datagram_limit(data_shards, parity_shards, datagram_limit)?;
        let encoder = if total > MAX_SHARDS {
            ParityEncoder::Wide(Box::new(WideEncoder::new(
                data_shards,
                parity_shards,
                datagram_limit,
            )))
        } else {
            ParityEncoder::Standard {
                codec: Box::new(GroupCodec::new(data_shards, parity_shards)?),
                pending: Vec::with_capacity(data_shards),
                ready: Default::default(),
            }
        };
        let total = total as u32;
        Ok(Self {
            encoder,
            data_shards,
            parity_shards: parity_shards as u32,
            datagram_limit,
            sequence_limit: u32::MAX / total * total,
            next_sequence: 0,
            group_count: 0,
            previous_at: None,
        })
    }

    pub(crate) fn validate_datagram_limit(
        data_shards: usize,
        parity_shards: usize,
        datagram_limit: usize,
    ) -> io::Result<usize> {
        if !(crate::wire::HEADER_LEN..=MAX_DATA_DATAGRAM).contains(&datagram_limit) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid KCP FEC datagram limit",
            ));
        }
        let total = data_shards.saturating_add(parity_shards);
        if data_shards == 0 || parity_shards == 0 || total > MAX_SEND_SHARDS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid wide KCP FEC shard counts",
            ));
        }
        Ok(total)
    }

    pub(crate) fn is_wide(&self) -> bool {
        matches!(self.encoder, ParityEncoder::Wide(_))
    }

    /// Emit a data shard immediately, followed by any parity generated for the completed group.
    /// Use millisecond timestamps from the same clock for all datagrams in this session.
    pub fn push(&mut self, now_ms: u64, datagram: &[u8]) -> io::Result<Encoded> {
        let data = self.push_data(now_ms, datagram)?;
        let mut parity = Vec::with_capacity(self.pending_parity());
        while let Some(packet) = self.next_parity() {
            parity.push(packet);
        }
        Ok(Encoded { data, parity })
    }

    pub(crate) fn pending_parity(&self) -> usize {
        match &self.encoder {
            ParityEncoder::Standard { ready, .. } => ready.len(),
            ParityEncoder::Wide(encoder) => encoder.pending(),
        }
    }

    pub(crate) fn next_parity(&mut self) -> Option<Vec<u8>> {
        match &mut self.encoder {
            ParityEncoder::Standard { ready, .. } => ready.next(),
            ParityEncoder::Wide(encoder) => encoder.next_parity(),
        }
    }

    // Drain pending parity before pushing the next datagram.
    pub(crate) fn push_data(&mut self, now_ms: u64, datagram: &[u8]) -> io::Result<Vec<u8>> {
        debug_assert_eq!(self.pending_parity(), 0);
        if datagram.len() > self.datagram_limit || !valid_datagram(datagram) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid KCP FEC datagram size",
            ));
        }

        let data = data_packet(self.next_sequence, datagram);
        self.next_sequence = (self.next_sequence + 1) % self.sequence_limit;
        match &mut self.encoder {
            ParityEncoder::Standard { pending, .. } => pending.push(datagram.to_vec()),
            ParityEncoder::Wide(encoder) => encoder.push(datagram),
        }
        self.group_count += 1;
        let previous_at = self.previous_at.replace(now_ms);
        if self.group_count == self.data_shards {
            self.finish_group(
                previous_at.is_some_and(|previous| {
                    now_ms.saturating_sub(previous) < MAX_ENCODE_LATENCY_MS
                }),
            )?;
        }
        Ok(data)
    }

    fn finish_group(&mut self, continuous: bool) -> io::Result<()> {
        let first_parity = self.next_sequence;
        self.next_sequence = (first_parity + self.parity_shards) % self.sequence_limit;

        self.group_count = 0;
        match &mut self.encoder {
            ParityEncoder::Standard {
                codec,
                pending,
                ready,
            } => {
                let parity = if continuous {
                    let datagrams: Vec<_> = pending.iter().map(Vec::as_slice).collect();
                    codec.encode_parity(first_parity, &datagrams)
                } else {
                    Ok(Vec::new())
                };
                pending.clear();
                *ready = parity?.into_iter();
            }
            ParityEncoder::Wide(encoder) => encoder.finish(first_parity, continuous),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::Packet;
    use super::Sender;
    use crate::wire::{Command, Segment};

    #[test]
    fn wraps_after_the_last_aligned_group_even_when_parity_is_skipped() {
        let mut datagram = Vec::new();
        Segment {
            conversation: 0xf172_a93c,
            command: Command::Ack,
            fragment: 0,
            receiving_window: 32,
            timestamp: 2,
            sequence: 0,
            unacknowledged: 1,
            payload: &[],
        }
        .encode(&mut datagram)
        .unwrap();

        for gap in [499, 500] {
            let mut sender = Sender::new(3, 2).unwrap();
            let final_group = sender.sequence_limit - 5;
            sender.next_sequence = final_group;
            for (index, now) in [0, 10, 10 + gap].into_iter().enumerate() {
                let encoded = sender.push(now, &datagram).unwrap();
                assert_eq!(
                    Packet::decode(&encoded.data).unwrap().sequence,
                    final_group + index as u32
                );
                let parity_sequences: Vec<_> = encoded
                    .parity
                    .iter()
                    .map(|packet| Packet::decode(packet).unwrap().sequence)
                    .collect();
                if index == 2 && gap < 500 {
                    assert_eq!(parity_sequences, [final_group + 3, final_group + 4]);
                } else {
                    assert!(parity_sequences.is_empty());
                }
            }
            let wrapped = sender.push(11 + gap, &datagram).unwrap();
            assert_eq!(Packet::decode(&wrapped.data).unwrap().sequence, 0);
        }
    }

    #[test]
    fn wide_sender_bounds_shards_and_reserves_parity_through_sequence_wrap() {
        assert_eq!(
            Sender::new(65_536, 1).err().unwrap().kind(),
            std::io::ErrorKind::InvalidInput
        );
        for width in [128, 129] {
            let mut datagram = Vec::new();
            Segment {
                conversation: 0xf172_a93c,
                command: Command::Push,
                fragment: 0,
                receiving_window: 32,
                timestamp: 2,
                sequence: 0,
                unacknowledged: 1,
                payload: &vec![55; width - 26],
            }
            .encode(&mut datagram)
            .unwrap();
            let mut sender = Sender::new(254, 3).unwrap();
            let final_group = sender.sequence_limit - 257;
            sender.next_sequence = final_group;
            for index in 0..254 {
                let encoded = sender.push(index.into(), &datagram).unwrap();
                assert_eq!(
                    Packet::decode(&encoded.data).unwrap().sequence,
                    final_group + index
                );
                let sequences: Vec<_> = encoded
                    .parity
                    .iter()
                    .map(|packet| Packet::decode(packet).unwrap().sequence)
                    .collect();
                if index == 253 && width == 128 {
                    assert_eq!(
                        sequences,
                        [final_group + 254, final_group + 255, final_group + 256]
                    );
                } else {
                    assert!(sequences.is_empty());
                }
            }
            let wrapped = sender.push(254, &datagram).unwrap();
            assert_eq!(Packet::decode(&wrapped.data).unwrap().sequence, 0);
        }
    }
}
