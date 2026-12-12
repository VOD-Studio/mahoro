use std::io;

use super::{GroupCodec, data_packet, valid_datagram};

const MAX_ENCODE_LATENCY_MS: u64 = 500;

pub struct Encoded {
    pub data: Vec<u8>,
    pub parity: Vec<Vec<u8>>,
}

/// Sequences outgoing datagrams into fixed-ratio FEC groups.
pub struct Sender {
    codec: GroupCodec,
    next_sequence: u32,
    pending: Vec<Vec<u8>>,
    previous_at: Option<u64>,
}

impl Sender {
    pub fn new(data_shards: usize, parity_shards: usize) -> io::Result<Self> {
        let codec = GroupCodec::new(data_shards, parity_shards)?;
        Ok(Self {
            codec,
            next_sequence: 0,
            pending: Vec::with_capacity(data_shards),
            previous_at: None,
        })
    }

    /// Emit a data shard immediately, followed by any parity generated for the completed group.
    /// Use millisecond timestamps from the same clock for all datagrams in this session.
    pub fn push(&mut self, now_ms: u64, datagram: &[u8]) -> io::Result<Encoded> {
        if !valid_datagram(datagram) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid KCP FEC datagram size",
            ));
        }

        let data = data_packet(self.next_sequence, datagram);
        self.next_sequence = (self.next_sequence + 1) % self.codec.sequence_limit;
        self.pending.push(datagram.to_vec());
        let previous_at = self.previous_at.replace(now_ms);
        let parity =
            if self.pending.len() == self.codec.code.data_shard_count() {
                self.finish_group(previous_at.is_some_and(|previous| {
                    now_ms.saturating_sub(previous) < MAX_ENCODE_LATENCY_MS
                }))?
            } else {
                Vec::new()
            };
        Ok(Encoded { data, parity })
    }

    fn finish_group(&mut self, continuous: bool) -> io::Result<Vec<Vec<u8>>> {
        let first_parity = self.next_sequence;
        let parity_count = self.codec.code.parity_shard_count() as u32;
        self.next_sequence = (first_parity + parity_count) % self.codec.sequence_limit;

        let parity = if continuous {
            let datagrams: Vec<_> = self.pending.iter().map(Vec::as_slice).collect();
            self.codec.encode_parity(first_parity, &datagrams)
        } else {
            Ok(Vec::new())
        };
        self.pending.clear();
        parity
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
            let final_group = sender.codec.sequence_limit - sender.codec.shards;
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
}
