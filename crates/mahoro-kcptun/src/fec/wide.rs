use std::ops::Range;

use reed_solomon_simd::engine::{DefaultEngine, Engine, GF_ORDER, ShardsRefMut, utils};

use super::{PARITY, SIZE_LEN, packet_header};

const LANE: usize = 64;

/// Leopard GF(2¹⁶) encodes chunks of the next power of two at or above the parity
/// count. Fold each chunk into the sum as it fills so a large data count
/// doesn't require keeping the whole group and a second copy for the codec.
pub(super) struct WideEncoder {
    parity: usize,
    chunk: usize,
    lanes: usize,
    max_size: usize,
    offset: usize,
    current: Vec<[u8; LANE]>,
    sum: Vec<[u8; LANE]>,
    engine: Option<DefaultEngine>,
    ready: Range<u32>,
    encoded_size: usize,
    encoded_lanes: usize,
}

impl WideEncoder {
    pub(super) fn new(data: usize, parity: usize, datagram_limit: usize) -> Self {
        let chunk = parity.next_power_of_two();
        // The high-rate transform indexes a field element for each original
        // and each padded parity slot. A geometry outside that field cannot
        // generate parity. The originals still carry the configured sequence.
        let lanes = if data + chunk <= GF_ORDER {
            (datagram_limit + SIZE_LEN) / LANE
        } else {
            0
        };
        Self {
            parity,
            chunk,
            lanes,
            max_size: 0,
            offset: 0,
            current: Vec::new(),
            sum: Vec::new(),
            engine: None,
            ready: 0..0,
            encoded_size: 0,
            encoded_lanes: 0,
        }
    }

    pub(super) fn push(&mut self, datagram: &[u8]) {
        let used = datagram.len() + SIZE_LEN;
        self.max_size = self.max_size.max(used);
        // No longer possible to reach an aligned maximum within this MTU.
        if self.max_size > self.lanes * LANE {
            return;
        }
        if self.current.len() == self.chunk * self.lanes {
            self.fold_chunk(self.lanes);
        }
        let start = self.current.len();
        self.current.resize(start + self.lanes, [0; LANE]);
        let body = self.current[start..].as_flattened_mut();
        body[..SIZE_LEN].copy_from_slice(&(used as u16).to_le_bytes());
        body[SIZE_LEN..used].copy_from_slice(datagram);
    }

    fn fold_chunk(&mut self, lanes: usize) {
        let count = self.current.len() / lanes;
        self.current.resize(self.chunk * lanes, [0; LANE]);
        let mut work = ShardsRefMut::new(self.chunk, lanes, &mut self.current);
        // As in the pinned Leopard encoder, offset names the first original
        // in this chunk. The skew always starts after the padded parity area.
        self.engine.get_or_insert_with(DefaultEngine::new).ifft(
            &mut work,
            0,
            self.chunk,
            count,
            self.offset + self.chunk,
        );
        if self.offset == 0 {
            std::mem::swap(&mut self.sum, &mut self.current);
        } else {
            utils::xor(&mut self.sum, &self.current);
        }
        self.offset += self.chunk;
        self.current.clear();
    }

    pub(super) fn finish(&mut self, first_sequence: u32, continuous: bool) {
        let size = std::mem::take(&mut self.max_size);
        if continuous && size.is_multiple_of(LANE) && size <= self.lanes * LANE {
            // If all originals fit in one chunk its width is now known. Avoid
            // padding thousands of parity slots to the maximum possible MTU.
            let mut lanes = self.lanes;
            if self.offset == 0 && size < lanes * LANE {
                lanes = size / LANE;
                let count = self.current.len() / self.lanes;
                for i in 1..count {
                    let start = i * self.lanes;
                    self.current.copy_within(start..start + lanes, i * lanes);
                }
                self.current.truncate(count * lanes);
            }
            self.fold_chunk(lanes);
            let mut work = ShardsRefMut::new(self.chunk, lanes, &mut self.sum);
            self.engine.get_or_insert_with(DefaultEngine::new).fft(
                &mut work,
                0,
                self.chunk,
                self.parity,
                0,
            );
            self.ready = first_sequence..first_sequence + self.parity as u32;
            self.encoded_size = size;
            self.encoded_lanes = lanes;
        } else {
            self.sum.clear();
        }
        self.current.clear();
        self.offset = 0;
    }

    pub(super) fn pending(&self) -> usize {
        self.ready.len()
    }

    pub(super) fn next_parity(&mut self) -> Option<Vec<u8>> {
        let start = (self.parity - self.ready.len()) * self.encoded_lanes;
        let sequence = self.ready.next()?;
        let mut packet = packet_header(sequence, PARITY, self.encoded_size);
        packet.extend_from_slice(&self.sum[start..].as_flattened()[..self.encoded_size]);
        if self.ready.is_empty() {
            self.sum.clear();
        }
        Some(packet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reed_solomon_simd::rate::{HighRateEncoder, RateEncoder};

    #[test]
    fn a_short_group_keeps_one_lane_per_wide_parity_slot_until_drained() {
        let mut encoder = WideEncoder::new(3, 32768, 1492);
        encoder.push(&[1; 59]);
        encoder.push(&[2; 62]);
        encoder.push(&[3; 47]);
        encoder.finish(3, true);
        assert_eq!(encoder.pending(), 32768);
        assert_eq!(encoder.sum.len(), 32768);
        for sequence in 3..32771 {
            let packet = encoder.next_parity().unwrap();
            assert_eq!(packet.len(), super::super::HEADER_LEN + LANE);
            assert_eq!(
                super::super::Packet::decode(&packet).unwrap().sequence,
                sequence
            );
        }
        assert!(encoder.sum.is_empty());
        assert_eq!(encoder.pending(), 0);
    }

    #[test]
    fn folds_in_chunks_and_clears_work_after_loss_or_unaligned_groups() {
        let (data, parity) = (259, 3);
        let mut encoder = WideEncoder::new(data, parity, 1492);
        let mut oracle =
            HighRateEncoder::new(data, parity, 64, DefaultEngine::new(), None).unwrap();
        for (iteration, (size, continuous)) in [
            (128_usize, true),
            (64, false),
            (129, true),
            (64, true),
            (1494, true),
            (1472, true),
        ]
        .into_iter()
        .enumerate()
        {
            let produce = continuous && size.is_multiple_of(LANE);
            if produce {
                oracle.reset(data, parity, size).unwrap();
            }
            for i in 0..data {
                let used = size - (i * 7 % 31);
                let mut body = vec![0; size];
                body[..SIZE_LEN].copy_from_slice(&(used as u16).to_le_bytes());
                body[SIZE_LEN..used].fill((iteration * 31 + i) as u8);
                encoder.push(&body[SIZE_LEN..used]);
                if produce {
                    oracle.add_original_shard(&body).unwrap();
                }
                assert!(encoder.current.len() <= 4 * 23);
                assert!(encoder.sum.len() <= 4 * 23);
            }
            encoder.finish(17, continuous);
            let packets: Vec<_> = std::iter::from_fn(|| encoder.next_parity()).collect();
            assert!(encoder.current.is_empty());
            assert!(encoder.sum.is_empty());
            if produce {
                assert_eq!(packets.len(), parity);
                let output = oracle.encode().unwrap();
                for (packet, expected) in packets.iter().zip(output.recovery_iter()) {
                    assert_eq!(&packet[super::super::HEADER_LEN..], expected);
                }
            } else {
                assert!(packets.is_empty());
            }
        }
    }
}
