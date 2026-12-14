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
            self.fold_chunk();
        }
        let start = self.current.len();
        self.current.resize(start + self.lanes, [0; LANE]);
        let body = self.current[start..].as_flattened_mut();
        body[..SIZE_LEN].copy_from_slice(&(used as u16).to_le_bytes());
        body[SIZE_LEN..used].copy_from_slice(datagram);
    }

    fn fold_chunk(&mut self) {
        let count = self.current.len() / self.lanes;
        self.current.resize(self.chunk * self.lanes, [0; LANE]);
        let mut work = ShardsRefMut::new(self.chunk, self.lanes, &mut self.current);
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

    pub(super) fn finish(&mut self, first_sequence: u32, continuous: bool) -> Vec<Vec<u8>> {
        let size = std::mem::take(&mut self.max_size);
        let mut packets = Vec::new();
        if continuous && size.is_multiple_of(LANE) && size <= self.lanes * LANE {
            self.fold_chunk();
            let mut work = ShardsRefMut::new(self.chunk, self.lanes, &mut self.sum);
            self.engine.get_or_insert_with(DefaultEngine::new).fft(
                &mut work,
                0,
                self.chunk,
                self.parity,
                0,
            );
            packets.reserve_exact(self.parity);
            for index in 0..self.parity {
                let mut packet = packet_header(first_sequence + index as u32, PARITY, size);
                packet.extend_from_slice(&work[index].as_flattened()[..size]);
                packets.push(packet);
            }
        }
        self.current.clear();
        self.sum.clear();
        self.offset = 0;
        packets
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reed_solomon_simd::rate::{HighRateEncoder, RateEncoder};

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
            let packets = encoder.finish(17, continuous);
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
