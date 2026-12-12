use std::io;
use std::mem::size_of;

use reed_solomon_simd::{
    engine::DefaultEngine,
    rate::{HighRateEncoder, RateEncoder},
};

use super::{HEADER_LEN, MAX_DATA_DATAGRAM, MAX_SEND_SHARDS, PARITY, SIZE_LEN, packet_header};
const SHARD_ALIGNMENT: usize = 64;
const MAX_SHARD_BODY: usize = aligned_body(MAX_DATA_DATAGRAM);
const VECTOR_BYTES: usize = size_of::<Vec<u8>>();
const SLICE_BYTES: usize = size_of::<&[u8]>();
const STAGED_SHARDS_BUDGET: usize =
    MAX_SEND_SHARDS * (MAX_DATA_DATAGRAM + VECTOR_BYTES + SLICE_BYTES);
const CODEC_WORK_BUDGET: usize = (MAX_SEND_SHARDS + 1) * MAX_SHARD_BODY;

const fn aligned_body(datagram_limit: usize) -> usize {
    (datagram_limit + SIZE_LEN) / SHARD_ALIGNMENT * SHARD_ALIGNMENT
}

pub(super) struct WideEncoder {
    data_shards: usize,
    parity_shards: usize,
    encoder: Option<HighRateEncoder<DefaultEngine>>,
}

impl WideEncoder {
    pub(super) fn new(data_shards: usize, parity_shards: usize) -> io::Result<Self> {
        if !HighRateEncoder::<DefaultEngine>::supports(data_shards, parity_shards) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid wide KCP FEC shard counts",
            ));
        }
        Ok(Self {
            data_shards,
            parity_shards,
            encoder: None,
        })
    }

    pub(super) fn within_budget(
        data_shards: usize,
        parity_shards: usize,
        datagram_limit: usize,
    ) -> bool {
        let body = aligned_body(datagram_limit);
        if body == 0
            || parity_shards >= MAX_SEND_SHARDS
            || !HighRateEncoder::<DefaultEngine>::supports(data_shards, parity_shards)
        {
            return false;
        }

        // The high-rate encoder rounds its work to a multiple of the parity chunk.
        let chunk = parity_shards.next_power_of_two();
        let work = data_shards.next_multiple_of(chunk);
        let scratch = (work + 1) * body;
        let staged_data = data_shards * (datagram_limit + VECTOR_BYTES + SLICE_BYTES);
        let staged_parity = parity_shards * (HEADER_LEN + body + VECTOR_BYTES);
        scratch <= CODEC_WORK_BUDGET && staged_data + staged_parity <= STAGED_SHARDS_BUDGET
    }

    pub(super) fn encode_parity(
        &mut self,
        first_sequence: u32,
        datagrams: &[&[u8]],
    ) -> io::Result<Vec<Vec<u8>>> {
        let size = datagrams.iter().map(|data| data.len()).max().unwrap() + SIZE_LEN;
        // Go reserves the sequence numbers when Leopard rejects this group width.
        if !size.is_multiple_of(SHARD_ALIGNMENT) {
            return Ok(Vec::new());
        }
        let encoder = match &mut self.encoder {
            Some(encoder) => {
                encoder
                    .reset(self.data_shards, self.parity_shards, size)
                    .map_err(io::Error::other)?;
                encoder
            }
            slot => slot.insert(
                HighRateEncoder::new(
                    self.data_shards,
                    self.parity_shards,
                    size,
                    DefaultEngine::new(),
                    None,
                )
                .map_err(io::Error::other)?,
            ),
        };
        let mut shard = vec![0; size];
        for datagram in datagrams {
            let used = datagram.len() + SIZE_LEN;
            shard[..SIZE_LEN].copy_from_slice(&(used as u16).to_le_bytes());
            shard[SIZE_LEN..used].copy_from_slice(datagram);
            shard[used..].fill(0);
            encoder
                .add_original_shard(&shard)
                .map_err(io::Error::other)?;
        }
        let recovery = encoder.encode().map_err(io::Error::other)?;
        Ok(recovery
            .recovery_iter()
            .enumerate()
            .map(|(index, shard)| {
                let mut packet = packet_header(first_sequence + index as u32, PARITY, shard.len());
                packet.extend_from_slice(shard);
                packet
            })
            .collect())
    }
}
