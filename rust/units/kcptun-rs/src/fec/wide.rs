use std::io;

use reed_solomon_simd::{
    engine::DefaultEngine,
    rate::{HighRateEncoder, RateEncoder},
};

use super::{PARITY, SIZE_LEN, packet_header};

// Bound the datagrams saved while waiting for a complete wide group.
const MAX_WIDE_SHARDS: usize = 1024;
const SHARD_ALIGNMENT: usize = 64;

pub(super) struct WideEncoder {
    data_shards: usize,
    parity_shards: usize,
    encoder: Option<HighRateEncoder<DefaultEngine>>,
}

impl WideEncoder {
    pub(super) fn new(data_shards: usize, parity_shards: usize) -> io::Result<Self> {
        if data_shards.saturating_add(parity_shards) > MAX_WIDE_SHARDS
            || !HighRateEncoder::<DefaultEngine>::supports(data_shards, parity_shards)
        {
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
