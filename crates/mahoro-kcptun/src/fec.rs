//! Kcptun Reed–Solomon groups before UDP envelope encoding.

use std::io;

use reed_solomon_erasure::galois_8::ReedSolomon;

use crate::wire;

mod autotune;
mod receive;
mod send;
mod wide;
pub use receive::Receiver;
pub use send::{Encoded, Sender};

const HEADER_LEN: usize = 6;
const SIZE_LEN: usize = 2;
pub const DATA_OVERHEAD: u16 = (HEADER_LEN + SIZE_LEN) as u16;
/// The pinned Reed-Solomon constructor accepts at most one GF(2¹⁶) field.
pub const MAX_SEND_SHARDS: usize = reed_solomon_simd::engine::GF_ORDER;
const MAX_DATAGRAM: usize = 1500;
const MAX_DATA_DATAGRAM: usize = MAX_DATAGRAM - DATA_OVERHEAD as usize;
const MAX_SHARDS: usize = 256;
const DATA: u16 = 0xf1;
const PARITY: u16 = 0xf2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Shard<'a> {
    Data(&'a [u8]),
    Parity(&'a [u8]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Packet<'a> {
    pub sequence: u32,
    pub shard: Shard<'a>,
}

impl<'a> Packet<'a> {
    pub fn decode(wire: &'a [u8]) -> Option<Self> {
        if wire.len() > MAX_DATAGRAM {
            return None;
        }
        let (header, body) = wire.split_first_chunk::<HEADER_LEN>()?;
        if body.len() < SIZE_LEN + wire::HEADER_LEN {
            return None;
        }
        let sequence = u32::from_le_bytes(*header.first_chunk()?);
        let shard = match u16::from_le_bytes([header[4], header[5]]) {
            DATA => {
                let datagram = data_datagram(body)?;
                if datagram.len() + SIZE_LEN != body.len() {
                    return None;
                }
                Shard::Data(datagram)
            }
            PARITY => Shard::Parity(body),
            _ => return None,
        };
        Some(Self { sequence, shard })
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct Recovered {
    pub sequence: u32,
    pub datagram: Vec<u8>,
}

pub struct GroupCodec {
    code: ReedSolomon,
    shards: u32,
    sequence_limit: u32,
}

impl GroupCodec {
    pub fn new(data_shards: usize, parity_shards: usize) -> io::Result<Self> {
        let total = data_shards
            .checked_add(parity_shards)
            .filter(|&count| count <= MAX_SHARDS && data_shards > 0 && parity_shards > 0)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid standard KCP FEC shard counts",
                )
            })?;
        let code = ReedSolomon::new(data_shards, parity_shards).map_err(io::Error::other)?;
        let shards = total as u32;
        Ok(Self {
            code,
            shards,
            sequence_limit: u32::MAX / shards * shards,
        })
    }

    /// Encode a complete group of KCP datagrams at an aligned shard sequence.
    pub fn encode(&self, first_sequence: u32, datagrams: &[&[u8]]) -> io::Result<Vec<Vec<u8>>> {
        if first_sequence >= self.sequence_limit
            || !first_sequence.is_multiple_of(self.shards)
            || datagrams.len() != self.code.data_shard_count()
            || datagrams.iter().any(|datagram| !valid_datagram(datagram))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid KCP FEC data group",
            ));
        }

        let mut packets: Vec<_> = datagrams
            .iter()
            .enumerate()
            .map(|(index, datagram)| data_packet(first_sequence + index as u32, datagram))
            .collect();
        packets.extend(self.encode_parity(first_sequence + datagrams.len() as u32, datagrams)?);
        Ok(packets)
    }

    fn encode_parity(&self, first_sequence: u32, datagrams: &[&[u8]]) -> io::Result<Vec<Vec<u8>>> {
        let size = datagrams
            .iter()
            .map(|datagram| datagram.len())
            .max()
            .unwrap()
            + SIZE_LEN;
        let mut shards = vec![vec![0; size]; self.shards as usize];
        for (datagram, shard) in datagrams.iter().zip(&mut shards) {
            let size = (datagram.len() + SIZE_LEN) as u16;
            shard[..SIZE_LEN].copy_from_slice(&size.to_le_bytes());
            shard[SIZE_LEN..usize::from(size)].copy_from_slice(datagram);
        }
        self.code.encode(&mut shards).map_err(io::Error::other)?;

        Ok(shards
            .iter()
            .skip(datagrams.len())
            .enumerate()
            .map(|(index, shard)| {
                let mut packet = packet_header(first_sequence + index as u32, PARITY, shard.len());
                packet.extend_from_slice(shard);
                packet
            })
            .collect())
    }

    /// Recover only the missing KCP datagrams from one group of received packets.
    pub fn recover(&self, packets: &[&[u8]]) -> io::Result<Vec<Recovered>> {
        let data_shards = self.code.data_shard_count();
        let mut group = None;
        let mut slots = vec![None; self.shards as usize];
        for packet in packets {
            let decoded = Packet::decode(packet).ok_or_else(invalid_group)?;
            let index = decoded.sequence % self.shards;
            let first_sequence = decoded.sequence - index;
            if decoded.sequence >= self.sequence_limit
                || *group.get_or_insert(first_sequence) != first_sequence
                || (matches!(decoded.shard, Shard::Data(_)) != (index < data_shards as u32))
            {
                return Err(invalid_group());
            }
            slots[index as usize].get_or_insert(&packet[HEADER_LEN..]);
        }
        let missing: Vec<_> = (0..data_shards)
            .filter(|&index| slots[index].is_none())
            .collect();
        if missing.is_empty() {
            return Ok(Vec::new());
        }
        let first_sequence = group.ok_or_else(invalid_group)?;
        let size = slots
            .iter()
            .flatten()
            .map(|shard| shard.len())
            .max()
            .ok_or_else(invalid_group)?;
        let mut shards: Vec<_> = slots
            .into_iter()
            .map(|shard| {
                shard.map(|bytes| {
                    let mut padded = bytes.to_vec();
                    padded.resize(size, 0);
                    padded
                })
            })
            .collect();
        self.code
            .reconstruct_data(&mut shards)
            .map_err(io::Error::other)?;
        missing
            .into_iter()
            .map(|index| {
                let datagram = shards[index]
                    .as_deref()
                    .and_then(data_datagram)
                    .ok_or_else(invalid_group)?;
                Ok(Recovered {
                    sequence: first_sequence + index as u32,
                    datagram: datagram.to_vec(),
                })
            })
            .collect()
    }
}

fn valid_datagram(datagram: &[u8]) -> bool {
    (wire::HEADER_LEN..=MAX_DATA_DATAGRAM).contains(&datagram.len())
}

fn packet_header(sequence: u32, kind: u16, body_size: usize) -> Vec<u8> {
    let mut packet = Vec::with_capacity(HEADER_LEN + body_size);
    packet.extend_from_slice(&sequence.to_le_bytes());
    packet.extend_from_slice(&kind.to_le_bytes());
    packet
}

fn data_packet(sequence: u32, datagram: &[u8]) -> Vec<u8> {
    let size = datagram.len() + SIZE_LEN;
    let mut packet = packet_header(sequence, DATA, size);
    packet.extend_from_slice(&(size as u16).to_le_bytes());
    packet.extend_from_slice(datagram);
    packet
}

fn data_datagram(body: &[u8]) -> Option<&[u8]> {
    let size = usize::from(u16::from_le_bytes(*body.first_chunk()?));
    if size < SIZE_LEN + wire::HEADER_LEN {
        return None;
    }
    body.get(SIZE_LEN..size)
}

fn invalid_group() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid KCP FEC group")
}
