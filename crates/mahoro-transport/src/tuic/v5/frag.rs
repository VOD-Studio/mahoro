//! UDP fragmentation for native relay mode (`transport/tuic/v5/frag.go`).

use std::io;

use mahoro_common::lru::ExpiringLru;
use quinn_jls::Connection;

use super::{ATYP_NONE, Packet};
use crate::tuic::types::{Failure, send_datagram};

/// How long a partial packet waits for its next fragment (the reference's LRU age).
const FRAGMENT_AGE_SECONDS: i64 = 10;

/// `fragWriteNative`: splits the payload into chunks of at most `frag_size` bytes.
/// Returns `None` for a zero size or a count that cannot fit in `FRAG_TOTAL`.
#[must_use]
pub fn fragments(packet: &Packet, frag_size: usize) -> Option<Vec<Vec<u8>>> {
    Some(datagrams(packet, frag_size).ok()?.collect())
}

// Validate the whole plan before encoding even the first fragment. A wrapped
// count of zero or one would make the receiver deliver each chunk separately.
fn datagrams(packet: &Packet, frag_size: usize) -> io::Result<impl Iterator<Item = Vec<u8>>> {
    if frag_size == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUIC fragment size must be positive",
        ));
    }
    let count = packet.data.len().div_ceil(frag_size);
    let total = u8::try_from(count).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("TUIC packet requires {count} fragments (maximum 255)"),
        )
    })?;
    Ok((0..total)
        .zip(packet.data.chunks(frag_size))
        .map(move |(id, chunk)| {
            let header = if id == 0 {
                packet.header_len()
            } else {
                Packet::FIXED_HEADER + 1
            };
            let mut out = Vec::with_capacity(header + chunk.len());
            packet.encode_fixed_header(&mut out, total, id, chunk.len() as u16);
            if id == 0 {
                packet.address.encode(&mut out);
            } else {
                out.push(ATYP_NONE);
            }
            out.extend_from_slice(chunk);
            out
        }))
}

/// Both peers retry a rejected first datagram using the QUIC path's current payload limit.
pub(in crate::tuic) async fn send_native(
    connection: &Connection,
    packet: &Packet,
    limit: usize,
) -> Result<(), Failure> {
    let mut parts = if packet.data.len() > limit {
        Some(datagrams(packet, limit).map_err(Failure::Other)?)
    } else {
        None
    };
    let first = parts
        .as_mut()
        .and_then(Iterator::next)
        .unwrap_or_else(|| packet.to_bytes());
    match send_datagram(connection, first).await {
        Err(Failure::TooLarge) => {
            // Only the first fragment carries the address. Its encoded header
            // bounds every fragment, including the two-byte payload size.
            let path = connection.max_datagram_size().unwrap_or_default();
            let size = limit.min(path.saturating_sub(packet.header_len()));
            parts = Some(datagrams(packet, size).map_err(Failure::Other)?);
        }
        result => result?,
    }
    // Never restart with a different layout after a fragment has been accepted.
    for datagram in parts.into_iter().flatten() {
        send_datagram(connection, datagram).await?;
    }
    Ok(())
}

/// Reassembles fragments by packet ID (`deFragger`).
pub struct Defragger {
    bags: ExpiringLru<u16, Bag>,
}

#[derive(Default)]
struct Bag {
    frags: Vec<Option<Packet>>,
    count: u8,
}

impl Default for Defragger {
    fn default() -> Self {
        Self {
            bags: ExpiringLru::new(None, FRAGMENT_AGE_SECONDS, true),
        }
    }
}

impl Defragger {
    /// Returns a whole packet once every fragment has arrived. Single-fragment packets pass through
    /// unchanged, and a different fragment count for a known packet ID starts it over.
    pub fn feed(&mut self, packet: Packet) -> Option<Packet> {
        if packet.frag_total <= 1 {
            return Some(packet);
        }
        if packet.frag_id >= packet.frag_total {
            return None;
        }
        let id = packet.packet_id;
        let bag = self.bags.get_or_insert_with(id, Bag::default);
        let total = usize::from(packet.frag_total);
        let index = usize::from(packet.frag_id);
        if total != bag.frags.len() {
            bag.frags = vec![None; total];
            bag.count = 1;
            bag.frags[index] = Some(packet);
            return None;
        }
        if bag.frags[index].is_some() {
            return None;
        }
        bag.frags[index] = Some(packet);
        bag.count += 1;
        if usize::from(bag.count) != total {
            return None;
        }
        let bag = self.bags.remove(&id)?;
        let mut frags = bag.frags.into_iter().flatten();
        let mut whole = frags.next()?;
        for frag in frags {
            whole.data.extend_from_slice(&frag.data);
        }
        whole.size = whole.data.len() as u16;
        whole.frag_id = 0;
        whole.frag_total = 1;
        Some(whole)
    }
}
