//! UDP fragmentation for native relay mode (`transport/tuic/v5/frag.go`).

use std::io;

use mahoro_common::lru::ExpiringLru;
use quinn_jls::Connection;

use super::{ATYP_NONE, PACKET_OVERHEAD, Packet};
use crate::tuic::types::{Failure, send_datagram};

/// How long a partial packet waits for its next fragment (the reference's LRU age).
const FRAGMENT_AGE_SECONDS: i64 = 10;

/// `fragWriteNative`: splits the payload into datagrams of at most `frag_size` bytes.
///
/// The fragment count is truncated to a byte and fragment IDs wrap, as in the reference. Fragments
/// after the first carry no address. Returns `None` for a zero fragment size, where the
/// reference divides by zero.
#[must_use]
pub fn fragments(packet: &Packet, frag_size: usize) -> Option<Vec<Vec<u8>>> {
    if frag_size == 0 {
        return None;
    }
    let payload = &packet.data;
    let mut fragment = packet.clone();
    fragment.frag_total = payload.len().div_ceil(frag_size) as u8;
    let mut datagrams = Vec::with_capacity(payload.len().div_ceil(frag_size));
    for (index, chunk) in payload.chunks(frag_size).enumerate() {
        fragment.frag_id = index as u8;
        fragment.size = chunk.len() as u16;
        fragment.data = chunk.to_vec();
        datagrams.push(fragment.to_bytes());
        fragment.address.kind = ATYP_NONE;
    }
    Some(datagrams)
}

/// Both peers retry a rejected datagram using the QUIC path's current payload limit.
pub(in crate::tuic) async fn send_native(
    connection: &Connection,
    packet: &Packet,
    limit: usize,
) -> Result<(), Failure> {
    let result = if packet.data.len() > limit {
        send_fragments(connection, packet, limit).await
    } else {
        send_datagram(connection, packet.to_bytes()).await
    };
    match result {
        Err(Failure::TooLarge) => {
            let size = connection.max_datagram_size().unwrap_or_default();
            send_fragments(connection, packet, size.saturating_sub(PACKET_OVERHEAD)).await
        }
        result => result,
    }
}

async fn send_fragments(
    connection: &Connection,
    packet: &Packet,
    frag_size: usize,
) -> Result<(), Failure> {
    let datagrams = fragments(packet, frag_size)
        .ok_or_else(|| Failure::Other(io::Error::other("TUIC fragment size must be positive")))?;
    for datagram in datagrams {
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
