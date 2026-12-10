//! UDP fragmentation for native relay mode (`transport/tuic/v5/frag.go`).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use super::{ATYP_NONE, Packet};

/// How long a partial packet waits for its next fragment (the reference's LRU age).
const FRAGMENT_AGE: Duration = Duration::from_secs(10);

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

/// Reassembles fragments by packet ID (`deFragger`).
#[derive(Default)]
pub struct Defragger {
    bags: HashMap<u16, Bag>,
}

struct Bag {
    frags: Vec<Option<Packet>>,
    count: u8,
    expires: Instant,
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
        let now = Instant::now();
        self.bags.retain(|_, bag| bag.expires > now);
        let id = packet.packet_id;
        let bag = self.bags.entry(id).or_insert_with(|| Bag {
            frags: Vec::new(),
            count: 0,
            expires: now,
        });
        bag.expires = now + FRAGMENT_AGE;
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
