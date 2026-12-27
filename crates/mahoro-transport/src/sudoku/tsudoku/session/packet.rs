//! Native UDP packet framing, fragmentation, and reassembly for Sudoku v2 (`tsudoku`).

use std::collections::HashMap;
use std::io;
use std::sync::Mutex;

use super::super::codec::{DatagramEncoder, DatagramsCodec, Dir, Keys, Layout};

/// Maximum wire datagram length so native UDP packets avoid IP fragmentation.
pub const MAX_PACKET: usize = 1400;

const MAX_FRAGS: usize = 15;
const MAX_PENDING: usize = 32;
const MAX_SPARE: usize = 8;

/// Frames and reassembles datagrams for one native UDP session.
///
/// Encoding and decoding use independent internal locks so send and receive paths
/// can run concurrently without contention.
pub struct Packets {
    tx: Mutex<TxState>,
    rx: Mutex<RxState>,
}

struct TxState {
    enc: DatagramEncoder,
    room: usize,
    id: u16,
    plain: Vec<u8>,
    out: Vec<u8>,
}

struct RxState {
    dec: Option<DatagramsCodec>,
    pending: HashMap<u16, Partial>,
    spare: Vec<Partial>,
    secret: Option<[u8; 32]>,
}

struct Partial {
    parts: [Vec<u8>; MAX_FRAGS],
    have: u16,
    count: usize,
}

impl Partial {
    fn new(count: usize) -> Self {
        Self {
            parts: std::array::from_fn(|_| Vec::new()),
            have: 0,
            count,
        }
    }

    fn reset(&mut self, count: usize) {
        self.have = 0;
        self.count = count;
    }
}

impl Packets {
    pub(crate) fn new(keys: Keys, tx: Dir, layout: Layout, rate: f64) -> Self {
        let rate = rate.clamp(0.0, 1.0);
        let enc = DatagramsCodec::new(keys, tx, layout).encoder(rate);
        let room = (((MAX_PACKET / 5) * 4 - 7) as f64 / (1.0 + rate)) as usize;
        let dec = if tx == Dir::Down {
            Some(DatagramsCodec::new(keys, Dir::Up, layout))
        } else {
            None
        };
        Self {
            tx: Mutex::new(TxState {
                enc,
                room,
                id: 0,
                plain: Vec::new(),
                out: Vec::new(),
            }),
            rx: Mutex::new(RxState {
                dec,
                pending: HashMap::new(),
                spare: Vec::new(),
                secret: None,
            }),
        }
    }

    pub(crate) fn new_server(keys: Keys, layout: Layout, rate: f64, secret: [u8; 32]) -> Self {
        let packets = Self::new(keys, Dir::Down, layout, rate);
        packets
            .rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .secret = Some(secret);
        packets
    }

    pub(crate) fn activate_client(&self, secret: [u8; 32], keys: Keys, layout: Layout) {
        let mut rx = self
            .rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        rx.secret = Some(secret);
        rx.dec = Some(DatagramsCodec::new(keys, Dir::Down, layout));
    }

    /// Returns the 32-byte exported session secret once the handshake has completed.
    pub fn secret(&self) -> Option<[u8; 32]> {
        self.rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .secret
    }

    /// Encodes `msg` into one or more obfuscated datagrams, invoking `send` for each.
    /// Drops messages requiring more than 15 fragments.
    pub fn encode<F>(&self, msg: &[u8], mut send: F) -> io::Result<()>
    where
        F: FnMut(&[u8]) -> io::Result<()>,
    {
        let mut tx = self
            .tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let room = tx.room;
        if msg.len() < room {
            tx.plain.clear();
            tx.plain.push(0);
            tx.plain.extend_from_slice(msg);
            tx.out.clear();
            let TxState {
                enc, plain, out, ..
            } = &mut *tx;
            enc.append(out, plain);
            return send(out);
        }
        let max_piece = room.saturating_sub(3);
        if max_piece == 0 {
            return Ok(());
        }
        let n = msg.len().div_ceil(max_piece);
        if n > MAX_FRAGS {
            return Ok(());
        }
        let piece = msg.len().div_ceil(n);
        tx.id = tx.id.wrapping_add(1);
        let id = tx.id;
        for i in 0..n {
            let start = i * piece;
            let end = ((i + 1) * piece).min(msg.len());
            tx.plain.clear();
            tx.plain.push(((n as u8) << 4) | (i as u8));
            tx.plain.extend_from_slice(&id.to_be_bytes());
            tx.plain.extend_from_slice(&msg[start..end]);
            tx.out.clear();
            let TxState {
                enc, plain, out, ..
            } = &mut *tx;
            enc.append(out, plain);
            send(out)?;
        }
        Ok(())
    }

    /// Decodes a wire datagram in place in `pkt`. Returns `Some(msg)` if `pkt`
    /// completes a message.
    pub fn decode(&self, pkt: &mut [u8]) -> Option<Vec<u8>> {
        let mut rx = self
            .rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dec = rx.dec.as_ref()?;
        let n = dec.decode_in_place(pkt).ok()?;
        if n == 0 {
            return None;
        }
        let b = &pkt[..n];
        if b[0] == 0 {
            return Some(b[1..].to_vec());
        }
        let count = usize::from(b[0] >> 4);
        let idx = usize::from(b[0] & 15);
        if count < 2 || idx >= count || b.len() < 3 {
            return None;
        }
        let id = u16::from_be_bytes([b[1], b[2]]);
        let need_new = rx.pending.get(&id).is_none_or(|m| m.count != count);
        if need_new {
            drop_partial(&mut rx, id.wrapping_sub(MAX_PENDING as u16));
            if rx.pending.len() >= MAX_PENDING {
                let ids: Vec<u16> = rx.pending.keys().copied().collect();
                for old_id in ids {
                    drop_partial(&mut rx, old_id);
                }
            }
            drop_partial(&mut rx, id);
            let partial = take_partial(&mut rx, count);
            rx.pending.insert(id, partial);
        }
        let m = rx.pending.get_mut(&id)?;
        let bit = 1u16 << idx;
        if (m.have & bit) != 0 {
            return None;
        }
        m.parts[idx].clear();
        m.parts[idx].extend_from_slice(&b[3..]);
        m.have |= bit;
        let full_mask = (1u16 << count) - 1;
        if m.have != full_mask {
            return None;
        }
        let mut msg = Vec::new();
        for part in &m.parts[..count] {
            msg.extend_from_slice(part);
        }
        drop_partial(&mut rx, id);
        Some(msg)
    }
}

fn take_partial(rx: &mut RxState, count: usize) -> Partial {
    if let Some(mut m) = rx.spare.pop() {
        m.reset(count);
        m
    } else {
        Partial::new(count)
    }
}

fn drop_partial(rx: &mut RxState, id: u16) {
    if let Some(m) = rx.pending.remove(&id)
        && rx.spare.len() < MAX_SPARE
    {
        rx.spare.push(m);
    }
}
