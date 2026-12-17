// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Bounded packet fragmentation. Piece zero owns the receive path and timestamp.

use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

use crate::{
    Result, address_bytes,
    packet::{FRAGMENT_HEADER, INVALID, MAX_SIZE, MIN_SIZE},
};

pub const ANY_SOCKET: i64 = -1;
const EXPIRATION: Duration = Duration::from_secs(5);
const ASSEMBLIES: usize = 32;
const PIECES: usize = 7;

#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Path {
    pub socket: i64,
    pub remote: SocketAddr,
}

#[derive(Debug, Clone)]
pub struct WirePacket {
    pub path: Path,
    pub data: Vec<u8>,
    pub received_at: Instant,
}

pub fn split(mut packet: Vec<u8>, mtu: usize) -> Result<Vec<Vec<u8>>> {
    if mtu < MIN_SIZE || !(MIN_SIZE..=MAX_SIZE).contains(&packet.len()) {
        return Err(INVALID.to_owned());
    }
    if packet.len() <= mtu {
        return Ok(vec![packet]);
    }
    let capacity = mtu - FRAGMENT_HEADER;
    let total = 1 + (packet.len() - mtu).div_ceil(capacity);
    if total > PIECES {
        return Err(INVALID.to_owned());
    }
    let mut wire = Vec::with_capacity(total);
    wire.push(Vec::new());
    for (index, body) in packet[mtu..].chunks(capacity).enumerate() {
        let mut piece = Vec::with_capacity(FRAGMENT_HEADER + body.len());
        piece.extend_from_slice(&packet[..13]);
        piece.extend_from_slice(&[0xff, ((total << 4) | (index + 1)) as u8, 0]);
        piece.extend_from_slice(body);
        wire.push(piece);
    }
    packet.truncate(mtu);
    wire[0] = packet;
    Ok(wire)
}

struct Assembly {
    id: u64,
    created_at: Instant,
    total: usize,
    used: usize,
    origin: Option<(Path, Instant)>,
    pieces: [Option<Box<[u8]>>; PIECES],
}

impl Assembly {
    fn start(id: u64, now: Instant) -> Self {
        Self {
            id,
            created_at: now,
            total: 0,
            used: 0,
            origin: None,
            pieces: Default::default(),
        }
    }
}

#[derive(Default)]
pub struct Reassembler {
    // The Go engine evicts in insertion order, including an empty slot after
    // a successful assembly. Allocate storage only for outstanding fragments.
    slots: [Option<Box<Assembly>>; ASSEMBLIES],
    cursor: usize,
}

impl Reassembler {
    pub fn expire(&mut self, now: Instant) {
        for slot in &mut self.slots {
            if slot
                .as_ref()
                .is_some_and(|state| now.saturating_duration_since(state.created_at) > EXPIRATION)
            {
                *slot = None;
            }
        }
    }

    pub fn accept(
        &mut self,
        address: u64,
        path: Path,
        data: Vec<u8>,
        now: Instant,
    ) -> Result<Option<WirePacket>> {
        if data.len() > MAX_SIZE {
            return Err(INVALID.to_owned());
        }
        let (number, total, body) = if data.len() > FRAGMENT_HEADER && data[13] == 0xff {
            let total = usize::from(data[14] >> 4);
            let number = usize::from(data[14] & 0x0f);
            if !(2..=PIECES).contains(&total) || !(1..total).contains(&number) {
                return Err(INVALID.to_owned());
            }
            (number, total, &data[FRAGMENT_HEADER..])
        } else {
            if data.len() < MIN_SIZE {
                return Err(INVALID.to_owned());
            }
            if data[18] & 0x40 == 0 {
                return Ok(Some(WirePacket {
                    path,
                    data,
                    received_at: now,
                }));
            }
            if data[13..18] == address_bytes(address) {
                return Err(INVALID.to_owned());
            }
            (0, 0, data.as_slice())
        };
        if data[8..13] != address_bytes(address) {
            return Err(INVALID.to_owned());
        }
        let id = u64::from_be_bytes(data[..8].try_into().unwrap());
        let index = self
            .slots
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|state| state.id == id))
            .unwrap_or_else(|| {
                let index = self.cursor;
                self.cursor = (self.cursor + 1) % ASSEMBLIES;
                self.slots[index] = Some(Box::new(Assembly::start(id, now)));
                index
            });
        let slot = &mut self.slots[index];
        let state = slot.as_mut().unwrap();
        if total != 0 && state.total != 0 && state.total != total {
            return Err(INVALID.to_owned());
        }
        if state.pieces[number].is_some() {
            return Ok(None);
        }
        if body.len() > MAX_SIZE - state.used {
            *slot = None;
            return Err(INVALID.to_owned());
        }
        if number == 0 {
            state.origin = Some((path, now));
        } else {
            state.total = total;
        }
        state.used += body.len();
        state.pieces[number] = Some(body.into());
        if state.total == 0 || state.pieces[..state.total].iter().any(Option::is_none) {
            return Ok(None);
        }
        let state = slot.take().unwrap();
        let (path, received_at) = state.origin.unwrap();
        let mut data = Vec::with_capacity(state.used);
        for piece in state.pieces[..state.total].iter().flatten() {
            data.extend_from_slice(piece);
        }
        Ok(Some(WirePacket {
            path,
            data,
            received_at,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{Packet, verb};

    fn wire(id: u64) -> Vec<Vec<u8>> {
        let mut packet = Packet::new(42, 91, verb::FRAME, &[0; 1430]).unwrap();
        packet.set_id(id);
        packet.set_fragmented(true);
        split(packet.into_bytes(), 730).unwrap()
    }

    #[test]
    fn duplicate_and_out_of_order_fragments_preserve_head_metadata() {
        let path = Path {
            socket: 3,
            remote: "127.0.0.1:5001".parse().unwrap(),
        };
        let other = Path {
            socket: 8,
            remote: "[::1]:5002".parse().unwrap(),
        };
        let now = Instant::now();
        let mut receiver = Reassembler::default();
        let pieces = wire(1);
        for i in [2, 2, 0, 0] {
            let result = receiver.accept(
                42,
                if i == 0 { path } else { other },
                pieces[i].clone(),
                now,
            );
            assert!(result.unwrap().is_none());
        }
        let result = receiver
            .accept(42, other, pieces[1].clone(), now + Duration::from_secs(1))
            .unwrap()
            .unwrap();
        assert_eq!(result.path, path);
        assert_eq!(result.received_at, now);
        assert_eq!(result.data.len(), 1458);
        assert!(receiver.slots.iter().all(Option::is_none));
    }

    #[test]
    fn slot_pressure_and_timeout_bound_incomplete_assemblies() {
        let path = Path {
            socket: 3,
            remote: "127.0.0.1:5001".parse().unwrap(),
        };
        let mut receiver = Reassembler::default();
        let now = Instant::now();
        for id in 0..=32 {
            let mut pieces = wire(id);
            receiver.accept(42, path, pieces.remove(0), now).unwrap();
        }
        assert_eq!(receiver.slots[0].as_ref().unwrap().id, 32);
        receiver.expire(now + EXPIRATION);
        assert!(receiver.slots.iter().all(Option::is_some));
        receiver.expire(now + EXPIRATION + Duration::from_nanos(1));
        assert!(receiver.slots.iter().all(Option::is_none));
        assert!(split(vec![0; MAX_SIZE], 510).is_err());
    }
}
