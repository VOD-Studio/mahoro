// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

pub const NO_FLOW_ID: i32 = -1;

fn transport(ether_type: u16, payload: &[u8]) -> Option<(u8, &[u8])> {
    match ether_type {
        0x0800 if payload.len() >= 20 && payload[0] >> 4 == 4 => {
            let offset = usize::from(payload[0] & 15) * 4;
            if offset < 20 {
                return None;
            }
            Some((payload[9], payload.get(offset..)?))
        }
        0x86dd if payload.len() >= 40 && payload[0] >> 4 == 6 => {
            let mut protocol = payload[6];
            let mut rest = &payload[40..];
            while matches!(protocol, 0 | 43 | 60 | 135) {
                let [next, length, ..] = rest else {
                    return None;
                };
                protocol = *next;
                rest = rest.get((usize::from(*length) + 1) * 8..)?;
            }
            Some((protocol, rest))
        }
        _ => None,
    }
}

/// TCP, UDP, SCTP and UDP-Lite share the same direction-independent flow ID.
pub fn frame_flow_id(ether_type: u16, payload: &[u8]) -> i32 {
    let Some((protocol @ (6 | 17 | 132 | 136), [a, b, c, d, ..])) = transport(ether_type, payload)
    else {
        return NO_FLOW_ID;
    };
    i32::from(u16::from_be_bytes([*a, *b]) ^ u16::from_be_bytes([*c, *d]) ^ u16::from(protocol))
}

pub fn packet_flow_id(verb: u8, payload: &[u8]) -> i32 {
    let offset = match verb & 31 {
        6 => 8,
        7 => 21,
        _ => return NO_FLOW_ID,
    };
    let Some([a, b, frame @ ..]) = payload.get(offset..) else {
        return NO_FLOW_ID;
    };
    frame_flow_id(u16::from_be_bytes([*a, *b]), frame)
}

pub fn packet_network_id(verb: u8, payload: &[u8]) -> u64 {
    match (verb & 31, payload.first_chunk::<8>()) {
        (6 | 7 | 9 | 11..=14, Some(prefix)) => u64::from_be_bytes(*prefix),
        _ => 0,
    }
}
