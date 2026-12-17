// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! IP header validation and the IPv6 extension chain shared by NDP and MLD.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(super) fn u16_at(data: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([data[offset], data[offset + 1]])
}

pub(super) fn ipv4_at(data: &[u8], offset: usize) -> Ipv4Addr {
    Ipv4Addr::new(
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    )
}

pub(super) fn ipv6_at(data: &[u8], offset: usize) -> Ipv6Addr {
    let mut address = [0; 16];
    address.copy_from_slice(&data[offset..offset + 16]);
    Ipv6Addr::from(address)
}

pub(super) fn endpoints(packet: &[u8], mtu: u32) -> Result<(IpAddr, IpAddr), String> {
    if packet.len() < 20 {
        return Err("short IP packet".into());
    }
    if mtu != 0 && packet.len() > mtu as usize {
        return Err(format!(
            "IP packet length {} exceeds ZeroTier MTU {mtu}",
            packet.len()
        ));
    }
    match packet[0] >> 4 {
        4 => {
            let header_len = usize::from(packet[0] & 15) * 4;
            if !(20..=packet.len()).contains(&header_len) {
                return Err("invalid IPv4 header length".into());
            }
            if usize::from(u16_at(packet, 2)) != packet.len() {
                return Err("invalid IPv4 packet length".into());
            }
            Ok((ipv4_at(packet, 12).into(), ipv4_at(packet, 16).into()))
        }
        6 => {
            if packet.len() < 40 {
                return Err("short IPv6 packet".into());
            }
            if usize::from(u16_at(packet, 4)) != packet.len() - 40 {
                return Err("invalid IPv6 packet length".into());
            }
            Ok((ipv6_at(packet, 8).into(), ipv6_at(packet, 24).into()))
        }
        _ => Err("unsupported IP version".into()),
    }
}

pub(super) struct IcmpV6<'a> {
    pub source: Ipv6Addr,
    pub destination: Ipv6Addr,
    pub payload: &'a [u8],
    pub fragmented: bool,
}

impl<'a> IcmpV6<'a> {
    /// Restrict parsing to the IPv6 payload. Padded Ethernet bytes outside
    /// that length do not form an extension header or an ICMP message.
    pub fn parse(packet: &'a [u8]) -> Option<Self> {
        if packet.len() < 40 || packet[0] >> 4 != 6 {
            return None;
        }
        let mut rest = packet.get(40..40 + usize::from(u16_at(packet, 4)))?;
        let mut next = packet[6];
        let mut fragmented = false;
        let mut first = true;
        loop {
            match next {
                58 => {
                    return Some(Self {
                        source: ipv6_at(packet, 8),
                        destination: ipv6_at(packet, 24),
                        payload: rest,
                        fragmented,
                    });
                }
                0 | 43 | 60 | 135 => {
                    if next == 0 && !first {
                        return None;
                    }
                    let size = 8 * (1 + usize::from(*rest.get(1)?));
                    let header = rest.get(..size)?;
                    if matches!(next, 0 | 60) && !valid_options(&header[2..])
                        || next == 43 && header[3] != 0
                    {
                        return None;
                    }
                    next = header[0];
                    rest = &rest[size..];
                }
                44 => {
                    if fragmented || rest.len() < 8 || u16_at(rest, 2) & 0xfff9 != 0 {
                        return None;
                    }
                    fragmented = true;
                    next = rest[0];
                    rest = &rest[8..];
                }
                _ => return None,
            }
            first = false;
        }
    }
}

fn valid_options(mut data: &[u8]) -> bool {
    while let Some((&kind, tail)) = data.split_first() {
        if kind == 0 {
            data = tail;
            continue;
        }
        let Some((&len, body)) = tail.split_first() else {
            return false;
        };
        if kind >> 6 != 0 || usize::from(len) > body.len() {
            return false;
        }
        data = &body[usize::from(len)..];
    }
    true
}

fn add_words(bytes: &[u8]) -> u32 {
    let (words, remainder) = bytes.as_chunks::<2>();
    let mut total = words
        .iter()
        .map(|&word| u32::from(u16::from_be_bytes(word)))
        .sum::<u32>();
    if let [last] = remainder {
        total += u32::from(*last) << 8;
    }
    total
}

pub(super) fn checksum(bytes: &[u8]) -> u16 {
    finish(add_words(bytes))
}

fn finish(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub(super) fn icmpv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, icmp: &[u8]) -> u16 {
    // All callers have already bounded the payload by the IPv6 length.
    finish(
        add_words(&src.octets())
            + add_words(&dst.octets())
            + icmp.len() as u32
            + 58
            + add_words(icmp),
    )
}
