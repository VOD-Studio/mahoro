// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Network-specific virtual MAC and managed IPv6 addresses.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};

use ipnet::{IpNet, Ipv6Net};

const ADDRESS_MASK: u64 = (1 << 40) - 1;
const MAC_MASK: u64 = (1 << 48) - 1;

/// A virtual Ethernet address in host byte order.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Mac(pub u64);

impl Mac {
    pub const BROADCAST: Self = Self(MAC_MASK);

    pub const fn new(value: u64) -> Self {
        Self(value & MAC_MASK)
    }

    pub const fn as_u64(self) -> u64 {
        self.0 & MAC_MASK
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self, String> {
        let mut bytes = [0; 8];
        bytes[2..].copy_from_slice(data.get(..6).ok_or("invalid Ethernet MAC")?);
        Ok(Self(u64::from_be_bytes(bytes)))
    }

    pub fn bytes(self) -> [u8; 6] {
        let [_, _, a, b, c, d, e, f] = self.0.to_be_bytes();
        [a, b, c, d, e, f]
    }

    pub fn for_address(address: u64, network_id: u64) -> Self {
        let octet = (network_id as u8 & 0xfe) | 2;
        let octet = if octet == 0x52 { 0x32 } else { octet };
        Self((u64::from(octet) << 40) | ((address ^ network_salt(network_id)) & ADDRESS_MASK))
    }

    pub fn address(self, network_id: u64) -> u64 {
        (self.0 ^ network_salt(network_id)) & ADDRESS_MASK
    }

    pub const fn is_broadcast(self) -> bool {
        self.as_u64() == MAC_MASK
    }

    pub const fn is_multicast(self) -> bool {
        self.0 & (1 << 40) != 0
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.bytes();
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

// XOR the five network ID bytes immediately above its low octet,
// in reverse order, with the node's 40-bit address.
fn network_salt(network_id: u64) -> u64 {
    network_id.swap_bytes() >> 16
}

fn ipv6_prefix(raw: [u8; 16], bits: u8) -> IpNet {
    Ipv6Net::new(Ipv6Addr::from(raw), bits)
        .expect("fixed IPv6 prefix length")
        .into()
}

pub fn rfc4193_address(network_id: u64, address: u64) -> IpNet {
    let mut raw = [0; 16];
    raw[0] = 0xfd;
    raw[1..9].copy_from_slice(&network_id.to_be_bytes());
    raw[9..11].copy_from_slice(&[0x99, 0x93]);
    raw[11..].copy_from_slice(&address.to_be_bytes()[3..]);
    ipv6_prefix(raw, 88)
}

pub fn address_from_rfc4193(network_id: u64, ip: IpAddr) -> Option<u64> {
    let IpAddr::V6(ip) = ip else { return None };
    let raw = ip.octets();
    if raw[0] != 0xfd || raw[1..9] != network_id.to_be_bytes() || raw[9..11] != [0x99, 0x93] {
        return None;
    }
    decode_node(&raw[11..])
}

fn six_plane_id(network_id: u64) -> [u8; 4] {
    ((network_id ^ (network_id >> 32)) as u32).to_be_bytes()
}

pub fn six_plane_address(network_id: u64, address: u64) -> IpNet {
    let mut raw = [0; 16];
    raw[0] = 0xfc;
    raw[1..5].copy_from_slice(&six_plane_id(network_id));
    raw[5..10].copy_from_slice(&address.to_be_bytes()[3..]);
    raw[15] = 1;
    ipv6_prefix(raw, 40)
}

pub fn address_from_six_plane(network_id: u64, ip: IpAddr) -> Option<u64> {
    let IpAddr::V6(ip) = ip else { return None };
    let raw = ip.octets();
    if raw[0] != 0xfc || raw[1..5] != six_plane_id(network_id) {
        return None;
    }
    // The trailing 48 bits belong to the node and are not part of its ID.
    decode_node(&raw[5..10])
}

fn decode_node(bytes: &[u8]) -> Option<u64> {
    let mut raw = [0; 8];
    raw[3..].copy_from_slice(bytes);
    let node = u64::from_be_bytes(raw);
    (node != 0 && bytes[0] != 0xff).then_some(node)
}
