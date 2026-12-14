// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! IPv6 neighbor discovery and duplicate address detection.

use std::net::{IpAddr, Ipv6Addr};

use crate::groups::solicited_node;
use crate::packet::{IcmpV6, icmpv6_checksum, ipv6_at};
use crate::{ETHERTYPE_IPV6, Frame, FrameSender, Link, Mac};

const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
const NS: u8 = 135;
const NA: u8 = 136;
const OVERRIDE: u8 = 0x20;
const SOLICITED: u8 = 0x40;

fn group_mac(addr: Ipv6Addr) -> Mac {
    Mac(0x3333_0000_0000 | u64::from(addr.to_bits() as u32))
}

fn valid_unicast(addr: Ipv6Addr) -> bool {
    let ip = IpAddr::from(addr).to_canonical();
    !ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback()
}

/// Return None for malformed options. Otherwise indicate whether the unique
/// link-layer option was present and agreed with the Ethernet source.
fn mac_option(mut data: &[u8], wanted: u8, expected: Mac) -> Option<bool> {
    let mut present = false;
    while !data.is_empty() {
        let length = usize::from(*data.get(1)?) * 8;
        if length == 0 || length > data.len() {
            return None;
        }
        if data[0] == wanted {
            if present
                || length != 8
                || expected.as_u64() == 0
                || expected.is_multicast()
                || data[2..8] != expected.bytes()
            {
                return None;
            }
            present = true;
        }
        data = &data[length..];
    }
    Some(present)
}

impl Link {
    pub(super) fn solicit(&self, local: Ipv6Addr, target: Ipv6Addr, unicast: Option<Mac>) -> Frame {
        let destination = if unicast.is_some() {
            target
        } else {
            solicited_node(target)
        };
        self.neighbor_message(
            local,
            destination,
            target,
            unicast.unwrap_or_else(|| group_mac(destination)),
            NS,
            0,
        )
    }

    fn advertise(&self, target: Ipv6Addr, requester: Ipv6Addr, mac: Mac) -> Frame {
        if requester.is_unspecified() {
            self.neighbor_message(
                target,
                ALL_NODES,
                target,
                group_mac(ALL_NODES),
                NA,
                OVERRIDE,
            )
        } else {
            self.neighbor_message(target, requester, target, mac, NA, OVERRIDE | SOLICITED)
        }
    }

    fn neighbor_message(
        &self,
        local: Ipv6Addr,
        destination: Ipv6Addr,
        target: Ipv6Addr,
        mac: Mac,
        kind: u8,
        flags: u8,
    ) -> Frame {
        let mut packet = vec![0; 72];
        packet[0] = 0x60;
        packet[5..8].copy_from_slice(&[32, 58, 255]);
        packet[8..24].copy_from_slice(&local.octets());
        packet[24..40].copy_from_slice(&destination.octets());
        let icmp = &mut packet[40..];
        icmp[0] = kind;
        icmp[4] = flags;
        icmp[8..24].copy_from_slice(&target.octets());
        icmp[24] = if kind == NS { 1 } else { 2 };
        icmp[25] = 1;
        icmp[26..].copy_from_slice(&self.mac.bytes());
        let checksum = icmpv6_checksum(local, destination, icmp);
        icmp[2..4].copy_from_slice(&checksum.to_be_bytes());
        self.frame(mac, ETHERTYPE_IPV6, packet)
    }

    pub(super) fn handle_ndp(
        &mut self,
        frame: &Frame,
        sender: &mut impl FrameSender,
    ) -> Result<bool, String> {
        let Some(message) = IcmpV6::parse(&frame.payload) else {
            return Ok(false);
        };
        let IcmpV6 {
            source,
            destination,
            payload,
            fragmented,
        } = message;
        if !matches!(payload.first(), Some(&NS | &NA)) {
            return Ok(false);
        }
        // Once identified as NDP, invalid messages are consumed locally.
        if fragmented
            || frame.payload[7] != 255
            || payload.len() < 24
            || payload[1] != 0
            || icmpv6_checksum(source, destination, payload) != 0
        {
            return Ok(true);
        }
        let target = ipv6_at(payload, 8);
        if target.is_unspecified() || target.is_multicast() {
            return Ok(true);
        }
        if payload[0] == NS {
            let Some(present) = mac_option(&payload[24..], 1, frame.source) else {
                return Ok(true);
            };
            let solicited = solicited_node(target);
            if source.is_unspecified() {
                if present || destination != solicited {
                    return Ok(true);
                }
            } else {
                if !valid_unicast(source) || (destination != target && destination != solicited) {
                    return Ok(true);
                }
                self.learn(source.into(), frame.source, true, sender)?;
            }
            if self.is_local(target.into()) {
                sender.send_frame(self.advertise(target, source, frame.source))?;
            }
        } else {
            if !valid_unicast(source)
                || destination.is_unspecified()
                || destination.is_multicast()
                    && (destination != ALL_NODES || payload[4] & SOLICITED != 0)
                || mac_option(&payload[24..], 2, frame.source).is_none()
            {
                return Ok(true);
            }
            self.learn(
                target.into(),
                frame.source,
                payload[4] & OVERRIDE != 0,
                sender,
            )?;
        }
        Ok(true)
    }
}
