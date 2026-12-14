// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! IGMP and MLD control packet validation. Parse the entire report before
//! mutating subscriptions, including records that carry auxiliary data.

mod options;
mod query;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use super::membership::{MAX_SOURCES, Record};
use super::{ALL_HOSTS, ALL_NODES, MulticastGroup};
use crate::packet::{IcmpV6, checksum, icmpv6_checksum, ipv4_at, ipv6_at, u16_at};
use crate::{ETHERTYPE_IPV6, Frame, FrameSender, Link};

struct Control<'a> {
    source: IpAddr,
    destination: IpAddr,
    alert: bool,
    data: &'a [u8],
}

impl<'a> Control<'a> {
    fn parse(packet: &'a [u8], v6: bool) -> Option<Self> {
        if v6 {
            if packet.get(7) != Some(&1) || !options::ipv6_alert(packet) {
                return None;
            }
            let IcmpV6 {
                source,
                destination,
                payload: data,
                ..
            } = IcmpV6::parse(packet)?;
            if data.len() < 8 || data[1] != 0 || icmpv6_checksum(source, destination, data) != 0 {
                return None;
            }
            return Some(Self {
                source: source.into(),
                destination: destination.into(),
                alert: true,
                data,
            });
        }
        if packet.len() < 28
            || packet[0] >> 4 != 4
            || packet[8] != 1
            || packet[9] != 2
            || u16_at(packet, 6) & 0xbfff != 0
        {
            return None;
        }
        let header = usize::from(packet[0] & 15) * 4;
        let total = usize::from(u16_at(packet, 2));
        // Exclude Ethernet padding from checksum and query-length checks.
        if header < 20
            || total < header + 8
            || total > packet.len()
            || checksum(&packet[..header]) != 0
        {
            return None;
        }
        let data = &packet[header..total];
        if checksum(data) != 0 {
            return None;
        }
        Some(Self {
            source: ipv4_at(packet, 12).into(),
            destination: ipv4_at(packet, 16).into(),
            data,
            alert: options::ipv4_alert(&packet[20..header])?,
        })
    }

    fn valid_source(&self, link: &Link, query: bool) -> bool {
        match self.source {
            IpAddr::V4(ip) => {
                if ip.is_unspecified() {
                    return !query;
                }
                ip.octets()[0] != 0
                    && !ip.is_multicast()
                    && !ip.is_loopback()
                    && !link
                        .config
                        .as_ref()
                        .is_some_and(|cfg| cfg.is_broadcast(self.source))
            }
            IpAddr::V6(ip) => ip.is_unicast_link_local() || !query && ip.is_unspecified(),
        }
    }

    fn accepts(&self, link: &Link, expected: IpAddr) -> bool {
        let target = self.destination.to_canonical();
        target == expected || link.is_local(target) || link.groups.accepts(target)
    }

    fn outgoing(&self, link: &Link) -> Option<Vec<Record>> {
        let local = link.is_local(self.source);
        let data = self.data;
        let dst = self.destination;
        let group = match self.source {
            IpAddr::V4(ip) => {
                let valid = ip.is_unspecified() || ip.octets()[0] != 0 && local;
                let group = IpAddr::V4(ipv4_at(data, 4));
                match data[0] {
                    0x12 | 0x16 if valid && (self.alert || data[0] == 0x12) && dst == group => {
                        Record::legacy(group, true)
                    }
                    0x17 if local && self.alert && dst == Ipv4Addr::new(224, 0, 0, 2) => {
                        Record::legacy(group, false)
                    }
                    0x22 if valid && self.alert && dst == Ipv4Addr::new(224, 0, 0, 22) => {
                        return records(link, data, false);
                    }
                    _ => return None,
                }
            }
            IpAddr::V6(ip) => {
                if !ip.is_unspecified() && !(ip.is_unicast_link_local() && local) {
                    return None;
                }
                match data[0] {
                    131 | 132 if data.len() >= 24 => {
                        let group = IpAddr::V6(ipv6_at(data, 8));
                        let expected = if data[0] == 131 {
                            group
                        } else {
                            Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2).into()
                        };
                        if dst != expected {
                            return None;
                        }
                        Record::legacy(group, data[0] == 131)
                    }
                    143 if dst == Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x16) => {
                        return records(link, data, true);
                    }
                    _ => return None,
                }
            }
        };
        MulticastGroup::from_ip(group.group)?;
        Some(vec![group])
    }
}

fn records(link: &Link, data: &[u8], v6: bool) -> Option<Vec<Record>> {
    let width = if v6 { 16 } else { 4 };
    let count = usize::from(u16_at(data, 6));
    let mut rest = &data[8..];
    if count > rest.len() / (4 + width) {
        return None;
    }
    let mut records = Vec::with_capacity(count);
    let address = |bytes: &[u8]| {
        if v6 {
            IpAddr::V6(ipv6_at(bytes, 0))
        } else {
            IpAddr::V4(ipv4_at(bytes, 0))
        }
    };
    for _ in 0..count {
        let header = rest.get(..4 + width)?;
        let kind = header[0];
        let count = usize::from(u16_at(header, 2));
        let end = header.len() + count * width;
        let size = end + usize::from(header[1]) * 4;
        let record = rest.get(..size)?;
        rest = &rest[size..];
        if !(1..=6).contains(&kind) {
            continue;
        }
        let mut sources = Vec::with_capacity(count.min(MAX_SOURCES + 1));
        for bytes in record[header.len()..end].chunks_exact(width) {
            let source = address(bytes);
            if source.to_canonical() != source
                || source.is_unspecified()
                || source.is_multicast()
                || source.is_loopback()
                || matches!(source,IpAddr::V4(ip) if ip.octets()[0]==0 || link.config.as_ref()?.is_broadcast(source))
            {
                return None;
            }
            if sources.len() <= MAX_SOURCES {
                sources.push(source);
            }
        }
        records.push(Record {
            kind,
            group: address(&header[4..]),
            sources,
        });
    }
    Some(records)
}

impl Link {
    pub(crate) fn observe_report(
        &mut self,
        packet: &[u8],
        now: Instant,
        sender: &mut impl FrameSender,
    ) {
        if let Some(control) = Control::parse(packet, packet[0] >> 4 == 6)
            && let Some(records) = control.outgoing(self)
        {
            self.groups.report(self.network_id, records, now, sender);
        }
    }

    /// Absorb matching legacy reports before they can suppress local
    /// replies. Queries, leaves and newer reports still reach the IP stack.
    pub(crate) fn inspect_membership(&mut self, frame: &Frame, now: Instant) -> bool {
        let v6 = frame.ether_type == ETHERTYPE_IPV6;
        let Some(control) = Control::parse(&frame.payload, v6) else {
            return false;
        };
        let data = control.data;
        let group = match (v6, data[0]) {
            (false, 0x11) | (true, 130) => {
                let expected = if v6 {
                    IpAddr::V6(ALL_NODES)
                } else {
                    IpAddr::V4(ALL_HOSTS)
                };
                if control.valid_source(self, true)
                    && control.accepts(self, expected)
                    && let Some(interval) = query::interval(data, v6, control.alert)
                {
                    self.groups.observe_query(v6, now, interval);
                }
                return false;
            }
            (false, 0x12) => IpAddr::V4(ipv4_at(data, 4)),
            (false, 0x16) if control.alert => IpAddr::V4(ipv4_at(data, 4)),
            (true, 131) if data.len() >= 24 => IpAddr::V6(ipv6_at(data, 8)),
            _ => return false,
        };
        control.valid_source(self, false)
            && MulticastGroup::from_ip(group).is_some()
            && control.accepts(self, group)
    }
}
