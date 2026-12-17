// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Virtual packets, encapsulation and neighbor resolution.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

use crate::neighbors::Probe;
use crate::packet::{endpoints, ipv4_at, u16_at};
use crate::{
    ENABLE_NDP_EMULATION, ETHERTYPE_ARP, ETHERTYPE_IPV4, ETHERTYPE_IPV6, Frame, FrameSender, Link,
    Mac, MulticastGroup, address_from_rfc4193, address_from_six_plane,
};

/// Preserve all errors from a batch while still attempting later sends.
pub(super) fn join(first: Result<(), String>, second: Result<(), String>) -> Result<(), String> {
    match (first, second) {
        (Err(a), Err(b)) => Err(format!("{a}\n{b}")),
        (a, b) => a.and(b),
    }
}

impl Link {
    pub(super) fn frame(&self, destination: Mac, ether_type: u16, payload: Vec<u8>) -> Frame {
        Frame {
            network_id: self.network_id,
            source: self.mac,
            destination,
            ether_type,
            payload,
        }
    }

    /// Send a single IP packet, queueing it until the next hop is known.
    pub fn write_packet(
        &mut self,
        packet: &[u8],
        sender: &mut impl FrameSender,
    ) -> Result<(), String> {
        self.write_at(packet, Instant::now(), sender)
    }

    fn write_at(
        &mut self,
        packet: &[u8],
        now: Instant,
        sender: &mut impl FrameSender,
    ) -> Result<(), String> {
        let (source, destination) = endpoints(packet, self.config()?.mtu)?;
        let ether_type = if source.is_ipv4() {
            ETHERTYPE_IPV4
        } else {
            ETHERTYPE_IPV6
        };
        if destination.is_multicast() {
            // Reports describe local interest even while network policy
            // temporarily prevents multicast data from reaching peers.
            self.observe_report(packet, now, sender);
            self.source_for(destination)?;
            let group =
                MulticastGroup::from_ip(destination).ok_or("invalid IPv6 multicast destination")?;
            return sender.send_frame(self.frame(group.mac, ether_type, packet.to_vec()));
        }
        if self.config()?.is_broadcast(destination) {
            self.source_for(destination)?;
            return sender.send_frame(self.frame(Mac::BROADCAST, ether_type, packet.to_vec()));
        }
        let target = self.config()?.route_for(destination)?;
        if let Some(mac) = self.managed_mac(target) {
            return sender.send_frame(self.frame(mac, ether_type, packet.to_vec()));
        }
        if let Some((mac, probe)) = self.neighbors.lookup(target, now) {
            let result = sender.send_frame(self.frame(mac, ether_type, packet.to_vec()));
            if probe {
                // This independent probe does not change the data frame's result.
                let _ = self.probe(
                    Probe {
                        preferred: Some(source),
                        target,
                        unicast: Some(mac),
                    },
                    sender,
                );
            }
            return result;
        }
        if self
            .neighbors
            .queue(source, target, ether_type, packet, now)?
        {
            self.probe(
                Probe {
                    preferred: Some(source),
                    target,
                    unicast: None,
                },
                sender,
            )?;
        }
        Ok(())
    }

    fn managed_mac(&self, target: IpAddr) -> Option<Mac> {
        let config = self.config.as_ref()?;
        if !target.is_ipv6() || config.flags & ENABLE_NDP_EMULATION == 0 {
            return None;
        }
        let address = config
            .assigned
            .iter()
            .filter(|net| net.contains(&target))
            .find_map(|net| match net.prefix_len() {
                88 => address_from_rfc4193(self.network_id, target),
                40 => address_from_six_plane(self.network_id, target),
                _ => None,
            })?;
        Some(Mac::for_address(address, self.network_id))
    }

    /// Consume link-local control frames and pass other IP payloads to L3.
    pub fn handle_frame(
        &mut self,
        frame: Frame,
        sender: &mut impl FrameSender,
    ) -> Result<Option<Vec<u8>>, String> {
        self.handle_at(frame, Instant::now(), sender)
    }

    fn handle_at(
        &mut self,
        frame: Frame,
        now: Instant,
        sender: &mut impl FrameSender,
    ) -> Result<Option<Vec<u8>>, String> {
        if frame.network_id != self.network_id {
            return Ok(None);
        }
        if matches!(frame.ether_type, ETHERTYPE_IPV4 | ETHERTYPE_IPV6)
            && self.inspect_membership(&frame, now)
        {
            return Ok(None);
        }
        match frame.ether_type {
            ETHERTYPE_ARP => {
                self.handle_arp(&frame, sender)?;
                Ok(None)
            }
            ETHERTYPE_IPV6 => {
                if self.handle_ndp(&frame, sender)? {
                    Ok(None)
                } else {
                    Ok(Some(frame.payload))
                }
            }
            ETHERTYPE_IPV4 => Ok(Some(frame.payload)),
            _ => Ok(None),
        }
    }

    /// Call once per second from the node scheduler.
    pub fn process_background_tasks(
        &mut self,
        now: Instant,
        sender: &mut impl FrameSender,
    ) -> Result<(), String> {
        self.config()?;
        let mut result = self.groups.retry(now, self.network_id, sender);
        for probe in self.neighbors.due(now) {
            result = join(result, self.probe(probe, sender));
        }
        result
    }

    fn probe(&self, probe: Probe, sender: &mut impl FrameSender) -> Result<(), String> {
        let local = self
            .config()?
            .local_address(probe.preferred, probe.target)?;
        let frame = match (local, probe.target) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                let payload = self.arp(src, dst, None);
                self.frame(
                    probe.unicast.unwrap_or(Mac::BROADCAST),
                    ETHERTYPE_ARP,
                    payload,
                )
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => self.solicit(src, dst, probe.unicast),
            _ => return Err("ZeroTier route has an invalid neighbor address".into()),
        };
        sender.send_frame(frame)
    }

    pub(super) fn learn(
        &mut self,
        ip: IpAddr,
        mac: Mac,
        replace: bool,
        sender: &mut impl FrameSender,
    ) -> Result<(), String> {
        let Some(queued) = self.neighbors.learn(ip, mac, replace, Instant::now()) else {
            return Ok(());
        };
        let mut errors = Vec::new();
        for packet in queued.packets {
            if let Err(error) = sender.send_frame(self.frame(mac, queued.ether_type, packet)) {
                errors.push(error);
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("\n"))
        }
    }

    pub(super) fn is_local(&self, ip: IpAddr) -> bool {
        self.config
            .as_ref()
            .is_some_and(|config| config.assigned.iter().any(|network| network.addr() == ip))
    }

    fn arp(&self, local: Ipv4Addr, target: Ipv4Addr, reply_to: Option<Mac>) -> Vec<u8> {
        let mut payload = vec![0; 28];
        payload[..6].copy_from_slice(&[0, 1, 8, 0, 6, 4]);
        payload[7] = if reply_to.is_some() { 2 } else { 1 };
        payload[8..14].copy_from_slice(&self.mac.bytes());
        payload[14..18].copy_from_slice(&local.octets());
        if let Some(mac) = reply_to {
            payload[18..24].copy_from_slice(&mac.bytes());
        }
        payload[24..28].copy_from_slice(&target.octets());
        payload
    }

    fn handle_arp(&mut self, frame: &Frame, sender: &mut impl FrameSender) -> Result<(), String> {
        let data = &frame.payload;
        if data.len() < 28
            || data[..6] != [0, 1, 8, 0, 6, 4]
            || !matches!(u16_at(data, 6), 1 | 2)
            || data[8..14] != frame.source.bytes()
        {
            return Ok(());
        }
        let src = ipv4_at(data, 14);
        let target = ipv4_at(data, 24);
        let result = self.learn(src.into(), frame.source, true, sender);
        if data[7] != 1 || !self.is_local(target.into()) {
            return result;
        }
        let payload = self.arp(target, src, Some(frame.source));
        join(
            result,
            sender.send_frame(self.frame(frame.source, ETHERTYPE_ARP, payload)),
        )
    }
}

#[cfg(test)]
mod tests;
