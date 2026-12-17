// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Network and capability rule evaluation over Ethernet frames.

use crate::{
    address::{MASK, from_bytes},
    config::Config,
    credential::{Claim, Credential, Rule},
    iplink::{ETHERTYPE_ARP, ETHERTYPE_IPV4, ETHERTYPE_IPV6, Frame, Mac},
    is_reserved,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const NOT: u8 = 0x80;
const OR: u8 = 0x40;
const INBOUND: u64 = 1 << 63;
const MULTICAST: u64 = 1 << 62;
const BROADCAST: u64 = 1 << 61;
const IP_AUTH: u64 = 1 << 60;
const MAC_AUTH: u64 = 1 << 59;

#[derive(Clone, Copy, Default)]
pub struct Context<'a> {
    pub inbound: bool,
    pub trace: bool,
    pub source: u64,
    pub destination: u64,
    pub ownership: &'a [Credential],
    pub local_tags: &'a [Credential],
    pub remote_tags: &'a [Credential],
    pub capabilities: &'a [Credential],
    pub super_accept: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tee {
    pub target: u64,
    pub length: usize,
    pub watch: bool,
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    #[default]
    NoMatch,
    Drop,
    Accept,
}

#[derive(Default, Debug)]
pub struct Decision {
    pub action: Action,
    pub super_accept: bool,
    pub tees: Vec<Tee>,
    pub redirect: u64,
    pub priority: u8,
    pub log: Vec<u8>,
    pub capability_log: Vec<u8>,
    pub capability: Option<u32>,
}

impl Decision {
    pub fn accepted(&self) -> bool {
        self.action == Action::Accept
    }
    fn record(&mut self, index: usize, matched: Option<bool>, active: bool) {
        if let Some(byte) = self.log.get_mut(index / 2) {
            let nibble = match matched {
                None => 1,
                Some(false) => 5,
                Some(true) => 9,
            } + u8::from(active);
            *byte |= nibble << ((index & 1) * 4);
        }
    }
}

impl Config {
    pub fn current(&self, claim: &Credential) -> bool {
        self.timestamp.abs_diff(claim.timestamp) <= self.credential_time_delta
    }
    pub fn filter(&self, frame: &Frame, ctx: Context<'_>) -> Decision {
        let mut result = self.evaluate(&self.rules, frame, ctx);
        if result.action != Action::NoMatch {
            return result;
        }
        for cap in ctx.capabilities {
            let Claim::Capability(rules) = &cap.claim else {
                continue;
            };
            if ctx.inbound && !self.current(cap) {
                continue;
            }
            let mut granted = self.evaluate(rules, frame, ctx);
            if granted.accepted() {
                granted.capability_log = std::mem::replace(&mut granted.log, result.log);
                granted.capability = Some(cap.id);
                if !result.tees.is_empty() {
                    result.tees.extend(granted.tees);
                    granted.tees = result.tees;
                }
                return granted;
            }
        }
        Decision {
            action: Action::Drop,
            log: result.log,
            ..Default::default()
        }
    }

    fn evaluate(&self, rules: &[Rule], frame: &Frame, mut ctx: Context<'_>) -> Decision {
        let mut decision = Decision::default();
        if ctx.trace {
            decision.log = vec![0; 512];
        }
        let local = if ctx.inbound {
            ctx.destination
        } else {
            ctx.source
        };
        let mut active = true;
        let mut skip_drop = false;
        for (index, rule) in rules.iter().enumerate() {
            let kind = rule.kind & 63;
            if kind <= 15 {
                if !active {
                    if ctx.inbound
                        && matches!(kind, 2..=4)
                        && forward(&rule.value).is_some_and(|(target, _)| target == local)
                    {
                        decision.super_accept = true;
                        ctx.super_accept = true;
                    }
                    active = true;
                    continue;
                }
                match kind {
                    0 if skip_drop => {
                        skip_drop = false;
                        continue;
                    }
                    0 => decision.action = Action::Drop,
                    1 => decision.action = Action::Accept,
                    5 => decision.action = Action::NoMatch,
                    6 => {
                        if let [value @ 0..=8] = rule.value.as_slice() {
                            decision.priority = *value;
                        }
                        decision.action = Action::Accept;
                    }
                    2..=4 => {
                        let Some((target, length)) = forward(&rule.value) else {
                            continue;
                        };
                        if target == ctx.source {
                            continue;
                        }
                        if target == local {
                            if !ctx.inbound {
                                continue;
                            }
                            decision.super_accept = true;
                        } else if target == ctx.destination {
                            continue;
                        } else if kind == 4 {
                            decision.redirect = target;
                        } else {
                            decision.tees.clear();
                            decision.tees.push(Tee {
                                target,
                                length,
                                watch: kind == 3,
                            });
                            continue;
                        }
                        decision.action = Action::Accept;
                    }
                    _ => continue,
                }
                break;
            }
            let or = rule.kind & OR != 0;
            if !active && !or {
                decision.record(index, None, active);
                continue;
            }
            let matched = self.matches(rule, frame, ctx);
            decision.record(index, Some(matched), active);
            let matched = matched ^ (rule.kind & NOT != 0);
            active = if or {
                active || matched
            } else {
                active && matched
            };
            if matched && self.skip_drop(rule, ctx) {
                skip_drop = true;
            }
        }
        decision
    }

    fn tag(&self, tags: &[Credential], id: u32, remote: bool) -> Option<u32> {
        let claim = tags.iter().find(|claim| claim.id == id)?;
        if remote && !self.current(claim) {
            return None;
        }
        match claim.claim {
            Claim::Tag(value) => Some(value),
            _ => None,
        }
    }

    fn skip_drop(&self, rule: &Rule, ctx: Context<'_>) -> bool {
        let kind = rule.kind & 63;
        if ctx.super_accept {
            return (44..=50).contains(&kind);
        }
        if ctx.inbound || rule.value.len() != 8 || !matches!(kind, 44..=48 | 50) {
            return false;
        }
        let id = u32be(&rule.value);
        (kind == 50 || self.tag(ctx.local_tags, id, false).is_some())
            && self.tag(ctx.remote_tags, id, true).is_none()
    }

    fn matches(&self, rule: &Rule, frame: &Frame, ctx: Context<'_>) -> bool {
        let kind = rule.kind & 63;
        // For an inapplicable match, a negated rule must still fail.
        let na = rule.kind & NOT != 0;
        let value = rule.value.as_slice();
        let data = frame.payload.as_slice();
        let ipv4 = frame.ether_type == ETHERTYPE_IPV4 && data.len() >= 20;
        let ipv6 = frame.ether_type == ETHERTYPE_IPV6 && data.len() >= 40;
        match kind {
            24 | 25 => {
                let Ok(bytes) = value.try_into() else {
                    return na;
                };
                from_bytes(bytes)
                    == if kind == 24 {
                        ctx.source
                    } else {
                        ctx.destination
                    }
            }
            26 => value == [0, 0],
            27 | 28 => value == [0],
            29 | 30 => {
                let Ok(mac) = Mac::from_bytes(value) else {
                    return na;
                };
                mac == if kind == 29 {
                    frame.source
                } else {
                    frame.destination
                }
            }
            31 | 32 if ipv4 && value.len() == 5 && value[4] <= 32 => {
                let pos = if kind == 31 { 12 } else { 16 };
                let mask = u32::MAX.checked_shl(32 - u32::from(value[4])).unwrap_or(0);
                (u32be(value) ^ u32be(&data[pos..])) & mask == 0
            }
            33 | 34 if ipv6 && value.len() == 17 && value[16] <= 128 => {
                let pos = if kind == 33 { 8 } else { 24 };
                let address = u128::from_be_bytes(data[pos..pos + 16].try_into().unwrap());
                let prefix = u128::from_be_bytes(value[..16].try_into().unwrap());
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(value[16]))
                    .unwrap_or(0);
                (prefix ^ address) & mask == 0
            }
            35 if value.len() == 3 => {
                let tos = if ipv4 {
                    data[1]
                } else if ipv6 {
                    data[0] << 4 | data[1] >> 4
                } else {
                    return na;
                };
                (value[1]..=value[2]).contains(&(tos & value[0]))
            }
            36 if value.len() == 1 => {
                if frame.ether_type == ETHERTYPE_IPV4 {
                    ipv4 && data[9] == value[0]
                } else {
                    ip_payload(frame).is_some_and(|(protocol, _)| protocol == value[0])
                }
            }
            37 => value == frame.ether_type.to_be_bytes(),
            38 if value.len() == 3 => {
                let Some((1 | 58, payload)) = ip_payload(frame) else {
                    return na;
                };
                if payload.len() < 2 || payload[0] != value[0] {
                    return na;
                }
                if value[2] & 1 == 0 {
                    !na
                } else {
                    payload[1] == value[1]
                }
            }
            39 | 40 if value.len() == 4 => {
                let Some((6 | 17 | 132 | 136, payload)) = ip_payload(frame) else {
                    return na;
                };
                if payload.len() <= 4 {
                    return na;
                }
                let port = if kind == 39 {
                    u16be(payload)
                } else {
                    u16be(&payload[2..])
                };
                !(ipv6 && port == 0) && (u16be(value)..=u16be(&value[2..])).contains(&port)
            }
            41 if value.len() == 8 => self.characteristics(frame, ctx, u64be(value)),
            42 => {
                value.len() == 4
                    && (usize::from(u16be(value))..=usize::from(u16be(&value[2..])))
                        .contains(&data.len())
            }
            43 if value.len() == 4 => getrandom::u32().is_ok_and(|random| random <= u32be(value)),
            44..=50 if value.len() == 8 => {
                let id = u32be(value);
                let expected = u32be(&value[4..]);
                let local = self.tag(ctx.local_tags, id, false);
                let remote = self.tag(ctx.remote_tags, id, true);
                if kind >= 49 {
                    if ctx.super_accept {
                        return !na;
                    }
                    if (kind == 49) == ctx.inbound {
                        return remote
                            .map_or(if !ctx.inbound && kind == 50 { !na } else { na }, |v| {
                                v == expected
                            });
                    }
                    return local == Some(expected);
                }
                let Some(local) = local else { return na };
                let Some(remote) = remote else {
                    return if ctx.super_accept || !ctx.inbound {
                        !na
                    } else {
                        na
                    };
                };
                match kind {
                    44 => local.abs_diff(remote) <= expected,
                    45 => local & remote == expected,
                    46 => local | remote == expected,
                    47 => local ^ remote == expected,
                    _ => local == expected && remote == expected,
                }
            }
            51 => integer_range(value, data),
            31..=50 => na,
            _ => self.link.flags & 8 != 0,
        }
    }
    fn characteristics(&self, frame: &Frame, ctx: Context<'_>, requested: u64) -> bool {
        let mut flags = 0;
        if ctx.inbound {
            flags |= INBOUND;
        }
        if frame.destination.is_multicast() {
            flags |= MULTICAST;
        }
        if frame.destination.is_broadcast() {
            flags |= BROADCAST;
        }
        if requested & (IP_AUTH | MAC_AUTH) != 0 {
            let data = &frame.payload;
            if frame.ether_type == ETHERTYPE_IPV6
                && data.len() >= 64
                && data[6] == 58
                && data[40] == 135
            {
                flags |= IP_AUTH;
            }
            for coo in ctx.ownership {
                if ctx.inbound && !self.current(coo) {
                    continue;
                }
                if coo.owns_mac(frame.source.bytes()) {
                    flags |= MAC_AUTH;
                }
                if source_ip(frame).is_some_and(|ip| coo.owns_ip(ip)) {
                    flags |= IP_AUTH;
                }
            }
        }
        if let Some((6, payload)) = ip_payload(frame)
            && payload.len() > 13
        {
            flags |= u64::from(u16be(&payload[12..]) & 0xfff);
        }
        flags & requested != 0
    }
}

fn forward(value: &[u8]) -> Option<(u64, usize)> {
    if value.len() != 14 {
        return None;
    }
    let target = u64be(value) & MASK;
    (!is_reserved(target)).then(|| (target, usize::from(u16be(&value[12..]))))
}

fn source_ip(frame: &Frame) -> Option<IpAddr> {
    let data = &frame.payload;
    match frame.ether_type {
        ETHERTYPE_IPV4 if data.len() >= 20 => Some(Ipv4Addr::from(u32be(&data[12..])).into()),
        ETHERTYPE_ARP if data.len() >= 28 => Some(Ipv4Addr::from(u32be(&data[14..])).into()),
        ETHERTYPE_IPV6 if data.len() >= 40 => {
            let pos = if data.len() >= 64 && data[6] == 58 && data[40] == 136 {
                48
            } else {
                8
            };
            Some(Ipv6Addr::from(<[u8; 16]>::try_from(&data[pos..pos + 16]).unwrap()).into())
        }
        _ => None,
    }
}

fn ip_payload(frame: &Frame) -> Option<(u8, &[u8])> {
    let packet = frame.payload.as_slice();
    if frame.ether_type == ETHERTYPE_IPV4 && packet.len() >= 20 {
        return Some((packet[9], packet.get(4 * usize::from(packet[0] & 15)..)?));
    }
    if frame.ether_type != ETHERTYPE_IPV6 || packet.len() < 40 {
        return None;
    }
    let mut protocol = packet[6];
    let mut rest = &packet[40..];
    while matches!(protocol, 0 | 43 | 60 | 135) {
        protocol = *rest.first()?;
        rest = rest.get(8 * (1 + usize::from(*rest.get(1)?))..)?;
    }
    Some((protocol, rest))
}

fn integer_range(value: &[u8], payload: &[u8]) -> bool {
    if value.len() != 19 {
        return false;
    }
    let start = u64be(value);
    let end = start.wrapping_add(u64::from(u64be(&value[8..]).wrapping_sub(start) as u32));
    let mut index = usize::from(u16be(&value[16..]));
    let bits = usize::from(value[18] & 63) + 1;
    let bytes = bits.div_ceil(8);
    let little = value[18] & 0x80 != 0;
    if !little {
        index += 8 - bytes;
    }
    let mut raw = [0; 8];
    let mut number = 0;
    if let Some(data) = payload.get(index..index + bytes) {
        if little {
            raw[..bytes].copy_from_slice(data);
            number = u64::from_le_bytes(raw);
        } else {
            raw[8 - bytes..].copy_from_slice(data);
            number = u64::from_be_bytes(raw);
        }
    }
    number &= u64::MAX >> (64 - bits);
    (start..=end).contains(&number)
}

fn u16be(data: &[u8]) -> u16 {
    u16::from_be_bytes(data[..2].try_into().unwrap())
}
fn u32be(data: &[u8]) -> u32 {
    u32::from_be_bytes(data[..4].try_into().unwrap())
}
fn u64be(data: &[u8]) -> u64 {
    u64::from_be_bytes(data[..8].try_into().unwrap())
}
