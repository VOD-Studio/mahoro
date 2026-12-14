//! Linux and Android routing notifications and default-route lookup.

use std::io;

use netlink_packet_core::{
    NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST, NLMSG_ALIGNTO, NetlinkMessage, NetlinkPayload,
};
#[cfg(target_os = "linux")]
use netlink_packet_route::route::RouteHeader;
#[cfg(any(target_os = "android", test))]
use netlink_packet_route::rule::{RuleAttribute, RuleMessage};
use netlink_packet_route::{
    RouteNetlinkMessage,
    route::{RouteAttribute, RouteFlags, RouteMessage},
};
use netlink_sys::{AsyncSocket, AsyncSocketExt, SocketAddr, TokioSocket, protocols::NETLINK_ROUTE};

use crate::interfaces::{Interface, flush_interface_cache, interfaces};

pub(super) fn updates() -> io::Result<TokioSocket> {
    // Linux UAPI RTMGRP_LINK, RTMGRP_IPV4_ROUTE and RTMGRP_IPV6_ROUTE.
    // The Android libc crate does not expose these group constants.
    route_socket(0x001 | 0x040 | 0x400)
}

pub(super) async fn current_default() -> io::Result<(Option<Interface>, bool)> {
    flush_interface_cache();
    let interfaces = interfaces()?;
    #[cfg(target_os = "linux")]
    let (table, vpn) = (u32::from(RouteHeader::RT_TABLE_MAIN), false);
    #[cfg(target_os = "android")]
    let (table, vpn) = android_table().await?;
    if table == 0 {
        return Ok((None, vpn));
    }
    let mut default = None;
    dump(
        RouteNetlinkMessage::GetRoute(RouteMessage::default()),
        |message| {
            if let RouteNetlinkMessage::NewRoute(route) = message {
                default = default.or_else(|| route_index(&route, table));
            }
        },
    )
    .await?;
    let Some(index) = default else {
        return Ok((None, vpn));
    };
    interfaces
        .entries()
        .iter()
        .find(|interface| interface.index == index)
        .cloned()
        .map(|interface| (Some(interface), vpn))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "default route interface not found"))
}

/// Whether unprotected sockets should prefer Mahoro over the system VPN.
#[cfg(target_os = "android")]
pub fn override_android_vpn() -> bool {
    !matches!(
        std::env::var("DISABLE_OVERRIDE_ANDROID_VPN").as_deref(),
        Ok("1" | "t" | "T" | "TRUE" | "true" | "True")
    )
}

#[cfg(target_os = "android")]
async fn android_table() -> io::Result<(u32, bool)> {
    let mut table = 0;
    let mut vpn = false;
    let override_vpn = override_android_vpn();
    dump(
        RouteNetlinkMessage::GetRule(RuleMessage::default()),
        |message| {
            if table == 0
                && let RouteNetlinkMessage::NewRule(rule) = message
            {
                table = rule_table(&rule, override_vpn, &mut vpn);
            }
        },
    )
    .await?;
    Ok((table, vpn))
}

#[cfg(any(target_os = "android", test))]
fn rule_table(rule: &RuleMessage, override_vpn: bool, vpn: &mut bool) -> u32 {
    let mut table = u32::from(rule.header.table);
    let mut mask = 0;
    let mut uid = false;
    for attribute in &rule.attributes {
        match attribute {
            RuleAttribute::FwMask(value) => mask = *value,
            RuleAttribute::Table(value) => table = *value,
            RuleAttribute::UidRange(_) => uid = true,
            _ => {}
        }
    }
    match mask {
        0x20000 if uid => {
            *vpn = true;
            if override_vpn { table } else { 0 }
        }
        0xffff => table,
        _ => 0,
    }
}

async fn dump(
    message: RouteNetlinkMessage,
    mut inspect: impl FnMut(RouteNetlinkMessage),
) -> io::Result<()> {
    let mut socket = route_socket(0)?;
    let mut request = NetlinkMessage::from(message);
    request.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    request.header.sequence_number = 1;
    request.finalize();
    let mut wire = vec![0; request.buffer_len()];
    request.serialize(&mut wire);
    socket.send(&wire).await?;

    loop {
        let wire = receive(&mut socket).await?;
        let mut remaining = wire.as_slice();
        while !remaining.is_empty() {
            let msg = NetlinkMessage::<RouteNetlinkMessage>::deserialize(remaining)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            let length = (msg.header.length as usize).next_multiple_of(NLMSG_ALIGNTO as usize);
            remaining = remaining.get(length..).unwrap_or_default();
            if msg.header.sequence_number != request.header.sequence_number {
                continue;
            }
            if msg.header.flags & NLM_F_DUMP_INTR != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "route dump interrupted",
                ));
            }
            match msg.payload {
                NetlinkPayload::InnerMessage(message) => inspect(message),
                NetlinkPayload::Done(done) if done.code != 0 => {
                    return Err(io::Error::from_raw_os_error(done.code.saturating_abs()));
                }
                NetlinkPayload::Done(_) => return Ok(()),
                NetlinkPayload::Error(error) if error.code.is_some() => return Err(error.to_io()),
                _ => {}
            }
        }
    }
}

fn route_index(route: &RouteMessage, selected_table: u32) -> Option<u32> {
    if route.header.flags.contains(RouteFlags::Cloned) {
        return None;
    }
    let mut table = u32::from(route.header.table);
    let mut index = 0;
    for attr in &route.attributes {
        match attr {
            #[cfg(target_os = "linux")]
            RouteAttribute::Destination(_) => return None,
            RouteAttribute::Table(value) => table = *value,
            RouteAttribute::Oif(value) => index = *value,
            _ => {}
        }
    }
    // Keep kernel dump ordering, including defaults with a missing output interface.
    (table == selected_table).then_some(index)
}

fn route_socket(groups: u32) -> io::Result<TokioSocket> {
    let mut socket = TokioSocket::new(NETLINK_ROUTE)?;
    socket.socket_mut().bind(&SocketAddr::new(0, groups))?;
    socket.socket_ref().connect(&SocketAddr::new(0, 0))?;
    Ok(socket)
}

pub(super) async fn receive(socket: &mut TokioSocket) -> io::Result<Vec<u8>> {
    loop {
        let (wire, sender) = socket.recv_from_full().await?;
        if sender.port_number() == 0 {
            return Ok(wire);
        }
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_route::rule::RuleUidRange;

    use super::*;

    #[test]
    fn android_vpn_detection_requires_a_uid_and_observes_the_override_switch() {
        let mut vpn = false;
        let mut rule = RuleMessage::default();
        rule.header.table = 189;
        rule.attributes.push(RuleAttribute::FwMask(0x20000));
        assert_eq!(rule_table(&rule, true, &mut vpn), 0);
        assert!(!vpn);
        rule.attributes.push(RuleAttribute::UidRange(RuleUidRange {
            start: 1000,
            end: 1999,
        }));
        assert_eq!(rule_table(&rule, false, &mut vpn), 0);
        assert!(vpn);
        assert_eq!(rule_table(&rule, true, &mut vpn), 189);
        let mut default = RuleMessage::default();
        default.attributes = vec![RuleAttribute::FwMask(0xffff), RuleAttribute::Table(31_001)];
        assert_eq!(rule_table(&default, false, &mut vpn), 31_001);
    }
}
