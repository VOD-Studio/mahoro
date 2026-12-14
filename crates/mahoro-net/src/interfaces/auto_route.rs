//! Linux TUN routing policy and ownership of the entries it installs.

#[cfg(any(target_os = "android", test))]
pub mod android;
mod uid;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;
use std::ops::RangeInclusive;

use ipnet::IpNet;
use netlink_packet_core::{
    NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_EXCL, NLM_F_REQUEST, NLMSG_ALIGNTO,
    NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteMessage, RouteProtocol, RouteScope, RouteType,
};
use netlink_packet_route::rule::{
    RuleAction, RuleAttribute, RuleFlags, RuleMessage, RulePortRange, RuleUidRange,
};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};

use super::route_prefixes::route_destinations;

const DEFAULT_TABLE: u32 = 2022;
const DEFAULT_RULE_INDEX: u32 = 9000;
const MAIN_TABLE: u32 = 254;
const BYPASS_OFFSET: u32 = 10;
const MAIN_RULE_PRIORITY: u32 = 32766;
const DEFAULT_RULE_PRIORITY: u32 = 32767;

/// A private Linux TUN routing table. Reserved tables are never written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TunRouteTable(u32);

impl TunRouteTable {
    pub fn new(table: i64) -> io::Result<Self> {
        match table {
            0 => Ok(Self(DEFAULT_TABLE)),
            253..=255 => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("TUN iproute2-table-index {table} selects a reserved Linux routing table"),
            )),
            table => u32::try_from(table).map(Self).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("TUN iproute2-table-index {table} is outside the Linux unsigned 32-bit range"),
                )
            }),
        }
    }
}

/// The private Linux routing table and the automatic policy rule band for a TUN listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TunRouteIndices {
    table: TunRouteTable,
    first_rule: u32,
}

impl TunRouteIndices {
    pub fn new(table: i64, first_rule: i64) -> io::Result<Self> {
        let table = TunRouteTable::new(table)?;
        let first_rule = match first_rule {
            0 => DEFAULT_RULE_INDEX,
            priority => u32::try_from(priority)
                .ok()
                .filter(|priority| priority.checked_add(BYPASS_OFFSET).is_some())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("TUN iproute2-rule-index {priority} cannot fit its Linux bypass priority"),
                    )
                })?,
        };
        if first_rule <= DEFAULT_RULE_PRIORITY && first_rule + BYPASS_OFFSET >= MAIN_RULE_PRIORITY {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "TUN iproute2-rule-index {first_rule} overlaps the built-in Linux routing rules"
                ),
            ));
        }
        Ok(Self { table, first_rule })
    }
}

/// Linux TUN policy for automatic routing or sockets explicitly bound to a manual IPv6 TUN.
#[derive(Clone, Copy)]
pub enum TunRouteMode {
    Automatic {
        indices: TunRouteIndices,
        strict: bool,
    },
    Redirect {
        indices: TunRouteIndices,
        marks: TunRedirectMarks,
    },
    ManualIpv6 {
        table: TunRouteTable,
    },
}

/// Linux policy routing marks and the fallback lookup used with rule-provider redirection.
#[derive(Clone, Copy)]
pub struct TunRedirectMarks {
    pub input: NonZeroU32,
    pub output: NonZeroU32,
    fallback: u32,
}

impl TunRedirectMarks {
    pub fn new(input: u32, output: u32, fallback: i64) -> io::Result<Self> {
        let fallback = match fallback {
            0 => DEFAULT_RULE_PRIORITY + 1,
            value => u32::try_from(value).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("TUN auto-redirect-iproute2-fallback-rule-index {value} is outside the Linux unsigned 32-bit range"),
                )
            })?,
        };
        Ok(Self {
            input: NonZeroU32::new(input).unwrap_or(NonZeroU32::new(0x2023).unwrap()),
            output: NonZeroU32::new(output).unwrap_or(NonZeroU32::new(0x2024).unwrap()),
            fallback,
        })
    }
}

/// Routing settings for a Linux TUN interface.
pub struct TunRouteOptions<'a> {
    pub mode: TunRouteMode,
    pub include: &'a [IpNet],
    pub exclude: &'a [IpNet],
    pub selectors: TunRuleSelectors<'a>,
}

/// Selectors applied ahead of the automatic route lookups.
#[derive(Clone, Default)]
pub struct TunRuleSelectors<'a> {
    pub include_interfaces: &'a [String],
    pub exclude_interfaces: &'a [String],
    pub include_uids: &'a [RangeInclusive<u32>],
    pub exclude_uids: &'a [RangeInclusive<u32>],
    pub exclude_source_ports: &'a [RangeInclusive<u16>],
    pub exclude_destination_ports: &'a [RangeInclusive<u16>],
    /// Whether to bypass sockets protected from a separate Android VPN.
    /// No extra mark rule is needed when no VPN is active.
    #[cfg(any(target_os = "android", test))]
    pub android_vpn: Option<bool>,
}

/// A route and rule transaction for one Linux TUN interface.
pub struct TunRoutes {
    socket: Socket,
    sequence: u32,
    removals: Vec<RouteNetlinkMessage>,
    #[cfg(target_os = "android")]
    vpn_alternate: Option<(bool, Vec<RuleMessage>)>,
}

impl TunRoutes {
    pub fn install(
        index: u32,
        name: &str,
        inet4: &[IpNet],
        inet6: &[IpNet],
        options: TunRouteOptions<'_>,
    ) -> io::Result<Self> {
        let TunRouteOptions {
            mode,
            include,
            exclude,
            selectors,
        } = options;
        let (table, inet4) = match mode {
            TunRouteMode::Automatic { indices, .. } | TunRouteMode::Redirect { indices, .. } => {
                (indices.table, inet4)
            }
            TunRouteMode::ManualIpv6 { table } => (table, &[][..]),
        };
        let socket = Socket::new(NETLINK_ROUTE)?;
        socket.connect(&SocketAddr::new(0, 0))?;
        let mut policy = Self {
            socket,
            sequence: 0,
            removals: Vec::new(),
            #[cfg(target_os = "android")]
            vpn_alternate: None,
        };
        let destinations = [(true, inet4.first()), (false, inet6.first())]
            .into_iter()
            .filter_map(|(ipv4, address)| address.map(|&address| (ipv4, address)))
            .flat_map(|(ipv4, address)| {
                // Android routes directly to the TUN interface. Only the
                // Linux backend uses the next on-link address as a gateway.
                let gateway = if cfg!(target_os = "android") {
                    None
                } else {
                    next_address_on_link(address)
                };
                route_destinations(ipv4, include, exclude)
                    .into_iter()
                    .map(move |destination| (destination, gateway))
            });
        for (position, (destination, gateway)) in destinations.enumerate() {
            route(destination, gateway, index, table.0)
                .and_then(|route| {
                    policy.insert(
                        RouteNetlinkMessage::NewRoute(route.clone()),
                        RouteNetlinkMessage::DelRoute(route),
                    )
                })
                .map_err(|error| {
                    io::Error::new(error.kind(), format!("add route {position}: {error}"))
                })?;
        }
        let rules = match mode {
            TunRouteMode::Automatic { indices, strict } => {
                #[cfg(target_os = "android")]
                {
                    let enabled = selectors.android_vpn.is_some();
                    let other = TunRuleSelectors {
                        android_vpn: (!enabled).then(super::auto_detect::override_android_vpn),
                        ..selectors.clone()
                    };
                    policy.vpn_alternate =
                        Some((enabled, rules(name, inet4, inet6, indices, strict, &other)));
                }
                rules(name, inet4, inet6, indices, strict, &selectors)
            }
            TunRouteMode::Redirect { indices, marks } => {
                redirect_rules(inet4, inet6, indices, marks)
            }
            TunRouteMode::ManualIpv6 { .. } if !inet6.is_empty() => {
                let priority = policy.manual_ipv6_priority()?;
                vec![lookup(
                    AddressFamily::Inet6,
                    priority,
                    table.0,
                    vec![RuleAttribute::Oifname(name.to_owned())],
                )]
            }
            TunRouteMode::ManualIpv6 { .. } => Vec::new(),
        };
        policy.install_rules(rules)?;
        Ok(policy)
    }

    fn install_rules(&mut self, rules: Vec<RuleMessage>) -> io::Result<()> {
        let count = rules.len();
        for (position, rule) in rules.into_iter().enumerate() {
            let action = rule.header.action;
            let family = rule.header.family;
            if let Err(error) = self.insert(
                RouteNetlinkMessage::NewRule(rule.clone()),
                RouteNetlinkMessage::DelRule(rule),
            ) {
                if action == RuleAction::Unreachable
                    && error.raw_os_error() == Some(libc::EAFNOSUPPORT)
                    && socket_family_unavailable(family)
                {
                    continue;
                }
                return Err(io::Error::new(
                    error.kind(),
                    format!("add rule {position}/{count}: {error}"),
                ));
            }
        }
        Ok(())
    }

    /// Switch only this interface's rules as Android's VPN state changes.
    /// Keep the route table and restore the old policy on installation failure.
    #[cfg(target_os = "android")]
    pub fn update_android_vpn(&mut self, enabled: bool) -> io::Result<()> {
        let Some((active, alternate)) = self.vpn_alternate.take() else {
            return Ok(());
        };
        if active == enabled {
            self.vpn_alternate = Some((active, alternate));
            return Ok(());
        }
        let previous: Vec<_> = self
            .removals
            .iter()
            .filter_map(|entry| match entry {
                RouteNetlinkMessage::DelRule(rule) => Some(rule.clone()),
                _ => None,
            })
            .collect();
        let route_count = self.removals.len() - previous.len();
        let change = self
            .remove_since(route_count)
            .and_then(|()| self.install_rules(alternate.clone()));
        if let Err(error) = change {
            self.vpn_alternate = Some((active, alternate));
            self.remove_since(route_count)?;
            self.install_rules(previous)?;
            return Err(error);
        }
        self.vpn_alternate = Some((enabled, previous));
        Ok(())
    }

    /// Removes only entries acknowledged during installation, in reverse order.
    pub fn close(mut self) -> io::Result<()> {
        self.remove_entries()
    }

    fn insert(&mut self, add: RouteNetlinkMessage, remove: RouteNetlinkMessage) -> io::Result<()> {
        self.request(add, NLM_F_CREATE | NLM_F_EXCL)?;
        self.removals.push(remove);
        Ok(())
    }

    fn remove_entries(&mut self) -> io::Result<()> {
        self.remove_since(0)
    }

    fn remove_since(&mut self, keep: usize) -> io::Result<()> {
        let mut first = None;
        while self.removals.len() > keep {
            let message = self.removals.pop().expect("an acknowledged entry");
            if let Err(error) = self.request(message, 0)
                && !matches!(
                    error.raw_os_error(),
                    Some(libc::ESRCH | libc::ENOENT | libc::ENODEV)
                )
            {
                first.get_or_insert(error);
            }
        }
        first.map_or(Ok(()), Err)
    }

    fn send(&mut self, message: RouteNetlinkMessage, flags: u16) -> io::Result<()> {
        self.sequence = self.sequence.wrapping_add(1);
        let mut request = NetlinkMessage::from(message);
        request.header.flags = NLM_F_REQUEST | flags;
        request.header.sequence_number = self.sequence;
        request.finalize();
        let mut wire = vec![0; request.buffer_len()];
        request.serialize(&mut wire);
        retry_interrupt(|| self.socket.send(&wire, 0))?;
        Ok(())
    }

    fn request(&mut self, message: RouteNetlinkMessage, flags: u16) -> io::Result<()> {
        self.send(message, flags | NLM_F_ACK)?;
        loop {
            let (wire, sender) = retry_interrupt(|| self.socket.recv_from_full())?;
            if sender.port_number() != 0 {
                continue;
            }
            let response = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&wire)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            if response.header.sequence_number == self.sequence
                && let NetlinkPayload::Error(status) = response.payload
            {
                return if status.code.is_none() {
                    Ok(())
                } else {
                    Err(status.to_io())
                };
            }
        }
    }

    fn manual_ipv6_priority(&mut self) -> io::Result<u32> {
        let mut rule = RuleMessage::default();
        rule.header.family = AddressFamily::Inet6;
        self.send(RouteNetlinkMessage::GetRule(rule), NLM_F_DUMP)?;
        let mut minimum: Option<u32> = None;
        loop {
            let (wire, sender) = retry_interrupt(|| self.socket.recv_from_full())?;
            if sender.port_number() != 0 {
                continue;
            }
            let mut remaining = wire.as_slice();
            while !remaining.is_empty() {
                let message = NetlinkMessage::<RouteNetlinkMessage>::deserialize(remaining)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                let aligned =
                    (message.header.length as usize).next_multiple_of(NLMSG_ALIGNTO as usize);
                remaining = remaining.get(aligned..).unwrap_or_default();
                if message.header.sequence_number != self.sequence {
                    continue;
                }
                if message.header.flags & NLM_F_DUMP_INTR != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "IPv6 rule dump interrupted",
                    ));
                }
                match message.payload {
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRule(rule))
                        if rule.header.family == AddressFamily::Inet6 =>
                    {
                        for attribute in rule.attributes {
                            if let RuleAttribute::Priority(priority) = attribute
                                && priority > 0
                            {
                                minimum =
                                    Some(minimum.map_or(priority, |current| current.min(priority)));
                            }
                        }
                    }
                    NetlinkPayload::Done(done) if done.code != 0 => {
                        return Err(io::Error::from_raw_os_error(done.code.saturating_abs()));
                    }
                    NetlinkPayload::Done(_) => return Ok(minimum.unwrap_or(0).saturating_sub(1)),
                    NetlinkPayload::Error(error) if error.code.is_some() => {
                        return Err(error.to_io());
                    }
                    _ => {}
                }
            }
        }
    }
}

impl Drop for TunRoutes {
    fn drop(&mut self) {
        if let Err(error) = self.remove_entries() {
            tracing::warn!(%error, "cleaning up TUN policy routing");
        }
    }
}

fn retry_interrupt<T>(mut operation: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match operation() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

// A strict rule is unnecessary when the kernel cannot open sockets for that family.
fn socket_family_unavailable(family: AddressFamily) -> bool {
    let domain = match family {
        AddressFamily::Inet => socket2::Domain::IPV4,
        AddressFamily::Inet6 => socket2::Domain::IPV6,
        _ => return false,
    };
    socket2::Socket::new(domain, socket2::Type::DGRAM, None)
        .is_err_and(|error| error.raw_os_error() == Some(libc::EAFNOSUPPORT))
}

/// The next address on a link, used for DNS and for Linux TUN gateways.
pub fn next_address_on_link(net: IpNet) -> Option<IpAddr> {
    let next = match net.addr() {
        IpAddr::V4(ip) => IpAddr::V4(Ipv4Addr::from_bits(ip.to_bits().checked_add(1)?)),
        IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from_bits(ip.to_bits().checked_add(1)?)),
    };
    net.contains(&next).then_some(next)
}

fn route(
    prefix: IpNet,
    gateway: Option<IpAddr>,
    index: u32,
    table: u32,
) -> io::Result<RouteMessage> {
    let mut route = RouteMessage::default();
    // The pinned netlink library classifies IPv4-mapped addresses as IPv4.
    let destination = prefix.addr().to_canonical();
    let gateway = gateway.map(|ip| ip.to_canonical());
    if gateway.is_some_and(|address| address.is_ipv4() != destination.is_ipv4()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "gateway, source, and destination ip are not the same IP family",
        ));
    }
    route.header.address_family = if destination.is_ipv4() {
        AddressFamily::Inet
    } else {
        AddressFamily::Inet6
    };
    route.header.destination_prefix_length = prefix.prefix_len();
    route.header.protocol = RouteProtocol::Boot;
    route.header.scope = RouteScope::Universe;
    route.header.kind = RouteType::Unicast;
    route.attributes.extend([
        RouteAttribute::Destination(RouteAddress::from(destination)),
        RouteAttribute::Oif(index),
    ]);
    if let Ok(table_id) = u8::try_from(table) {
        route.header.table = table_id;
    } else {
        route.attributes.push(RouteAttribute::Table(table));
    }
    if let Some(gateway) = gateway {
        route
            .attributes
            .push(RouteAttribute::Gateway(gateway.into()));
    }
    Ok(route)
}

fn rules(
    name: &str,
    inet4: &[IpNet],
    inet6: &[IpNet],
    indices: TunRouteIndices,
    strict: bool,
    selectors: &TunRuleSelectors<'_>,
) -> Vec<RuleMessage> {
    let first_rule = indices.first_rule;
    let table = indices.table.0;
    let bypass = first_rule + BYPASS_OFFSET;
    let mut rules = Vec::new();
    let active_families: Vec<_> = [
        (!inet4.is_empty()).then_some(AddressFamily::Inet),
        (!inet6.is_empty()).then_some(AddressFamily::Inet6),
    ]
    .into_iter()
    .flatten()
    .collect();
    let start = exclusion_rules(&mut rules, &active_families, first_rule, bypass, selectors);
    let start = interface_rules(
        &mut rules,
        &active_families,
        start,
        bypass,
        selectors.include_interfaces,
        selectors.exclude_interfaces,
    );
    #[cfg(any(target_os = "android", test))]
    let start = if let Some(override_vpn) = selectors.android_vpn {
        const PROTECTED: u32 = 0x20000;
        for family in &active_families {
            let mark = if override_vpn { PROTECTED } else { 0 };
            rules.push(goto_rule(
                *family,
                start,
                bypass,
                vec![
                    RuleAttribute::FwMark(mark),
                    RuleAttribute::FwMask(PROTECTED),
                ],
            ));
        }
        start + 1
    } else {
        start
    };
    if strict {
        let missing_family = match (inet4.is_empty(), inet6.is_empty()) {
            (true, false) => Some(AddressFamily::Inet),
            (false, true) => Some(AddressFamily::Inet6),
            _ => None,
        };
        if let Some(family) = missing_family {
            rules.push(rule(
                family,
                first_rule,
                RuleAction::Unreachable,
                Vec::new(),
            ));
        }
    }
    if !inet4.is_empty() {
        let family = AddressFamily::Inet;
        for address in inet4 {
            let mut rule = lookup(
                family,
                start,
                table,
                vec![RuleAttribute::Destination(address.network())],
            );
            rule.header.dst_len = address.prefix_len();
            rules.push(rule);
        }
        rules.push(main_lookup(family, start + 1));
        rules.push(goto_rule(
            family,
            start + 1,
            bypass,
            vec![RuleAttribute::Iifname(name.to_owned())],
        ));
        let mut outside = lookup(
            family,
            start + 2,
            table,
            vec![RuleAttribute::Iifname("lo".to_owned())],
        );
        outside.header.flags = RuleFlags::Invert;
        rules.push(outside);
        let any = IpNet::new(Ipv4Addr::UNSPECIFIED.into(), 32).expect("valid IPv4 host prefix");
        for address in std::iter::once(&any).chain(inet4) {
            let mut rule = lookup(family, start + 2, table, source_on_loopback(*address));
            rule.header.src_len = address.prefix_len();
            rules.push(rule);
        }
        rules.push(rule(family, bypass, RuleAction::Nop, Vec::new()));
    }
    if !inet6.is_empty() {
        let family = AddressFamily::Inet6;
        rules.push(main_lookup(family, start));
        for address in inet6 {
            let mut rule = lookup(family, start, table, source_on_loopback(*address));
            rule.header.src_len = address.prefix_len();
            rules.push(rule);
        }
        rules.push(goto_rule(
            family,
            start + 1,
            bypass,
            vec![RuleAttribute::Iifname(name.to_owned())],
        ));
        for source in [0, 1 << 127] {
            let prefix = IpNet::new(Ipv6Addr::from_bits(source).into(), 1).expect("valid IPv6 /1");
            let mut rule = goto_rule(family, start + 1, bypass, source_on_loopback(prefix));
            rule.header.src_len = prefix.prefix_len();
            rules.push(rule);
        }
        rules.push(lookup(family, start + 2, table, Vec::new()));
        rules.push(rule(family, bypass, RuleAction::Nop, Vec::new()));
    }
    rules
}

fn redirect_rules(
    inet4: &[IpNet],
    inet6: &[IpNet],
    indices: TunRouteIndices,
    marks: TunRedirectMarks,
) -> Vec<RuleMessage> {
    let first = indices.first_rule;
    let table = indices.table.0;
    [
        (!inet4.is_empty(), AddressFamily::Inet),
        (!inet6.is_empty(), AddressFamily::Inet6),
    ]
    .into_iter()
    .filter(|(enabled, _)| *enabled)
    .flat_map(|(_, family)| {
        [
            goto_rule(
                family,
                first,
                first + 2,
                vec![RuleAttribute::FwMark(marks.output.get())],
            ),
            lookup(
                family,
                first + 1,
                table,
                vec![RuleAttribute::FwMark(marks.input.get())],
            ),
            rule(family, first + 2, RuleAction::Nop, Vec::new()),
            lookup(family, marks.fallback, table, Vec::new()),
        ]
    })
    .collect()
}

fn exclusion_rules(
    rules: &mut Vec<RuleMessage>,
    families: &[AddressFamily],
    start: u32,
    bypass: u32,
    selectors: &TunRuleSelectors<'_>,
) -> u32 {
    let previous_count = rules.len();
    for (source, ranges) in [
        (true, selectors.exclude_source_ports),
        (false, selectors.exclude_destination_ports),
    ] {
        for range in ranges {
            let ports = RulePortRange {
                start: *range.start(),
                end: *range.end(),
            };
            let selector = if source {
                RuleAttribute::SourcePortRange(ports)
            } else {
                RuleAttribute::DestinationPortRange(ports)
            };
            for &family in families {
                rules.push(goto_rule(family, start, bypass, vec![selector.clone()]));
            }
        }
    }
    for range in uid::bypass_ranges(selectors.include_uids, selectors.exclude_uids) {
        let selector = RuleAttribute::UidRange(RuleUidRange {
            start: *range.start(),
            end: *range.end(),
        });
        for &family in families {
            rules.push(goto_rule(family, start, bypass, vec![selector.clone()]));
        }
    }
    start + u32::from(rules.len() > previous_count)
}

fn interface_rules(
    rules: &mut Vec<RuleMessage>,
    families: &[AddressFamily],
    start: u32,
    bypass: u32,
    include: &[String],
    exclude: &[String],
) -> u32 {
    let (names, target) = if !include.is_empty() {
        (include, start + 2)
    } else if !exclude.is_empty() {
        (exclude, bypass)
    } else {
        return start;
    };
    for name in names {
        for &family in families {
            let attributes = if name.is_empty() {
                Vec::new()
            } else {
                vec![RuleAttribute::Iifname(name.clone())]
            };
            rules.push(goto_rule(family, start, target, attributes));
        }
    }
    if include.is_empty() {
        return start + 1;
    }
    for &family in families {
        rules.push(goto_rule(family, start + 1, bypass, Vec::new()));
        rules.push(rule(family, target, RuleAction::Nop, Vec::new()));
    }
    start + 3
}

fn source_on_loopback(address: IpNet) -> Vec<RuleAttribute> {
    vec![
        RuleAttribute::Iifname("lo".to_owned()),
        RuleAttribute::Source(address.network()),
    ]
}

fn main_lookup(family: AddressFamily, priority: u32) -> RuleMessage {
    let mut rule = lookup(
        family,
        priority,
        MAIN_TABLE,
        vec![
            RuleAttribute::DestinationPortRange(RulePortRange { start: 53, end: 53 }),
            RuleAttribute::SuppressPrefixLen(0),
        ],
    );
    rule.header.flags = RuleFlags::Invert;
    rule
}

fn lookup(
    family: AddressFamily,
    priority: u32,
    table: u32,
    mut attributes: Vec<RuleAttribute>,
) -> RuleMessage {
    let table_id = u8::try_from(table).unwrap_or_default();
    if table_id == 0 {
        attributes.push(RuleAttribute::Table(table));
    }
    let mut rule = rule(family, priority, RuleAction::ToTable, attributes);
    rule.header.table = table_id;
    rule
}

fn goto_rule(
    family: AddressFamily,
    priority: u32,
    target: u32,
    mut attributes: Vec<RuleAttribute>,
) -> RuleMessage {
    attributes.push(RuleAttribute::Goto(target));
    rule(family, priority, RuleAction::Goto, attributes)
}

fn rule(
    family: AddressFamily,
    priority: u32,
    action: RuleAction,
    mut attributes: Vec<RuleAttribute>,
) -> RuleMessage {
    attributes.push(RuleAttribute::Priority(priority));
    let mut rule = RuleMessage::default();
    rule.header.family = family;
    rule.header.action = action;
    rule.attributes = attributes;
    rule
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_protection_mark_precedes_the_dual_stack_route_lookup() {
        let indices = TunRouteIndices::new(188, 9000).unwrap();
        let inet4 = ["198.18.0.1/30".parse().unwrap()];
        let inet6 = ["fdfe:dcba:9876::1/126".parse().unwrap()];
        for enabled in [true, false] {
            let selectors = TunRuleSelectors {
                android_vpn: Some(enabled),
                ..Default::default()
            };
            let policy = rules("probe", &inet4, &inet6, indices, false, &selectors);
            for (position, family) in [AddressFamily::Inet, AddressFamily::Inet6]
                .iter()
                .enumerate()
            {
                let rule = &policy[position];
                assert_eq!(rule.header.family, *family);
                assert_eq!(rule.header.action, RuleAction::Goto);
                assert!(rule.attributes.contains(&RuleAttribute::FwMark(if enabled {
                    0x20000
                } else {
                    0
                })));
                assert!(rule.attributes.contains(&RuleAttribute::FwMask(0x20000)));
                assert!(rule.attributes.contains(&RuleAttribute::Priority(9000)));
            }
            assert!(
                policy[2]
                    .attributes
                    .contains(&RuleAttribute::Priority(9001))
            );
        }
    }

    #[test]
    fn strict_policy_blocks_only_a_single_missing_address_family() {
        let inet4 = ["198.18.0.1/30".parse().unwrap()];
        let inet6 = ["fdfe:dcba:9876::1/126".parse().unwrap()];
        let indices = TunRouteIndices::new(0, 4151).unwrap();
        let selectors = TunRuleSelectors::default();
        for (v4, v6, missing) in [
            (&inet4[..], &[][..], AddressFamily::Inet6),
            (&[][..], &inet6[..], AddressFamily::Inet),
        ] {
            let mut strict = rules("probe", v4, v6, indices, true, &selectors);
            assert_eq!(
                strict.remove(0),
                rule(missing, 4151, RuleAction::Unreachable, Vec::new())
            );
            assert_eq!(strict, rules("probe", v4, v6, indices, false, &selectors));
        }
        assert_eq!(
            rules("probe", &inet4, &inet6, indices, true, &selectors),
            rules("probe", &inet4, &inet6, indices, false, &selectors)
        );
        assert!(rules("probe", &[], &[], indices, true, &selectors).is_empty());
    }

    #[test]
    fn tun_route_indices_preserve_kernel_tables_and_priorities() {
        assert_eq!(
            TunRouteIndices::new(0, 0).unwrap(),
            TunRouteIndices {
                table: TunRouteTable(2022),
                first_rule: 9000
            }
        );
        for table in [1, 252, 256, u32::MAX] {
            for priority in [1, 32755, 32768, u32::MAX - BYPASS_OFFSET] {
                let indices = TunRouteIndices::new(i64::from(table), i64::from(priority)).unwrap();
                assert_eq!(indices.table, TunRouteTable(table));
                assert_eq!(indices.first_rule, priority);
            }
        }
        for table in [-1, 253, 254, 255, i64::from(u32::MAX) + 1] {
            assert!(TunRouteIndices::new(table, 0).is_err());
        }
        for priority in [-1, 32756, 32767, i64::from(u32::MAX - BYPASS_OFFSET) + 1] {
            assert!(TunRouteIndices::new(0, priority).is_err());
        }
    }
}
