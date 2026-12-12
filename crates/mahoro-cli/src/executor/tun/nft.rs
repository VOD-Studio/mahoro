//! Linux TUN redirection through an owned nftables table.

mod fw4;
mod library;
mod native;
mod providers;

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::ops::RangeInclusive;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use ipnet::IpNet;
use mahoro_common::constant::LogLevel;
use mahoro_core::config::RawTun;
use mahoro_inbound::tun::TunOptions;
use mahoro_net::interfaces::auto_route::{TunRedirectMarks, next_address_on_link};
use mahoro_net::interfaces::{flush_interface_cache, interfaces};
use serde_json::{Value, json};
use tokio::sync::watch;

use self::library::NftLibrary;
use self::providers::{ProviderPlan, ProviderUpdates};
use super::{RouteFilters, mac_address_digits, route_prefixes};
use crate::executor::Live;

const TABLE: &str = "mihomo";
const PRE: &str = "prerouting";
const OUTPUT: &str = "output";
const OUTPUT_DATAGRAM: &str = "output_udp_icmp";
const PRE_DATAGRAM: &str = "prerouting_udp_icmp";
const LOCAL_SETS: [&str; 2] = ["inet4_local_address_set", "inet6_local_address_set"];
const REDIRECT_SETS: [&str; 2] = [
    "inet4_local_redirect_address_set",
    "inet6_local_redirect_address_set",
];

pub(super) fn supports() -> bool {
    Backend::select().is_some()
}

fn validate_mac_selectors(tun: &RawTun) -> Result<(), String> {
    for addresses in [&tun.include_mac_address, &tun.exclude_mac_address] {
        let error = match addresses.as_slice() {
            [address] if mac_address_digits(address) == Some(40) => {
                "value too large for defined data type"
            }
            [_, _, ..]
                if addresses.iter().any(|address| {
                    mac_address_digits(address).is_some_and(|digits| digits != 12)
                }) =>
            {
                "invalid argument"
            }
            _ => continue,
        };
        return Err(format!("conn.Receive: netlink receive: {error}"));
    }
    Ok(())
}

fn find_program(name: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    std::env::split_paths(&paths)
        .map(|path| path.join(name))
        .find(|path| {
            path.metadata()
                .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        })
}

pub(super) struct Table {
    kernel: Arc<KernelTable>,
    updates: Option<ProviderUpdates>,
    _fw4: Option<fw4::IncludeFile>,
}

struct KernelTable {
    backend: Backend,
    active: Mutex<bool>,
}

enum Backend {
    Program(PathBuf),
    Library(NftLibrary),
    Netlink,
}

impl Backend {
    fn select() -> Option<Self> {
        find_program("nft")
            .map(Self::Program)
            .or_else(|| NftLibrary::open().ok().map(Self::Library))
            .or_else(|| native::supports().then_some(Self::Netlink))
    }

    fn apply(&self, commands: &[Value], updating_sets: bool) -> Result<(), String> {
        let input = serde_json::to_string(&json!({"nftables":commands}))
            .map_err(|error| error.to_string())?;
        match self {
            Self::Program(path) => apply_command(path, input.as_bytes()),
            Self::Library(library) => library.apply(input.into_bytes()),
            Self::Netlink => native::apply(&input, updating_sets),
        }
    }

    fn table_exists(&self, name: &str) -> bool {
        match self {
            Self::Netlink => native::table_exists(name),
            _ => self
                .apply(
                    &[json!({"list":{"table":{"family":"inet","name":name}}})],
                    false,
                )
                .is_ok(),
        }
    }
}

impl Table {
    pub(super) async fn install(
        tun: &RawTun,
        device: &str,
        options: &TunOptions,
        port: u16,
        filters: &RouteFilters,
        marks: Option<TunRedirectMarks>,
        live: watch::Receiver<Arc<Live>>,
    ) -> Result<Self, String> {
        let backend = Backend::select().ok_or("nftables backend is unavailable")?;
        validate_mac_selectors(tun)?;
        let families = [
            !options.inet4_address.is_empty(),
            !options.inet6_address.is_empty(),
        ];
        let initial = local_prefixes()?;
        let mut commands = vec![json!({"create":{"table":{"family":"inet","name":TABLE}}})];
        let providers = if let Some(marks) = marks {
            let current = live.borrow();
            let tunnel = &current.running.tunnel;
            let updates = tunnel.rule_provider_updates();
            let plan = ProviderPlan::new(tun, families, marks, tunnel, uid_exclusions(filters)?);
            let snapshot = plan.snapshot(tunnel);
            plan.install(&mut commands, &snapshot);
            Some((plan, updates, snapshot))
        } else {
            None
        };
        add_rules(
            &mut commands,
            tun,
            options,
            &initial,
            device,
            port,
            providers.as_ref().map(|(plan, _, _)| plan),
        )?;
        let device = device.to_owned();
        let mut table = tokio::task::spawn_blocking(move || {
            backend.apply(&commands, false)?;
            let mut table = Self {
                kernel: Arc::new(KernelTable {
                    backend,
                    active: Mutex::new(true),
                }),
                updates: None,
                _fw4: None,
            };
            table._fw4 = fw4::IncludeFile::install(&device, &table.kernel.backend)?;
            Ok::<_, String>(table)
        })
        .await
        .map_err(|error| error.to_string())??;
        if let Some((plan, updates, snapshot)) = providers {
            table.updates = Some(plan.watch(live, updates, snapshot, table.kernel.clone()));
        }
        Ok(table)
    }

    pub(super) async fn close(mut self) {
        if let Some(updates) = self.updates.take() {
            updates.close().await;
        }
        let _ = tokio::task::spawn_blocking(move || drop(self)).await;
    }
}

impl Drop for Table {
    fn drop(&mut self) {
        let mut active = self
            .kernel
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *active = false;
        let delete = json!({"delete":{"table":{"family":"inet","name":TABLE}}});
        if let Err(error) = self.kernel.backend.apply(&[delete], false) {
            warn("clean up TUN nftables table", &error);
        }
    }
}

fn add_rules(
    commands: &mut Vec<Value>,
    tun: &RawTun,
    options: &TunOptions,
    local: &[Vec<IpNet>; 2],
    device: &str,
    port: u16,
    providers: Option<&ProviderPlan>,
) -> Result<(), String> {
    let families = [
        !options.inet4_address.is_empty(),
        !options.inet6_address.is_empty(),
    ];
    for (i, &enabled) in families.iter().enumerate() {
        if enabled {
            commands.push(json!({"add":{"set":{
                "family":"inet","table":TABLE,"name":LOCAL_SETS[i],
                "type": if i == 0 { "ipv4_addr" } else { "ipv6_addr" },
                "flags":["interval"],"elem":elements(&local[i])
            }}}));
        }
    }
    let (destinations, loopback) = redirect_destinations(commands, tun, families);
    let redirect = |commands: &mut Vec<Value>, chain, prefix: &[Value]| {
        for destination in &destinations {
            let mut expressions = prefix.to_vec();
            expressions.extend(destination.iter().cloned());
            expressions.extend([
                compare(meta("l4proto"), "==", json!("tcp")),
                counter(),
                json!({"redirect":{"port":port}}),
            ]);
            commands.push(rule(chain, expressions));
        }
    };
    let skip_output = (!tun.include_interface.is_empty()
        && !tun.include_interface.iter().any(|name| name == "lo"))
        || tun.exclude_interface.iter().any(|name| name == "lo");
    if !skip_output {
        commands.push(chain(OUTPUT, OUTPUT, "nat", -150));
        if let Some(providers) = providers {
            let marks = providers.marks;
            commands.push(return_matching(
                OUTPUT,
                compare(meta("mark"), "==", json!(marks.output)),
            ));
            providers.add_uid_exclusions(commands, OUTPUT);
            destination_exclusions(commands, OUTPUT, tun, options, families, Some(providers))?;
            reject_missing(commands, OUTPUT, tun.strict_route, families);
            redirect(commands, OUTPUT, &[]);
            if let Some(families) = loopback {
                add_loopback_reroute(
                    commands,
                    "output_route",
                    OUTPUT,
                    "route",
                    -150,
                    families,
                    marks.input.get(),
                );
            }
            commands.push(chain(OUTPUT_DATAGRAM, OUTPUT, "route", -150));
            commands.push(datagrams_only(OUTPUT_DATAGRAM));
            for mark in [meta("mark"), ct_mark()] {
                commands.push(return_matching(
                    OUTPUT_DATAGRAM,
                    compare(mark, "==", json!(marks.output)),
                ));
            }
            providers.add_uid_exclusions(commands, OUTPUT_DATAGRAM);
            destination_exclusions(
                commands,
                OUTPUT_DATAGRAM,
                tun,
                options,
                families,
                Some(providers),
            )?;
            reject_missing(commands, OUTPUT_DATAGRAM, tun.strict_route, families);
            commands.push(rule(
                OUTPUT_DATAGRAM,
                mark_new_flows(marks.input.get(), true),
            ));
        } else {
            redirect(
                commands,
                OUTPUT,
                &[compare(meta("oifname"), "==", json!(device))],
            );
        }
    }
    commands.push(chain(PRE, PRE, "nat", -99));
    ingress_exclusions(commands, PRE, tun, device);
    destination_exclusions(commands, PRE, tun, options, families, providers)?;
    reject_missing(commands, PRE, tun.strict_route, families);
    redirect(commands, PRE, &[]);
    if let Some(providers) = providers {
        let marks = providers.marks;
        commands.push(rule(PRE, mark_new_flows(marks.input.get(), true)));
        if let Some(families) = loopback {
            add_loopback_reroute(
                commands,
                "prerouting_filter",
                PRE,
                "filter",
                -99,
                families,
                marks.input.get(),
            );
        }
        commands.push(chain(PRE_DATAGRAM, PRE, "filter", -98));
        commands.push(datagrams_only(PRE_DATAGRAM));
        commands.push(return_matching(
            PRE_DATAGRAM,
            compare(meta("iifname"), "==", json!(device)),
        ));
        commands.push(rule(
            PRE_DATAGRAM,
            vec![
                compare(meta("iifname"), "!=", json!(device)),
                compare(ct_mark(), "==", json!(marks.input)),
                mangle(meta("mark"), ct_mark()),
                counter(),
            ],
        ));
        let mut unmarked = vec![compare(ct_mark(), "!=", json!(marks.input))];
        unmarked.extend(mark_new_flows(marks.output.get(), false));
        commands.push(rule(PRE_DATAGRAM, unmarked));
    }
    Ok(())
}

fn ct_mark() -> Value {
    json!({"ct":{"key":"mark"}})
}

fn mangle(key: Value, value: Value) -> Value {
    json!({"mangle":{"key":key,"value":value}})
}

fn datagrams_only(chain: &str) -> Value {
    rule(
        chain,
        vec![
            compare(
                meta("l4proto"),
                "!=",
                json!({"set":["icmp","udp","ipv6-icmp"]}),
            ),
            json!({"return":null}),
        ],
    )
}

fn mark_new_flows(mark: u32, return_after: bool) -> Vec<Value> {
    let mut expressions = vec![
        mangle(meta("mark"), json!(mark)),
        mangle(ct_mark(), meta("mark")),
        counter(),
    ];
    if return_after {
        expressions.push(json!({"return":null}));
    }
    expressions
}

fn add_loopback_reroute(
    commands: &mut Vec<Value>,
    name: &str,
    hook: &str,
    kind: &str,
    priority: i32,
    families: [bool; 2],
    input_mark: u32,
) {
    commands.push(chain(name, hook, kind, priority));
    for (i, protocol) in ["ip", "ip6"]
        .into_iter()
        .enumerate()
        .filter(|(i, _)| families[*i])
    {
        let mut expressions = vec![
            compare(meta("l4proto"), "==", json!("tcp")),
            compare(meta("mark"), "!=", json!(input_mark)),
            compare(
                payload(protocol, "daddr"),
                "==",
                json!(format!("@{}", REDIRECT_SETS[i])),
            ),
        ];
        if hook == OUTPUT {
            expressions.extend(mark_new_flows(input_mark, false));
        } else {
            expressions.extend([mangle(meta("mark"), json!(input_mark)), counter()]);
        }
        commands.push(rule(name, expressions));
    }
}

fn ingress_exclusions(commands: &mut Vec<Value>, chain: &str, tun: &RawTun, device: &str) {
    commands.push(return_matching(
        chain,
        compare(meta("iifname"), "==", json!(device)),
    ));
    for (names, operation) in [
        (&tun.include_interface, "!="),
        (&tun.exclude_interface, "=="),
    ] {
        if let [one] = names.as_slice() {
            commands.push(return_matching(
                chain,
                compare(meta("iifname"), operation, json!(one)),
            ));
        } else if !names.is_empty() {
            commands.push(return_matching(
                chain,
                compare(meta("iifname"), operation, json!({"set":names})),
            ));
        }
    }
    if !tun.include_mac_address.is_empty() {
        commands.push(return_matching(
            chain,
            compare(meta("iiftype"), "!=", json!("ether")),
        ));
    }
    for (addresses, operation) in [
        (&tun.include_mac_address, "!="),
        (&tun.exclude_mac_address, "=="),
    ] {
        let mut values = match addresses.as_slice() {
            [address] if mac_address_digits(address) == Some(16) => {
                // The reference compares eight bytes against a six-byte Ethernet
                // address followed by the register's two zero padding bytes.
                let value = mac_address_value(address);
                if value & 0xffff != 0 {
                    if operation == "!=" {
                        commands.push(rule(chain, vec![counter(), json!({"return":null})]));
                    }
                    continue;
                }
                vec![value >> 16]
            }
            _ => addresses
                .iter()
                .map(|address| mac_address_value(address))
                .collect(),
        };
        values.sort_unstable();
        values.dedup();
        let right = match values.as_slice() {
            [] => continue,
            [one] => json!(one),
            _ => json!({"set":values}),
        };
        // Ethernet source address starts after the 48-bit destination.
        let source = json!({"payload":{"base":"ll","offset":48,"len":48}});
        commands.push(return_matching(chain, compare(source, operation, right)));
    }
}

fn destination_exclusions(
    commands: &mut Vec<Value>,
    chain: &str,
    tun: &RawTun,
    options: &TunOptions,
    families: [bool; 2],
    providers: Option<&ProviderPlan>,
) -> Result<(), String> {
    for (lists, operation) in [
        (
            [
                tun.route_address.as_slice(),
                tun.inet4_route_address.as_slice(),
                tun.inet6_route_address.as_slice(),
            ],
            "!=",
        ),
        (
            [
                tun.route_exclude_address.as_slice(),
                tun.inet4_route_exclude_address.as_slice(),
                tun.inet6_route_exclude_address.as_slice(),
            ],
            "==",
        ),
    ] {
        let prefixes = route_prefixes(lists).map_err(|error| error.to_string())?;
        for (i, protocol) in ["ip", "ip6"].into_iter().enumerate() {
            let family: Vec<_> = prefixes
                .iter()
                .filter(|prefix| prefix.addr().is_ipv4() == (i == 0))
                .copied()
                .collect();
            if !family.is_empty() {
                commands.push(return_matching(
                    chain,
                    compare(
                        payload(protocol, "daddr"),
                        operation,
                        json!({"set":elements(&IpNet::aggregate(&family))}),
                    ),
                ));
            }
        }
    }
    if chain != OUTPUT_DATAGRAM && matches!(tun.dns_mode.as_str(), "" | "hijack") {
        for (i, (protocol, addresses)) in [
            ("ip", &options.inet4_address),
            ("ip6", &options.inet6_address),
        ]
        .into_iter()
        .enumerate()
        {
            if let Some(dns) = addresses.first().and_then(|ip| next_address_on_link(*ip)) {
                let mut expressions = if chain == OUTPUT {
                    vec![
                        compare(meta("nfproto"), "==", json!(["ipv4", "ipv6"][i])),
                        compare(meta("oifname"), "!=", json!("lo")),
                    ]
                } else {
                    vec![compare(
                        payload(protocol, "saddr"),
                        "==",
                        json!(format!("@{}", LOCAL_SETS[i])),
                    )]
                };
                expressions.extend([
                    compare(meta("l4proto"), "==", json!({"set":["tcp","udp"]})),
                    compare(payload("th", "dport"), "==", json!(53)),
                    counter(),
                    json!({"dnat":{"family":protocol,"addr":dns.to_string()}}),
                ]);
                commands.push(rule(chain, expressions));
            }
        }
    }
    for (i, protocol) in ["ip", "ip6"].into_iter().enumerate() {
        if families[i] {
            commands.push(return_matching(
                chain,
                compare(
                    payload(protocol, "daddr"),
                    "==",
                    json!(format!("@{}", LOCAL_SETS[i])),
                ),
            ));
        }
    }
    if let Some(providers) = providers {
        for (protocol, operation, name) in providers.destinations() {
            commands.push(return_matching(
                chain,
                compare(
                    payload(protocol, "daddr"),
                    operation,
                    json!(format!("@{name}")),
                ),
            ));
        }
    }
    commands.push(rule(
        chain,
        vec![
            compare(json!({"tcp option":{"name":"mptcp"}}), "==", json!(true)),
            counter(),
            json!({"drop":null}),
        ],
    ));
    Ok(())
}

fn reject_missing(commands: &mut Vec<Value>, chain: &str, strict: bool, families: [bool; 2]) {
    if strict {
        let reject = match families {
            [true, false] => Some(("ipv6", "icmpv6", "no-route")),
            [false, true] => Some(("ipv4", "icmp", "net-unreachable")),
            _ => None,
        };
        if let Some((family, protocol, code)) = reject {
            commands.push(rule(
                chain,
                vec![
                    compare(meta("nfproto"), "==", json!(family)),
                    counter(),
                    json!({"reject":{"type":protocol,"expr":code}}),
                ],
            ));
        }
    }
}

fn redirect_destinations(
    commands: &mut Vec<Value>,
    tun: &RawTun,
    families: [bool; 2],
) -> (Vec<Option<Value>>, Option<[bool; 2]>) {
    let mut loopback = [Vec::new(), Vec::new()];
    for address in &tun.loopback_address {
        // nftables keys use the address bytes without the IPv6 scope.
        let ip = address
            .split_once('%')
            .map_or(address.as_str(), |(ip, _)| ip);
        if let Ok(ip) = ip.parse::<IpAddr>() {
            loopback[usize::from(ip.is_ipv6())].push(ip);
        }
    }
    let match_family = |family| compare(meta("nfproto"), "==", json!(family));
    if loopback.iter().all(Vec::is_empty) {
        let family = match families {
            [true, false] => Some(match_family("ipv4")),
            [false, true] => Some(match_family("ipv6")),
            _ => None,
        };
        return (vec![family], None);
    }
    let loopback_families = [
        families[0] && !loopback[0].is_empty(),
        families[1] && !loopback[1].is_empty(),
    ];
    let mut destinations = Vec::new();
    for (i, addresses) in loopback
        .iter_mut()
        .enumerate()
        .filter(|(i, _)| families[*i])
    {
        let (family, protocol, kind) =
            [("ipv4", "ip", "ipv4_addr"), ("ipv6", "ip6", "ipv6_addr")][i];
        let destination = if addresses.is_empty() {
            match_family(family)
        } else {
            addresses.sort_unstable();
            addresses.dedup();
            let name = REDIRECT_SETS[i];
            commands.push(json!({"add":{"set":{
                "family":"inet","table":TABLE,"name":name,"type":kind,
                "flags":["constant"],"elem":addresses
            }}}));
            compare(payload(protocol, "daddr"), "!=", json!(format!("@{name}")))
        };
        destinations.push(Some(destination));
    }
    (destinations, Some(loopback_families))
}

fn chain(name: &str, hook: &str, kind: &str, priority: i32) -> Value {
    json!({"add":{"chain":{"family":"inet","table":TABLE,"name":name,
                         "type":kind,"hook":hook,"prio":priority,"policy":"accept"}}})
}

fn rule(chain: &str, expressions: Vec<Value>) -> Value {
    json!({"add":{"rule":{"family":"inet","table":TABLE,"chain":chain,"expr":expressions}}})
}

fn return_matching(chain: &str, condition: Value) -> Value {
    rule(chain, vec![condition, counter(), json!({"return":null})])
}

fn compare(left: Value, operation: &str, right: Value) -> Value {
    json!({"match":{"left":left,"op":operation,"right":right}})
}

fn meta(key: &str) -> Value {
    json!({"meta":{"key":key}})
}

fn payload(protocol: &str, field: &str) -> Value {
    json!({"payload":{"protocol":protocol,"field":field}})
}

fn counter() -> Value {
    json!({"counter":null})
}

struct UidExclusion {
    condition: Value,
    interval: bool,
}

impl UidExclusion {
    fn rule(&self, chain: &str) -> Value {
        let mut command = return_matching(chain, self.condition.clone());
        if self.interval {
            command["add"]["rule"]["comment"] = json!("not a bug :(");
        }
        command
    }
}

fn uid_exclusions(filters: &RouteFilters) -> Result<Vec<UidExclusion>, String> {
    [(&filters.include_uids, "!="), (&filters.exclude_uids, "==")]
        .into_iter()
        .filter(|(ranges, _)| !ranges.is_empty())
        .map(|(ranges, operation)| {
            let (right, interval) = match ranges.as_slice() {
                [one] if one.start() == one.end() => (json!(one.start()), false),
                _ => (uid_interval_set(ranges)?, true),
            };
            Ok(UidExclusion {
                condition: compare(meta("skuid"), operation, right),
                interval,
            })
        })
        .collect()
}

fn uid_interval_set(ranges: &[RangeInclusive<u32>]) -> Result<Value, String> {
    let mut endpoints = Vec::with_capacity(ranges.len() * 2);
    let mut intervals = Vec::with_capacity(ranges.len());
    for range in ranges {
        // The reference encodes anonymous UID interval boundaries in native byte order.
        // nftables interprets these keys as big-endian integers and skips a leading end marker.
        let start = range.start().to_be();
        let end = range.end().wrapping_add(1).to_be();
        endpoints.extend([start, end]);
        intervals.push((start, if end > start { end - 1 } else { u32::MAX }));
    }
    endpoints.sort_unstable();
    intervals.sort_unstable();
    if endpoints.windows(2).any(|pair| pair[0] == pair[1])
        || intervals.windows(2).any(|pair| pair[0].1 >= pair[1].0)
    {
        return Err(
            "conn.Receive: netlink receive: file exists\nnetlink receive: file exists".to_owned(),
        );
    }
    let elements: Vec<_> = intervals
        .into_iter()
        .map(|(start, end)| {
            if start == end {
                json!(start)
            } else {
                json!({"range":[start,end]})
            }
        })
        .collect();
    Ok(json!({"set":elements}))
}

fn mac_address_value(address: &str) -> u64 {
    address
        .chars()
        .filter_map(|digit| digit.to_digit(16))
        .fold(0, |value, digit| (value << 4) | u64::from(digit))
}

fn elements(prefixes: &[IpNet]) -> Vec<Value> {
    prefixes
        .iter()
        .map(|prefix| {
            if prefix.prefix_len() == prefix.max_prefix_len() {
                json!(prefix.addr().to_string())
            } else {
                json!({"prefix":{"addr":prefix.network().to_string(),"len":prefix.prefix_len()}})
            }
        })
        .collect()
}

fn local_prefixes() -> Result<[Vec<IpNet>; 2], String> {
    flush_interface_cache();
    let table = interfaces().map_err(|error| error.to_string())?;
    let mut prefixes = [Vec::new(), Vec::new()];
    for interface in table.entries() {
        for prefix in &interface.addresses {
            let address = prefix.addr();
            let global = !address.is_unspecified()
                && !address.is_multicast()
                && !address.is_loopback()
                && match address {
                    IpAddr::V4(ip) => !ip.is_link_local() && ip != Ipv4Addr::BROADCAST,
                    IpAddr::V6(ip) => !ip.is_unicast_link_local(),
                };
            if interface.name == "lo" || global {
                prefixes[usize::from(address.is_ipv6())].push(prefix.trunc());
            }
        }
    }
    Ok(prefixes.map(|prefixes| IpNet::aggregate(&prefixes)))
}

fn apply_command(path: &Path, input: &[u8]) -> Result<(), String> {
    let mut child = Command::new(path)
        .args(["-j", "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("nft: {error}"))?;
    let sent = child
        .stdin
        .take()
        .expect("piped nft stdin")
        .write_all(input);
    let result = child
        .wait_with_output()
        .map_err(|error| format!("nft: {error}"))?;
    if !result.status.success() {
        return Err(format!(
            "nft: {}",
            String::from_utf8_lossy(&result.stderr).trim()
        ));
    }
    sent.map_err(|error| format!("nft: {error}"))
}

fn warn(message: &str, error: &str) {
    crate::log_line(LogLevel::Warning.as_str(), &format!("{message}: {error}"));
}
