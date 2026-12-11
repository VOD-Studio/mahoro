//! Linux TUN redirection through an owned nftables table.

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};

use ipnet::IpNet;
use mahoro_common::constant::LogLevel;
use mahoro_core::config::RawTun;
use mahoro_inbound::tun::TunOptions;
use mahoro_net::interfaces::auto_route::next_address_on_link;
use mahoro_net::interfaces::{flush_interface_cache, interfaces};
use serde_json::{Value, json};

use super::{mac_address_digits, route_prefixes};

const TABLE: &str = "mihomo";
const LOCAL_SETS: [&str; 2] = ["inet4_local_address_set", "inet6_local_address_set"];
const REDIRECT_SETS: [&str; 2] = [
    "inet4_local_redirect_address_set",
    "inet6_local_redirect_address_set",
];

pub(super) fn supports(tun: &RawTun) -> bool {
    tun.include_mac_address
        .iter()
        .chain(&tun.exclude_mac_address)
        .all(|address| mac_address_digits(address).is_none_or(|digits| digits == 12))
        && std::env::var_os("PATH").is_some_and(|paths| {
            std::env::split_paths(&paths).any(|path| {
                path.join("nft")
                    .metadata()
                    .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
            })
        })
}

pub(super) struct Table;

impl Table {
    pub(super) async fn install(
        tun: &RawTun,
        device: &str,
        options: &TunOptions,
        port: u16,
    ) -> Result<Self, String> {
        let families = [
            !options.inet4_address.is_empty(),
            !options.inet6_address.is_empty(),
        ];
        let initial = local_prefixes()?;
        let commands = commands(tun, options, families, &initial, device, port)?;
        tokio::task::spawn_blocking(move || apply(&commands).map(|()| Self))
            .await
            .map_err(|error| error.to_string())?
    }

    pub(super) async fn close(self) {
        let _ = tokio::task::spawn_blocking(move || drop(self)).await;
    }
}

impl Drop for Table {
    fn drop(&mut self) {
        let delete = json!({"delete":{"table":{"family":"inet","name":TABLE}}});
        if let Err(error) = apply(&[delete]) {
            warn("clean up TUN nftables table", &error);
        }
    }
}

fn commands(
    tun: &RawTun,
    options: &TunOptions,
    families: [bool; 2],
    local: &[Vec<IpNet>; 2],
    device: &str,
    port: u16,
) -> Result<Vec<Value>, String> {
    let mut commands = vec![json!({"create":{"table":{"family":"inet","name":TABLE}}})];
    for (i, &enabled) in families.iter().enumerate() {
        if enabled {
            commands.push(json!({"add":{"set":{
                "family":"inet","table":TABLE,"name":LOCAL_SETS[i],
                "type": if i == 0 { "ipv4_addr" } else { "ipv6_addr" },
                "flags":["interval"],"elem":elements(&local[i])
            }}}));
        }
    }
    let destinations = redirect_destinations(&mut commands, tun, families);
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
        commands.push(chain("output", -150));
        redirect(
            &mut commands,
            "output",
            &[compare(meta("oifname"), "==", json!(device))],
        );
    }
    const PRE: &str = "prerouting";
    commands.push(chain(PRE, -99));
    commands.push(return_matching(
        PRE,
        compare(meta("iifname"), "==", json!(device)),
    ));
    for (names, operation) in [
        (&tun.include_interface, "!="),
        (&tun.exclude_interface, "=="),
    ] {
        if let [one] = names.as_slice() {
            commands.push(return_matching(
                PRE,
                compare(meta("iifname"), operation, json!(one)),
            ));
        } else if !names.is_empty() {
            commands.push(return_matching(
                PRE,
                compare(meta("iifname"), operation, json!({"set":names})),
            ));
        }
    }
    if !tun.include_mac_address.is_empty() {
        commands.push(return_matching(
            PRE,
            compare(meta("iiftype"), "!=", json!("ether")),
        ));
    }
    for (addresses, operation) in [
        (&tun.include_mac_address, "!="),
        (&tun.exclude_mac_address, "=="),
    ] {
        let mut values: Vec<_> = addresses
            .iter()
            .map(|address| ethernet_address(address))
            .collect();
        values.sort_unstable();
        values.dedup();
        let right = match values.as_slice() {
            [] => continue,
            [one] => json!(one),
            _ => json!({"set":values}),
        };
        // Ethernet source address starts after the 48-bit destination.
        let source = json!({"payload":{"base":"ll","offset":48,"len":48}});
        commands.push(return_matching(PRE, compare(source, operation, right)));
    }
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
                    PRE,
                    compare(
                        payload(protocol, "daddr"),
                        operation,
                        json!({"set":elements(&IpNet::aggregate(&family))}),
                    ),
                ));
            }
        }
    }
    if matches!(tun.dns_mode.as_str(), "" | "hijack") {
        for (i, (protocol, addresses)) in [
            ("ip", &options.inet4_address),
            ("ip6", &options.inet6_address),
        ]
        .into_iter()
        .enumerate()
        {
            if let Some(dns) = addresses.first().and_then(|ip| next_address_on_link(*ip)) {
                commands.push(rule(
                    PRE,
                    vec![
                        compare(
                            payload(protocol, "saddr"),
                            "==",
                            json!(format!("@{}", LOCAL_SETS[i])),
                        ),
                        compare(meta("l4proto"), "==", json!({"set":["tcp","udp"]})),
                        compare(payload("th", "dport"), "==", json!(53)),
                        counter(),
                        json!({"dnat":{"family":protocol,"addr":dns.to_string()}}),
                    ],
                ));
            }
        }
    }
    for (i, protocol) in ["ip", "ip6"].into_iter().enumerate() {
        if families[i] {
            commands.push(return_matching(
                PRE,
                compare(
                    payload(protocol, "daddr"),
                    "==",
                    json!(format!("@{}", LOCAL_SETS[i])),
                ),
            ));
        }
    }
    commands.push(rule(
        PRE,
        vec![
            compare(json!({"tcp option":{"name":"mptcp"}}), "==", json!(true)),
            counter(),
            json!({"drop":null}),
        ],
    ));
    if tun.strict_route {
        let reject = match families {
            [true, false] => Some(("ipv6", "icmpv6", "no-route")),
            [false, true] => Some(("ipv4", "icmp", "net-unreachable")),
            _ => None,
        };
        if let Some((family, protocol, code)) = reject {
            commands.push(rule(
                PRE,
                vec![
                    compare(meta("nfproto"), "==", json!(family)),
                    counter(),
                    json!({"reject":{"type":protocol,"expr":code}}),
                ],
            ));
        }
    }
    redirect(&mut commands, PRE, &[]);
    Ok(commands)
}

fn redirect_destinations(
    commands: &mut Vec<Value>,
    tun: &RawTun,
    families: [bool; 2],
) -> Vec<Option<Value>> {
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
        return vec![match families {
            [true, false] => Some(match_family("ipv4")),
            [false, true] => Some(match_family("ipv6")),
            _ => None,
        }];
    }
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
    destinations
}

fn chain(hook: &str, priority: i32) -> Value {
    json!({"add":{"chain":{"family":"inet","table":TABLE,"name":hook,
                         "type":"nat","hook":hook,"prio":priority,"policy":"accept"}}})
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

fn ethernet_address(address: &str) -> u64 {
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

fn apply(commands: &[Value]) -> Result<(), String> {
    let input =
        serde_json::to_vec(&json!({"nftables":commands})).map_err(|error| error.to_string())?;
    let mut child = Command::new("nft")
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
        .write_all(&input);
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
