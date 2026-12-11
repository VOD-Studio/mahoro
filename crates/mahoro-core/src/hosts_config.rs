//! Configured host values and alias validation.

use std::borrow::Cow;
use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use mahoro_common::{metadata::ScopedIpv6, structure::DynValue};
use mahoro_dns::hosts::{HostValue, HostsTable};

use crate::config::RawConfig;

pub(crate) fn parse_hosts(
    raw: &RawConfig,
    mut warn: impl FnMut(String),
) -> Result<HostsTable, String> {
    let disable_system_hosts = std::env::var("DISABLE_SYSTEM_HOSTS")
        .is_ok_and(|value| matches!(value.as_str(), "1" | "t" | "T" | "true" | "TRUE" | "True"));
    let mut table = HostsTable::new(raw.dns.use_system_hosts && !disable_system_hosts);
    table
        .insert_pattern("localhost", vec![HostValue::Ip(Ipv4Addr::LOCALHOST.into())])
        .map_err(|error| error.to_string())?;
    let mut lan = None;
    for (domain, raw_value) in &raw.hosts {
        let values = match raw_value {
            DynValue::String(text) => vec![Cow::Borrowed(text.as_str())],
            DynValue::ByteString(bytes) => vec![String::from_utf8_lossy(bytes)],
            DynValue::Seq(items) => items
                .iter()
                .map(|item| go_format(item, Verb::Value))
                .collect(),
            _ => return Err("value format error, must be string or array".to_owned()),
        };
        let hosts = if values.len() == 1 && values[0] == "lan" {
            let addresses = lan.get_or_insert_with(|| match interface_addresses() {
                Ok(addresses) => addresses,
                Err(error) => {
                    warn(format!("insert lan to host error: {error}"));
                    Vec::new()
                }
            });
            (!addresses.is_empty()).then(|| addresses.iter().copied().map(HostValue::Ip).collect())
        } else {
            host_values(&values)
        };
        let hosts = hosts.ok_or_else(|| {
            format!(
                "{} is not a valid value",
                go_format(raw_value, Verb::String)
            )
        })?;
        if let [HostValue::Domain(alias)] = hosts.as_slice()
            && closes_alias_cycle(&table, domain, alias)
        {
            return Err(format!("{domain}, there is a cycle in domain name mapping"));
        }
        if let Err(error) = table.insert_pattern(domain, hosts) {
            warn(format!("skip invalid hosts entry: {error}"));
        }
    }
    Ok(table)
}

fn host_values(values: &[Cow<'_, str>]) -> Option<Vec<HostValue>> {
    match values {
        [] => None,
        [host] => {
            if let Some(value) = parse_ip(host) {
                return Some(vec![value]);
            }
            let domain = host.trim_matches('.');
            // The reference only requires two dot-separated parts for an alias.
            domain
                .contains('.')
                .then(|| vec![HostValue::Domain(domain.to_owned())])
        }
        _ => values.iter().map(|host| parse_ip(host)).collect(),
    }
}

fn parse_ip(host: &str) -> Option<HostValue> {
    if let Some((address, zone)) = host.split_once('%') {
        if zone.is_empty() {
            return None;
        }
        let address = address.parse::<Ipv6Addr>().ok()?;
        if let Some(ipv4) = address.to_ipv4_mapped() {
            return Some(HostValue::Ip(ipv4.into()));
        }
        return Some(HostValue::ScopedIpv6(ScopedIpv6 {
            address,
            zone: zone.to_owned(),
        }));
    }
    host.parse::<IpAddr>()
        .ok()
        .map(|ip| HostValue::Ip(ip.to_canonical()))
}

fn interface_addresses() -> io::Result<Vec<IpAddr>> {
    Ok(mahoro_net::interfaces::interfaces()?
        .entries()
        .iter()
        .flat_map(|interface| interface.addresses.iter())
        .map(|network| network.addr().to_canonical())
        .filter(|ip| {
            !ip.is_loopback()
                && match ip {
                    IpAddr::V4(ip) => !ip.is_link_local(),
                    IpAddr::V6(ip) => !ip.is_unicast_link_local(),
                }
        })
        .collect())
}

fn closes_alias_cycle<'a>(table: &'a HostsTable, domain: &str, mut alias: &'a str) -> bool {
    let mut visited = HashSet::new();
    while let Some(next) = table.configured_alias(alias) {
        if next == domain || !visited.insert(alias) {
            return true;
        }
        alias = next;
    }
    false
}

#[derive(Clone, Copy)]
enum Verb {
    Value,
    String,
}

fn go_format(value: &DynValue, verb: Verb) -> Cow<'_, str> {
    let (kind, text) = match value {
        DynValue::String(value) => return Cow::Borrowed(value),
        DynValue::ByteString(bytes) => return String::from_utf8_lossy(bytes),
        DynValue::Null => return Cow::Borrowed("<nil>"),
        DynValue::Bool(value) => ("bool", value.to_string()),
        DynValue::Int(value) => {
            let kind = if isize::try_from(*value).is_ok() {
                "int"
            } else {
                "int64"
            };
            (kind, value.to_string())
        }
        DynValue::Uint(value) => {
            let kind = if isize::try_from(*value).is_ok() {
                "int"
            } else {
                "uint64"
            };
            (kind, value.to_string())
        }
        DynValue::Float(value) => ("float64", go_float(*value)),
        DynValue::Seq(values) => {
            let elements = values
                .iter()
                .map(|value| go_format(value, verb))
                .collect::<Vec<_>>();
            return Cow::Owned(format!("[{}]", elements.join(" ")));
        }
        DynValue::Map(entries) => {
            let mut entries = entries.iter().collect::<Vec<_>>();
            entries.sort_unstable_by_key(|(key, _)| *key);
            let elements = entries
                .into_iter()
                .map(|(key, value)| format!("{key}:{}", go_format(value, verb)))
                .collect::<Vec<_>>();
            return Cow::Owned(format!("map[{}]", elements.join(" ")));
        }
    };
    Cow::Owned(match verb {
        Verb::Value => text,
        Verb::String => format!("%!s({kind}={text})"),
    })
}

fn go_float(value: f64) -> String {
    if value.is_infinite() {
        return if value.is_sign_positive() {
            "+Inf"
        } else {
            "-Inf"
        }
        .to_owned();
    }
    if value.is_nan() || value == 0.0 || (1e-4..1e6).contains(&value.abs()) {
        return value.to_string();
    }
    let formatted = format!("{value:e}");
    let (mantissa, exponent) = formatted.split_once('e').expect("scientific exponent");
    let exponent = exponent.parse::<i32>().expect("numeric exponent");
    format!("{mantissa}e{exponent:+03}")
}
