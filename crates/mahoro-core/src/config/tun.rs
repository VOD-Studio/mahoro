//! The `tun:` section and the TUN configuration the controller reports.
//!
//! Ported from `RawTun` in `reference/mihomo/config/config.go` and `Tun` in
//! `reference/mihomo/listener/config/tun.go`.

mod controller_patch;

use std::cmp::Ordering;
use std::net::{IpAddr, SocketAddr};

use mahoro_common::structure::DynValue;
use serde::{Deserialize, Deserializer, de};
use serde_json::{Map, Value, json};

use super::diagnostic::quote;
use super::{IpPrefix, listen_address, null_default};

pub use controller_patch::TunPatch;

/// The interface name `listener/sing_tun` gives a TUN interface that names none.
pub const DEFAULT_TUN_DEVICE: &str = "Meta";
/// The MTU of a TUN interface that names none.
pub const DEFAULT_TUN_MTU: u32 = 9000;
/// The segment size reported for a TUN interface that names none.
pub const DEFAULT_TUN_GSO_MAX_SIZE: u32 = 65536;

fn optional_stack<'de, D: Deserializer<'de>>(input: D) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(input)?
        .as_deref()
        .map(parse_stack)
        .transpose()
        .map_err(de::Error::custom)
}

pub(super) fn parse_stack(value: &str) -> Result<String, &'static str> {
    let stack = value.to_ascii_lowercase();
    match stack.as_str() {
        "gvisor" | "system" | "mixed" | "mips" => Ok(stack),
        _ => Err("invalid tun stack"),
    }
}

fn stack<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    Ok(optional_stack(input)?.unwrap_or_else(|| "mips".to_owned()))
}

/// `tun:` section.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawTun {
    pub enable: bool,
    pub device: String,
    #[serde(deserialize_with = "stack")]
    pub stack: String,
    pub dns_mode: String,
    #[serde(deserialize_with = "null_default")]
    pub dns_hijack: Vec<String>,
    pub auto_route: bool,
    pub auto_detect_interface: bool,
    pub mtu: u32,
    pub gso: bool,
    pub gso_max_size: u32,
    #[serde(deserialize_with = "null_default")]
    pub inet6_address: Vec<String>,
    pub iproute2_table_index: i64,
    pub iproute2_rule_index: i64,
    pub auto_redirect: bool,
    pub auto_redirect_input_mark: u32,
    pub auto_redirect_output_mark: u32,
    pub auto_redirect_iproute2_fallback_rule_index: i64,
    #[serde(deserialize_with = "null_default")]
    pub loopback_address: Vec<String>,
    pub strict_route: bool,
    #[serde(deserialize_with = "route_prefix_list")]
    pub route_address: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub route_address_set: Vec<String>,
    #[serde(deserialize_with = "route_prefix_list")]
    pub route_exclude_address: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub route_exclude_address_set: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub include_interface: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub exclude_interface: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub include_uid: Vec<u32>,
    #[serde(deserialize_with = "null_default")]
    pub include_uid_range: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub exclude_uid: Vec<u32>,
    #[serde(deserialize_with = "null_default")]
    pub exclude_uid_range: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub exclude_src_port: Vec<u16>,
    #[serde(deserialize_with = "null_default")]
    pub exclude_src_port_range: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub exclude_dst_port: Vec<u16>,
    #[serde(deserialize_with = "null_default")]
    pub exclude_dst_port_range: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub include_android_user: Vec<i64>,
    #[serde(deserialize_with = "null_default")]
    pub include_package: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub exclude_package: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub include_mac_address: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub exclude_mac_address: Vec<String>,
    pub endpoint_independent_nat: bool,
    pub udp_timeout: i64,
    pub icmp_timeout: i64,
    pub disable_icmp_forwarding: bool,
    pub congestion_controller: String,
    pub file_descriptor: i64,
    #[serde(deserialize_with = "route_prefix_list")]
    pub inet4_route_address: Vec<String>,
    #[serde(deserialize_with = "route_prefix_list")]
    pub inet6_route_address: Vec<String>,
    #[serde(deserialize_with = "route_prefix_list")]
    pub inet4_route_exclude_address: Vec<String>,
    #[serde(deserialize_with = "route_prefix_list")]
    pub inet6_route_exclude_address: Vec<String>,
    pub recvmsgx: bool,
    pub sendmsgx: bool,
    pub processors_per_channel: i64,
}

impl Default for RawTun {
    fn default() -> Self {
        Self {
            enable: false,
            device: String::new(),
            stack: "mips".to_owned(),
            dns_mode: String::new(),
            dns_hijack: vec!["0.0.0.0:53".to_owned()],
            auto_route: true,
            auto_detect_interface: true,
            mtu: 0,
            gso: false,
            gso_max_size: 0,
            inet6_address: vec!["fdfe:dcba:9876::1/126".to_owned()],
            iproute2_table_index: 0,
            iproute2_rule_index: 0,
            auto_redirect: false,
            auto_redirect_input_mark: 0,
            auto_redirect_output_mark: 0,
            auto_redirect_iproute2_fallback_rule_index: 0,
            loopback_address: Vec::new(),
            strict_route: false,
            route_address: Vec::new(),
            route_address_set: Vec::new(),
            route_exclude_address: Vec::new(),
            route_exclude_address_set: Vec::new(),
            include_interface: Vec::new(),
            exclude_interface: Vec::new(),
            include_uid: Vec::new(),
            include_uid_range: Vec::new(),
            exclude_uid: Vec::new(),
            exclude_uid_range: Vec::new(),
            exclude_src_port: Vec::new(),
            exclude_src_port_range: Vec::new(),
            exclude_dst_port: Vec::new(),
            exclude_dst_port_range: Vec::new(),
            include_android_user: Vec::new(),
            include_package: Vec::new(),
            exclude_package: Vec::new(),
            include_mac_address: Vec::new(),
            exclude_mac_address: Vec::new(),
            endpoint_independent_nat: false,
            udp_timeout: 0,
            icmp_timeout: 0,
            disable_icmp_forwarding: false,
            congestion_controller: String::new(),
            file_descriptor: 0,
            inet4_route_address: Vec::new(),
            inet6_route_address: Vec::new(),
            inet4_route_exclude_address: Vec::new(),
            inet6_route_exclude_address: Vec::new(),
            recvmsgx: true,
            sendmsgx: false,
            processors_per_channel: 1,
        }
    }
}

impl RawTun {
    pub(super) fn canonicalize_route_prefixes(&mut self) -> Result<(), String> {
        for value in [
            &mut self.route_address,
            &mut self.inet4_route_address,
            &mut self.inet6_route_address,
            &mut self.route_exclude_address,
            &mut self.inet4_route_exclude_address,
            &mut self.inet6_route_exclude_address,
        ]
        .into_iter()
        .flatten()
        .filter(|value| !value.is_empty())
        {
            let prefix = value
                .parse::<IpPrefix>()
                .map_err(|_| invalid_route_prefix(value))?;
            *value = prefix.to_string();
        }
        Ok(())
    }

    /// Orders the lists as `Tun.Sort` does before a TUN listener is compared or started.
    #[must_use]
    pub fn sorted(&self) -> Self {
        let mut tun = self.clone();
        tun.stack = self.stack_name().to_ascii_lowercase();
        tun.dns_hijack.sort();
        for prefixes in [
            &mut tun.inet6_address,
            &mut tun.route_address,
            &mut tun.route_exclude_address,
            &mut tun.inet4_route_address,
            &mut tun.inet6_route_address,
            &mut tun.inet4_route_exclude_address,
            &mut tun.inet6_route_exclude_address,
        ] {
            prefixes.sort_by(|a, b| compare_prefix(a, b));
        }
        for names in [
            &mut tun.route_address_set,
            &mut tun.route_exclude_address_set,
            &mut tun.include_interface,
            &mut tun.exclude_interface,
            &mut tun.include_uid_range,
            &mut tun.exclude_uid_range,
            &mut tun.include_package,
            &mut tun.exclude_package,
            &mut tun.include_mac_address,
            &mut tun.exclude_mac_address,
        ] {
            names.sort();
        }
        tun.include_uid.sort_unstable();
        tun.exclude_uid.sort_unstable();
        tun.include_android_user.sort_unstable();
        tun
    }

    /// The name the stack is reported by.
    #[must_use]
    pub fn stack_name(&self) -> &'static str {
        match self.stack.to_ascii_lowercase().as_str() {
            "gvisor" => "gVisor",
            "system" => "System",
            "mixed" => "Mixed",
            _ => "Mips",
        }
    }

    /// The TUN configuration `GET /configs` reports. `inet4_address` is the interface address
    /// taken from the FakeIP range. A running listener reports the interface it created.
    #[must_use]
    pub fn controller_json(&self, inet4_address: &str, running: Option<&str>) -> Value {
        let tun = self.sorted();
        let mut object = Map::new();
        let mut put = |key: &str, value: Value| {
            object.insert(key.to_owned(), value);
        };
        put("enable", json!(tun.enable && running.is_some()));
        put("device", json!(running.unwrap_or(&tun.device)));
        put("stack", json!(tun.stack_name()));
        put("dns-mode", json!(tun.dns_mode));
        put("dns-hijack", json!(tun.dns_hijack));
        put("auto-route", json!(tun.auto_route));
        put("auto-detect-interface", json!(tun.auto_detect_interface));
        let gso_max_size = match (running, tun.gso_max_size) {
            (Some(_), 0) => DEFAULT_TUN_GSO_MAX_SIZE,
            (_, size) => size,
        };
        let mut optional = |key: &str, value: Value, present: bool| {
            if present {
                object.insert(key.to_owned(), value);
            }
        };
        optional("mtu", json!(tun.mtu), tun.mtu != 0);
        optional("gso", json!(tun.gso), tun.gso);
        optional("gso-max-size", json!(gso_max_size), gso_max_size != 0);
        optional("inet4-address", json!([inet4_address]), true);
        let prefixes = |values: &[String]| {
            json!(
                values
                    .iter()
                    .map(|value| canonical_prefix(value))
                    .collect::<Vec<_>>()
            )
        };
        optional(
            "inet6-address",
            prefixes(&tun.inet6_address),
            !tun.inet6_address.is_empty(),
        );
        optional(
            "iproute2-table-index",
            json!(tun.iproute2_table_index),
            tun.iproute2_table_index != 0,
        );
        optional(
            "iproute2-rule-index",
            json!(tun.iproute2_rule_index),
            tun.iproute2_rule_index != 0,
        );
        optional("auto-redirect", json!(tun.auto_redirect), tun.auto_redirect);
        optional(
            "auto-redirect-input-mark",
            json!(tun.auto_redirect_input_mark),
            tun.auto_redirect_input_mark != 0,
        );
        optional(
            "auto-redirect-output-mark",
            json!(tun.auto_redirect_output_mark),
            tun.auto_redirect_output_mark != 0,
        );
        optional(
            "auto-redirect-iproute2-fallback-rule-index",
            json!(tun.auto_redirect_iproute2_fallback_rule_index),
            tun.auto_redirect_iproute2_fallback_rule_index != 0,
        );
        optional(
            "loopback-address",
            json!(tun.loopback_address),
            !tun.loopback_address.is_empty(),
        );
        optional("strict-route", json!(tun.strict_route), tun.strict_route);
        optional(
            "route-address",
            prefixes(&tun.route_address),
            !tun.route_address.is_empty(),
        );
        optional(
            "route-address-set",
            json!(tun.route_address_set),
            !tun.route_address_set.is_empty(),
        );
        optional(
            "route-exclude-address",
            prefixes(&tun.route_exclude_address),
            !tun.route_exclude_address.is_empty(),
        );
        optional(
            "route-exclude-address-set",
            json!(tun.route_exclude_address_set),
            !tun.route_exclude_address_set.is_empty(),
        );
        optional(
            "include-interface",
            json!(tun.include_interface),
            !tun.include_interface.is_empty(),
        );
        optional(
            "exclude-interface",
            json!(tun.exclude_interface),
            !tun.exclude_interface.is_empty(),
        );
        optional(
            "include-uid",
            json!(tun.include_uid),
            !tun.include_uid.is_empty(),
        );
        optional(
            "include-uid-range",
            json!(tun.include_uid_range),
            !tun.include_uid_range.is_empty(),
        );
        optional(
            "exclude-uid",
            json!(tun.exclude_uid),
            !tun.exclude_uid.is_empty(),
        );
        optional(
            "exclude-uid-range",
            json!(tun.exclude_uid_range),
            !tun.exclude_uid_range.is_empty(),
        );
        optional(
            "exclude-src-port",
            json!(tun.exclude_src_port),
            !tun.exclude_src_port.is_empty(),
        );
        optional(
            "exclude-src-port-range",
            json!(tun.exclude_src_port_range),
            !tun.exclude_src_port_range.is_empty(),
        );
        optional(
            "exclude-dst-port",
            json!(tun.exclude_dst_port),
            !tun.exclude_dst_port.is_empty(),
        );
        optional(
            "exclude-dst-port-range",
            json!(tun.exclude_dst_port_range),
            !tun.exclude_dst_port_range.is_empty(),
        );
        optional(
            "include-android-user",
            json!(tun.include_android_user),
            !tun.include_android_user.is_empty(),
        );
        optional(
            "include-package",
            json!(tun.include_package),
            !tun.include_package.is_empty(),
        );
        optional(
            "exclude-package",
            json!(tun.exclude_package),
            !tun.exclude_package.is_empty(),
        );
        optional(
            "include-mac-address",
            json!(tun.include_mac_address),
            !tun.include_mac_address.is_empty(),
        );
        optional(
            "exclude-mac-address",
            json!(tun.exclude_mac_address),
            !tun.exclude_mac_address.is_empty(),
        );
        optional(
            "endpoint-independent-nat",
            json!(tun.endpoint_independent_nat),
            tun.endpoint_independent_nat,
        );
        optional("udp-timeout", json!(tun.udp_timeout), tun.udp_timeout != 0);
        optional(
            "icmp-timeout",
            json!(tun.icmp_timeout),
            tun.icmp_timeout != 0,
        );
        optional(
            "disable-icmp-forwarding",
            json!(tun.disable_icmp_forwarding),
            tun.disable_icmp_forwarding,
        );
        optional(
            "congestion-controller",
            json!(tun.congestion_controller),
            !tun.congestion_controller.is_empty(),
        );
        optional("file-descriptor", json!(tun.file_descriptor), true);
        optional(
            "inet4-route-address",
            prefixes(&tun.inet4_route_address),
            !tun.inet4_route_address.is_empty(),
        );
        optional(
            "inet6-route-address",
            prefixes(&tun.inet6_route_address),
            !tun.inet6_route_address.is_empty(),
        );
        optional(
            "inet4-route-exclude-address",
            prefixes(&tun.inet4_route_exclude_address),
            !tun.inet4_route_exclude_address.is_empty(),
        );
        optional(
            "inet6-route-exclude-address",
            prefixes(&tun.inet6_route_exclude_address),
            !tun.inet6_route_exclude_address.is_empty(),
        );
        optional("recvmsgx", json!(tun.recvmsgx), tun.recvmsgx);
        optional("sendmsgx", json!(tun.sendmsgx), tun.sendmsgx);
        optional(
            "processors-per-channel",
            json!(tun.processors_per_channel),
            tun.processors_per_channel != 0,
        );
        Value::Object(object)
    }
}

/// Parses `dns-hijack` as `listener/sing_tun` does: a scheme is dropped and the first `any`
/// stands for `0.0.0.0`. Errors carry the diagnostics of Go's `netip.ParseAddrPort`.
pub fn parse_dns_hijack(entries: &[String]) -> Result<Vec<SocketAddr>, String> {
    entries
        .iter()
        .map(|entry| {
            let entry = entry
                .split_once("://")
                .map_or(entry.as_str(), |(_, after)| after);
            parse_addr_port(&entry.replacen("any", "0.0.0.0", 1))
                .map_err(|error| format!("parse dns-hijack url error: {error}"))
        })
        .collect()
}

fn parse_addr_port(text: &str) -> Result<SocketAddr, String> {
    let (ip, port) = text.rsplit_once(':').ok_or("not an ip:port")?;
    if ip.is_empty() {
        return Err("no IP".to_owned());
    }
    if port.is_empty() {
        return Err("no port".to_owned());
    }
    let (ip, bracketed) = match ip.strip_prefix('[') {
        Some(inner) => (inner.strip_suffix(']').ok_or("missing ]")?, true),
        None => (ip, false),
    };
    let port = port
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| port.parse::<u16>().ok())
        .flatten()
        .ok_or_else(|| format!("invalid port {} parsing {}", quote(port), quote(text)))?;
    listen_address::validate(ip)?;
    let address: IpAddr = ip
        .split_once('%')
        .map_or(ip, |(address, _)| address)
        .parse()
        .map_err(|_| format!("ParseAddr({}): unable to parse IP", quote(ip)))?;
    match (bracketed, address) {
        (true, IpAddr::V4(_)) => Err(format!(
            "invalid ip:port {}, square brackets can only be used with IPv6 addresses",
            quote(text)
        )),
        (false, IpAddr::V6(_)) => Err(format!(
            "invalid ip:port {}, IPv6 addresses must be surrounded by square brackets",
            quote(text)
        )),
        _ => Ok(SocketAddr::new(address, port)),
    }
}

/// Checks `dns-mode` as `listener/sing_tun` does.
pub fn check_dns_mode(mode: &str) -> Result<(), String> {
    match mode {
        "" | "disabled" | "native" | "hijack" => Ok(()),
        _ => Err(format!("invalid dns-mode: {mode}")),
    }
}

/// The TUN interface's IPv4 address: the first address of the FakeIP range, with a `/30`
/// prefix, as `parseTun` takes it.
#[must_use]
pub fn tun_inet4_address(fake_ip_range: &str) -> String {
    let address = parse_prefix(fake_ip_range)
        .filter(|(address, _)| address.is_ipv4())
        .map_or_else(|| IpAddr::from([198, 18, 0, 1]), |(address, _)| address);
    format!("{address}/30")
}

fn route_prefix_list<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let mut prefixes = Vec::new();
    for value in Option::<Vec<DynValue>>::deserialize(deserializer)?.unwrap_or_default() {
        let prefix = match value {
            DynValue::Null => continue,
            // netip.Prefix has no exported fields, so its mapping form decodes to the zero prefix.
            DynValue::Map(_) => String::new(),
            DynValue::String(value) => value,
            DynValue::Bool(value) => value.to_string(),
            DynValue::Int(value) => value.to_string(),
            DynValue::Uint(value) => value.to_string(),
            DynValue::Float(value) => value.to_string(),
            _ => {
                return Err(serde::de::Error::custom(
                    "expected a TUN route prefix scalar",
                ));
            }
        };
        prefixes.push(prefix);
    }
    Ok(prefixes)
}

pub(super) fn invalid_route_prefix(value: &str) -> String {
    let reason = match value.rsplit_once('/') {
        None => "no '/'".to_owned(),
        Some((address, _))
            if address.split_once('%').is_some_and(|(ip, zone)| {
                !zone.is_empty() && ip.parse::<std::net::Ipv6Addr>().is_ok()
            }) =>
        {
            "IPv6 zones cannot be present in a prefix".to_owned()
        }
        Some((address, _)) if address.parse::<IpAddr>().is_err() => {
            listen_address::validate(address)
                .err()
                .unwrap_or_else(|| format!("ParseAddr({}): unable to parse IP", quote(address)))
        }
        Some((_, bits))
            if bits.parse::<i64>().is_err()
                || (bits.len() > 1 && !matches!(bits.as_bytes()[0], b'1'..=b'9')) =>
        {
            format!("bad bits after slash: {}", quote(bits))
        }
        Some(_) => "prefix length out of range".to_owned(),
    };
    format!("netip.ParsePrefix({}): {reason}", quote(value))
}

fn parse_prefix(value: &str) -> Option<(IpAddr, u8)> {
    let (address, bits) = value.split_once('/')?;
    let address: IpAddr = address.parse().ok()?;
    let bits: u8 = bits.parse().ok()?;
    let limit = if address.is_ipv4() { 32 } else { 128 };
    (bits <= limit).then_some((address, bits))
}

fn canonical_prefix(value: &str) -> String {
    parse_prefix(value).map_or_else(
        || value.to_owned(),
        |(address, bits)| format!("{address}/{bits}"),
    )
}

/// Orders prefixes as `netipx.ComparePrefix`: family, prefix length, then address.
fn compare_prefix(a: &str, b: &str) -> Ordering {
    let key = |value: &str| match parse_prefix(value) {
        Some((IpAddr::V4(address), bits)) => (4, bits, u128::from(u32::from(address))),
        Some((IpAddr::V6(address), bits)) => (6, bits, u128::from(address)),
        None => (0, 0, 0),
    };
    key(a).cmp(&key(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inet4_address_keeps_the_first_fakeip_address_with_a_30_bit_prefix() {
        assert_eq!(tun_inet4_address("198.18.0.1/16"), "198.18.0.1/30");
        assert_eq!(tun_inet4_address("28.0.0.0/8"), "28.0.0.0/30");
        assert_eq!(tun_inet4_address(""), "198.18.0.1/30");
    }

    #[test]
    fn controller_json_sorts_hijacks_and_reports_the_running_interface() {
        let tun = RawTun {
            enable: true,
            dns_hijack: vec![
                "tcp://8.8.8.8:53".into(),
                "any:53".into(),
                "1.1.1.1:53".into(),
            ],
            mtu: 1500,
            ..RawTun::default()
        };
        let running = tun.controller_json("198.18.0.1/30", Some(DEFAULT_TUN_DEVICE));
        assert_eq!(
            running["dns-hijack"],
            json!(["1.1.1.1:53", "any:53", "tcp://8.8.8.8:53"])
        );
        assert_eq!(running["device"], "Meta");
        assert_eq!(running["gso-max-size"], 65536);
        assert_eq!(running["stack"], "Mips");
        let failed = tun.controller_json("198.18.0.1/30", None);
        assert_eq!(failed["enable"], false);
        assert_eq!(failed["device"], "");
        assert!(failed.get("gso-max-size").is_none());
    }

    #[test]
    fn dns_hijack_parses_like_netip_parse_addr_port() {
        let parsed = parse_dns_hijack(&["tcp://any:53".into(), "[::1]:5353".into()]).unwrap();
        assert_eq!(
            parsed,
            ["0.0.0.0:53".parse().unwrap(), "[::1]:5353".parse().unwrap()]
        );
        let error = |entry: &str| parse_dns_hijack(&[entry.to_owned()]).unwrap_err();
        assert_eq!(
            error("8.8.8.8"),
            "parse dns-hijack url error: not an ip:port"
        );
        assert_eq!(
            error("8.8.8.8:+53"),
            "parse dns-hijack url error: invalid port \"+53\" parsing \"8.8.8.8:+53\""
        );
        assert_eq!(
            error("::1:53"),
            "parse dns-hijack url error: invalid ip:port \"::1:53\", IPv6 addresses must be surrounded by square brackets"
        );
        assert_eq!(
            error("8.8.8:53"),
            "parse dns-hijack url error: ParseAddr(\"8.8.8\"): IPv4 address too short"
        );
    }

    #[test]
    fn prefixes_sort_by_family_length_and_address() {
        let tun = RawTun {
            route_address: vec![
                "::/0".into(),
                "2.0.0.0/16".into(),
                "10.0.0.0/8".into(),
                "1.0.0.0/8".into(),
            ],
            ..RawTun::default()
        };
        assert_eq!(
            tun.sorted().route_address,
            ["1.0.0.0/8", "10.0.0.0/8", "2.0.0.0/16", "::/0"]
        );
    }
}
