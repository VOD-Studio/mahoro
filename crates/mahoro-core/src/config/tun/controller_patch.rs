//! The TUN schema of the controller's `PATCH /configs` request.

use std::net::{IpAddr, Ipv6Addr};

use serde::{Deserialize, Deserializer, de};
use serde_json::Value;

use super::{IpPrefix, RawTun};

macro_rules! tun_patch {
    ($($(#[$attr:meta])* $field:ident: $ty:ty),+ $(,)?) => {
        /// TUN settings that Mihomo permits a controller patch to replace.
        #[derive(Default, Deserialize)]
        #[serde(default, rename_all = "kebab-case")]
        pub struct TunPatch {
            enable: Option<bool>,
            $($(#[$attr])* $field: Option<$ty>,)+
        }

        impl TunPatch {
            /// Applies only fields supplied in this controller patch.
            pub fn apply_to(self, tun: &mut RawTun) {
                tun.enable = self.enable.unwrap_or_default();
                $(if let Some(value) = self.$field { tun.$field = value; })+
            }
        }
    };
}

tun_patch! {
    device: String,
    #[serde(deserialize_with = "stack")]
    stack: String,
    dns_mode: String,
    #[serde(deserialize_with = "list")]
    dns_hijack: Vec<String>,
    auto_route: bool,
    auto_detect_interface: bool,
    mtu: u32,
    gso: bool,
    gso_max_size: u32,
    #[serde(deserialize_with = "prefixes")]
    inet6_address: Vec<String>,
    iproute2_table_index: i64,
    iproute2_rule_index: i64,
    auto_redirect: bool,
    auto_redirect_input_mark: u32,
    auto_redirect_output_mark: u32,
    auto_redirect_iproute2_fallback_rule_index: i64,
    #[serde(deserialize_with = "addresses")]
    loopback_address: Vec<String>,
    strict_route: bool,
    #[serde(deserialize_with = "prefixes")]
    route_address: Vec<String>,
    #[serde(deserialize_with = "list")]
    route_address_set: Vec<String>,
    #[serde(deserialize_with = "prefixes")]
    route_exclude_address: Vec<String>,
    #[serde(deserialize_with = "list")]
    route_exclude_address_set: Vec<String>,
    #[serde(deserialize_with = "list")]
    include_interface: Vec<String>,
    #[serde(deserialize_with = "list")]
    exclude_interface: Vec<String>,
    #[serde(deserialize_with = "list")]
    include_uid: Vec<u32>,
    #[serde(deserialize_with = "list")]
    include_uid_range: Vec<String>,
    #[serde(deserialize_with = "list")]
    exclude_uid: Vec<u32>,
    #[serde(deserialize_with = "list")]
    exclude_uid_range: Vec<String>,
    #[serde(deserialize_with = "list")]
    include_android_user: Vec<i64>,
    #[serde(deserialize_with = "list")]
    include_package: Vec<String>,
    #[serde(deserialize_with = "list")]
    exclude_package: Vec<String>,
    #[serde(deserialize_with = "list")]
    include_mac_address: Vec<String>,
    #[serde(deserialize_with = "list")]
    exclude_mac_address: Vec<String>,
    endpoint_independent_nat: bool,
    udp_timeout: i64,
    icmp_timeout: i64,
    congestion_controller: String,
    file_descriptor: i64,
    #[serde(deserialize_with = "prefixes")]
    inet4_route_address: Vec<String>,
    #[serde(deserialize_with = "prefixes")]
    inet6_route_address: Vec<String>,
    #[serde(deserialize_with = "prefixes")]
    inet4_route_exclude_address: Vec<String>,
    #[serde(deserialize_with = "prefixes")]
    inet6_route_exclude_address: Vec<String>,
    recvmsgx: bool,
    sendmsgx: bool,
    processors_per_channel: i64,
}

impl TunPatch {
    /// Decodes the controller's case-insensitive TUN object.
    pub fn from_json(value: Value) -> Result<Self, serde_json::Error> {
        let Value::Object(fields) = value else {
            return Err(de::Error::custom("expected a TUN object"));
        };
        serde_json::from_value(Value::Object(
            fields
                .into_iter()
                .map(|(key, value)| (key.to_ascii_lowercase(), value))
                .collect(),
        ))
    }
}

fn stack<'de, D: Deserializer<'de>>(input: D) -> Result<Option<String>, D::Error> {
    let stack = Option::<String>::deserialize(input)?.map(|name| name.to_ascii_lowercase());
    match stack.as_deref() {
        None | Some("gvisor" | "system" | "mixed" | "mips") => Ok(stack),
        _ => Err(de::Error::custom("invalid tun stack")),
    }
}

fn list<'de, D, T>(input: D) -> Result<Option<Vec<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    let entries = Option::<Vec<Option<T>>>::deserialize(input)?;
    Ok(entries.map(|entries| entries.into_iter().map(Option::unwrap_or_default).collect()))
}

fn prefixes<'de, D: Deserializer<'de>>(input: D) -> Result<Option<Vec<String>>, D::Error> {
    let mut prefixes: Option<Vec<String>> = list(input)?;
    if let Some(entries) = &mut prefixes {
        for entry in entries.iter_mut().filter(|entry| !entry.is_empty()) {
            *entry = entry
                .parse::<IpPrefix>()
                .map_err(de::Error::custom)?
                .to_string();
        }
    }
    Ok(prefixes)
}

fn addresses<'de, D: Deserializer<'de>>(input: D) -> Result<Option<Vec<String>>, D::Error> {
    let mut addresses: Option<Vec<String>> = list(input)?;
    if let Some(entries) = &mut addresses {
        for entry in entries.iter_mut().filter(|entry| !entry.is_empty()) {
            if let Some((address, zone)) = entry.split_once('%') {
                if zone.is_empty() {
                    return Err(de::Error::custom("empty IPv6 zone"));
                }
                let address = address.parse::<Ipv6Addr>().map_err(de::Error::custom)?;
                *entry = format!("{address}%{zone}");
            } else {
                *entry = entry
                    .parse::<IpAddr>()
                    .map_err(de::Error::custom)?
                    .to_string();
            }
        }
    }
    Ok(addresses)
}
