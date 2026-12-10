use std::fmt;
use std::path::PathBuf;

use mahoro_common::bandwidth::parse_bandwidth;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_transport::hysteria2::Obfuscation;

use super::named_tunnel::{decode_flag, decode_text, go_kind};

#[derive(Clone, PartialEq, Eq)]
pub struct NamedHysteria2 {
    pub alpn: Vec<String>,
    pub obfuscation: Option<Obfuscation>,
    pub send_bps: u64,
    pub receive_bps: u64,
    pub ignore_client_bandwidth: bool,
    pub cwnd: i64,
    pub bbr_profile: String,
    pub udp_mtu: usize,
    pub initial_stream_window: u64,
    pub max_stream_window: u64,
    pub initial_connection_window: u64,
    pub max_connection_window: u64,
    pub masquerade: Option<Hysteria2Masquerade>,
}

#[derive(Clone, PartialEq, Eq)]
pub enum Hysteria2Masquerade {
    Files(PathBuf),
    Upstream(url::Url),
}

impl fmt::Debug for NamedHysteria2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NamedHysteria2").finish_non_exhaustive()
    }
}

impl NamedHysteria2 {
    pub(super) fn decode(fields: &StructureDecoder<'_>) -> Result<Self, String> {
        let text = |key| decode_text(fields, key, key);
        let unsigned = |key, default| {
            fields
                .get_u64_opt(key)
                .map(|value| value.filter(|value| *value != 0).unwrap_or(default))
                .map_err(|error| error.to_string())
        };
        let window = |key, default| {
            let value = unsigned(key, default)?;
            if value > (1 << 62) - 1 {
                return Err(format!("invalid Hysteria 2 {key}: {value}"));
            }
            Ok(value)
        };
        let obfs = text("obfs")?;
        let obfuscation = if obfs.is_empty() {
            None
        } else {
            let key = match fields.get("obfs-password") {
                Some(DynValue::ByteString(key)) => key.clone(),
                _ => text("obfs-password")?.into_bytes(),
            };
            if key.is_empty() {
                return Err("missing obfs password".to_owned());
            }
            let packet_size = |key| {
                fields
                    .get_i64_opt(key)
                    .map(Option::unwrap_or_default)
                    .map_err(|error| error.to_string())
            };
            Some(match obfs.as_str() {
                "salamander" => Obfuscation::Salamander(key),
                "gecko" => Obfuscation::Gecko {
                    password: key,
                    min_packet_size: packet_size("obfs-min-packet-size")?,
                    max_packet_size: packet_size("obfs-max-packet-size")?,
                },
                _ => return Err(format!("unknown obfs type: {obfs}")),
            })
        };
        let masquerade = text("masquerade")?;
        let masquerade = if masquerade.is_empty() {
            None
        } else {
            let url = url::Url::parse(&masquerade)
                .map_err(|error| format!("parse masquerade URL: {error}"))?;
            match url.scheme() {
                "file" => {
                    let path = percent_encoding::percent_decode_str(url.path())
                        .decode_utf8()
                        .map_err(|error| format!("parse masquerade URL: {error}"))?;
                    Some(Hysteria2Masquerade::Files(PathBuf::from(path.as_ref())))
                }
                "http" | "https" => Some(Hysteria2Masquerade::Upstream(url)),
                scheme => return Err(format!("unknown masquerade URL scheme: {scheme}")),
            }
        };
        if let Some(DynValue::Map(options)) = fields.get("realm-opts")
            && decode_flag(
                &StructureDecoder::new_proxy_or_inbound(options),
                "enable",
                false,
            )?
        {
            return Err("Hysteria 2 realm is not supported".to_owned());
        }
        let mut alpn = fields
            .get_string_slice_opt("alpn")
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        if alpn.is_empty() {
            alpn.push("h3".to_owned());
        }

        Ok(Self {
            alpn,
            obfuscation,
            send_bps: parse_bandwidth(&text("up")?),
            receive_bps: parse_bandwidth(&text("down")?),
            ignore_client_bandwidth: decode_flag(fields, "ignore-client-bandwidth", false)?,
            cwnd: fields
                .get_i64_opt("cwnd")
                .map_err(|error| error.to_string())?
                .unwrap_or_default(),
            bbr_profile: text("bbr-profile")?,
            udp_mtu: usize::try_from(unsigned("udp-mtu", 0)?)
                .map_err(|_| "invalid Hysteria 2 udp-mtu".to_owned())?,
            initial_stream_window: window("initial-stream-receive-window", 8 * 1024 * 1024)?,
            max_stream_window: window("max-stream-receive-window", 8 * 1024 * 1024)?,
            initial_connection_window: window(
                "initial-connection-receive-window",
                20 * 1024 * 1024,
            )?,
            max_connection_window: window("max-connection-receive-window", 20 * 1024 * 1024)?,
            masquerade,
        })
    }
}

pub(super) fn users(value: Option<&DynValue>) -> Result<Option<Vec<(String, String)>>, String> {
    match value {
        None | Some(DynValue::Null) => Ok(None),
        Some(DynValue::Map(users)) => {
            let decoder = StructureDecoder::new_weak(users);
            let users = users
                .keys()
                .map(|user| {
                    let password = decode_text(&decoder, user, "users")?;
                    Ok((user.clone(), password))
                })
                .collect::<Result<Vec<_>, String>>()?;
            Ok(Some(users))
        }
        other => Err(format!("'users' expected a map, got '{}'", go_kind(other))),
    }
}
