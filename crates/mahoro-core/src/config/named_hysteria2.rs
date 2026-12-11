use std::fmt;
use std::path::PathBuf;

use mahoro_common::bandwidth::parse_bandwidth;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_transport::hysteria2::Obfuscation;

use super::named_tunnel::{decode_flag, decode_int, decode_text, go_kind};

#[derive(Clone, PartialEq, Eq)]
pub struct NamedHysteria2 {
    pub alpn: Vec<String>,
    /// Retained for listener comparisons. Mihomo uses the transport's default idle timeout.
    pub max_idle_time: i64,
    obfs: String,
    obfs_password: Vec<u8>,
    obfs_min_packet_size: i64,
    obfs_max_packet_size: i64,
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
    pub realm: Option<Hysteria2RealmOptions>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Hysteria2RealmOptions {
    pub server_url: String,
    pub token: String,
    pub id: String,
    pub stun_servers: Vec<String>,
    pub proxy: String,
    pub sni: String,
    pub skip_cert_verify: bool,
    pub certificate_name: String,
    pub fingerprint: String,
    pub certificate: String,
    pub private_key: String,
    pub alpn: Vec<String>,
}

impl Hysteria2RealmOptions {
    fn decode(value: Option<&DynValue>) -> Result<Option<Self>, String> {
        let fields = match value {
            None | Some(DynValue::Null) => return Ok(None),
            Some(DynValue::Map(options)) => StructureDecoder::new_proxy_or_inbound(options),
            Some(_) => return Err("invalid realm-opts: expected a map".to_owned()),
        };
        if !decode_flag(&fields, "enable", false)? {
            return Ok(None);
        }
        let text = |key| decode_text(&fields, key, key);
        let strings = |key| {
            fields
                .get_string_slice_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        Ok(Some(Self {
            server_url: text("server-url")?,
            token: text("token")?,
            id: text("realm-id")?,
            stun_servers: strings("stun-servers")?,
            proxy: text("proxy")?,
            sni: text("sni")?,
            skip_cert_verify: decode_flag(&fields, "skip-cert-verify", false)?,
            certificate_name: text("name-cert-verify")?,
            fingerprint: text("fingerprint")?,
            certificate: text("certificate")?,
            private_key: text("private-key")?,
            alpn: strings("alpn")?,
        }))
    }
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
        let obfs_password = match fields.get("obfs-password") {
            Some(DynValue::ByteString(key)) => key.clone(),
            _ => text("obfs-password")?.into_bytes(),
        };
        let obfs_min_packet_size = decode_int(fields, "obfs-min-packet-size")?;
        let obfs_max_packet_size = decode_int(fields, "obfs-max-packet-size")?;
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
        let max_idle_time = decode_int(fields, "max-idle-time")?;
        let mut alpn = fields
            .get_string_slice_opt("alpn")
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        if alpn.is_empty() {
            alpn.push("h3".to_owned());
        }

        Ok(Self {
            alpn,
            max_idle_time,
            obfs,
            obfs_password,
            obfs_min_packet_size,
            obfs_max_packet_size,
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
            realm: Hysteria2RealmOptions::decode(fields.get("realm-opts"))?,
        })
    }

    /// Resolves the configured obfuscation when the listener starts.
    pub fn obfuscation(&self) -> Result<Option<Obfuscation>, String> {
        if self.obfs.is_empty() {
            return Ok(None);
        }
        if self.obfs_password.is_empty() {
            return Err("missing obfs password".to_owned());
        }
        Ok(Some(match self.obfs.as_str() {
            "salamander" => Obfuscation::Salamander(self.obfs_password.clone()),
            "gecko" => Obfuscation::Gecko {
                password: self.obfs_password.clone(),
                min_packet_size: self.obfs_min_packet_size,
                max_packet_size: self.obfs_max_packet_size,
            },
            kind => return Err(format!("unknown obfs type: {kind}")),
        }))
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

#[cfg(test)]
mod tests {
    use super::*;
    use indexmap::IndexMap;

    #[test]
    fn obfuscation_selection_runs_when_starting_the_listener() {
        let mut options = IndexMap::from([(
            "obfs".to_owned(),
            DynValue::String("unrecognized".to_owned()),
        )]);
        let decoded =
            NamedHysteria2::decode(&StructureDecoder::new_proxy_or_inbound(&options)).unwrap();
        assert_eq!(
            decoded.obfuscation().err().as_deref(),
            Some("missing obfs password")
        );
        options.insert("obfs-password".to_owned(), DynValue::ByteString(vec![255]));
        let decoded =
            NamedHysteria2::decode(&StructureDecoder::new_proxy_or_inbound(&options)).unwrap();
        assert_eq!(
            decoded.obfuscation().err().as_deref(),
            Some("unknown obfs type: unrecognized")
        );
        options.insert("obfs".to_owned(), DynValue::String("salamander".to_owned()));
        let decoded =
            NamedHysteria2::decode(&StructureDecoder::new_proxy_or_inbound(&options)).unwrap();
        assert!(
            matches!(decoded.obfuscation(), Ok(Some(Obfuscation::Salamander(key))) if key == [255])
        );
    }

    #[test]
    fn named_max_idle_time_is_checked_and_participates_in_reload_comparison() {
        let decode = |value| {
            let options = IndexMap::from([("max-idle-time".to_owned(), value)]);
            NamedHysteria2::decode(&StructureDecoder::new_proxy_or_inbound(&options))
        };
        let default = decode(DynValue::Null).unwrap();
        let configured = decode(DynValue::String("0x200".to_owned())).unwrap();
        assert_eq!(default.max_idle_time, 0);
        assert_eq!(configured.max_idle_time, 512);
        assert_ne!(default, configured);
        assert_eq!(
            decode(DynValue::Bool(true)).expect_err("booleans are not Go int values"),
            "'max-idle-time' expected type 'int', got unconvertible type 'bool'"
        );
    }
}
