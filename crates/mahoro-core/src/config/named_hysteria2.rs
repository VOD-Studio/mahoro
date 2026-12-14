use std::fmt;
use std::path::PathBuf;

use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_transport::hysteria2::Obfuscation;

use super::RawTls;
use super::named_proxy::{decode_tls, transport_options};
use super::named_tunnel::{
    collect_error, decode_flag, decode_int, decode_string_list, decode_text,
};
use mahoro_transport::sing_mux::MuxOptions;

#[derive(Clone, PartialEq, Eq)]
pub struct NamedHysteria2 {
    pub alpn: Option<Vec<String>>,
    /// Retained for listener comparisons. Mihomo uses the transport's default idle timeout.
    pub max_idle_time: i64,
    obfs: String,
    obfs_password: Vec<u8>,
    obfs_min_packet_size: i64,
    obfs_max_packet_size: i64,
    pub up: String,
    pub down: String,
    pub ignore_client_bandwidth: bool,
    pub cwnd: i64,
    pub bbr_profile: String,
    pub udp_mtu: i64,
    pub initial_stream_window: u64,
    pub max_stream_window: u64,
    pub initial_connection_window: u64,
    pub max_connection_window: u64,
    pub masquerade: Option<Hysteria2Masquerade>,
    pub realm: Hysteria2RealmOptions,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Hysteria2RealmOptions {
    pub enabled: bool,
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
    fn decode(value: Option<&DynValue>) -> Result<Self, String> {
        // The struct decoder validates and retains all options, including the
        // fields on disabled clients used for listener reload comparisons.
        Ok(
            transport_options::decode(value, "realm-opts", &[], |fields| Self {
                enabled: fields.flag("enable"),
                server_url: fields.text("server-url"),
                token: fields.text("token"),
                id: fields.text("realm-id"),
                stun_servers: fields.strings("stun-servers"),
                sni: fields.text("sni"),
                skip_cert_verify: fields.flag("skip-cert-verify"),
                certificate_name: fields.text("name-cert-verify"),
                fingerprint: fields.text("fingerprint"),
                certificate: fields.text("certificate"),
                private_key: fields.text("private-key"),
                alpn: fields.strings("alpn"),
                proxy: fields.text("proxy"),
            })?
            .unwrap_or_default(),
        )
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
    pub(super) fn decode(
        fields: &StructureDecoder<'_>,
        errors: &mut Vec<String>,
    ) -> (Self, RawTls, MuxOptions) {
        let text = |key| decode_text(fields, key, key);
        let obfs = collect_error(errors, text("obfs"));
        let obfs_password = match fields.get("obfs-password") {
            Some(DynValue::ByteString(key)) => key.clone(),
            _ => collect_error(errors, text("obfs-password")).into_bytes(),
        };
        let obfs_min_packet_size =
            collect_error(errors, decode_int(fields, "obfs-min-packet-size"));
        let obfs_max_packet_size =
            collect_error(errors, decode_int(fields, "obfs-max-packet-size"));
        let tls = decode_tls(fields, errors);
        let max_idle_time = collect_error(errors, decode_int(fields, "max-idle-time"));
        let alpn = collect_error(errors, decode_string_list(fields, "alpn"));
        let up = collect_error(errors, text("up"));
        let down = collect_error(errors, text("down"));
        let ignore_client_bandwidth = collect_error(
            errors,
            decode_flag(fields, "ignore-client-bandwidth", false),
        );
        let masquerade =
            collect_error(errors, text("masquerade").and_then(Self::decode_masquerade));
        let cwnd = collect_error(errors, decode_int(fields, "cwnd"));
        let bbr_profile = collect_error(errors, text("bbr-profile"));
        let udp_mtu = collect_error(errors, decode_int(fields, "udp-mtu"));
        let mux = collect_error(errors, transport_options::mux(fields.get("mux-option")));
        let realm = collect_error(
            errors,
            Hysteria2RealmOptions::decode(fields.get("realm-opts")),
        );
        let mut window = |key| {
            collect_error(
                errors,
                transport_options::unsigned(fields.get(key), key, 64),
            )
        };
        (
            Self {
                obfs,
                obfs_password,
                obfs_min_packet_size,
                obfs_max_packet_size,
                max_idle_time,
                alpn,
                up,
                down,
                ignore_client_bandwidth,
                masquerade,
                cwnd,
                bbr_profile,
                udp_mtu,
                realm,
                initial_stream_window: window("initial-stream-receive-window"),
                max_stream_window: window("max-stream-receive-window"),
                initial_connection_window: window("initial-connection-receive-window"),
                max_connection_window: window("max-connection-receive-window"),
            },
            tls,
            mux,
        )
    }

    fn decode_masquerade(masquerade: String) -> Result<Option<Hysteria2Masquerade>, String> {
        Ok(if masquerade.is_empty() {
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

#[cfg(test)]
mod tests {
    use super::*;
    use indexmap::IndexMap;

    fn decode_options(options: &IndexMap<String, DynValue>) -> Result<NamedHysteria2, String> {
        let mut errors = Vec::new();
        let (config, _, _) = NamedHysteria2::decode(
            &StructureDecoder::new_proxy_or_inbound(options),
            &mut errors,
        );
        if errors.is_empty() {
            Ok(config)
        } else {
            Err(errors.join(","))
        }
    }

    #[test]
    fn retain_disabled_realm_and_unsigned_windows_before_transport_limits() {
        let configured = decode_options(
            &serde_json::from_str(
                r#"{
            "realm-opts":{"enable":false,"realm-id":42,"stun-servers":[123]},
            "initial-stream-receive-window":-1,"max-connection-receive-window":"0x10000000",
            "udp-mtu":"-2","up":"1 Mbps","alpn":[]
        }"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(!configured.realm.enabled);
        assert_eq!(configured.realm.id, "42");
        assert_eq!(configured.realm.stun_servers, ["123"]);
        assert_eq!(configured.initial_stream_window, u64::MAX);
        assert_eq!(configured.max_connection_window, 1 << 28);
        assert_eq!(configured.udp_mtu, -2);
        assert_eq!(configured.up, "1 Mbps");
        assert_eq!(configured.alpn, Some(Vec::new()));
        let invalid = decode_options(&serde_json::from_str(r#"{"realm-opts":{"enable":false,"alpn":[false]},"max-stream-receive-window":"-1"}"#).unwrap());
        assert_eq!(
            invalid.unwrap_err(),
            concat!(
                "'realm-opts.alpn[0]' expected type 'string', got unconvertible type 'bool',",
                "cannot parse 'max-stream-receive-window' as int: strconv.ParseUint: parsing \"-1\": invalid syntax"
            )
        );
    }

    #[test]
    fn obfuscation_selection_runs_when_starting_the_listener() {
        let mut options = IndexMap::from([(
            "obfs".to_owned(),
            DynValue::String("unrecognized".to_owned()),
        )]);
        let decoded = decode_options(&options).unwrap();
        assert_eq!(
            decoded.obfuscation().err().as_deref(),
            Some("missing obfs password")
        );
        options.insert("obfs-password".to_owned(), DynValue::ByteString(vec![255]));
        let decoded = decode_options(&options).unwrap();
        assert_eq!(
            decoded.obfuscation().err().as_deref(),
            Some("unknown obfs type: unrecognized")
        );
        options.insert("obfs".to_owned(), DynValue::String("salamander".to_owned()));
        let decoded = decode_options(&options).unwrap();
        assert!(
            matches!(decoded.obfuscation(), Ok(Some(Obfuscation::Salamander(key))) if key == [255])
        );
    }

    #[test]
    fn named_max_idle_time_is_checked_and_participates_in_reload_comparison() {
        let decode = |value| {
            let options = IndexMap::from([("max-idle-time".to_owned(), value)]);
            decode_options(&options)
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
