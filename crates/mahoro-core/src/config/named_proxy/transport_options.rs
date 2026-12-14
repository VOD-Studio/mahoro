//! The listener decoder reports nested fields in declaration order. It checks
//! disabled layers too, and reports missing required fields after type errors.

use crate::config::diagnostic;
use crate::config::named_tunnel::{
    collect_error, decode_flag, decode_int, decode_string_list, decode_text, go_kind,
};
use indexmap::IndexMap;
use mahoro_common::structure::{DynValue, StructureDecoder, parse_go_uint};

use mahoro_transport::sing_mux::{BrutalRates, MuxOptions};

use super::{
    CarrierOptions, EnrollmentOptions, JlsListener, RealityFallbackLimit, RealityListener,
    RestlsListener, ShadowTls, ShadowTlsHandshake, ShadowTlsUser, ShadowTlsV2, ShadowTlsV3,
    ShadowTlsWildcard, TlsMirrorListener, TrojanSsOptions, mekya, mkcp,
};

pub(in crate::config) struct Options<'a> {
    fields: StructureDecoder<'a>,
    path: &'a str,
    errors: Vec<String>,
}

pub(super) fn map<'a>(
    value: Option<&'a DynValue>,
    path: &str,
) -> Result<Option<&'a IndexMap<String, DynValue>>, String> {
    match value {
        None | Some(DynValue::Null) => Ok(None),
        Some(DynValue::Map(mapping)) => Ok(Some(mapping)),
        value => {
            let kind = if matches!(value, Some(DynValue::Seq(_))) {
                "slice"
            } else {
                go_kind(value)
            };
            Err(format!("'{path}' expected a map, got '{kind}'"))
        }
    }
}

pub(in crate::config) fn decode<T>(
    value: Option<&DynValue>,
    path: &str,
    required: &[&str],
    read: impl FnOnce(&mut Options<'_>) -> T,
) -> Result<Option<T>, String> {
    let Some(mapping) = map(value, path)? else {
        return Ok(None);
    };
    let mut options = Options {
        fields: StructureDecoder::new_proxy_or_inbound(mapping),
        path,
        errors: Vec::new(),
    };
    let result = read(&mut options);
    let unset: Vec<_> = required
        .iter()
        .copied()
        .filter(|key| options.fields.get(key).is_none())
        .collect();
    if !unset.is_empty() {
        options
            .errors
            .push(format!("'{path}' has unset fields: {}", unset.join(", ")));
    }
    if !options.errors.is_empty() {
        return Err(diagnostic::format_without_arguments(&options.errors.join(",")).into_owned());
    }
    Ok(Some(result))
}

impl Options<'_> {
    fn field(&self, key: &str) -> String {
        format!("{}.{key}", self.path)
    }

    fn nested<T>(
        &mut self,
        key: &str,
        required: &[&str],
        read: impl FnOnce(&mut Options<'_>) -> T,
    ) -> Option<T> {
        let result = decode(self.fields.get(key), &self.field(key), required, read);
        collect_error(&mut self.errors, result)
    }

    pub(in crate::config) fn text(&mut self, key: &str) -> String {
        let result = decode_text(&self.fields, key, &self.field(key));
        collect_error(&mut self.errors, result)
    }

    pub(super) fn text_or_bytes(&mut self, key: &str) -> (String, Option<Vec<u8>>) {
        match self.fields.get(key) {
            Some(DynValue::ByteString(bytes)) => (String::new(), Some(bytes.clone())),
            _ => (self.text(key), None),
        }
    }

    fn qualify<T: Default>(&mut self, key: &str, result: Result<T, String>) -> T {
        let result = result.map_err(|error| {
            error.replacen(&format!("'{key}"), &format!("'{}.{key}", self.path), 1)
        });
        collect_error(&mut self.errors, result)
    }

    pub(in crate::config) fn flag(&mut self, key: &str) -> bool {
        self.qualify(key, decode_flag(&self.fields, key, false))
    }

    pub(super) fn int(&mut self, key: &str) -> i64 {
        self.qualify(key, decode_int(&self.fields, key))
    }

    pub(in crate::config) fn uint(&mut self, key: &str) -> u64 {
        let result = unsigned(self.fields.get(key), &self.field(key), 64);
        collect_error(&mut self.errors, result)
    }

    fn uint32(&mut self, key: &str) -> u32 {
        let result = unsigned(self.fields.get(key), &self.field(key), 32);
        collect_error(&mut self.errors, result) as u32
    }

    fn uint16s(&mut self, key: &str) -> Vec<u16> {
        let path = self.field(key);
        let items = match self.fields.get(key) {
            None | Some(DynValue::Null) => return Vec::new(),
            Some(DynValue::Seq(items)) => items,
            _ => {
                self.errors.push(format!("'{path}' is not a slice"));
                return Vec::new();
            }
        };
        let result = items
            .iter()
            .enumerate()
            .map(|(index, value)| {
                unsigned(Some(value), &format!("{path}[{index}]"), 16).map(|n| n as u16)
            })
            .collect();
        collect_error(&mut self.errors, result)
    }

    pub(in crate::config) fn strings(&mut self, key: &str) -> Vec<String> {
        self.qualify(key, decode_string_list(&self.fields, key))
            .unwrap_or_default()
    }

    fn users<T: Default>(
        &mut self,
        required: &[&str],
        read: impl Fn(&mut Options<'_>) -> T,
    ) -> Vec<T> {
        let users = match self.fields.get("users") {
            None | Some(DynValue::Null) => return Vec::new(),
            Some(DynValue::Seq(users)) => users,
            _ => {
                self.errors
                    .push(format!("'{}.users' is not a slice", self.path));
                return Vec::new();
            }
        };
        let mut decoded = Vec::with_capacity(users.len());
        for (index, user) in users.iter().enumerate() {
            let path = format!("{}.users[{index}]", self.path);
            match decode(Some(user), &path, required, &read) {
                Ok(user) => decoded.push(user.unwrap_or_default()),
                Err(error) => {
                    self.errors.push(error);
                    break;
                }
            }
        }
        decoded
    }
}

pub(in crate::config) fn unsigned(
    value: Option<&DynValue>,
    path: &str,
    bits: u32,
) -> Result<u64, String> {
    use mahoro_common::structure::GoIntError;
    let mask = u64::MAX >> (64 - bits);
    match value {
        None | Some(DynValue::Null) => Ok(0),
        Some(DynValue::Int(number)) => Ok(*number as u64 & mask),
        Some(DynValue::Uint(number)) => Ok(*number & mask),
        Some(DynValue::Float(number)) => Ok(*number as i64 as u64 & mask),
        Some(DynValue::String(text)) => parse_go_uint(text)
            .and_then(|value| {
                if value > mask {
                    Err(GoIntError::Range)
                } else {
                    Ok(value)
                }
            })
            .map_err(|reason| {
                format!(
                    "cannot parse '{path}' as int: strconv.ParseUint: parsing {}: {reason}",
                    diagnostic::quote(text),
                )
            }),
        _ => Err(format!(
            "'{path}' expected type 'uint{bits}', got unconvertible type '{}'",
            go_kind(value)
        )),
    }
}

fn handshake(fields: &mut Options<'_>) -> ShadowTlsHandshake {
    ShadowTlsHandshake {
        destination: fields.text("dest"),
        proxy: fields.text("proxy"),
    }
}

fn handshakes(
    value: Option<&DynValue>,
    path: &str,
) -> Result<IndexMap<String, ShadowTlsHandshake>, String> {
    let mut result = IndexMap::new();
    let mut errors = Vec::new();
    if let Some(entries) = map(value, path)? {
        for (host, entry) in entries {
            let key = format!("{path}[{host}]");
            match decode(Some(entry), &key, &["dest"], handshake) {
                Ok(Some(handshake)) => {
                    result.insert(host.clone(), handshake);
                }
                // The original map decoder uses this spelling for a null value.
                Ok(None) => errors.push(format!("filed {key} invalid")),
                Err(error) => errors.push(error),
            }
        }
    }
    if errors.is_empty() {
        Ok(result)
    } else {
        Err(diagnostic::format_without_arguments(&errors.join(",")).into_owned())
    }
}

pub(super) fn shadow_tls(value: Option<&DynValue>) -> Result<Option<ShadowTls>, String> {
    Ok(decode(value, "shadow-tls", &["enable"], |fields| {
        let enabled = fields.flag("enable");
        let version = fields.int("version");
        let password = fields.text("password");
        let users = fields.users(&[], |user| ShadowTlsUser {
            name: user.text("name"),
            password: user.text("password"),
        });
        let default = fields
            .nested("handshake", &["dest"], handshake)
            .unwrap_or_default();
        let key = "handshake-for-server-name";
        let entries = handshakes(fields.fields.get(key), &fields.field(key));
        let by_server_name = collect_error(&mut fields.errors, entries);
        let strict = fields.flag("strict-mode");
        let wildcard = match fields.text("wildcard-sni").as_str() {
            "authed" => ShadowTlsWildcard::Authed,
            "all" => ShadowTlsWildcard::All,
            _ => ShadowTlsWildcard::Off,
        };
        enabled.then_some(match version {
            1 => ShadowTls::V1(default),
            2 => ShadowTls::V2(ShadowTlsV2 {
                password,
                handshake: default,
                by_server_name,
            }),
            3 => ShadowTls::V3(ShadowTlsV3 {
                users,
                handshake: default,
                by_server_name,
                strict,
                wildcard,
            }),
            version => ShadowTls::Unsupported(version),
        })
    })?
    .flatten())
}

pub(super) fn restls(value: Option<&DynValue>) -> Result<Option<RestlsListener>, String> {
    Ok(decode(
        value,
        "res-tls",
        &["dest", "enable", "password"],
        |fields| {
            let enabled = fields.flag("enable");
            enabled.then_some(RestlsListener {
                destination: fields.text("dest"),
                password: fields.text("password"),
                script: fields.text("restls-script"),
                min_record_len: fields.int("min-record-len"),
                rate_limit: fields.uint("rate-limit"),
                proxy: fields.text("proxy"),
            })
        },
    )?
    .flatten())
}

pub(super) fn jls(value: Option<&DynValue>) -> Result<Option<JlsListener>, String> {
    Ok(decode(
        value,
        "jls-config",
        &["dest", "enable", "users"],
        |fields| {
            let enabled = fields.flag("enable");
            let users = fields.users(&["password", "username"], |user| {
                (user.text("username"), user.text("password"))
            });
            let sni = fields.text("sni");
            let destination = fields.text("dest");
            let mut alpn = fields.strings("alpn");
            if alpn.is_empty() {
                alpn = vec!["h2".to_owned(), "http/1.1".to_owned()];
            }
            enabled.then_some(JlsListener {
                users,
                sni,
                destination,
                alpn,
                proxy: fields.text("proxy"),
                rate_limit: fields.uint("rate-limit"),
            })
        },
    )?
    .flatten())
}

fn fallback_limit(fields: &mut Options<'_>) -> RealityFallbackLimit {
    RealityFallbackLimit {
        after_bytes: fields.uint("after-bytes"),
        bytes_per_sec: fields.uint("bytes-per-sec"),
        burst_bytes_per_sec: fields.uint("burst-bytes-per-sec"),
    }
}

pub(super) fn reality(value: Option<&DynValue>) -> Result<Option<RealityListener>, String> {
    let keys = ["dest", "private-key", "server-names", "short-id"];
    Ok(
        decode(value, "reality-config", &keys, |fields| RealityListener {
            destination: fields.text("dest"),
            private_key: fields.text("private-key"),
            short_ids: fields.strings("short-id"),
            server_names: fields.strings("server-names"),
            max_time_difference: fields.int("max-time-difference"),
            proxy: fields.text("proxy"),
            limit_fallback_upload: fields
                .nested("limit-fallback-upload", &[], fallback_limit)
                .unwrap_or_default(),
            limit_fallback_download: fields
                .nested("limit-fallback-download", &[], fallback_limit)
                .unwrap_or_default(),
        })?
        .filter(|options| !options.private_key.is_empty()),
    )
}

pub(super) fn xhttp(
    value: Option<&DynValue>,
) -> Result<Option<mahoro_transport::xhttp::Config>, String> {
    Ok(decode(value, "xhttp-config", &[], |fields| {
        mahoro_transport::xhttp::Config {
            path: fields.text("path"),
            host: fields.text("host"),
            mode: fields.text("mode"),
            x_padding_bytes: fields.text("x-padding-bytes"),
            x_padding_obfs_mode: fields.flag("x-padding-obfs-mode"),
            x_padding_key: fields.text("x-padding-key"),
            x_padding_header: fields.text("x-padding-header"),
            x_padding_placement: fields.text("x-padding-placement"),
            x_padding_method: fields.text("x-padding-method"),
            uplink_http_method: fields.text("uplink-http-method"),
            session_placement: fields.text("session-placement"),
            session_key: fields.text("session-key"),
            seq_placement: fields.text("seq-placement"),
            seq_key: fields.text("seq-key"),
            uplink_data_placement: fields.text("uplink-data-placement"),
            uplink_data_key: fields.text("uplink-data-key"),
            uplink_chunk_size: fields.text("uplink-chunk-size"),
            no_sse_header: fields.flag("no-sse-header"),
            sc_stream_up_server_secs: fields.text("sc-stream-up-server-secs"),
            sc_max_buffered_posts: fields.text("sc-max-buffered-posts"),
            sc_max_each_post_bytes: fields.text("sc-max-each-post-bytes"),
            ..Default::default()
        }
    })?
    .filter(|options| {
        !options.path.is_empty() || !options.host.is_empty() || !options.mode.is_empty()
    }))
}

pub(in crate::config) fn mux(value: Option<&DynValue>) -> Result<MuxOptions, String> {
    Ok(decode(value, "mux-option", &[], |fields| MuxOptions {
        padding: fields.flag("padding"),
        brutal: fields
            .nested("brutal", &[], |fields| {
                let enabled = fields.flag("enabled");
                let up = fields.text("up");
                let down = fields.text("down");
                enabled.then(|| BrutalRates::new(&up, &down))
            })
            .flatten(),
    })?
    .unwrap_or_default())
}

pub(super) fn simple_obfs(value: Option<&DynValue>) -> Result<Option<String>, String> {
    decode(value, "simple-obfs", &[], |options| {
        let enable = options.flag("enable");
        let mode = options.text("mode");
        enable.then_some(mode)
    })
    .map(Option::flatten)
}

pub(super) fn trojan_ss(value: Option<&DynValue>) -> Result<Option<TrojanSsOptions>, String> {
    Ok(decode(value, "ss-option", &[], |fields| {
        fields.flag("enabled").then_some(TrojanSsOptions {
            method: fields.text("method"),
            password: fields.text("password"),
        })
    })?
    .flatten())
}

fn kcp(fields: &mut Options<'_>) -> (bool, mkcp::Config) {
    let enabled = fields.flag("enable");
    let config = mkcp::Config {
        mtu: fields.uint32("mtu"),
        tti: fields.uint32("tti"),
        uplink_capacity: fields.uint32("uplink-capacity"),
        downlink_capacity: fields.uint32("downlink-capacity"),
        congestion: fields.flag("congestion"),
        write_buffer: fields.uint32("write-buffer"),
        read_buffer: fields.uint32("read-buffer"),
        seed: fields.text("seed"),
        header: fields.text("header"),
    };
    (enabled, config)
}

pub(super) fn mkcp(value: Option<&DynValue>) -> Result<Option<mkcp::Config>, String> {
    Ok(decode(value, "mkcp-config", &[], kcp)?
        .and_then(|(enabled, config)| enabled.then_some(config)))
}

pub(super) fn mekya(value: Option<&DynValue>) -> Result<Option<mekya::ServerOptions>, String> {
    Ok(decode(value, "mekya-config", &[], |fields| {
        let enabled = fields.flag("enable");
        // Both sides use the same schema. Validate client-only options too.
        fields.text("url");
        for key in [
            "h2-pool-size",
            "max-write-delay",
            "max-request-size",
            "polling-interval-initial",
        ] {
            fields.int(key);
        }
        let size = fields.int("max-write-size");
        let duration = fields.int("max-write-duration-ms");
        let writers = fields.int("max-simultaneous-write-connection");
        let buffer = fields.int("packet-writing-buffer");
        let (_, kcp) = fields.nested("kcp", &[], kcp).unwrap_or_default();
        enabled.then(|| mekya::ServerOptions::from_limits(kcp, size, duration, writers, buffer))
    })?
    .flatten())
}

pub(super) fn tlsmirror(value: Option<&DynValue>) -> Result<Option<TlsMirrorListener>, String> {
    Ok(decode(value, "tlsmirror-config", &[], |fields| {
        let primary_key = fields.text("primary-key");
        let destination = fields.text("dest");
        let proxy = fields.text("proxy");
        let suites = fields.uint16s("explicit-nonce-ciphersuites");
        let (base, range) = fields
            .nested("defer-instance-derived-write-time", &[], |fields| {
                (
                    fields.uint("base-nanoseconds"),
                    fields.uint("uniform-random-multiplier-nanoseconds"),
                )
            })
            .unwrap_or_default();
        let padding = fields
            .nested("transport-layer-padding", &[], |fields| {
                fields.flag("enabled")
            })
            .unwrap_or_default();
        let connection_enrolment =
            fields.nested("connection-enrolment", &[], |fields| EnrollmentOptions {
                primary_ingress_outbound: fields.text("primary-ingress-outbound"),
                primary_egress_outbound: fields.text("primary-egress-outbound"),
            });
        let watermark = fields.flag("sequence-watermarking-enabled");
        let carrier = CarrierOptions::new(primary_key, suites, padding, watermark, base, range);
        carrier.enabled().then_some(TlsMirrorListener {
            carrier,
            destination,
            proxy,
            connection_enrolment,
        })
    })?
    .flatten())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn options(raw: &str) -> DynValue {
        serde_json::from_str(raw).unwrap()
    }

    #[test]
    fn invalid_mekya_and_mux_options_keep_field_paths_in_declaration_order() {
        let invalid = options(
            r#"{"enable":false,"kcp":{"header":false,"mtu":"oops","read-buffer":false},"url":false}"#,
        );
        assert_eq!(
            mekya(Some(&invalid)).unwrap_err(),
            concat!(
                "'mekya-config.url' expected type 'string', got unconvertible type 'bool',",
                "cannot parse 'mekya-config.kcp.mtu' as int: strconv.ParseUint: parsing \"oops\": invalid syntax,",
                "'mekya-config.kcp.read-buffer' expected type 'uint32', got unconvertible type 'bool',",
                "'mekya-config.kcp.header' expected type 'string', got unconvertible type 'bool'",
            )
        );
        let invalid = options(r#"{"padding":"bad","brutal":{"enabled":"bad","up":false}}"#);
        assert_eq!(
            mux(Some(&invalid)).unwrap_err(),
            concat!(
                "'mux-option.padding' expected type 'bool', got unconvertible type 'string',",
                "'mux-option.brutal.enabled' expected type 'bool', got unconvertible type 'string',",
                "'mux-option.brutal.up' expected type 'string', got unconvertible type 'bool'",
            )
        );
    }

    #[test]
    fn numeric_fields_wrap_at_their_declared_width_while_strings_are_checked() {
        let raw = options(r#"{"enable":true,"tti":4294967297,"write-buffer":-1,"mtu":"0x540"}"#);
        let config = mkcp(Some(&raw)).unwrap().unwrap();
        assert_eq!(config.tti, 1);
        assert_eq!(config.write_buffer, u32::MAX);
        assert_eq!(config.mtu, 1344);
        let raw = options(r#"{"tti":"4294967296","mtu":"-1"}"#);
        assert_eq!(
            mkcp(Some(&raw)).unwrap_err(),
            concat!(
                "cannot parse 'mkcp-config.mtu' as int: strconv.ParseUint: parsing \"-1\": invalid syntax,",
                "cannot parse 'mkcp-config.tti' as int: strconv.ParseUint: parsing \"4294967296\": value out of range",
            )
        );
        let raw = options(r#"{"explicit-nonce-ciphersuites":[0,"65536",false]}"#);
        assert_eq!(
            tlsmirror(Some(&raw)).unwrap_err(),
            "cannot parse 'tlsmirror-config.explicit-nonce-ciphersuites[1]' as int: strconv.ParseUint: parsing \"65536\": value out of range",
        );
    }

    #[test]
    fn mekya_converts_writer_limits_without_allocating_invalid_buffers() {
        let raw = options(
            r#"{"enable":true,"max-write-size":"1024","max-write-duration-ms":"25",
                "packet-writing-buffer":8,"max-simultaneous-write-connection":-1,
                "kcp":{"mtu":"0x540","congestion":1}}"#,
        );
        let config = mekya(Some(&raw)).unwrap().unwrap();
        assert_eq!(config.max_write_size, 1024);
        assert_eq!(config.max_write_duration, Duration::from_millis(25));
        assert_eq!(config.max_simultaneous_write_connection, 0);
        assert_eq!(config.packet_writing_buffer, 8);
        assert_eq!(config.kcp.mtu, 1344);
        assert!(config.kcp.congestion);
        config.validate().unwrap();

        let raw = options(r#"{"packet-writing-buffer":-1}"#);
        assert!(mekya(Some(&raw)).unwrap().is_none());
        let raw = options(r#"{"enable":true,"packet-writing-buffer":-1}"#);
        let config = mekya(Some(&raw)).unwrap().unwrap();
        assert!(config.validate().is_err());
    }
}
