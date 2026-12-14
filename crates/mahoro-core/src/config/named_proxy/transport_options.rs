//! The listener decoder reports nested fields in declaration order. It checks
//! disabled layers too, and reports missing required fields after type errors.

use crate::config::diagnostic;
use crate::config::named_tunnel::{
    collect_error, decode_flag, decode_int, decode_string_list, decode_text, go_kind,
};
use indexmap::IndexMap;
use mahoro_common::structure::{DynValue, StructureDecoder, parse_go_uint};

use super::{
    JlsListener, RealityFallbackLimit, RealityListener, RestlsListener, ShadowTls,
    ShadowTlsHandshake, ShadowTlsUser, ShadowTlsV2, ShadowTlsV3, ShadowTlsWildcard,
};

struct Options<'a> {
    fields: StructureDecoder<'a>,
    path: &'a str,
    errors: Vec<String>,
}

fn map<'a>(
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

fn decode<T>(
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

    fn text(&mut self, key: &str) -> String {
        let result = decode_text(&self.fields, key, &self.field(key));
        collect_error(&mut self.errors, result)
    }

    fn qualify<T: Default>(&mut self, key: &str, result: Result<T, String>) -> T {
        let result = result.map_err(|error| {
            error.replacen(&format!("'{key}"), &format!("'{}.{key}", self.path), 1)
        });
        collect_error(&mut self.errors, result)
    }

    fn flag(&mut self, key: &str) -> bool {
        self.qualify(key, decode_flag(&self.fields, key, false))
    }

    fn int(&mut self, key: &str) -> i64 {
        self.qualify(key, decode_int(&self.fields, key))
    }

    fn uint(&mut self, key: &str) -> u64 {
        let result = unsigned(self.fields.get(key), &self.field(key), 64);
        collect_error(&mut self.errors, result)
    }

    fn strings(&mut self, key: &str) -> Vec<String> {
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

fn unsigned(value: Option<&DynValue>, path: &str, bits: u32) -> Result<u64, String> {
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
