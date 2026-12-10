use std::fmt;

use mahoro_common::structure::StructureDecoder;

use super::named_tunnel::decode_text;

#[derive(Clone, PartialEq, Eq)]
pub struct NamedRealm {
    pub token: String,
    pub max_realms: i64,
    pub max_realms_per_ip: i64,
    pub trusted_proxy_header: String,
    pub realm_name_pattern: String,
    pub alpn: Vec<String>,
}

impl fmt::Debug for NamedRealm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NamedRealm").finish_non_exhaustive()
    }
}

impl NamedRealm {
    pub(super) fn decode(fields: &StructureDecoder<'_>) -> Result<Self, String> {
        let integer = |name, default| {
            fields
                .get_i64_opt(name)
                .map(|value| value.unwrap_or(default))
                .map_err(|error| error.to_string())
        };
        Ok(Self {
            token: decode_text(fields, "token", "token")?,
            max_realms: integer("max-realms", 65536)?,
            max_realms_per_ip: integer("max-realms-per-ip", 4)?,
            trusted_proxy_header: decode_text(
                fields,
                "trusted-proxy-header",
                "trusted-proxy-header",
            )?,
            realm_name_pattern: fields
                .get_string_opt("realm-name-pattern")
                .map_err(|error| error.to_string())?
                .unwrap_or_else(|| "^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$".to_owned()),
            alpn: fields
                .get_string_slice_opt("alpn")
                .map_err(|error| error.to_string())?
                .unwrap_or_else(|| vec!["h2".to_owned(), "http/1.1".to_owned()]),
        })
    }
}
