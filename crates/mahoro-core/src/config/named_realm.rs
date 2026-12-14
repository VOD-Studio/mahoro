use std::fmt;

use mahoro_common::structure::StructureDecoder;

use super::RawTls;
use super::named_proxy::decode_tls;
use super::named_tunnel::{
    collect_error, decode_int_or, decode_string_list, decode_text, decode_text_or,
};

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
    pub(super) fn decode(
        fields: &StructureDecoder<'_>,
        errors: &mut Vec<String>,
    ) -> (Self, RawTls) {
        let token = collect_error(errors, decode_text(fields, "token", "token"));
        let max_realms = collect_error(errors, decode_int_or(fields, "max-realms", 65536));
        let max_realms_per_ip =
            collect_error(errors, decode_int_or(fields, "max-realms-per-ip", 4));
        let trusted_proxy_header = collect_error(
            errors,
            decode_text(fields, "trusted-proxy-header", "trusted-proxy-header"),
        );
        let realm_name_pattern = collect_error(
            errors,
            decode_text_or(
                fields,
                "realm-name-pattern",
                "realm-name-pattern",
                "^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$",
            ),
        );
        let tls = decode_tls(fields, errors);
        let alpn = collect_error(errors, decode_string_list(fields, "alpn"))
            .unwrap_or_else(|| vec!["h2".to_owned(), "http/1.1".to_owned()]);
        (
            Self {
                token,
                max_realms,
                max_realms_per_ip,
                trusted_proxy_header,
                realm_name_pattern,
                alpn,
            },
            tls,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn realm_limits_and_alpn_keep_configured_zero_and_empty_values() {
        let decode = |raw: &str| {
            let fields = serde_json::from_str(raw).unwrap();
            let mut errors = Vec::new();
            let (config, _) = NamedRealm::decode(
                &StructureDecoder::new_proxy_or_inbound(&fields),
                &mut errors,
            );
            assert!(errors.is_empty(), "{errors:?}");
            config
        };
        let defaults = decode(r#"{"max-realms":null,"alpn":null}"#);
        let configured =
            decode(r#"{"max-realms":"0x10000","max-realms-per-ip":4,"alpn":["h2","http/1.1"]}"#);
        assert_eq!(defaults, configured);
        let empty = decode(
            r#"{"max-realms":0,"max-realms-per-ip":"-1","alpn":[],"realm-name-pattern":""}"#,
        );
        assert_eq!(empty.max_realms, 0);
        assert_eq!(empty.max_realms_per_ip, -1);
        assert!(empty.alpn.is_empty() && empty.realm_name_pattern.is_empty());
    }
}
