//! YAML-only conversions for configuration fields with custom text unmarshaling.

mod fields;
mod port;

pub(super) use port::listener_port;

use mahoro_common::{constant::DnsMode, yaml};
use serde::{Deserialize, Deserializer, de};

pub(super) fn enhanced_mode<'de, D: Deserializer<'de>>(input: D) -> Result<DnsMode, D::Error> {
    // Connection metadata can also represent DNSHosts. The configuration
    // accepts only the three entries in constant.DNSModeMapping.
    let Some(value) = Option::<String>::deserialize(input)? else {
        return Ok(DnsMode::Mapping);
    };
    parse_dns_mode(&value).map_err(de::Error::custom)
}

fn parse_dns_mode(value: &str) -> Result<DnsMode, &'static str> {
    match value.to_ascii_lowercase().as_str() {
        "normal" => Ok(DnsMode::Normal),
        "redir-host" => Ok(DnsMode::Mapping),
        "fake-ip" => Ok(DnsMode::FakeIp),
        _ => Err("invalid mode"),
    }
}

pub(super) fn fake_ip_filter_mode<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    let Some(value) = Option::<String>::deserialize(input)? else {
        return Ok("blacklist".to_owned());
    };
    parse_filter_mode(&value).map_err(de::Error::custom)
}

fn parse_filter_mode(value: &str) -> Result<String, &'static str> {
    let mode = value.to_ascii_lowercase();
    match mode.as_str() {
        "blacklist" | "whitelist" | "rule" => Ok(mode),
        _ => Err("invalid mode"),
    }
}

pub(super) fn diagnostic(input: &str, error: &yaml::Error) -> Option<String> {
    if let Some(message) = fields::diagnostic(input) {
        return Some(message);
    }
    let yaml::Error::Message { msg, .. } = error else {
        return None;
    };
    match msg.as_str() {
        "invalid log-level" | "invalid tun stack" | "invalid mode" => Some(msg.clone()),
        text if text.starts_with("invalid mode: ") => Some("invalid mode".to_owned()),
        text if text.starts_with("invalid find-process-mode: ") => {
            Some("invalid find process mode".to_owned())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use crate::config::{RawConfig, unmarshal_raw_config};
    use mahoro_common::constant::{DnsMode, FindProcessMode, LogLevel, TunnelMode};

    #[test]
    fn null_text_fields_keep_the_prepopulated_defaults() {
        for bytes in [
            b"mode: null\nlog-level: ~\nfind-process-mode:\ntun: null\ndns: ~".as_slice(),
            b"tun: {stack: ~}\ndns: {enhanced-mode: null, fake-ip-filter-mode: ~}",
        ] {
            let parsed = unmarshal_raw_config(bytes).unwrap();
            let defaults = RawConfig::default();
            assert_eq!(parsed.mode, defaults.mode);
            assert_eq!(parsed.log_level, defaults.log_level);
            assert_eq!(parsed.find_process_mode, defaults.find_process_mode);
            assert_eq!(parsed.tun.stack, defaults.tun.stack);
            assert_eq!(parsed.dns.enhanced_mode, defaults.dns.enhanced_mode);
            assert_eq!(
                parsed.dns.fake_ip_filter_mode,
                defaults.dns.fake_ip_filter_mode
            );
        }
    }

    #[test]
    fn mixed_case_values_and_aliases_select_the_reference_modes() {
        let raw = unmarshal_raw_config(
            b"level: &a SiLent\nmode: DiRect\nlog-level: *a\nfind-process-mode: oFF\n\
              tun: {stack: gVisor}\ndns: {enhanced-mode: NORMAL, fake-ip-filter-mode: WhiteList}",
        )
        .unwrap();
        assert_eq!(raw.mode, TunnelMode::Direct);
        assert_eq!(raw.log_level, LogLevel::Silent);
        assert_eq!(raw.find_process_mode, FindProcessMode::Off);
        assert_eq!(raw.tun.stack, "gvisor");
        assert_eq!(raw.dns.enhanced_mode, DnsMode::Normal);
        assert_eq!(raw.dns.fake_ip_filter_mode, "whitelist");
    }

    #[test]
    fn yaml_text_errors_exclude_serde_locations_and_fragments() {
        for (text, expected) in [
            ("mode: true", "invalid mode"),
            ("log-level: ''", "invalid log-level"),
            ("level: &a quiet\nlog-level: *a", "invalid log-level"),
            ("find-process-mode: 0", "invalid find process mode"),
            ("tun: {enable: false, stack: unknown}", "invalid tun stack"),
            ("dns: {enhanced-mode: hosts}", "invalid mode"),
            ("dns: {enhanced-mode: ''}", "invalid mode"),
            ("dns: {fake-ip-filter-mode: allow}", "invalid mode"),
            ("mode: bad\n---\nmode: direct", "invalid mode"),
        ] {
            let error = unmarshal_raw_config(text.as_bytes()).unwrap_err();
            assert_eq!(
                error.compatibility_diagnostic(),
                Some(expected),
                "{text}: {error}"
            );
        }
        assert_eq!(DnsMode::parse("hosts"), Ok(DnsMode::Hosts));
    }
}
