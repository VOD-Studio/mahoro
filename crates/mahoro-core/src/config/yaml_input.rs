//! YAML-only conversions for configuration fields with custom text unmarshaling.

mod fields;
mod integer;

pub(super) use integer::integer;

use mahoro_common::{constant::DnsMode, yaml};
use serde::{Deserialize, Deserializer, de};

// yaml.v3 only coerces these strings when the destination has type bool.
// In particular, a proxy called NO must keep its name.
fn legacy_bool(value: &str) -> Option<bool> {
    match value {
        "y" | "Y" | "yes" | "Yes" | "YES" | "on" | "On" | "ON" => Some(true),
        "n" | "N" | "no" | "No" | "NO" | "off" | "Off" | "OFF" => Some(false),
        _ => None,
    }
}

pub(super) fn optional_bool<'de, D: Deserializer<'de>>(input: D) -> Result<Option<bool>, D::Error> {
    struct Flag;

    impl de::Visitor<'_> for Flag {
        type Value = Option<bool>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a boolean")
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
            Ok(Some(value))
        }

        fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
            legacy_bool(value)
                .map(Some)
                .ok_or_else(|| E::invalid_type(de::Unexpected::Str(value), &self))
        }
    }

    input.deserialize_any(Flag)
}

// Null leaves a prepopulated Go scalar unchanged, unlike a slice or map.
pub(super) fn bool_or<'de, const DEFAULT: bool, D: Deserializer<'de>>(
    input: D,
) -> Result<bool, D::Error> {
    Ok(optional_bool(input)?.unwrap_or(DEFAULT))
}

pub(super) fn fake_ip_ttl<'de, D: Deserializer<'de>>(input: D) -> Result<u32, D::Error> {
    // The enhancer applies the lower bound before the DNS wire conversion.
    Ok(integer(input)?.max(1) as u32)
}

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

// Decode one representative entry through the ordinary YAML parser. Only
// skip tokenizing siblings which are unambiguously literal strings. Rule
// parsing, adapter lookups and diagnostics still see the complete list.
pub(super) fn with_large_rules(input: &[u8]) -> Option<super::RawConfig> {
    if input.trim_ascii_start().first() == Some(&b'{') {
        return with_json_rules(input);
    }

    // A final top-level block sequence with uniform indentation. Don't
    // shorten documents containing anchors, aliases or document boundaries.
    let text = std::str::from_utf8(input).ok()?;
    let (prefix, block) = match text.strip_prefix("rules:\n") {
        Some(block) => ("", block),
        None => text.split_once("\nrules:\n")?,
    };
    if prefix.contains(['&', '*', '\r'])
        || prefix
            .lines()
            .any(|line| line.starts_with("---") || line.starts_with("..."))
    {
        return None;
    }
    let mut lines = block.lines();
    let head = lines.next()?;
    let first = head.trim_start_matches(' ').strip_prefix("- ")?;
    let marker = &head[..head.len() - first.len()];
    let compact = &text[..text.len() - block.len() + head.len()];
    let budget = yaml::mihomo_yaml_options().budget?;
    let extra = lines.clone().count();
    let nodes = compact.len() + extra;
    if extra == 0
        || input.len() > budget.max_total_scalar_bytes
        || nodes > budget.max_nodes
        || 2 * nodes + 4 > budget.max_events
    {
        return None;
    }
    // Reject quoting, comments, flow syntax, continuation lines, tags and
    // non-ASCII scalars rather than trying to duplicate YAML normalization.
    let plain = |rule: &str| {
        rule.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
            && rule.contains(',')
            && rule
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b',' | b'.' | b'/' | b'-' | b'_'))
    };
    if !plain(first)
        || !lines
            .clone()
            .all(|line| line.strip_prefix(marker).is_some_and(plain))
    {
        return None;
    }
    let mut raw = decode_first_rule(compact, first, extra)?;
    raw.rules
        .extend(lines.map(|line| line[marker.len()..].to_owned()));
    Some(raw)
}

fn decode_first_rule(compact: &str, first: &str, extra: usize) -> Option<super::RawConfig> {
    let super::ConfigDocument(mut raw) = yaml::from_str::<Option<_>>(compact).ok()??;
    if raw.rules != [first] {
        return None;
    }
    raw.rules.reserve_exact(extra);
    Some(raw)
}

// In JSON configurations the rules array can dominate YAML tokenization.
// Borrow only unescaped strings from a complete JSON object. Keep the first
// element and decode the surrounding document as YAML: duplicates, ordered
// policy maps, custom scalar decoders and unknown fields keep their semantics.
// On any ambiguity or error the caller decodes the original for diagnostics.
fn with_json_rules(input: &[u8]) -> Option<super::RawConfig> {
    #[derive(Deserialize)]
    struct Document<'a> {
        #[serde(borrow)]
        rules: Vec<&'a str>,
    }

    let budget = yaml::mihomo_yaml_options().budget?;
    // Bound the borrowed vector before building it. Even an empty JSON
    // string takes two quotes and a separator.
    if input.len() > budget.max_total_scalar_bytes
        || (input.len() > 3 * budget.max_nodes
            && input.iter().filter(|&&b| b == b'"').count() > 2 * budget.max_nodes)
    {
        return None;
    }
    let Document { rules } = serde_json::from_slice(input).ok()?;
    let (&first, others) = rules.split_first()?;
    let last = others.last()?;
    // Borrowed serde_json strings point directly into the input, without
    // their quotes. Cut from the first closing quote to the last one.
    let end_of = |s: &str| s.as_ptr().addr() - input.as_ptr().addr() + s.len();
    let start = end_of(first);
    let end = end_of(last);
    let rest = input.len() - (end - start);
    // A JSON node needs at least one byte, a collection at most two
    // events. Leave the full parser in charge near either budget limit.
    let nodes = rest + others.len();
    if nodes > budget.max_nodes
        || 2 * nodes + 4 > budget.max_events
        || !input[start..end]
            .split(|&b| b == b'\n')
            .enumerate()
            .all(|(i, line)| {
                (i == 0 || line.starts_with(b" ")) && line.iter().all(|b| (b' '..=b'~').contains(b))
            })
    {
        return None;
    }

    let mut compact = Vec::with_capacity(rest);
    compact.extend_from_slice(&input[..start]);
    compact.extend_from_slice(&input[end..]);
    let mut raw = decode_first_rule(std::str::from_utf8(&compact).ok()?, first, others.len())?;
    raw.rules.extend(others.iter().copied().map(str::to_owned));
    Some(raw)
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
    fn plain_rule_blocks_do_not_swallow_comments_aliases_or_later_documents() {
        let rules = "  - DOMAIN,a,DIRECT\n".repeat(256);
        for (prefix, tail, last) in [
            ("mode: rule\n", "  - MATCH,REJECT", "MATCH,REJECT"),
            ("", "  - MATCH,DIRECT # comment", "MATCH,DIRECT"),
            ("route: &r MATCH,REJECT\n", "  - *r", "MATCH,REJECT"),
            ("", "  - 'MATCH,DIRECT'\nport: 7890", "MATCH,DIRECT"),
        ] {
            let input = format!("{prefix}rules:\n{rules}{tail}\n");
            let raw = unmarshal_raw_config(input.as_bytes()).unwrap();
            assert_eq!(raw.rules.len(), 257);
            assert_eq!(raw.rules.last().unwrap(), last);
        }
        let input = format!("rules: [DOMAIN]\n---\nrules:\n{rules}");
        assert_eq!(
            unmarshal_raw_config(input.as_bytes()).unwrap().rules,
            ["DOMAIN"]
        );
        let invalid = format!("rules:\n{rules} - MATCH,DIRECT\n");
        assert!(unmarshal_raw_config(invalid.as_bytes()).is_err());
    }

    #[test]
    fn json_rule_arrays_preserve_order_and_yaml_field_decoding() {
        let input = br#"{
            "extra": {"rules":["MATCH,REJECT"]},
            "rules":["DOMAIN,a,DIRECT",
                "DOMAIN-REGEX,^[a,b]{1,2}$,REJECT", "MATCH,DIRECT"],
            "mixed-port":123.75, "dns":{"enhanced-mode":"Fake-IP"}
        }"#;
        let raw = super::with_large_rules(input).unwrap();
        assert_eq!(
            raw.rules,
            [
                "DOMAIN,a,DIRECT",
                "DOMAIN-REGEX,^[a,b]{1,2}$,REJECT",
                "MATCH,DIRECT"
            ]
        );
        assert_eq!(raw.mixed_port, 123);
        assert_eq!(raw.dns.enhanced_mode, DnsMode::FakeIp);
    }

    #[test]
    fn long_json_config_retains_original_errors_and_escaped_rules() {
        use crate::config::parse_and_validate;

        let prefix = format!(r#"{{"rules":["DOMAIN,{},DIRECT","#, "x".repeat(4096));
        let escaped = format!(r#"{prefix}"MATCH,\u0044IRECT"]}}"#);
        let config = parse_and_validate(escaped.as_bytes()).unwrap();
        assert_eq!(config.rules[1].adapter(), "DIRECT");

        let bad = format!(r#"{prefix}"IP-CIDR,bad,Missing"]}}"#);
        assert_eq!(
            parse_and_validate(bad.as_bytes()).unwrap_err().to_string(),
            "rules[1] [IP-CIDR,bad,Missing] error: proxy [Missing] not found"
        );

        let duplicate = format!("{prefix}\"MATCH,DIRECT\"],\n\"port\":1,\n\"port\":2}}");
        let error = unmarshal_raw_config(duplicate.as_bytes()).unwrap_err();
        assert_eq!(
            error.compatibility_diagnostic(),
            Some(
                "yaml: unmarshal errors:\n  line 3: mapping key \"port\" already defined at line 2"
            )
        );
    }

    #[test]
    fn explicit_null_clears_lists_without_resetting_sibling_fields() {
        let raw = unmarshal_raw_config(
            br#"
proxies:
  # all nodes come from the provider
proxy-providers:
  local: {type: inline, payload: [{type: direct, name: node}]}
proxy-groups: [{name: pick, type: select, use: [local]}]
rules: ['MATCH,pick']
listeners: ~
sub-rules: null
dns: {listen: null, fallback: ~, fake-ip-filter: null, fallback-filter: {domain: null}}
sniffer: {skip-domain: null, force-domain: [example.test], sniff: {TLS: {ports: null}}}
"#,
        )
        .unwrap();
        assert!(raw.proxies.is_empty());
        assert!(raw.proxy_providers.contains_key("local"));
        assert_eq!(raw.rules, ["MATCH,pick"]);
        assert!(raw.dns.listen.is_empty());
        assert!(raw.dns.fake_ip_filter.is_empty());
        assert_eq!(raw.dns.nameserver, RawConfig::default().dns.nameserver);
        assert!(raw.sniffer.skip_domain.is_empty());
        assert_eq!(raw.sniffer.force_domain, ["example.test"]);
        assert!(raw.sniffer.sniff["TLS"].ports.is_empty());
    }

    #[test]
    fn legacy_flags_only_coerce_typed_fields_and_keep_null_inheritance() {
        use mahoro_common::structure::DynValue;

        let raw = unmarshal_raw_config(
            br#"
ipv6: &disabled NO
proxies: [{name: *disabled, type: direct}]
dns: {enable: 'yes', use-hosts: Off, use-system-hosts: null}
tun: {auto-route: n, auto-detect-interface: null}
sniffer:
  enable: on
  parse-pure-ip: ~
  sniff:
    HTTP: {override-destination: OFF}
    TLS: {override-destination: null}
"#,
        )
        .unwrap();
        assert!(!raw.ipv6);
        assert!(matches!(&raw.proxies[0]["name"], DynValue::String(name) if name == "NO"));
        assert!(raw.dns.enable && !raw.dns.use_hosts && raw.dns.use_system_hosts);
        assert!(!raw.tun.auto_route && raw.tun.auto_detect_interface);
        assert!(raw.sniffer.enable && raw.sniffer.parse_pure_ip);
        assert_eq!(raw.sniffer.sniff["HTTP"].override_destination, Some(false));
        assert_eq!(raw.sniffer.sniff["TLS"].override_destination, None);
    }

    #[test]
    fn fake_ip_ttl_uses_signed_input_and_a_one_second_floor() {
        for (text, expected) in [("-1", 1), ("0", 1), ("~", 1), ("42.9", 42), ("0x10", 16)] {
            let yaml = format!("dns: {{fake-ip-ttl: {text}}}");
            let raw = unmarshal_raw_config(yaml.as_bytes()).unwrap();
            assert_eq!(raw.dns.fake_ip_ttl, expected, "{text}");
        }
    }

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
