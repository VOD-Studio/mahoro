//! Missing local and unverified remote data checks (reported as `info` findings).

use std::collections::BTreeSet;
use std::path::Path;

use mahoro_common::structure::StructureDecoder;

use crate::config::RawConfig;
use crate::dns_config::{self, Geodata};
use crate::geo_rules::GeoRuleLists;
use crate::resource::ResourceFile;

use super::super::redact::Redactor;
use super::super::yaml_ast::{YamlNode, span_location};
use super::super::{Finding, Severity};

/// Reports unavailable remote/local data as `info` findings (distinct from config defects).
pub(crate) fn check_missing_data(
    raw: &RawConfig,
    root_ast: Option<&YamlNode>,
    home: &Path,
    findings: &mut Vec<Finding>,
) {
    // 1. Proxy providers (`http` remote or missing local `file`).
    let pp_ast = root_ast
        .and_then(|n| n.get("proxy-providers"))
        .and_then(|(_, v)| v.value.as_map());
    for (name, def) in &raw.proxy_providers {
        let decoder = StructureDecoder::new_weak(def);
        let vehicle = decoder
            .get_string_opt("type")
            .ok()
            .flatten()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let entry_ast = pp_ast
            .and_then(|m| m.iter().find(|(k, _)| k.value.as_str() == name))
            .map(|(k, v)| (span_location(k), &v.value));
        if vehicle == "http" {
            let safe_host = decoder
                .get_string_opt("url")
                .ok()
                .flatten()
                .map(|u| Redactor::sanitize_url(&u));
            let host_note = safe_host
                .as_deref()
                .map(|s| format!(" (remote source `{s}`)"))
                .unwrap_or_default();
            findings.push(Finding {
                code: "data.remote-provider-unverified".to_owned(),
                severity: Severity::Info,
                path: format!("proxy-providers.{name}"),
                location: entry_ast.and_then(|(k, _)| k),
                message: format!(
                    "remote proxy-provider `{name}` is not fetched during offline lint"
                ),
                explanation: format!(
                    "Linting never performs network requests{host_note}; proxies supplied by `{name}` are treated as unresolved rather than defective."
                ),
                related: Vec::new(),
            });
        } else if vehicle == "file"
            && let Ok(Some(path_str)) = decoder.get_string_opt("path")
            && !path_str.is_empty()
            && let Ok(rf) = ResourceFile::new(home, Path::new(&path_str))
            && !rf.path().exists()
        {
            findings.push(Finding {
                code: "data.local-file-missing".to_owned(),
                severity: Severity::Info,
                path: format!("proxy-providers.{name}.path"),
                location: entry_ast
                    .and_then(|(k, v)| v.value_location_ci("path").or(k)),
                message: format!(
                    "local proxy-provider file for `{name}` was not found in the lint directory"
                ),
                explanation: "The file may be generated or mounted at deployment time; proxies from this provider are treated as unresolved rather than defective.".to_owned(),
                related: Vec::new(),
            });
        }
    }

    // 2. Rule providers (`http` remote or missing local `file`).
    let rp_ast = root_ast
        .and_then(|n| n.get("rule-providers"))
        .and_then(|(_, v)| v.value.as_map());
    for (name, def) in &raw.rule_providers {
        let decoder = StructureDecoder::new_weak(def);
        let vehicle = decoder
            .get_string_opt("type")
            .ok()
            .flatten()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let entry_ast = rp_ast
            .and_then(|m| m.iter().find(|(k, _)| k.value.as_str() == name))
            .map(|(k, v)| (span_location(k), &v.value));
        if vehicle == "http" {
            let safe_host = decoder
                .get_string_opt("url")
                .ok()
                .flatten()
                .map(|u| Redactor::sanitize_url(&u));
            let host_note = safe_host
                .as_deref()
                .map(|s| format!(" (remote source `{s}`)"))
                .unwrap_or_default();
            findings.push(Finding {
                code: "data.remote-provider-unverified".to_owned(),
                severity: Severity::Info,
                path: format!("rule-providers.{name}"),
                location: entry_ast.and_then(|(k, _)| k),
                message: format!(
                    "remote rule-provider `{name}` is not fetched during offline lint"
                ),
                explanation: format!(
                    "Linting never performs network requests{host_note}; `RULE-SET,{name}` rules are treated as unresolved and will not be flagged as unconditional blockers."
                ),
                related: Vec::new(),
            });
        } else if vehicle == "file"
            && let Ok(Some(path_str)) = decoder.get_string_opt("path")
            && !path_str.is_empty()
            && let Ok(rf) = ResourceFile::new(home, Path::new(&path_str))
            && !rf.path().exists()
        {
            findings.push(Finding {
                code: "data.local-file-missing".to_owned(),
                severity: Severity::Info,
                path: format!("rule-providers.{name}.path"),
                location: entry_ast
                    .and_then(|(k, v)| v.value_location_ci("path").or(k)),
                message: format!(
                    "local rule-provider file for `{name}` was not found in the lint directory"
                ),
                explanation: "`RULE-SET` references to this provider are treated as unresolved rather than defective during offline lint.".to_owned(),
                related: Vec::new(),
            });
        }
    }

    // 3. Remote modules (`modules[i].url`).
    let modules_seq = root_ast
        .and_then(|n| n.get("modules"))
        .and_then(|(_, v)| v.value.as_seq());
    for (idx, module) in raw.modules.iter().enumerate() {
        if let Some(url) = module.url.as_deref().filter(|s| !s.trim().is_empty()) {
            let safe_host = Redactor::sanitize_url(url);
            findings.push(Finding {
                code: "data.remote-module-unverified".to_owned(),
                severity: Severity::Info,
                path: format!("modules[{idx}].url"),
                location: modules_seq
                    .and_then(|s| s.get(idx))
                    .and_then(|m| m.value.value_location("url").or_else(|| span_location(m))),
                message: format!(
                    "remote module `{}` is not fetched during offline lint",
                    module.name
                ),
                explanation: format!(
                    "Linting never downloads remote modules (source `{safe_host}`); generated rewrites, map-locals, and scripts are not statically analyzed."
                ),
                related: Vec::new(),
            });
        }
    }

    // 4. Geodata files (GeoIP / GeoSite / MMDB / ASN) absent in `home`.
    let routing_geo = collect_routing_geodata(raw);
    for kind in dns_config::required_geodata(raw, &routing_geo) {
        let path = kind.path(home);
        if !path.exists() {
            let label = match kind {
                Geodata::GeoIp => "GeoIP.dat",
                Geodata::GeoSite => "GeoSite.dat",
                Geodata::Mmdb => "geoip.metadb / Country.mmdb",
                Geodata::Asn => "ASN.mmdb",
            };
            findings.push(Finding {
                code: "data.geodata-missing".to_owned(),
                severity: Severity::Info,
                path: "geox-url".to_owned(),
                location: root_ast.and_then(|n| n.key_location("geox-url")),
                message: format!(
                    "geodata database ({label}) was not found locally in the lint directory"
                ),
                explanation: "Offline linting does not download geodata databases; country/site/ASN codes are not checked against database contents.".to_owned(),
                related: Vec::new(),
            });
        }
    }
}

fn collect_routing_geodata(raw: &RawConfig) -> GeoRuleLists<'static> {
    let mut has_geoip = false;
    let mut has_geosite = false;
    let mut has_asn = false;

    for line in raw.rules.iter().chain(raw.sub_rules.values().flatten()) {
        let upper = line.to_ascii_uppercase();
        if upper.contains("GEOIP,") && !upper.contains("GEOIP,LAN") {
            has_geoip = true;
        }
        if upper.contains("GEOSITE,") {
            has_geosite = true;
        }
        if upper.contains("IP-ASN,") || upper.contains("SRC-IP-ASN,") {
            has_asn = true;
        }
    }

    GeoRuleLists {
        countries: if has_geoip {
            BTreeSet::from(["__lint__"])
        } else {
            BTreeSet::new()
        },
        sites: if has_geosite {
            BTreeSet::from(["__lint__"])
        } else {
            BTreeSet::new()
        },
        asn: has_asn,
    }
}
