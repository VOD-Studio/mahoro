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
    for (section, kind, providers) in [
        ("proxy-providers", "proxy-provider", &raw.proxy_providers),
        ("rule-providers", "rule-provider", &raw.rule_providers),
    ] {
        let provider_ast = root_ast.and_then(|n| n.get(section)).map(|(_, v)| &v.value);
        for (name, def) in providers {
            let decoder = StructureDecoder::new_weak(def);
            let Ok(Some(vehicle)) = decoder.get_string_opt("type") else {
                continue;
            };
            let entry = || provider_ast.and_then(|map| map.get(name));
            if vehicle.eq_ignore_ascii_case("http") {
                let host_note = decoder
                    .get_string_opt("url")
                    .ok()
                    .flatten()
                    .map(|url| format!(" (remote source `{}`)", Redactor::sanitize_url(&url)))
                    .unwrap_or_default();
                let explanation = if section == "proxy-providers" {
                    format!(
                        "Linting never performs network requests{host_note}; proxies supplied by `{name}` are treated as unresolved rather than defective."
                    )
                } else {
                    format!(
                        "Linting never performs network requests{host_note}; `RULE-SET,{name}` rules are treated as unresolved and will not be flagged as unconditional blockers."
                    )
                };
                findings.push(Finding {
                    code: "data.remote-provider-unverified".to_owned(),
                    severity: Severity::Info,
                    path: format!("{section}.{name}"),
                    location: entry().and_then(|(k, _)| span_location(k)),
                    message: format!("remote {kind} `{name}` is not fetched during offline lint"),
                    explanation,
                    related: Vec::new(),
                });
            } else if vehicle.eq_ignore_ascii_case("file")
                && let Ok(Some(path)) = decoder.get_string_opt("path")
                && !path.is_empty()
                && let Ok(file) = ResourceFile::new(home, Path::new(&path))
                && !file.path().exists()
            {
                let explanation = if section == "proxy-providers" {
                    "The file may be generated or mounted at deployment time; proxies from this provider are treated as unresolved rather than defective."
                } else {
                    "`RULE-SET` references to this provider are treated as unresolved rather than defective during offline lint."
                };
                findings.push(Finding {
                    code: "data.local-file-missing".to_owned(),
                    severity: Severity::Info,
                    path: format!("{section}.{name}.path"),
                    location: entry().and_then(|(k, v)| {
                        v.value
                            .value_location_ci("path")
                            .or_else(|| span_location(k))
                    }),
                    message: format!(
                        "local {kind} file for `{name}` was not found in the lint directory"
                    ),
                    explanation: explanation.to_owned(),
                    related: Vec::new(),
                });
            }
        }
    }

    // Remote modules (`modules[i].url`).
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

    // Geodata files (GeoIP / GeoSite / MMDB / ASN) absent in `home`.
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
