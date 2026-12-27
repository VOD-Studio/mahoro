//! Standalone, read-only configuration linter with source locations and versioned JSON output.
//!
//! Designed to run over Mahoro/Mihomo YAML without altering `mahoro -t`, startup error order,
//! reload behavior, or runtime rule tables. Linting never opens network listeners, downloads
//! remote resources, mutates files, or executes profile scripts.

mod capabilities;
mod redact;
mod rules;
pub mod schema;
mod yaml_ast;

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use mahoro_common::yaml;
use mahoro_crypto::age;
use serde::{Deserialize, Serialize};

use crate::config::{ConfigError, MITM_ENABLED, MITM_SCRIPT_ENABLED, unmarshal_raw_config};

use self::capabilities::AdapterCapabilities;
use self::redact::Redactor;

/// Version of the machine-readable JSON diagnostics schema emitted by [`LintReport`].
pub const LINT_SCHEMA_VERSION: u32 = 1;

/// Severity level for a lint diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

impl Severity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Info => "info",
        }
    }
}

/// 1-based source location in the YAML document.
///
/// When a value originates from a YAML alias (`*a`) or merge key (`<<: *a`),
/// `line`/`column` point to the reference site and `defined_line`/`defined_column`
/// record where the value was originally defined.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceLocation {
    pub line: usize,
    pub column: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub defined_line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub defined_column: Option<usize>,
}

/// Secondary reference attached to a finding (for example, an earlier shadowing rule).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelatedLocation {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<SourceLocation>,
    pub message: String,
}

/// A single actionable lint finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub code: String,
    pub severity: Severity,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<SourceLocation>,
    pub message: String,
    pub explanation: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related: Vec<RelatedLocation>,
}

/// Summary counts of findings by severity.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintSummary {
    pub errors: usize,
    pub warnings: usize,
    pub infos: usize,
    pub total: usize,
}

/// Build profile metadata recorded in [`LintReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildProfile {
    pub target_os: String,
    pub target_arch: String,
    pub features: Vec<String>,
    pub low_memory: bool,
}

/// Compile-time feature and platform capabilities evaluated by the linter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildCapabilities {
    pub target_os: String,
    pub target_arch: String,
    pub low_memory: bool,
    pub tun_userspace: bool,
    pub mitm: bool,
    pub mitm_script: bool,
    pub controller_ech: bool,
    pub utls_boring: bool,
    pub proto_faketcp: bool,
    pub proto_naive: bool,
    pub proto_wireguard: bool,
    pub proto_easytier: bool,
    pub proto_masque: bool,
    pub proto_openvpn: bool,
    pub proto_tailscale: bool,
    pub proto_zerotier: bool,
    pub proto_ssh: bool,
}

impl Default for BuildCapabilities {
    fn default() -> Self {
        Self::current()
    }
}

impl BuildCapabilities {
    /// Captures the active binary's compile-time OS, architecture, and Cargo features.
    #[must_use]
    pub fn current() -> Self {
        Self {
            target_os: std::env::consts::OS.to_owned(),
            target_arch: std::env::consts::ARCH.to_owned(),
            low_memory: cfg!(feature = "low-memory"),
            tun_userspace: mahoro_tun::TUN_USERSPACE_ENABLED,
            mitm: MITM_ENABLED,
            mitm_script: MITM_SCRIPT_ENABLED,
            controller_ech: mahoro_tls::OPENSSL_ECH_ENABLED,
            utls_boring: mahoro_tls::UTLS_BORING_ENABLED,
            proto_faketcp: mahoro_outbound::FAKETCP_ENABLED,
            proto_naive: mahoro_outbound::NAIVE_ENABLED,
            proto_wireguard: mahoro_outbound::WIREGUARD_ENABLED,
            proto_easytier: mahoro_outbound::EASYTIER_ENABLED,
            proto_masque: mahoro_outbound::MASQUE_ENABLED,
            proto_openvpn: mahoro_outbound::OPENVPN_ENABLED,
            proto_tailscale: mahoro_outbound::TAILSCALE_ENABLED,
            proto_zerotier: mahoro_outbound::ZEROTIER_ENABLED,
            proto_ssh: mahoro_outbound::SSH_ENABLED,
        }
    }

    /// Feature required by a normalized outbound type but absent from this build.
    #[must_use]
    pub fn missing_proxy_feature(&self, kind: &str) -> Option<&'static str> {
        match kind {
            "wireguard" if !self.proto_wireguard => Some("proto-wireguard"),
            "naive" if !self.proto_naive => Some("proto-naive"),
            "easytier" if !self.proto_easytier => Some("proto-easytier"),
            "masque" if !self.proto_masque => Some("proto-masque"),
            "openvpn" if !self.proto_openvpn => Some("proto-openvpn"),
            "tailscale" if !self.proto_tailscale => Some("proto-tailscale"),
            "zerotier" if !self.proto_zerotier => Some("proto-zerotier"),
            "ssh" if !self.proto_ssh => Some("proto-ssh"),
            _ => None,
        }
    }

    pub(crate) fn is_linux_or_android(&self) -> bool {
        matches!(self.target_os.as_str(), "linux" | "android")
    }

    #[must_use]
    pub fn to_profile(&self) -> BuildProfile {
        let mut features = Vec::new();
        for (name, enabled) in [
            ("tun-userspace", self.tun_userspace),
            ("mitm", self.mitm),
            ("mitm-script", self.mitm_script),
            ("controller-ech", self.controller_ech),
            ("utls-boring", self.utls_boring),
            ("proto-faketcp", self.proto_faketcp),
            ("proto-naive", self.proto_naive),
            ("proto-wireguard", self.proto_wireguard),
            ("proto-easytier", self.proto_easytier),
            ("proto-masque", self.proto_masque),
            ("proto-openvpn", self.proto_openvpn),
            ("proto-tailscale", self.proto_tailscale),
            ("proto-zerotier", self.proto_zerotier),
            ("proto-ssh", self.proto_ssh),
        ] {
            if enabled {
                features.push(name.to_owned());
            }
        }
        BuildProfile {
            target_os: self.target_os.clone(),
            target_arch: self.target_arch.clone(),
            features,
            low_memory: self.low_memory,
        }
    }
}

/// Options controlling a [`lint_bytes`] invocation.
#[derive(Debug, Clone)]
pub struct LintOptions {
    /// Display name for the linted configuration (for example, file path or `<stdin>`).
    pub source: String,
    /// Configuration home directory used for read-only local path resolution.
    pub home: PathBuf,
    /// Equivalent to `-m` (`geodata-mode: true` override).
    pub geodata_mode: bool,
    /// Target build capabilities (defaults to [`BuildCapabilities::current`]).
    pub build: BuildCapabilities,
    /// 0-based indices of top-level `rules` treated as disabled during static blocker analysis.
    pub disabled_rules: HashSet<usize>,
    /// 0-based indices of `sub-rules` entries treated as disabled during static blocker analysis.
    pub disabled_sub_rules: HashMap<String, HashSet<usize>>,
}

impl Default for LintOptions {
    fn default() -> Self {
        Self {
            source: "config.yaml".to_owned(),
            home: PathBuf::from("."),
            geodata_mode: false,
            build: BuildCapabilities::current(),
            disabled_rules: HashSet::new(),
            disabled_sub_rules: HashMap::new(),
        }
    }
}

impl LintOptions {
    #[must_use]
    pub fn with_home(home: impl AsRef<Path>) -> Self {
        Self {
            home: home.as_ref().to_path_buf(),
            ..Self::default()
        }
    }
}

/// Complete, versioned lint report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintReport {
    pub schema_version: u32,
    pub mahoro_version: String,
    pub source: String,
    pub profile: BuildProfile,
    pub summary: LintSummary,
    pub findings: Vec<Finding>,
}

impl LintReport {
    /// Returns `true` if the report contains at least one error, or at least one warning
    /// when `strict` is enabled. Informational notes (`info`) never trigger failure.
    #[must_use]
    pub fn should_fail(&self, strict: bool) -> bool {
        self.summary.errors > 0 || (strict && self.summary.warnings > 0)
    }

    /// Serializes this report as pretty-printed versioned JSON.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Formats this report for human terminal consumption.
    #[must_use]
    pub fn format_human(&self) -> String {
        if self.findings.is_empty() {
            return format!("No lint issues found in {}.\n", self.source);
        }
        let mut out = String::new();
        for finding in &self.findings {
            let loc = finding
                .location
                .as_ref()
                .map(format_location)
                .map(|s| format!(" ({s})"))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "{}[{}] at {}{loc}: {}",
                finding.severity.as_str(),
                finding.code,
                finding.path,
                finding.message
            );
            for rel in &finding.related {
                let rel_loc = rel
                    .location
                    .as_ref()
                    .map(format_location)
                    .map(|s| format!(" ({s})"))
                    .unwrap_or_default();
                let _ = writeln!(out, "  note: {} at {}{rel_loc}", rel.message, rel.path);
            }
            if !finding.explanation.is_empty() {
                let _ = writeln!(out, "  explanation: {}", finding.explanation);
            }
            out.push('\n');
        }
        let _ = writeln!(
            out,
            "Found {} error(s), {} warning(s), {} info note(s) in {}.",
            self.summary.errors, self.summary.warnings, self.summary.infos, self.source
        );
        out
    }
}

fn format_location(loc: &SourceLocation) -> String {
    match (loc.defined_line, loc.defined_column) {
        (Some(dl), Some(dc)) => {
            format!(
                "line {}, column {}; defined at line {dl}, column {dc}",
                loc.line, loc.column
            )
        }
        _ => format!("line {}, column {}", loc.line, loc.column),
    }
}

/// Runs the standalone configuration linter on raw YAML (or age-armored) bytes.
///
/// Purely read-only: never opens listeners, downloads remote files, writes to disk,
/// executes profile scripts, or alters live configuration.
#[must_use]
pub fn lint_bytes(bytes: &[u8], options: &LintOptions) -> LintReport {
    let mut findings = Vec::new();

    // 1. Decrypt age-armored configuration if applicable.
    let decrypted = match age::decrypt_bytes(bytes, &[""]) {
        Ok(data) => data,
        Err(err) => {
            let redactor = Redactor::default();
            findings.push(Finding {
                code: "config.decrypt-error".to_owned(),
                severity: Severity::Error,
                path: "root".to_owned(),
                location: None,
                message: redactor.redact(&format!("decrypt config error: {err}")),
                explanation: "Provide a valid age secret key via `--age-secret-key` or `CLASH_AGE_SECRET_KEY`.".to_owned(),
                related: Vec::new(),
            });
            return build_report(options, findings, &redactor);
        }
    };

    // 2. Decode UTF-8/UTF-16 text.
    let text = match yaml::decode_yaml_text(&decrypted) {
        Ok(text) => text,
        Err(err) => {
            let redactor = Redactor::default();
            findings.push(Finding {
                code: "config.yaml-syntax".to_owned(),
                severity: Severity::Error,
                path: "root".to_owned(),
                location: None,
                message: redactor.redact(&err.to_string()),
                explanation: "Configuration must be valid UTF-8 or BOM-marked UTF-16 YAML."
                    .to_owned(),
                related: Vec::new(),
            });
            return build_report(options, findings, &redactor);
        }
    };

    // 3. Parse spanned YAML AST & anchor-holder metadata.
    let anchor_keys = yaml::anchored_top_level_keys(&text);
    let spanned_ast = yaml_ast::parse_spanned(&text).ok().flatten();
    let root_ast = spanned_ast.as_ref().map(|s| &s.value);

    // 4. Unmarshal RawConfig through the existing Mihomo-compatible YAML decoder.
    let mut raw = match unmarshal_raw_config(&decrypted) {
        Ok(raw) => raw,
        Err(err) => {
            let redactor = Redactor::from_inputs(None, root_ast);
            let (code, loc) = classify_unmarshal_error(&err);
            let raw_msg = err.to_string();
            findings.push(Finding {
                code: code.to_owned(),
                severity: Severity::Error,
                path: "root".to_owned(),
                location: loc,
                message: redactor.redact(&raw_msg),
                explanation:
                    "Fix the YAML syntax or field type error before loading this configuration."
                        .to_owned(),
                related: Vec::new(),
            });
            return build_report(options, findings, &redactor);
        }
    };

    if options.geodata_mode {
        raw.geodata_mode = true;
    }

    let redactor = Redactor::from_inputs(Some(&raw), root_ast);

    // 5. Schema lint: unknown, misplaced, and unsupported options.
    if let Some(root) = root_ast {
        schema::check_schema(root, &anchor_keys, &mut findings);
    }

    // 6. Feature & platform capability mismatches.
    let listeners = raw.parse_listeners();
    capabilities::check_features_and_platform(
        &raw,
        root_ast,
        &options.build,
        listeners.as_ref().ok(),
        &mut findings,
    );

    // 7. Ineffective DNS fallback options.
    capabilities::check_dns_fallback(&raw, root_ast, &mut findings);

    // 8. Static adapter capabilities (UDP + PASS/PASS-RULE) and UDP capability gaps.
    let adapter_caps = AdapterCapabilities::analyze(&raw, root_ast);
    capabilities::check_udp_gaps(&raw, root_ast, &adapter_caps, &mut findings);

    // 9. Standalone static rule analysis (duplicates, domain/CIDR shadowing, post-MATCH).
    rules::analyze_all_rules(&raw, root_ast, &adapter_caps, options, &mut findings);

    // 10. Missing / unavailable remote & local data (reported as `info`, not defects).
    capabilities::check_missing_data(&raw, root_ast, &options.home, &mut findings);

    // 11. Read-only semantic validation bridge.
    capabilities::check_semantic_validation(&raw, root_ast, listeners, options, &mut findings);

    build_report(options, findings, &redactor)
}

fn classify_unmarshal_error(err: &ConfigError) -> (&'static str, Option<SourceLocation>) {
    let msg = err.to_string();
    let loc = extract_yaml_line(&msg).map(|line| SourceLocation {
        line,
        column: 1,
        defined_line: None,
        defined_column: None,
    });
    let code = match err {
        ConfigError::Decrypt(_) => "config.decrypt-error",
        ConfigError::Yaml(yaml::ReadError::Syntax(_)) => "config.yaml-syntax",
        ConfigError::Yaml(_) => "config.yaml-schema",
        _ => "config.validation-error",
    };
    (code, loc)
}

fn extract_yaml_line(msg: &str) -> Option<usize> {
    let idx = msg.find("line ")?;
    let rest = &msg[idx + 5..];
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse::<usize>().ok().filter(|&n| n > 0)
}

fn build_report(
    options: &LintOptions,
    mut findings: Vec<Finding>,
    redactor: &Redactor,
) -> LintReport {
    // Scrub all findings defensively before sorting and summarizing.
    for finding in &mut findings {
        finding.message = redactor.redact(&finding.message);
        finding.explanation = redactor.redact(&finding.explanation);
        finding.path = redactor.redact(&finding.path);
        for rel in &mut finding.related {
            rel.message = redactor.redact(&rel.message);
            rel.path = redactor.redact(&rel.path);
        }
    }

    // Deterministic ordering: errors -> warnings -> infos, then by line, column, path, code.
    findings.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| {
                a.location
                    .as_ref()
                    .map_or(usize::MAX, |l| l.line)
                    .cmp(&b.location.as_ref().map_or(usize::MAX, |l| l.line))
            })
            .then_with(|| {
                a.location
                    .as_ref()
                    .map_or(usize::MAX, |l| l.column)
                    .cmp(&b.location.as_ref().map_or(usize::MAX, |l| l.column))
            })
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.message.cmp(&b.message))
    });

    let mut summary = LintSummary::default();
    for f in &findings {
        match f.severity {
            Severity::Error => summary.errors += 1,
            Severity::Warning => summary.warnings += 1,
            Severity::Info => summary.infos += 1,
        }
    }
    summary.total = findings.len();

    LintReport {
        schema_version: LINT_SCHEMA_VERSION,
        mahoro_version: mahoro_common::constant::VERSION.to_owned(),
        source: options.source.clone(),
        profile: options.build.to_profile(),
        summary,
        findings,
    }
}
