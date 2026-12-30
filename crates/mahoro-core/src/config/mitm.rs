//! `mitm:`, `http-engine:`, `rewrite:`, and `map-local:` configuration schemas
//! and read-only validation (ADR-017, ADR-018).

#[cfg(feature = "mitm")]
use std::collections::HashSet;
use std::fmt;
#[cfg(feature = "mitm")]
use std::path::Path;
#[cfg(feature = "mitm")]
use std::sync::Arc;

use indexmap::IndexMap;
#[cfg(feature = "mitm")]
use mahoro_mitm::ca::{P12Source, PemSource, RootCa};
#[cfg(feature = "mitm")]
use mahoro_mitm::capture::CaptureConfig;
#[cfg(feature = "mitm")]
use mahoro_mitm::map_local::{MapLocalInterceptor, MapLocalRuleSpec, MapLocalSource};
#[cfg(feature = "mitm")]
use mahoro_mitm::matcher::HostPortMatcher;
#[cfg(feature = "mitm")]
use mahoro_mitm::rewrite::{
    HeaderOp, RedirectStatus, RejectKind, RewriteActionSpec, RewriteInterceptor, RewriteRuleSpec,
    StatusFilter,
};
use serde::Deserialize;
use serde::de::{self, Deserializer, SeqAccess, Visitor};

#[cfg(feature = "mitm")]
use crate::mitm::MitmRules;

use super::{ConfigError, null_default};

/// Whether the `mitm` Cargo feature is compiled into this crate.
pub const MITM_ENABLED: bool = cfg!(feature = "mitm");

/// Whether the `mitm-script` Cargo feature is compiled into this crate.
pub const MITM_SCRIPT_ENABLED: bool = cfg!(feature = "mitm-script");

/// Default maximum buffered/decompressed body size for `http-engine:` (2 MiB).
pub const DEFAULT_HTTP_ENGINE_MAX_BODY_SIZE: usize = 2 * 1024 * 1024;

/// Error message returned when `mitm.enable: true` is loaded without the `mitm` feature.
pub const MITM_DISABLED_ERROR: &str =
    "mitm is disabled in this build (compile with the `mitm` Cargo feature enabled)";

/// Error message returned when `http-engine.enable: true` is loaded without the `mitm` feature.
pub const HTTP_ENGINE_DISABLED_ERROR: &str =
    "http-engine is disabled in this build (compile with the `mitm` Cargo feature enabled)";

/// Error message returned when `rewrite:` rules are loaded without the `mitm` feature.
pub const REWRITE_DISABLED_ERROR: &str =
    "rewrite is disabled in this build (compile with the `mitm` Cargo feature enabled)";

/// Error message returned when `map-local:` rules are loaded without the `mitm` feature.
pub const MAP_LOCAL_DISABLED_ERROR: &str =
    "map-local is disabled in this build (compile with the `mitm` Cargo feature enabled)";

/// Error message returned when `capture.enable: true` is loaded without the `mitm` feature.
pub const CAPTURE_DISABLED_ERROR: &str =
    "capture is disabled in this build (compile with the `mitm` Cargo feature enabled)";

/// Error message returned when `scripts:` rules are loaded without the `mitm-script` feature.
pub const SCRIPTS_DISABLED_ERROR: &str =
    "scripts are disabled in this build (compile with the `mitm-script` Cargo feature enabled)";

/// Error message returned when `modules:` entries are loaded without the `mitm-script` feature.
pub const MODULES_DISABLED_ERROR: &str =
    "modules are disabled in this build (compile with the `mitm-script` Cargo feature enabled)";

/// Default refresh interval for remote modules (24 hours).
pub const DEFAULT_MODULE_INTERVAL_SECS: u64 = 86_400;

/// Default `capture.max-entries` (1000 entries).
pub const DEFAULT_CONFIG_CAPTURE_MAX_ENTRIES: usize = 1000;
/// Default `capture.max-memory` (64 MiB).
pub const DEFAULT_CONFIG_CAPTURE_MAX_MEMORY: usize = 64 * 1024 * 1024;
/// Default `capture.max-body-size` (256 KiB).
pub const DEFAULT_CONFIG_CAPTURE_MAX_BODY_SIZE: usize = 256 * 1024;
/// Default `capture.max-ws-frames` (256 frames per WebSocket connection).
pub const DEFAULT_CONFIG_CAPTURE_MAX_WS_FRAMES: usize = 256;

/// Top-level `mitm:` YAML configuration block.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawMitm {
    pub enable: bool,
    pub ca_cert: String,
    pub ca_key: String,
    pub ca_p12: String,
    pub ca_passphrase: String,
    #[serde(deserialize_with = "null_default")]
    pub hostname: Vec<String>,
    #[serde(
        default = "default_mitm_ports",
        deserialize_with = "deserialize_mitm_ports"
    )]
    pub ports: Vec<String>,
    pub h2: bool,
    pub quic_downgrade: bool,
    pub skip_cert_verify: bool,
    pub client_fingerprint: String,
    pub auto_bypass_on_pinning: bool,
}

impl Default for RawMitm {
    fn default() -> Self {
        Self {
            enable: false,
            ca_cert: String::new(),
            ca_key: String::new(),
            ca_p12: String::new(),
            ca_passphrase: String::new(),
            hostname: Vec::new(),
            ports: default_mitm_ports(),
            h2: true,
            quic_downgrade: true,
            skip_cert_verify: false,
            client_fingerprint: String::new(),
            auto_bypass_on_pinning: false,
        }
    }
}

/// Top-level `http-engine:` YAML configuration block for plaintext HTTP interception.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawHttpEngine {
    pub enable: bool,
    /// Ordered `URL-REGEX,<regex>,<proxy>` or `USER-AGENT,<glob>,<proxy>`
    /// policies for requests already admitted to the HTTP Engine (including TLS MITM).
    #[serde(deserialize_with = "null_default")]
    pub request_rules: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    pub hostname: Vec<String>,
    #[serde(
        default = "default_http_engine_ports",
        deserialize_with = "deserialize_http_engine_ports"
    )]
    pub ports: Vec<String>,
    #[serde(
        default = "default_max_body_size",
        deserialize_with = "deserialize_byte_size"
    )]
    pub max_body_size: usize,
}

impl Default for RawHttpEngine {
    fn default() -> Self {
        Self {
            enable: false,
            request_rules: Vec::new(),
            hostname: Vec::new(),
            ports: default_http_engine_ports(),
            max_body_size: DEFAULT_HTTP_ENGINE_MAX_BODY_SIZE,
        }
    }
}

/// Single entry inside top-level `rewrite:` YAML list.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawRewriteRule {
    pub id: Option<String>,
    pub name: String,
    pub tag: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(rename = "match")]
    pub url_match: String,
    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    pub method: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    pub status: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    pub content_type: Vec<String>,
    pub action: String,
    pub target: Option<String>,
    pub op: Option<String>,
    pub header: Option<String>,
    pub value: Option<String>,
    pub pattern: Option<String>,
    pub regex: Option<String>,
    pub find: Option<String>,
    pub replacement: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_byte_size")]
    pub max_body_size: Option<usize>,
}

impl Default for RawRewriteRule {
    fn default() -> Self {
        Self {
            id: None,
            name: String::new(),
            tag: String::new(),
            enabled: true,
            url_match: String::new(),
            method: Vec::new(),
            status: Vec::new(),
            content_type: Vec::new(),
            action: String::new(),
            target: None,
            op: None,
            header: None,
            value: None,
            pattern: None,
            regex: None,
            find: None,
            replacement: None,
            max_body_size: None,
        }
    }
}

/// Single entry inside top-level `map-local:` YAML list.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawMapLocalRule {
    pub id: Option<String>,
    pub name: String,
    pub tag: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(rename = "match")]
    pub url_match: String,
    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    pub method: Vec<String>,
    pub path: Option<String>,
    pub body: Option<String>,
    pub body_base64: Option<String>,
    #[serde(default = "default_map_local_status")]
    pub status: u16,
    pub content_type: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub headers: IndexMap<String, String>,
    pub url_prefix: Option<String>,
}

impl Default for RawMapLocalRule {
    fn default() -> Self {
        Self {
            id: None,
            name: String::new(),
            tag: String::new(),
            enabled: true,
            url_match: String::new(),
            method: Vec::new(),
            path: None,
            body: None,
            body_base64: None,
            status: default_map_local_status(),
            content_type: None,
            headers: IndexMap::new(),
            url_prefix: None,
        }
    }
}

/// Top-level `capture:` YAML configuration block for bounded in-memory traffic capture.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawCapture {
    pub enable: bool,
    #[serde(default = "default_true")]
    pub recording: bool,
    #[serde(default = "default_capture_max_entries")]
    pub max_entries: usize,
    #[serde(
        default = "default_capture_max_memory",
        deserialize_with = "deserialize_capture_max_memory"
    )]
    pub max_memory: usize,
    #[serde(
        default = "default_capture_max_body_size",
        deserialize_with = "deserialize_capture_max_body_size"
    )]
    pub max_body_size: usize,
    #[serde(default = "default_capture_max_ws_frames")]
    pub max_ws_frames: usize,
    #[serde(deserialize_with = "null_default")]
    pub hostname: Vec<String>,
    #[serde(default = "default_true")]
    pub include_plaintext: bool,
    #[serde(deserialize_with = "null_default")]
    pub redact_headers: Vec<String>,
}

impl Default for RawCapture {
    fn default() -> Self {
        Self {
            enable: false,
            recording: true,
            max_entries: DEFAULT_CONFIG_CAPTURE_MAX_ENTRIES,
            max_memory: DEFAULT_CONFIG_CAPTURE_MAX_MEMORY,
            max_body_size: DEFAULT_CONFIG_CAPTURE_MAX_BODY_SIZE,
            max_ws_frames: DEFAULT_CONFIG_CAPTURE_MAX_WS_FRAMES,
            hostname: Vec::new(),
            include_plaintext: true,
            redact_headers: Vec::new(),
        }
    }
}

/// Single entry inside top-level `scripts:` YAML list (M4).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawScriptRule {
    pub name: String,
    #[serde(rename = "type")]
    pub script_type: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(rename = "match")]
    pub url_match: String,
    pub cron: Option<String>,
    pub event: Option<String>,
    pub script_path: Option<String>,
    pub code: Option<String>,
    pub sha256: Option<String>,
    pub compat: Option<String>,
    pub argument: String,
    pub timeout_ms: Option<u64>,
    pub timeout: Option<f64>,
    pub requires_body: bool,
    #[serde(default, deserialize_with = "deserialize_opt_byte_size")]
    pub max_size: Option<usize>,
    pub binary_body_mode: bool,
}

impl Default for RawScriptRule {
    fn default() -> Self {
        Self {
            name: String::new(),
            script_type: String::new(),
            enabled: true,
            url_match: String::new(),
            cron: None,
            event: None,
            script_path: None,
            code: None,
            sha256: None,
            compat: None,
            argument: String::new(),
            timeout_ms: None,
            timeout: None,
            requires_body: false,
            max_size: None,
            binary_body_mode: false,
        }
    }
}

/// Single entry inside top-level `modules:` YAML list (M4.5).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawModule {
    pub name: String,
    pub path: Option<String>,
    pub url: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub interval: Option<u64>,
    pub sha256: Option<String>,
    #[serde(default)]
    pub arguments: std::collections::BTreeMap<String, String>,
    pub format: Option<String>,
}

impl Default for RawModule {
    fn default() -> Self {
        Self {
            name: String::new(),
            path: None,
            url: None,
            enabled: true,
            interval: None,
            sha256: None,
            arguments: std::collections::BTreeMap::new(),
            format: None,
        }
    }
}

/// Validated source for a [`ValidatedModule`].
#[cfg(feature = "mitm-script")]
#[derive(Debug, Clone)]
pub enum ValidatedModuleSource {
    /// Local module already compiled read-only during validation.
    Local {
        path: std::path::PathBuf,
        compiled: Box<mahoro_script::module::CompiledModule>,
        sha256: String,
    },
    /// Remote module validated offline (fetched only on live startup / update).
    Remote {
        url: String,
        format: Option<mahoro_script::module::ModuleFormat>,
        sha256: Option<String>,
    },
}

/// Validated `modules:` entry ready for live merge or remote fetching.
#[cfg(feature = "mitm-script")]
#[derive(Debug, Clone)]
pub struct ValidatedModule {
    pub name: String,
    pub enabled: bool,
    pub interval: u64,
    pub arguments: std::collections::BTreeMap<String, String>,
    pub source: ValidatedModuleSource,
}

fn default_capture_max_entries() -> usize {
    DEFAULT_CONFIG_CAPTURE_MAX_ENTRIES
}

fn default_capture_max_memory() -> usize {
    DEFAULT_CONFIG_CAPTURE_MAX_MEMORY
}

fn default_capture_max_body_size() -> usize {
    DEFAULT_CONFIG_CAPTURE_MAX_BODY_SIZE
}

fn default_capture_max_ws_frames() -> usize {
    DEFAULT_CONFIG_CAPTURE_MAX_WS_FRAMES
}

fn deserialize_capture_max_memory<'de, D>(deserializer: D) -> Result<usize, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_byte_size_with_default(deserializer, DEFAULT_CONFIG_CAPTURE_MAX_MEMORY)
}

fn deserialize_capture_max_body_size<'de, D>(deserializer: D) -> Result<usize, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_byte_size_with_default(deserializer, DEFAULT_CONFIG_CAPTURE_MAX_BODY_SIZE)
}

fn default_true() -> bool {
    true
}

fn default_map_local_status() -> u16 {
    200
}

fn default_max_body_size() -> usize {
    DEFAULT_HTTP_ENGINE_MAX_BODY_SIZE
}

fn default_mitm_ports() -> Vec<String> {
    vec!["443".to_owned()]
}

fn default_http_engine_ports() -> Vec<String> {
    vec!["80".to_owned()]
}

fn deserialize_mitm_ports<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_ports_with_default(deserializer, default_mitm_ports)
}

fn deserialize_http_engine_ports<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_ports_with_default(deserializer, default_http_engine_ports)
}

fn deserialize_ports_with_default<'de, D>(
    deserializer: D,
    default_fn: fn() -> Vec<String>,
) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct PortEntry(String);

    impl<'de> Deserialize<'de> for PortEntry {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: Deserializer<'de>,
        {
            struct EntryVisitor;

            impl Visitor<'_> for EntryVisitor {
                type Value = PortEntry;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("a port number, port range (e.g. \"8000-9000\"), or \"*\"")
                }

                fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                    Ok(PortEntry(value.to_string()))
                }

                fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                    Ok(PortEntry(value.to_string()))
                }

                fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                    Ok(PortEntry(value.to_owned()))
                }

                fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
                    Ok(PortEntry(value))
                }
            }

            deserializer.deserialize_any(EntryVisitor)
        }
    }

    struct PortsVisitor(fn() -> Vec<String>);

    impl<'de> Visitor<'de> for PortsVisitor {
        type Value = Vec<String>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a list of ports, port ranges, or \"*\"")
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok((self.0)())
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok((self.0)())
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut ports = Vec::new();
            while let Some(PortEntry(entry)) = seq.next_element()? {
                ports.push(entry);
            }
            Ok(ports)
        }
    }

    deserializer.deserialize_any(PortsVisitor(default_fn))
}

fn deserialize_string_or_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct ScalarEntry(String);

    impl<'de> Deserialize<'de> for ScalarEntry {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: Deserializer<'de>,
        {
            struct ScalarVisitor;

            impl Visitor<'_> for ScalarVisitor {
                type Value = ScalarEntry;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("a string or integer")
                }

                fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                    Ok(ScalarEntry(value.to_owned()))
                }

                fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
                    Ok(ScalarEntry(value))
                }

                fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                    Ok(ScalarEntry(value.to_string()))
                }

                fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                    Ok(ScalarEntry(value.to_string()))
                }
            }

            deserializer.deserialize_any(ScalarVisitor)
        }
    }

    struct StringOrVecVisitor;

    impl<'de> Visitor<'de> for StringOrVecVisitor {
        type Value = Vec<String>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a string, integer, or list of strings/integers")
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
            Ok(vec![value.to_owned()])
        }

        fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
            Ok(vec![value])
        }

        fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
            Ok(vec![value.to_string()])
        }

        fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
            Ok(vec![value.to_string()])
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut items = Vec::new();
            while let Some(ScalarEntry(item)) = seq.next_element()? {
                items.push(item);
            }
            Ok(items)
        }
    }

    deserializer.deserialize_any(StringOrVecVisitor)
}

fn parse_byte_size(raw: &str) -> Result<usize, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("byte size must not be empty".to_owned());
    }
    let split_idx = trimmed
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(trimmed.len());
    let (num_part, unit_part) = trimmed.split_at(split_idx);
    let base: u64 = num_part
        .parse()
        .map_err(|_| format!("invalid byte size {raw:?}"))?;
    let multiplier: u64 = match unit_part.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        _ => return Err(format!("unknown byte size unit in {raw:?}")),
    };
    let total = base
        .checked_mul(multiplier)
        .ok_or_else(|| format!("byte size overflow in {raw:?}"))?;
    usize::try_from(total).map_err(|_| format!("byte size exceeds platform limit in {raw:?}"))
}

fn deserialize_byte_size<'de, D>(deserializer: D) -> Result<usize, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_byte_size_with_default(deserializer, DEFAULT_HTTP_ENGINE_MAX_BODY_SIZE)
}

fn deserialize_byte_size_with_default<'de, D>(
    deserializer: D,
    default_value: usize,
) -> Result<usize, D::Error>
where
    D: Deserializer<'de>,
{
    struct ByteSizeVisitor(usize);

    impl Visitor<'_> for ByteSizeVisitor {
        type Value = usize;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a non-negative byte count or size string (e.g. 2097152 or \"2MB\")")
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(self.0)
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(self.0)
        }

        fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
            usize::try_from(value).map_err(|_| de::Error::custom("byte size exceeds limit"))
        }

        fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
            if value < 0 {
                return Err(de::Error::custom("byte size must be non-negative"));
            }
            usize::try_from(value as u64).map_err(|_| de::Error::custom("byte size exceeds limit"))
        }

        fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
            parse_byte_size(value).map_err(de::Error::custom)
        }
    }

    deserializer.deserialize_any(ByteSizeVisitor(default_value))
}

fn deserialize_opt_byte_size<'de, D>(deserializer: D) -> Result<Option<usize>, D::Error>
where
    D: Deserializer<'de>,
{
    struct OptByteSizeVisitor;

    impl<'de> Visitor<'de> for OptByteSizeVisitor {
        type Value = Option<usize>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("null, a non-negative byte count, or a size string (e.g. \"2MB\")")
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2: Deserializer<'de>>(
            self,
            deserializer: D2,
        ) -> Result<Self::Value, D2::Error> {
            deserialize_byte_size(deserializer).map(Some)
        }

        fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
            usize::try_from(value)
                .map(Some)
                .map_err(|_| de::Error::custom("byte size exceeds limit"))
        }

        fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
            if value < 0 {
                return Err(de::Error::custom("byte size must be non-negative"));
            }
            usize::try_from(value as u64)
                .map(Some)
                .map_err(|_| de::Error::custom("byte size exceeds limit"))
        }

        fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
            parse_byte_size(value).map(Some).map_err(de::Error::custom)
        }
    }

    deserializer.deserialize_any(OptByteSizeVisitor)
}

/// Validated, compiled MITM policy ready for runtime attachment.
#[cfg(feature = "mitm")]
#[derive(Debug, Clone)]
pub struct ValidatedMitm {
    /// Compiled hostname and port inclusion/exclusion matcher.
    pub matcher: Arc<HostPortMatcher>,
}

/// Validated, compiled plaintext `http-engine:` policy ready for runtime attachment.
#[cfg(feature = "mitm")]
#[derive(Debug, Clone)]
pub struct ValidatedHttpEngine {
    /// Compiled hostname and port inclusion/exclusion matcher.
    pub matcher: Arc<HostPortMatcher>,
    /// Configured default maximum body buffering size in bytes.
    pub max_body_size: usize,
}

/// Validated, compiled `capture:` configuration ready for runtime attachment.
#[cfg(feature = "mitm")]
#[derive(Debug, Clone)]
pub struct ValidatedCapture {
    /// Compiled [`CaptureConfig`] for constructing [`mahoro_mitm::capture::CaptureStore`].
    pub config: CaptureConfig,
}

/// Validates `capture:` read-only (zero disk writes).
#[cfg(feature = "mitm")]
pub fn validate_capture(raw: &RawCapture) -> Result<Option<ValidatedCapture>, ConfigError> {
    if !raw.enable {
        return Ok(None);
    }
    if raw.max_entries == 0 {
        return Err(ConfigError::Validation(
            "capture: max-entries must be greater than 0".to_owned(),
        ));
    }
    if raw.max_memory == 0 {
        return Err(ConfigError::Validation(
            "capture: max-memory must be greater than 0".to_owned(),
        ));
    }
    if raw.max_body_size == 0 {
        return Err(ConfigError::Validation(
            "capture: max-body-size must be greater than 0".to_owned(),
        ));
    }
    let hostname_matcher = if raw.hostname.is_empty() {
        None
    } else {
        let matcher = HostPortMatcher::new(&raw.hostname, &["*".to_owned()])
            .map_err(|error| ConfigError::Validation(format!("capture: hostname: {error}")))?;
        Some(Arc::new(matcher))
    };
    let mut redact_headers = Vec::with_capacity(raw.redact_headers.len());
    for header in &raw.redact_headers {
        let trimmed = header.trim();
        if trimmed.is_empty() || trimmed.starts_with(':') {
            return Err(ConfigError::Validation(format!(
                "capture: invalid redact-headers entry {header:?}"
            )));
        }
        mahoro_mitm::http::header::HeaderName::from_bytes(trimmed.to_ascii_lowercase().as_bytes())
            .map_err(|error| {
                ConfigError::Validation(format!(
                    "capture: invalid redact-headers entry {header:?}: {error}"
                ))
            })?;
        redact_headers.push(trimmed.to_ascii_lowercase());
    }
    Ok(Some(ValidatedCapture {
        config: CaptureConfig {
            recording: raw.recording,
            max_entries: raw.max_entries,
            max_memory: raw.max_memory,
            max_body_size: raw.max_body_size,
            max_ws_frames: raw.max_ws_frames,
            include_plaintext: raw.include_plaintext,
            hostname_matcher,
            redact_headers,
            ..CaptureConfig::default()
        },
    }))
}

/// Validates `mitm:` without creating or modifying any files on disk.
#[cfg(feature = "mitm")]
pub fn validate_mitm(
    raw: &RawMitm,
    home: Option<&Path>,
) -> Result<Option<ValidatedMitm>, ConfigError> {
    if !raw.enable {
        return Ok(None);
    }
    let matcher = HostPortMatcher::new(&raw.hostname, &raw.ports)
        .map_err(|error| ConfigError::Validation(format!("mitm: {error}")))?;

    let has_pem = !raw.ca_cert.is_empty() || !raw.ca_key.is_empty();
    let has_p12 = !raw.ca_p12.trim().is_empty();
    if has_pem && has_p12 {
        return Err(ConfigError::Validation(
            "mitm: ca-p12 cannot be combined with ca-cert or ca-key".to_owned(),
        ));
    }

    if has_p12 {
        let base = home.unwrap_or_else(|| Path::new("."));
        let p12 = P12Source::from_config(base, &raw.ca_p12)
            .map_err(|error| ConfigError::Validation(format!("mitm: ca-p12: {error}")))?;
        RootCa::from_p12_source(&p12, &raw.ca_passphrase)
            .map_err(|error| ConfigError::Validation(format!("mitm: ca-p12: {error}")))?;
    } else {
        match (raw.ca_cert.is_empty(), raw.ca_key.is_empty()) {
            (true, true) => {
                // Live startup loads or generates default Root CA files under `-d`;
                // config validation remains strictly side-effect-free.
            }
            (true, false) | (false, true) => {
                return Err(ConfigError::Validation(
                    "mitm: ca-cert and ca-key must both be set or both omitted".to_owned(),
                ));
            }
            (false, false) => {
                let base = home.unwrap_or_else(|| Path::new("."));
                let cert = PemSource::from_config(base, &raw.ca_cert)
                    .map_err(|error| ConfigError::Validation(format!("mitm: ca-cert: {error}")))?;
                let key = PemSource::from_config(base, &raw.ca_key)
                    .map_err(|error| ConfigError::Validation(format!("mitm: ca-key: {error}")))?;
                RootCa::from_sources(&cert, &key)
                    .map_err(|error| ConfigError::Validation(format!("mitm: {error}")))?;
            }
        }
    }

    Ok(Some(ValidatedMitm {
        matcher: Arc::new(matcher),
    }))
}

/// Request rules do not authorize interception. Both admission policies and the
/// candidate's adapter table are available here, including for read-only `-t`.
#[cfg(feature = "mitm")]
pub(super) fn validate_request_rules(
    raw: &super::RawConfig,
    has_adapter: impl Fn(&str) -> bool,
) -> Result<(), ConfigError> {
    if raw.http_engine.request_rules.is_empty() {
        return Ok(());
    }
    if !raw.http_engine.enable && !raw.mitm.enable {
        return Err(ConfigError::Validation(
            "http-engine.request-rules requires http-engine.enable or mitm.enable".to_owned(),
        ));
    }
    for (index, line) in raw.http_engine.request_rules.iter().enumerate() {
        let (_, name) =
            crate::mitm::RequestPredicate::parse(index, line).map_err(ConfigError::Validation)?;
        if !has_adapter(name) {
            return Err(ConfigError::Validation(format!(
                "http-engine.request-rules[{index}]: proxy [{name}] not found"
            )));
        }
    }
    Ok(())
}

/// Validates `http-engine:` read-only.
#[cfg(feature = "mitm")]
pub fn validate_http_engine(
    raw: &RawHttpEngine,
) -> Result<Option<ValidatedHttpEngine>, ConfigError> {
    if !raw.enable {
        return Ok(None);
    }
    if raw.max_body_size == 0 {
        return Err(ConfigError::Validation(
            "http-engine: max-body-size must be greater than 0".to_owned(),
        ));
    }
    let matcher = HostPortMatcher::new(&raw.hostname, &raw.ports)
        .map_err(|error| ConfigError::Validation(format!("http-engine: {error}")))?;
    Ok(Some(ValidatedHttpEngine {
        matcher: Arc::new(matcher),
        max_body_size: raw.max_body_size,
    }))
}

/// Compiles and validates `rewrite:` and `map-local:` read-only (zero disk writes).
#[cfg(feature = "mitm")]
pub fn compile_mitm_rules(
    rewrite_raw: &[RawRewriteRule],
    map_local_raw: &[RawMapLocalRule],
    default_max_body_size: usize,
    home: Option<&Path>,
) -> Result<Option<Arc<MitmRules>>, ConfigError> {
    if rewrite_raw.is_empty() && map_local_raw.is_empty() {
        return Ok(None);
    }

    let base = home.unwrap_or_else(|| Path::new("."));
    let mut map_local_specs = Vec::with_capacity(map_local_raw.len());
    for (idx, rule) in map_local_raw.iter().enumerate() {
        map_local_specs.push(compile_map_local_spec(idx, rule, base)?);
    }

    let mut rewrite_specs = Vec::with_capacity(rewrite_raw.len());
    for (idx, rule) in rewrite_raw.iter().enumerate() {
        rewrite_specs.push(compile_rewrite_spec(idx, rule)?);
    }

    let map_local = Arc::new(
        MapLocalInterceptor::new(map_local_specs)
            .map_err(|error| ConfigError::Validation(format!("map-local: {error}")))?,
    );
    let rewrite = Arc::new(
        RewriteInterceptor::with_default_max_body_size(rewrite_specs, default_max_body_size)
            .map_err(|error| ConfigError::Validation(format!("rewrite: {error}")))?,
    );

    // Ensure rule IDs are globally unique across `map-local` and `rewrite`.
    let mut seen_ids = HashSet::new();
    for summary in map_local.summaries().into_iter().chain(rewrite.summaries()) {
        if !seen_ids.insert(summary.id.clone()) {
            return Err(ConfigError::Validation(format!(
                "duplicate rule id {:?} across map-local and rewrite",
                summary.id
            )));
        }
    }

    Ok(Some(Arc::new(MitmRules::new(map_local, rewrite))))
}

#[cfg(feature = "mitm")]
fn parse_methods(
    prefix: &str,
    raw_methods: &[String],
) -> Result<Vec<mahoro_mitm::http::Method>, ConfigError> {
    let mut out = Vec::with_capacity(raw_methods.len());
    for raw in raw_methods {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ConfigError::Validation(format!(
                "{prefix}: method filter must not be empty"
            )));
        }
        let method = mahoro_mitm::http::Method::from_bytes(trimmed.to_ascii_uppercase().as_bytes())
            .map_err(|error| {
                ConfigError::Validation(format!("{prefix}: invalid HTTP method {raw:?}: {error}"))
            })?;
        out.push(method);
    }
    Ok(out)
}

#[cfg(feature = "mitm")]
fn compile_rewrite_spec(idx: usize, raw: &RawRewriteRule) -> Result<RewriteRuleSpec, ConfigError> {
    let label = format!("rewrite[{idx}]");
    let methods = parse_methods(&label, &raw.method)?;
    let statuses = raw
        .status
        .iter()
        .map(|s| {
            StatusFilter::parse(s).map_err(|e| ConfigError::Validation(format!("{label}: {e}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if raw.max_body_size == Some(0) {
        return Err(ConfigError::Validation(format!(
            "{label}: max-body-size must be greater than 0"
        )));
    }

    let action_key = raw.action.trim().to_ascii_lowercase();
    let action = match action_key.as_str() {
        "301" => RewriteActionSpec::Redirect {
            status: RedirectStatus::MovedPermanently,
            target: require_non_empty(&label, "target", raw.target.as_deref())?,
        },
        "302" => RewriteActionSpec::Redirect {
            status: RedirectStatus::Found,
            target: require_non_empty(&label, "target", raw.target.as_deref())?,
        },
        "307" => RewriteActionSpec::Redirect {
            status: RedirectStatus::TemporaryRedirect,
            target: require_non_empty(&label, "target", raw.target.as_deref())?,
        },
        "308" => RewriteActionSpec::Redirect {
            status: RedirectStatus::PermanentRedirect,
            target: require_non_empty(&label, "target", raw.target.as_deref())?,
        },
        "header" => RewriteActionSpec::UrlHeader {
            target: require_non_empty(&label, "target", raw.target.as_deref())?,
        },
        "reject" => RewriteActionSpec::Reject(RejectKind::Forbidden),
        "reject-200" => RewriteActionSpec::Reject(RejectKind::Ok200),
        "reject-img" | "reject-tinygif" => RewriteActionSpec::Reject(RejectKind::Img),
        "reject-dict" => RewriteActionSpec::Reject(RejectKind::Dict),
        "reject-array" => RewriteActionSpec::Reject(RejectKind::Array),
        "reject-no-drop" => RewriteActionSpec::Reject(RejectKind::NoDrop),
        "reject-drop" => RewriteActionSpec::Reject(RejectKind::Drop),
        "request-header" => RewriteActionSpec::RequestHeader(parse_header_op(&label, raw)?),
        "response-header" => RewriteActionSpec::ResponseHeader(parse_header_op(&label, raw)?),
        "request-body" => {
            let pattern = require_replace_pattern(&label, raw)?;
            let replacement = raw.replacement.clone().ok_or_else(|| {
                ConfigError::Validation(format!("{label}: request-body requires `replacement`"))
            })?;
            RewriteActionSpec::RequestBody {
                pattern,
                replacement,
                max_body_size: raw.max_body_size,
            }
        }
        "response-body" => {
            let pattern = require_replace_pattern(&label, raw)?;
            let replacement = raw.replacement.clone().ok_or_else(|| {
                ConfigError::Validation(format!("{label}: response-body requires `replacement`"))
            })?;
            RewriteActionSpec::ResponseBody {
                pattern,
                replacement,
                max_body_size: raw.max_body_size,
            }
        }
        "request-body-jq" => {
            let expression = require_replace_pattern(&label, raw)?;
            RewriteActionSpec::RequestBodyJq {
                expression,
                max_body_size: raw.max_body_size,
            }
        }
        "response-body-jq" => {
            let expression = require_replace_pattern(&label, raw)?;
            RewriteActionSpec::ResponseBodyJq {
                expression,
                max_body_size: raw.max_body_size,
            }
        }
        "" => {
            return Err(ConfigError::Validation(format!(
                "{label}: missing required `action`"
            )));
        }
        other => {
            return Err(ConfigError::Validation(format!(
                "{label}: unsupported rewrite action {other:?}"
            )));
        }
    };

    Ok(RewriteRuleSpec {
        id: raw.id.clone(),
        name: raw.name.clone(),
        tag: raw.tag.clone(),
        enabled: raw.enabled,
        url_pattern: raw.url_match.clone(),
        methods,
        statuses,
        content_types: raw.content_type.clone(),
        action,
    })
}

#[cfg(feature = "mitm")]
fn require_non_empty(label: &str, field: &str, value: Option<&str>) -> Result<String, ConfigError> {
    match value.map(str::trim) {
        Some(v) if !v.is_empty() => Ok(v.to_owned()),
        _ => Err(ConfigError::Validation(format!(
            "{label}: missing required `{field}`"
        ))),
    }
}

#[cfg(feature = "mitm")]
fn require_replace_pattern(label: &str, raw: &RawRewriteRule) -> Result<String, ConfigError> {
    let candidate = raw
        .pattern
        .as_deref()
        .or(raw.regex.as_deref())
        .or(raw.find.as_deref());
    match candidate {
        Some(p) if !p.is_empty() => Ok(p.to_owned()),
        _ => Err(ConfigError::Validation(format!(
            "{label}: missing required `pattern` regex"
        ))),
    }
}

#[cfg(feature = "mitm")]
fn parse_header_op(label: &str, raw: &RawRewriteRule) -> Result<HeaderOp, ConfigError> {
    let name = require_non_empty(label, "header", raw.header.as_deref())?;
    let op = raw
        .op
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ConfigError::Validation(format!(
                "{label}: header rewrite requires `op` (one of set, add, del, replace)"
            ))
        })?
        .to_ascii_lowercase();
    match op.as_str() {
        "set" => {
            let value = raw.value.clone().ok_or_else(|| {
                ConfigError::Validation(format!("{label}: header `set` requires `value`"))
            })?;
            Ok(HeaderOp::Set { name, value })
        }
        "add" => {
            let value = raw.value.clone().ok_or_else(|| {
                ConfigError::Validation(format!("{label}: header `add` requires `value`"))
            })?;
            Ok(HeaderOp::Add { name, value })
        }
        "del" | "delete" | "remove" => Ok(HeaderOp::Del { name }),
        "replace" => {
            let pattern = require_replace_pattern(label, raw)?;
            let replacement = raw.replacement.clone().ok_or_else(|| {
                ConfigError::Validation(format!("{label}: header `replace` requires `replacement`"))
            })?;
            Ok(HeaderOp::Replace {
                name,
                pattern,
                replacement,
            })
        }
        other => Err(ConfigError::Validation(format!(
            "{label}: unsupported header op {other:?} (expected set, add, del, or replace)"
        ))),
    }
}

#[cfg(feature = "mitm")]
fn compile_map_local_spec(
    idx: usize,
    raw: &RawMapLocalRule,
    base_dir: &Path,
) -> Result<MapLocalRuleSpec, ConfigError> {
    let label = format!("map-local[{idx}]");
    let methods = parse_methods(&label, &raw.method)?;
    let status = mahoro_mitm::http::StatusCode::from_u16(raw.status).map_err(|_| {
        ConfigError::Validation(format!("{label}: invalid HTTP status code {}", raw.status))
    })?;

    let source_count = usize::from(raw.path.is_some())
        + usize::from(raw.body.is_some())
        + usize::from(raw.body_base64.is_some());
    if source_count != 1 {
        return Err(ConfigError::Validation(format!(
            "{label}: must specify exactly one of `path`, `body`, or `body-base64`"
        )));
    }

    let source = if let Some(raw_path) = &raw.path {
        let trimmed = raw_path.trim();
        if trimmed.is_empty() {
            return Err(ConfigError::Validation(format!(
                "{label}: `path` must not be empty"
            )));
        }
        let path_obj = Path::new(trimmed);
        let resolved = if path_obj.is_absolute() {
            path_obj.to_path_buf()
        } else {
            base_dir.join(path_obj)
        };
        let meta = std::fs::metadata(&resolved).map_err(|error| {
            ConfigError::Validation(format!(
                "{label}: path {} is not accessible: {error}",
                resolved.display()
            ))
        })?;
        if meta.is_dir() {
            MapLocalSource::Directory {
                root: resolved,
                url_prefix: raw.url_prefix.clone(),
            }
        } else if meta.is_file() {
            MapLocalSource::File(resolved)
        } else {
            return Err(ConfigError::Validation(format!(
                "{label}: path {} must be a regular file or directory",
                resolved.display()
            )));
        }
    } else if let Some(text) = &raw.body {
        MapLocalSource::InlineText(text.clone())
    } else if let Some(b64) = &raw.body_base64 {
        MapLocalSource::InlineBase64(b64.clone())
    } else {
        unreachable!("source_count == 1");
    };

    Ok(MapLocalRuleSpec {
        id: raw.id.clone(),
        name: raw.name.clone(),
        tag: raw.tag.clone(),
        enabled: raw.enabled,
        url_pattern: raw.url_match.clone(),
        methods,
        status,
        content_type: raw.content_type.clone(),
        headers: raw
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        source,
    })
}

/// Validated script source after read-only `-t` validation (never fetches remote URLs).
#[cfg(feature = "mitm-script")]
#[derive(Debug, Clone)]
pub enum ValidatedScriptSource {
    /// Inline or local-file JavaScript source already read and validated.
    Ready { source_label: String, code: String },
    /// Remote HTTP(S) script URL validated offline; fetched only during live startup/reload.
    Remote { url: String, sha256: Option<String> },
}

/// Validated `scripts:` entry ready for runtime attachment.
#[cfg(feature = "mitm-script")]
#[derive(Debug, Clone)]
pub struct ValidatedScriptRule {
    pub name: String,
    pub kind: mahoro_script::interceptor::ScriptKind,
    pub enabled: bool,
    pub url_pattern: String,
    pub cron_expr: Option<String>,
    pub event_name: Option<String>,
    pub source: ValidatedScriptSource,
    pub compat: mahoro_script::ScriptCompat,
    pub argument: String,
    pub timeout: std::time::Duration,
    pub requires_body: bool,
    pub max_size: usize,
    pub binary_body_mode: bool,
}

/// Validates `scripts:` read-only without network fetches or disk writes (`mahoro -t` safe).
#[cfg(feature = "mitm-script")]
pub fn validate_scripts(
    raw_scripts: &[RawScriptRule],
    home: Option<&Path>,
) -> Result<Vec<ValidatedScriptRule>, ConfigError> {
    use std::time::Duration;

    use mahoro_mitm::rewrite::CompiledRegex;
    use mahoro_script::interceptor::{DEFAULT_SCRIPT_MAX_BODY_SIZE, ScriptKind};
    use mahoro_script::scheduler::{CronSchedule, LifecycleEvent};
    use mahoro_script::{
        DEFAULT_CRON_SCRIPT_TIMEOUT_MS, DEFAULT_HTTP_SCRIPT_TIMEOUT_MS, MAX_SCRIPT_TIMEOUT_MS,
        ScriptCompat,
    };

    if raw_scripts.is_empty() {
        return Ok(Vec::new());
    }
    let base = home.unwrap_or_else(|| Path::new("."));
    let mut seen_names = HashSet::with_capacity(raw_scripts.len());
    let mut out = Vec::with_capacity(raw_scripts.len());

    for (idx, raw) in raw_scripts.iter().enumerate() {
        let label = format!("scripts[{idx}]");
        let name = raw.name.trim();
        if name.is_empty() {
            return Err(ConfigError::Validation(format!(
                "{label}: missing required `name`"
            )));
        }
        if !seen_names.insert(name.to_owned()) {
            return Err(ConfigError::Validation(format!(
                "{label}: duplicate script name {name:?}"
            )));
        }

        let kind = match raw.script_type.trim().to_ascii_lowercase().as_str() {
            "http-request" => ScriptKind::HttpRequest,
            "http-response" => ScriptKind::HttpResponse,
            "cron" => ScriptKind::Cron,
            "event" => ScriptKind::Event,
            "" => {
                return Err(ConfigError::Validation(format!(
                    "{label} ({name}): missing required `type`"
                )));
            }
            other => {
                return Err(ConfigError::Validation(format!(
                    "{label} ({name}): unsupported script type {other:?} (expected http-request, http-response, cron, or event)"
                )));
            }
        };

        let url_pattern = raw.url_match.trim().to_owned();
        if matches!(kind, ScriptKind::HttpRequest | ScriptKind::HttpResponse) {
            if url_pattern.is_empty() {
                return Err(ConfigError::Validation(format!(
                    "{label} ({name}): HTTP script requires `match` URL regex"
                )));
            }
            CompiledRegex::compile(&url_pattern)
                .map_err(|e| ConfigError::Validation(format!("{label} ({name}): {e}")))?;
        }

        let cron_expr = if kind == ScriptKind::Cron {
            let expr = raw
                .cron
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ConfigError::Validation(format!(
                        "{label} ({name}): cron script requires `cron` expression"
                    ))
                })?;
            CronSchedule::parse(expr)
                .map_err(|e| ConfigError::Validation(format!("{label} ({name}): {e}")))?;
            Some(expr.to_owned())
        } else {
            None
        };

        let event_name = if kind == ScriptKind::Event {
            let ev_raw = raw
                .event
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ConfigError::Validation(format!(
                        "{label} ({name}): event script requires `event` (startup, config-reloaded, or network-changed)"
                    ))
                })?;
            let ev = LifecycleEvent::parse(ev_raw)
                .map_err(|e| ConfigError::Validation(format!("{label} ({name}): {e}")))?;
            Some(ev.as_str().to_owned())
        } else {
            None
        };

        let compat = match raw
            .compat
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            None => ScriptCompat::Standard,
            Some(v) if v.eq_ignore_ascii_case("standard") || v.eq_ignore_ascii_case("surge") => {
                ScriptCompat::Standard
            }
            Some(v) if v.eq_ignore_ascii_case("qx") || v.eq_ignore_ascii_case("quantumult-x") => {
                ScriptCompat::Qx
            }
            Some(other) => {
                return Err(ConfigError::Validation(format!(
                    "{label} ({name}): unsupported compat mode {other:?}"
                )));
            }
        };

        let sha256 = match raw
            .sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            None => None,
            Some(hex_str) => {
                let normalized = hex_str.to_ascii_lowercase();
                if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(ConfigError::Validation(format!(
                        "{label} ({name}): invalid sha256 pin {hex_str:?}: expected 64 hex characters"
                    )));
                }
                Some(normalized)
            }
        };

        let has_code = raw.code.is_some();
        let has_path = raw
            .script_path
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        if has_code == has_path {
            return Err(ConfigError::Validation(format!(
                "{label} ({name}): must specify exactly one of `code` or `script-path`"
            )));
        }

        let source = if let Some(code) = &raw.code {
            ValidatedScriptSource::Ready {
                source_label: "inline".to_owned(),
                code: code.clone(),
            }
        } else {
            let path_str = raw.script_path.as_deref().unwrap().trim();
            if path_str.starts_with("http://") || path_str.starts_with("https://") {
                url::Url::parse(path_str).map_err(|e| {
                    ConfigError::Validation(format!(
                        "{label} ({name}): invalid remote script-path URL {path_str:?}: {e}"
                    ))
                })?;
                ValidatedScriptSource::Remote {
                    url: path_str.to_owned(),
                    sha256,
                }
            } else {
                let p = Path::new(path_str);
                let resolved = if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    base.join(p)
                };
                let code = std::fs::read_to_string(&resolved).map_err(|e| {
                    ConfigError::Validation(format!(
                        "{label} ({name}): failed to read script-path {}: {e}",
                        resolved.display()
                    ))
                })?;
                ValidatedScriptSource::Ready {
                    source_label: resolved.display().to_string(),
                    code,
                }
            }
        };

        let default_ms = match kind {
            ScriptKind::HttpRequest | ScriptKind::HttpResponse => DEFAULT_HTTP_SCRIPT_TIMEOUT_MS,
            ScriptKind::Cron | ScriptKind::Event => DEFAULT_CRON_SCRIPT_TIMEOUT_MS,
        };
        let timeout_ms = if let Some(ms) = raw.timeout_ms {
            if ms == 0 {
                return Err(ConfigError::Validation(format!(
                    "{label} ({name}): timeout-ms must be greater than 0"
                )));
            }
            ms.min(MAX_SCRIPT_TIMEOUT_MS)
        } else if let Some(secs) = raw.timeout {
            if !secs.is_finite() || secs <= 0.0 {
                return Err(ConfigError::Validation(format!(
                    "{label} ({name}): timeout must be a positive number of seconds"
                )));
            }
            ((secs * 1000.0) as u64).clamp(1, MAX_SCRIPT_TIMEOUT_MS)
        } else {
            default_ms
        };

        let max_size = match raw.max_size {
            Some(0) => {
                return Err(ConfigError::Validation(format!(
                    "{label} ({name}): max-size must be greater than 0"
                )));
            }
            Some(n) => n,
            None => DEFAULT_SCRIPT_MAX_BODY_SIZE,
        };

        out.push(ValidatedScriptRule {
            name: name.to_owned(),
            kind,
            enabled: raw.enabled,
            url_pattern,
            cron_expr,
            event_name,
            source,
            compat,
            argument: raw.argument.clone(),
            timeout: Duration::from_millis(timeout_ms),
            requires_body: raw.requires_body,
            max_size,
            binary_body_mode: raw.binary_body_mode,
        });
    }

    Ok(out)
}

/// Converts compiled module rewrite entries into native [`RawRewriteRule`] definitions.
#[cfg(feature = "mitm-script")]
#[must_use]
pub fn compiled_module_to_raw_rewrites(
    compiled: &mahoro_script::module::CompiledModule,
) -> Vec<RawRewriteRule> {
    compiled
        .rewrites
        .iter()
        .map(|r| RawRewriteRule {
            id: Some(r.id.clone()),
            name: r.name.clone(),
            tag: r.tag.clone().unwrap_or_default(),
            enabled: true,
            url_match: r.pattern.clone(),
            action: r.action.clone(),
            target: r.target.clone(),
            header: r.header.clone(),
            op: r.header_op.clone(),
            value: r.value.clone(),
            pattern: r.body_pattern.clone(),
            replacement: r.replacement.clone(),
            ..RawRewriteRule::default()
        })
        .collect()
}

/// Converts compiled module Map Local entries into native [`RawMapLocalRule`] definitions.
///
/// Entries with `data_url` (remote payloads) are resolved during live startup and skipped
/// here unless `body` / `body_base64` is already populated.
#[cfg(feature = "mitm-script")]
#[must_use]
pub fn compiled_module_to_raw_map_locals(
    compiled: &mahoro_script::module::CompiledModule,
) -> Vec<RawMapLocalRule> {
    compiled
        .map_locals
        .iter()
        .filter(|m| m.body.is_some() || m.body_base64.is_some())
        .map(|m| RawMapLocalRule {
            id: Some(m.id.clone()),
            name: m.name.clone(),
            tag: m.tag.clone().unwrap_or_default(),
            enabled: true,
            url_match: m.pattern.clone(),
            status: m.status,
            content_type: m.content_type.clone(),
            headers: m
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            body: m.body.clone(),
            body_base64: m.body_base64.clone(),
            ..RawMapLocalRule::default()
        })
        .collect()
}

/// Converts compiled module script entries into native [`RawScriptRule`] definitions.
#[cfg(feature = "mitm-script")]
#[must_use]
pub fn compiled_module_to_raw_scripts(
    compiled: &mahoro_script::module::CompiledModule,
) -> Vec<RawScriptRule> {
    compiled
        .scripts
        .iter()
        .map(|s| RawScriptRule {
            name: s.name.clone(),
            script_type: s.script_type.clone(),
            enabled: s.enabled,
            url_match: s.url_match.clone(),
            cron: s.cron.clone(),
            event: s.event.clone(),
            script_path: s.script_path.clone(),
            code: s.code.clone(),
            sha256: None,
            compat: s.compat.clone(),
            argument: s.argument.clone(),
            timeout: s.timeout_secs,
            timeout_ms: None,
            requires_body: s.requires_body,
            max_size: s.max_size,
            binary_body_mode: s.binary_body_mode,
        })
        .collect()
}

/// Validates `modules:` read-only with zero disk writes and zero network calls.
///
/// Local modules are compiled and all emitted rewrite/map-local/script rules are
/// validated offline; remote `url:` modules validate URL, format, and `sha256` pin syntax only.
#[cfg(feature = "mitm-script")]
pub fn validate_modules(
    raw_modules: &[RawModule],
    home: Option<&Path>,
) -> Result<Vec<ValidatedModule>, ConfigError> {
    use mahoro_script::module::{ModuleFormat, compile_module};
    use sha2::{Digest, Sha256};

    if raw_modules.is_empty() {
        return Ok(Vec::new());
    }
    let base = home.unwrap_or_else(|| Path::new("."));
    let mut seen = HashSet::with_capacity(raw_modules.len());
    let mut out = Vec::with_capacity(raw_modules.len());

    for (idx, raw) in raw_modules.iter().enumerate() {
        let label = format!("modules[{idx}]");
        let name = raw.name.trim();
        if name.is_empty() {
            return Err(ConfigError::Validation(format!(
                "{label}: module `name` must not be empty"
            )));
        }
        if !seen.insert(name.to_owned()) {
            return Err(ConfigError::Validation(format!(
                "{label}: duplicate module name {name:?}"
            )));
        }
        let format = raw
            .format
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ModuleFormat::parse)
            .transpose()
            .map_err(|e| ConfigError::Validation(format!("{label} ({name}): {e}")))?;

        let sha256_pin = match raw
            .sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            None => None,
            Some(hex_str) => {
                let normalized = hex_str.to_ascii_lowercase();
                if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(ConfigError::Validation(format!(
                        "{label} ({name}): invalid sha256 pin {hex_str:?}: expected 64 hex characters"
                    )));
                }
                Some(normalized)
            }
        };

        let has_path = raw.path.as_deref().is_some_and(|s| !s.trim().is_empty());
        let has_url = raw.url.as_deref().is_some_and(|s| !s.trim().is_empty());
        if has_path == has_url {
            return Err(ConfigError::Validation(format!(
                "{label} ({name}): must specify exactly one of `path` or `url`"
            )));
        }

        let source = if has_path {
            let path_str = raw.path.as_deref().unwrap().trim();
            let p = Path::new(path_str);
            let resolved = if p.is_absolute() {
                p.to_path_buf()
            } else {
                base.join(p)
            };
            let bytes = std::fs::read(&resolved).map_err(|e| {
                ConfigError::Validation(format!(
                    "{label} ({name}): failed to read module path {}: {e}",
                    resolved.display()
                ))
            })?;
            let actual_sha = hex::encode(Sha256::digest(&bytes));
            if let Some(pin) = &sha256_pin
                && !actual_sha.eq_ignore_ascii_case(pin)
            {
                return Err(ConfigError::Validation(format!(
                    "{label} ({name}): sha256 mismatch for {}: expected {pin}, got {actual_sha}",
                    resolved.display()
                )));
            }
            let content = String::from_utf8(bytes).map_err(|e| {
                ConfigError::Validation(format!(
                    "{label} ({name}): module {} is not valid UTF-8: {e}",
                    resolved.display()
                ))
            })?;
            let compiled =
                compile_module(name, resolved.to_str(), &content, format, &raw.arguments)
                    .map_err(|e| ConfigError::Validation(format!("{label} ({name}): {e}")))?;

            // Validate compiled rewrites, map-locals, scripts, and hostnames offline.
            if raw.enabled {
                if !compiled.mitm_hostnames.is_empty() || !compiled.mitm_hostname_insert.is_empty()
                {
                    let combined: Vec<String> = compiled
                        .mitm_hostname_insert
                        .iter()
                        .chain(compiled.mitm_hostnames.iter())
                        .cloned()
                        .collect();
                    HostPortMatcher::new(&combined, &["443".to_owned()])
                        .map_err(|e| ConfigError::Validation(format!("{label} ({name}): {e}")))?;
                }
                let raw_rw = compiled_module_to_raw_rewrites(&compiled);
                let raw_ml = compiled_module_to_raw_map_locals(&compiled);
                let _ =
                    compile_mitm_rules(&raw_rw, &raw_ml, DEFAULT_HTTP_ENGINE_MAX_BODY_SIZE, home)
                        .map_err(|e| ConfigError::Validation(format!("{label} ({name}): {e}")))?;
                let raw_scripts = compiled_module_to_raw_scripts(&compiled);
                let _ = validate_scripts(&raw_scripts, home)
                    .map_err(|e| ConfigError::Validation(format!("{label} ({name}): {e}")))?;
            }

            ValidatedModuleSource::Local {
                path: resolved,
                compiled: Box::new(compiled),
                sha256: actual_sha,
            }
        } else {
            let url_str = raw.url.as_deref().unwrap().trim();
            let parsed = url::Url::parse(url_str).map_err(|e| {
                ConfigError::Validation(format!(
                    "{label} ({name}): invalid module url {url_str:?}: {e}"
                ))
            })?;
            if !matches!(parsed.scheme(), "http" | "https") {
                return Err(ConfigError::Validation(format!(
                    "{label} ({name}): module url must use http or https"
                )));
            }
            ValidatedModuleSource::Remote {
                url: url_str.to_owned(),
                format,
                sha256: sha256_pin,
            }
        };

        out.push(ValidatedModule {
            name: name.to_owned(),
            enabled: raw.enabled,
            interval: raw.interval.unwrap_or(DEFAULT_MODULE_INTERVAL_SECS),
            arguments: raw.arguments.clone(),
            source,
        });
    }

    Ok(out)
}

/// Rejects `scripts:` and `modules:` when compiled without the `mitm-script` feature.
#[cfg(not(feature = "mitm-script"))]
pub(crate) fn validate_scripts_without_feature(
    raw_scripts: &[RawScriptRule],
    raw_modules: &[RawModule],
) -> Result<(), ConfigError> {
    if !raw_scripts.is_empty() {
        return Err(ConfigError::Validation(SCRIPTS_DISABLED_ERROR.to_owned()));
    }
    if !raw_modules.is_empty() {
        return Err(ConfigError::Validation(MODULES_DISABLED_ERROR.to_owned()));
    }
    Ok(())
}

/// Rejects `mitm.enable`, `http-engine.enable`, `rewrite`, `map-local`, and `capture.enable`
/// when compiled without the `mitm` feature (`low-memory` builds).
#[cfg(not(feature = "mitm"))]
pub(crate) fn validate_mitm_without_feature(
    mitm: &RawMitm,
    http_engine: &RawHttpEngine,
    rewrite: &[RawRewriteRule],
    map_local: &[RawMapLocalRule],
    capture: &RawCapture,
) -> Result<(), ConfigError> {
    if mitm.enable {
        return Err(ConfigError::Validation(MITM_DISABLED_ERROR.to_owned()));
    }
    if http_engine.enable || !http_engine.request_rules.is_empty() {
        return Err(ConfigError::Validation(
            HTTP_ENGINE_DISABLED_ERROR.to_owned(),
        ));
    }
    if !rewrite.is_empty() {
        return Err(ConfigError::Validation(REWRITE_DISABLED_ERROR.to_owned()));
    }
    if !map_local.is_empty() {
        return Err(ConfigError::Validation(MAP_LOCAL_DISABLED_ERROR.to_owned()));
    }
    if capture.enable {
        return Err(ConfigError::Validation(CAPTURE_DISABLED_ERROR.to_owned()));
    }
    Ok(())
}
