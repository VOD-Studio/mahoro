//! `mitm:` configuration schema and read-only validation (ADR-017, ADR-018).

use std::fmt;
use std::path::Path;
#[cfg(feature = "mitm")]
use std::sync::Arc;

#[cfg(feature = "mitm")]
use mahoro_mitm::ca::{PemSource, RootCa};
#[cfg(feature = "mitm")]
use mahoro_mitm::matcher::HostPortMatcher;
use serde::Deserialize;
use serde::de::{self, Deserializer, SeqAccess, Visitor};

use super::{ConfigError, null_default};

/// Whether the `mitm` Cargo feature is compiled into this crate.
pub const MITM_ENABLED: bool = cfg!(feature = "mitm");

/// Error message returned when `mitm.enable: true` is loaded without the `mitm` feature.
pub const MITM_DISABLED_ERROR: &str =
    "mitm is disabled in this build (compile with the `mitm` Cargo feature enabled)";

/// Top-level `mitm:` YAML configuration block.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawMitm {
    pub enable: bool,
    pub ca_cert: String,
    pub ca_key: String,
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

fn default_mitm_ports() -> Vec<String> {
    vec!["443".to_owned()]
}

fn deserialize_mitm_ports<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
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

    struct PortsVisitor;

    impl<'de> Visitor<'de> for PortsVisitor {
        type Value = Vec<String>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a list of ports, port ranges, or \"*\"")
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(default_mitm_ports())
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(default_mitm_ports())
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut ports = Vec::new();
            while let Some(PortEntry(entry)) = seq.next_element()? {
                ports.push(entry);
            }
            Ok(ports)
        }
    }

    deserializer.deserialize_any(PortsVisitor)
}

/// Validated, compiled MITM policy ready for runtime attachment.
#[cfg(feature = "mitm")]
#[derive(Debug, Clone)]
pub struct ValidatedMitm {
    /// Compiled hostname and port inclusion/exclusion matcher.
    pub matcher: Arc<HostPortMatcher>,
}

/// Validates `mitm:` without creating or modifying any files on disk.
#[cfg(feature = "mitm")]
pub(crate) fn validate_mitm(
    raw: &RawMitm,
    home: Option<&Path>,
) -> Result<Option<ValidatedMitm>, ConfigError> {
    if !raw.enable {
        return Ok(None);
    }
    let matcher = HostPortMatcher::new(&raw.hostname, &raw.ports)
        .map_err(|error| ConfigError::Validation(format!("mitm: {error}")))?;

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

    Ok(Some(ValidatedMitm {
        matcher: Arc::new(matcher),
    }))
}

/// Rejects `mitm.enable: true` when compiled without the `mitm` feature.
#[cfg(not(feature = "mitm"))]
pub(crate) fn validate_mitm(raw: &RawMitm, _home: Option<&Path>) -> Result<(), ConfigError> {
    if raw.enable {
        return Err(ConfigError::Validation(MITM_DISABLED_ERROR.to_owned()));
    }
    Ok(())
}
