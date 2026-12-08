//! Mihomo-compatible YAML parsing helpers backed by `serde-saphyr`.
//!
//! Mirrors `reference/mihomo/common/yaml/yaml.go` (`go.yaml.in/yaml/v3` semantics):
//! - YAML merge keys (`<<: *a` and `<<: [*a, *b]`) enabled.
//! - Duplicate mapping keys rejected by default.
//! - Strict YAML 1.2 booleans (prevents the "Norway problem" on untyped `NO`/`on` scalars).
//! - Legacy YAML 1.1 octal numbers (`0755` alongside `0o755`) enabled.
//! - Unknown struct fields silently ignored so top-level anchor holders (`p: &p`) work.

use serde::de::DeserializeOwned;
use serde_saphyr::{DuplicateKeyPolicy, Error, MergeKeyPolicy, Options};

pub use serde_saphyr::to_string;

/// Builds the default mihomo-compatible [`serde_saphyr::Options`].
#[must_use]
pub fn mihomo_yaml_options() -> Options {
    serde_saphyr::options! {
        merge_keys: MergeKeyPolicy::Merge,
        duplicate_keys: DuplicateKeyPolicy::Error,
        strict_booleans: true,
        legacy_octal_numbers: true,
    }
}

/// Deserializes a YAML string using mihomo's YAML v3 compatibility options.
///
/// Mirrors `yaml.Unmarshal`: if multiple `---` documents are present, only the first
/// document is decoded.
pub fn from_str<T: DeserializeOwned>(input: &str) -> Result<T, Error> {
    let opts = mihomo_yaml_options();
    match serde_saphyr::from_str_with_options(input, opts.clone()) {
        Ok(val) => Ok(val),
        Err(first_err) => {
            // Fall back to multi-doc extraction only if input actually contains `---` separators,
            // matching Go `yaml.Unmarshal` taking doc 0.
            if input.contains("\n---") || input.starts_with("---") {
                let mut docs: Vec<T> = serde_saphyr::from_multiple_with_options(input, opts)?;
                if let Some(first) = docs.drain(..).next() {
                    return Ok(first);
                }
            }
            Err(first_err)
        }
    }
}

/// Deserializes UTF-8 YAML bytes using [`from_str`].
pub fn from_slice<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    let s = std::str::from_utf8(bytes).map_err(|e| format!("invalid UTF-8 in YAML: {e}"))?;
    from_str(s).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::from_str;
    use serde::Deserialize;

    #[derive(Debug, Default, Deserialize, PartialEq, Eq)]
    #[serde(default)]
    struct SampleCfg {
        port: u16,
        name: String,
        flag: bool,
    }

    #[test]
    fn supports_merge_keys_unknown_anchor_holders_and_norway_strings() {
        let yaml = r#"
anchor_base: &base
  port: 7890
  name: NO

<<: *base
flag: true
"#;
        let parsed: SampleCfg = from_str(yaml).unwrap();
        assert_eq!(
            parsed,
            SampleCfg {
                port: 7890,
                name: "NO".to_owned(),
                flag: true,
            }
        );
    }

    #[test]
    fn rejects_duplicate_keys() {
        let yaml = "port: 7890\nport: 7891\n";
        assert!(from_str::<SampleCfg>(yaml).is_err());
    }
}
