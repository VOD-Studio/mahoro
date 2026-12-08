//! MRSv1 binary ruleset encoder, decoder, text/YAML rule-provider parser, and `convert-ruleset` CLI.
//!
//! Ported from `reference/mihomo/rules/provider/` (`mrs_converter.go`, `mrs_reader.go`,
//! `domain_strategy.go`, `ipcidr_strategy.go`, `provider.go`).

mod frame;
mod zstd_block;

use std::fmt;
use std::io::{self, Cursor, Read, Write};
use std::net::IpAddr;

use serde::Deserialize;

use self::frame::{BLOCK_SIZE, FrameWriter, encode_single_block};
use crate::cidr::{CidrError, IpCidrSet};
use crate::trie::{DomainError, DomainSet, DomainSetBuilder};

/// MRSv1 decompressed header magic (`"MRS\x01"`).
pub const MRS_MAGIC: [u8; 4] = [b'M', b'R', b'S', 1];

/// Rule-provider behavior matching `constant/provider.RuleBehavior`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleBehavior {
    /// Domain matching ruleset (wire byte `0`).
    Domain,
    /// IP CIDR matching ruleset (wire byte `1`).
    IpCidr,
    /// Classical ruleset (wire byte `2`, unsupported in `.mrs`).
    Classical,
}

impl RuleBehavior {
    /// Parses a behavior string (`domain`, `ipcidr`, `classical`).
    pub fn parse(s: &str) -> Result<Self, MrsError> {
        match s {
            "domain" => Ok(Self::Domain),
            "ipcidr" => Ok(Self::IpCidr),
            "classical" => Ok(Self::Classical),
            other => Err(MrsError::InvalidBehavior(other.to_owned())),
        }
    }

    /// Returns the MRSv1 wire byte (`0` = Domain, `1` = IPCIDR, `2` = Classical).
    #[must_use]
    pub const fn wire_byte(self) -> u8 {
        match self {
            Self::Domain => 0,
            Self::IpCidr => 1,
            Self::Classical => 2,
        }
    }
}

/// Rule-provider serialization format matching `constant/provider.RuleFormat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleFormat {
    /// YAML file with `payload:` or `rules:` list.
    Yaml,
    /// Line-delimited plain text (ignoring `#` and `//` comments).
    Text,
    /// Compiled MRSv1 Zstandard binary ruleset.
    Mrs,
}

impl RuleFormat {
    /// Parses a format string (`yaml`, `text`, `mrs`).
    pub fn parse(s: &str) -> Result<Self, MrsError> {
        match s {
            "yaml" => Ok(Self::Yaml),
            "text" => Ok(Self::Text),
            "mrs" => Ok(Self::Mrs),
            other => Err(MrsError::InvalidFormat(other.to_owned())),
        }
    }
}

/// Errors produced by MRSv1 parsing, encoding, or CLI conversion.
#[derive(Debug)]
pub enum MrsError {
    /// Unknown or unsupported behavior.
    InvalidBehavior(String),
    /// Unknown or unsupported format (including classical `.mrs`).
    InvalidFormat(String),
    /// Missing YAML `payload` / `rules` key.
    NoPayload,
    /// Ruleset has zero valid rules.
    EmptyRule,
    /// Invalid MRS magic header.
    InvalidMagic,
    /// MRS behavior byte did not match expected behavior.
    BehaviorMismatch { expected: u8, actual: u8 },
    /// Invalid reserved `extra` length (`< 0`).
    InvalidLength(i64),
    /// Domain payload error.
    Domain(DomainError),
    /// IPCIDR payload error.
    Cidr(CidrError),
    /// CLI usage error.
    Usage(&'static str),
    /// Underlying I/O or Zstd error.
    Io(io::Error),
}

impl fmt::Display for MrsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBehavior(s) => write!(f, "invalid behavior: {s}"),
            Self::InvalidFormat(s) => write!(f, "invalid format: {s}"),
            Self::NoPayload => f.write_str("file must have a `payload` field"),
            Self::EmptyRule => f.write_str("empty rule"),
            Self::InvalidMagic => f.write_str("invalid MrsMagic bytes"),
            Self::BehaviorMismatch { expected, actual } => {
                write!(f, "invalid behavior: expected {expected}, got {actual}")
            }
            Self::InvalidLength(n) => write!(f, "length is invalid: {n}"),
            Self::Domain(e) => write!(f, "{e}"),
            Self::Cidr(e) => write!(f, "{e}"),
            Self::Usage(msg) => f.write_str(msg),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for MrsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Domain(e) => Some(e),
            Self::Cidr(e) => Some(e),
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for MrsError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<DomainError> for MrsError {
    fn from(err: DomainError) -> Self {
        Self::Domain(err)
    }
}

impl From<CidrError> for MrsError {
    fn from(err: CidrError) -> Self {
        Self::Cidr(err)
    }
}

/// Loaded MRSv1 ruleset (Domain or IPCIDR).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MrsRuleset {
    /// Compiled succinct domain ruleset with original rule count.
    Domain { count: usize, set: DomainSet },
    /// Compiled merged IP CIDR ruleset with original rule count.
    IpCidr { count: usize, set: IpCidrSet },
}

impl MrsRuleset {
    /// Returns the ruleset behavior.
    #[must_use]
    pub const fn behavior(&self) -> RuleBehavior {
        match self {
            Self::Domain { .. } => RuleBehavior::Domain,
            Self::IpCidr { .. } => RuleBehavior::IpCidr,
        }
    }

    /// Returns the rule count (pre-dedup/pre-merge insertion count, matching mihomo).
    #[must_use]
    pub const fn count(&self) -> usize {
        match self {
            Self::Domain { count, .. } | Self::IpCidr { count, .. } => *count,
        }
    }

    /// Matches a domain name (always `false` for IPCIDR rulesets).
    #[must_use]
    pub fn match_domain(&self, domain: &str) -> bool {
        match self {
            Self::Domain { set, .. } => set.has(domain),
            Self::IpCidr { .. } => false,
        }
    }

    /// Matches an IP address (always `false` for Domain rulesets).
    #[must_use]
    pub fn match_ip(&self, ip: IpAddr) -> bool {
        match self {
            Self::IpCidr { set, .. } => set.match_ip(ip),
            Self::Domain { .. } => false,
        }
    }

    /// Parses a ruleset from `text`, `yaml`, or `mrs` bytes.
    pub fn parse(buf: &[u8], behavior: RuleBehavior, format: RuleFormat) -> Result<Self, MrsError> {
        if behavior == RuleBehavior::Classical {
            return Err(MrsError::InvalidFormat(
                "classical behavior is not supported by MRS".to_owned(),
            ));
        }

        if format == RuleFormat::Mrs {
            return Self::decode_mrs(buf, behavior);
        }

        let lines = parse_rule_lines(buf, format)?;
        Self::from_lines(lines.iter().map(String::as_str), behavior)
    }

    pub(crate) fn from_lines<'a>(
        lines: impl IntoIterator<Item = &'a str>,
        behavior: RuleBehavior,
    ) -> Result<Self, MrsError> {
        match behavior {
            RuleBehavior::Domain => {
                let mut builder = DomainSetBuilder::new();
                let mut count = 0usize;
                for rule in lines {
                    if rule.contains('/') {
                        continue;
                    }
                    if builder.insert(rule).is_ok() {
                        count += 1;
                    }
                }
                if count == 0 {
                    return Err(MrsError::EmptyRule);
                }
                let set = builder.build().ok_or(MrsError::EmptyRule)?;
                Ok(Self::Domain { count, set })
            }
            RuleBehavior::IpCidr => {
                let mut set = IpCidrSet::new();
                let mut count = 0usize;
                for rule in lines {
                    if set.add_ip_cidr_str(rule).is_ok() {
                        count += 1;
                    }
                }
                if count == 0 {
                    return Err(MrsError::EmptyRule);
                }
                set.merge();
                Ok(Self::IpCidr { count, set })
            }
            RuleBehavior::Classical => Err(MrsError::InvalidFormat("classical".to_owned())),
        }
    }

    /// Decodes a Zstandard-compressed MRSv1 ruleset, validating magic and expected behavior.
    pub fn decode_mrs(buf: &[u8], expected_behavior: RuleBehavior) -> Result<Self, MrsError> {
        if expected_behavior == RuleBehavior::Classical {
            return Err(MrsError::InvalidFormat(
                "classical behavior is not supported by MRS".to_owned(),
            ));
        }

        let mut decoder = zstd::stream::read::Decoder::new(Cursor::new(buf))?;

        let mut magic = [0u8; 4];
        decoder.read_exact(&mut magic)?;
        if magic != MRS_MAGIC {
            return Err(MrsError::InvalidMagic);
        }

        let mut behavior_byte = [0u8; 1];
        decoder.read_exact(&mut behavior_byte)?;
        if behavior_byte[0] != expected_behavior.wire_byte() {
            return Err(MrsError::BehaviorMismatch {
                expected: expected_behavior.wire_byte(),
                actual: behavior_byte[0],
            });
        }

        let mut count_buf = [0u8; 8];
        decoder.read_exact(&mut count_buf)?;
        let count_i64 = i64::from_be_bytes(count_buf);
        if count_i64 < 0 {
            return Err(MrsError::InvalidLength(count_i64));
        }
        let count = usize::try_from(count_i64).map_err(|_| MrsError::InvalidLength(count_i64))?;

        let mut extra_buf = [0u8; 8];
        decoder.read_exact(&mut extra_buf)?;
        let extra_len = i64::from_be_bytes(extra_buf);
        if extra_len < 0 {
            return Err(MrsError::InvalidLength(extra_len));
        }
        let extra_len = extra_len as u64;
        if io::copy(&mut decoder.by_ref().take(extra_len), &mut io::sink())? != extra_len {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }

        match expected_behavior {
            RuleBehavior::Domain => {
                let set = DomainSet::read_bin(&mut decoder)?;
                Ok(Self::Domain { count, set })
            }
            RuleBehavior::IpCidr => {
                let set = IpCidrSet::read_bin(&mut decoder)?;
                Ok(Self::IpCidr { count, set })
            }
            RuleBehavior::Classical => Err(MrsError::InvalidFormat("classical".to_owned())),
        }
    }

    /// Encodes this ruleset as a Zstandard-compressed MRSv1 stream (with XXH64 checksum enabled).
    pub fn encode_mrs<W: Write>(&self, w: W) -> Result<(), MrsError> {
        let mut encoder = FrameWriter::new(w);
        self.write_payload(&mut encoder)?;
        encoder.finish()?;
        Ok(())
    }

    fn write_payload<W: Write>(&self, w: &mut W) -> Result<(), MrsError> {
        w.write_all(&MRS_MAGIC)?;
        w.write_all(&[self.behavior().wire_byte()])?;
        let count = i64::try_from(self.count()).map_err(|_| MrsError::InvalidLength(-1))?;
        w.write_all(&count.to_be_bytes())?;
        w.write_all(&0_i64.to_be_bytes())?; // Reserved header bytes.

        match self {
            Self::Domain { set, .. } => set.write_bin(w)?,
            Self::IpCidr { set, .. } => set.write_bin(w)?,
        }
        Ok(())
    }

    /// Emits rules as sorted, compacted text lines (`DumpMrs` in mihomo).
    pub fn dump_text<W: Write>(&self, w: &mut W) -> Result<(), MrsError> {
        match self {
            Self::Domain { set, .. } => {
                let mut keys = Vec::new();
                set.foreach(|k| {
                    keys.push(k);
                    true
                });
                keys.sort_by(|left, right| {
                    let l = left.strip_prefix('.').unwrap_or(left);
                    let r = right.strip_prefix('.').unwrap_or(right);
                    l.cmp(r)
                });
                let mut idx = 0;
                while idx + 1 < keys.len() {
                    let d1 = keys[idx].strip_prefix('.').unwrap_or(&keys[idx]);
                    let d2 = keys[idx + 1].strip_prefix('.').unwrap_or(&keys[idx + 1]);
                    if d1 == d2 {
                        keys[idx] = format!("+.{d1}");
                        keys[idx + 1].clear();
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
                keys.retain(|k| !k.is_empty());
                keys.sort();
                for key in keys {
                    writeln!(w, "{key}")?;
                }
                Ok(())
            }
            Self::IpCidr { set, .. } => {
                let mut write_err: Option<io::Error> = None;
                set.foreach(|prefix| {
                    if let Err(e) = writeln!(w, "{prefix}") {
                        write_err = Some(e);
                        return false;
                    }
                    true
                });
                if let Some(e) = write_err {
                    return Err(MrsError::Io(e));
                }
                Ok(())
            }
        }
    }
}

/// Converts a ruleset buffer (`text`/`yaml` → `.mrs`, or `mrs` → compacted text) matching
/// `rules/provider.ConvertToMrs`.
pub fn convert_to_mrs<W: Write>(
    buf: &[u8],
    behavior: RuleBehavior,
    format: RuleFormat,
    w: &mut W,
) -> Result<(), MrsError> {
    let ruleset = MrsRuleset::parse(buf, behavior, format)?;
    if ruleset.count() == 0 {
        return Err(MrsError::EmptyRule);
    }
    if format == RuleFormat::Mrs {
        ruleset.dump_text(w)
    } else {
        ruleset.encode_mrs(w)
    }
}

/// Executes the `convert-ruleset <behavior> <format> <source> <target>` CLI subcommand.
pub fn run_cli(args: &[String]) -> Result<(), MrsError> {
    if args.len() < 4 {
        return Err(MrsError::Usage(
            "Usage: convert-ruleset <behavior> <format> <source file> <target file>",
        ));
    }
    let behavior = RuleBehavior::parse(&args[0])?;
    let format = RuleFormat::parse(&args[1])?;
    let source = std::fs::read(&args[2])?;
    let mut target = create_target(&args[3])?;
    convert_to_mrs(&source, behavior, format, &mut target)?;
    target.flush()?;
    Ok(())
}

/// Handles conversions whose MRS payload fits in a single reference frame block.
/// Returns `None` before opening the target if the caller should use mihomo.
pub fn try_run_single_block_encoding(args: &[String]) -> Option<Result<(), MrsError>> {
    let [behavior, format, source, target, ..] = args else {
        return None;
    };
    let behavior = RuleBehavior::parse(behavior).ok()?;
    let format = RuleFormat::parse(format).ok()?;
    if format == RuleFormat::Mrs || !std::fs::metadata(source).ok()?.is_file() {
        return None;
    }
    let source = std::fs::read(source).ok()?;
    let ruleset = MrsRuleset::parse(&source, behavior, format).ok()?;
    if ruleset.count() == 0 {
        return None;
    }
    let mut buffer = vec![0; BLOCK_SIZE];
    let mut remaining = buffer.as_mut_slice();
    ruleset.write_payload(&mut remaining).ok()?;
    let size = BLOCK_SIZE - remaining.len();
    if size >= BLOCK_SIZE {
        return None;
    }
    let bytes = encode_single_block(&buffer[..size]);
    Some((|| {
        let mut output = create_target(target)?;
        output.write_all(&bytes)?;
        output.flush()?;
        Ok(())
    })())
}

fn create_target(path: &str) -> io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o644);
    }
    options.open(path)
}

#[derive(Default, Deserialize)]
struct RulePayload {
    #[serde(default, deserialize_with = "present_rules")]
    payload: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present_rules")]
    rules: Option<Vec<String>>,
}

impl RulePayload {
    fn update(&mut self, parsed: Self) {
        if parsed.payload.is_some() {
            self.payload = parsed.payload;
        }
        if parsed.rules.is_some() {
            self.rules = parsed.rules;
        }
    }

    fn first_rule(&self) -> Option<&String> {
        self.payload
            .as_deref()
            .and_then(|items| items.first())
            .or_else(|| self.rules.as_deref().and_then(|items| items.first()))
    }
}

fn present_rules<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    // Missing keys leave the existing slice intact. YAML null clears it.
    let items = Option::<Vec<Option<String>>>::deserialize(deserializer)?;
    Ok(Some(
        items.unwrap_or_default().into_iter().flatten().collect(),
    ))
}

pub(crate) fn parse_rule_lines(buf: &[u8], format: RuleFormat) -> Result<Vec<String>, MrsError> {
    let text = String::from_utf8_lossy(buf);
    match format {
        RuleFormat::Text => {
            let mut out = Vec::new();
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                    continue;
                }
                out.push(trimmed.to_owned());
            }
            Ok(out)
        }
        RuleFormat::Yaml => yaml_rule_lines(&text),
        RuleFormat::Mrs => Err(MrsError::InvalidFormat("mrs".to_owned())),
    }
}

fn yaml_rule_lines(text: &str) -> Result<Vec<String>, MrsError> {
    // The reference scans for a standalone list header, then decodes each
    // physical rule line with that header and skips malformed entries.
    let mut header = None;
    let mut document = String::new();
    let mut schema = RulePayload::default();
    let mut lines = Vec::new();
    for line in text.split_inclusive('\n') {
        if header.is_none() && !line.ends_with('\n') {
            return Err(MrsError::NoPayload);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        document.clear();
        if let Some(header) = header {
            document.push_str(header);
            document.push_str(line);
            if let Ok(parsed) = mahoro_common::yaml::from_str(&document) {
                schema.update(parsed);
                if let Some(rule) = schema.first_rule().filter(|rule| !rule.is_empty()) {
                    lines.push(rule.clone());
                }
            }
        } else {
            document.push_str(line);
            document.push_str("  - ''");
            if let Ok(parsed) = mahoro_common::yaml::from_str(&document) {
                schema.update(parsed);
                if schema.first_rule().is_some() {
                    header = Some(line);
                }
            }
        }
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::{MrsRuleset, RuleBehavior, RuleFormat, convert_to_mrs};
    use std::path::PathBuf;

    #[test]
    fn roundtrip_domain_and_ipcidr_text_yaml_mrs() {
        let domains_yaml = b"payload:\n  - 'example.com'\n  - '+.google.com'\n";
        let mut mrs_bytes = Vec::new();
        convert_to_mrs(
            domains_yaml,
            RuleBehavior::Domain,
            RuleFormat::Yaml,
            &mut mrs_bytes,
        )
        .unwrap();

        let decoded = MrsRuleset::decode_mrs(&mrs_bytes, RuleBehavior::Domain).unwrap();
        assert_eq!(decoded.count(), 2);
        assert!(decoded.match_domain("example.com"));
        assert!(decoded.match_domain("mail.google.com"));
        assert!(!decoded.match_domain("other.org"));

        let mut dumped = Vec::new();
        convert_to_mrs(
            &mrs_bytes,
            RuleBehavior::Domain,
            RuleFormat::Mrs,
            &mut dumped,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(dumped).unwrap(),
            "+.google.com\nexample.com\n"
        );

        let ipcidr_txt =
            b"# comment\n// premium comment\n10.0.0.0/8\n192.168.0.0/16\n2001:db8::/32\n";
        let mut ip_mrs = Vec::new();
        convert_to_mrs(
            ipcidr_txt,
            RuleBehavior::IpCidr,
            RuleFormat::Text,
            &mut ip_mrs,
        )
        .unwrap();
        let ip_decoded = MrsRuleset::decode_mrs(&ip_mrs, RuleBehavior::IpCidr).unwrap();
        assert_eq!(ip_decoded.count(), 3);
        assert!(ip_decoded.match_ip("10.1.2.3".parse().unwrap()));
        assert!(ip_decoded.match_ip("2001:db8::1".parse().unwrap()));
        assert!(!ip_decoded.match_ip("8.8.8.8".parse().unwrap()));

        let mut ip_dump = Vec::new();
        convert_to_mrs(&ip_mrs, RuleBehavior::IpCidr, RuleFormat::Mrs, &mut ip_dump).unwrap();
        assert_eq!(
            String::from_utf8(ip_dump).unwrap(),
            "10.0.0.0/8\n192.168.0.0/16\n2001:db8::/32\n"
        );
    }

    #[test]
    fn decodes_reference_mihomo_mrs_fixtures() {
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap();

        let domain_mrs =
            repo_root.join("rust/app-cases/convert-ruleset-domain-text.out/domains.mrs");
        if domain_mrs.exists() {
            let raw = std::fs::read(&domain_mrs).unwrap();
            let mut dumped = Vec::new();
            convert_to_mrs(&raw, RuleBehavior::Domain, RuleFormat::Mrs, &mut dumped).unwrap();
            assert_eq!(
                String::from_utf8(dumped).unwrap(),
                "+.google.com\nexample.com\n"
            );
        }

        let ip_mrs = repo_root.join("rust/app-cases/convert-ruleset-ipcidr-text.out/ipcidr.mrs");
        if ip_mrs.exists() {
            let raw = std::fs::read(&ip_mrs).unwrap();
            let mut dumped = Vec::new();
            convert_to_mrs(&raw, RuleBehavior::IpCidr, RuleFormat::Mrs, &mut dumped).unwrap();
            assert_eq!(
                String::from_utf8(dumped).unwrap(),
                "10.0.0.0/8\n192.168.0.0/16\n2001:db8::/32\n"
            );
        }
    }
}
