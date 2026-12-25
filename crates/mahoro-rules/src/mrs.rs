//! MRSv1 binary ruleset encoder, decoder, text/YAML rule-provider parser, and `convert-ruleset` CLI.
//!
//! Ported from `reference/mihomo/rules/provider/` (`mrs_converter.go`, `mrs_reader.go`,
//! `domain_strategy.go`, `ipcidr_strategy.go`, `provider.go`).

mod frame;
mod zstd_block;

use std::ffi::OsStr;
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use mahoro_zstd::Decoder;
use serde::Deserialize;

use self::frame::FrameWriter;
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

    /// Returns the behavior name used by the controller.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "Domain",
            Self::IpCidr => "IPCIDR",
            Self::Classical => "Classical",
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
            "" | "yaml" => Ok(Self::Yaml),
            "text" => Ok(Self::Text),
            "mrs" => Ok(Self::Mrs),
            other => Err(MrsError::InvalidFormat(other.to_owned())),
        }
    }

    /// Returns the format name used by the controller.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Yaml => "YamlRule",
            Self::Text => "TextRule",
            Self::Mrs => "MrsRule",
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
    /// The MRS header ended before the next field began.
    EndOfFile,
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
    /// File operation error from rule conversion.
    File {
        operation: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    /// The reference's offline classical rule parser callback is unavailable.
    ClassicalConversion,
}

impl fmt::Display for MrsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBehavior(s) => write!(f, "invalid behavior: {s}"),
            Self::InvalidFormat(s) => write!(f, "invalid format: {s}"),
            Self::NoPayload => f.write_str("file must have a `payload` field"),
            Self::EmptyRule => f.write_str("empty rule"),
            Self::EndOfFile => f.write_str("EOF"),
            Self::InvalidMagic => f.write_str("invalid MrsMagic bytes"),
            Self::BehaviorMismatch { expected, actual } => {
                write!(f, "invalid behavior: expected {expected}, got {actual}")
            }
            Self::InvalidLength(n) => write!(f, "length is invalid: {n}"),
            Self::Domain(DomainError::Io(error))
            | Self::Cidr(CidrError::Io(error))
            | Self::Io(error)
                if error.kind() == io::ErrorKind::UnexpectedEof =>
            {
                f.write_str("unexpected EOF")
            }
            Self::Domain(e) => write!(f, "{e}"),
            Self::Cidr(e) => write!(f, "{e}"),
            Self::Usage(msg) => f.write_str(msg),
            Self::Io(e) => write!(f, "{e}"),
            Self::File {
                operation,
                path,
                source,
            } => {
                let message = source.to_string();
                let message = if source.raw_os_error().is_some() {
                    message
                        .rsplit_once(" (os error ")
                        .map_or(message.as_str(), |(reason, _)| reason)
                } else {
                    &message
                };
                #[cfg(unix)]
                let message = message.to_ascii_lowercase();
                write!(f, "{operation} {}: {message}", path.display())
            }
            Self::ClassicalConversion => {
                f.write_str("runtime error: invalid memory address or nil pointer dereference")
            }
        }
    }
}

impl std::error::Error for MrsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Domain(e) => Some(e),
            Self::Cidr(e) => Some(e),
            Self::Io(e) => Some(e),
            Self::File { source, .. } => Some(source),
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

        let mut pending = PendingMrsBuilder::new(behavior)?;
        let mut insert_err = None;
        visit_rule_lines(buf, format, |rule| {
            if insert_err.is_none()
                && let Err(error) = pending.insert(rule, &mut |_| {})
            {
                insert_err = Some(error);
            }
        })?;
        if let Some(error) = insert_err {
            return Err(error);
        }
        pending.finish()
    }

    /// Parses a ruleset from owned `text`, `yaml`, or `mrs` bytes, dropping
    /// the raw input buffer before compiling or finalizing the matcher.
    pub fn parse_owned(
        buf: Vec<u8>,
        behavior: RuleBehavior,
        format: RuleFormat,
    ) -> Result<Self, MrsError> {
        if behavior == RuleBehavior::Classical {
            return Err(MrsError::InvalidFormat(
                "classical behavior is not supported by MRS".to_owned(),
            ));
        }

        if format == RuleFormat::Mrs {
            return Self::decode_mrs_owned(buf, behavior);
        }

        let mut pending = PendingMrsBuilder::new(behavior)?;
        let mut insert_err = None;
        visit_rule_lines(&buf, format, |rule| {
            if insert_err.is_none()
                && let Err(error) = pending.insert(rule, &mut |_| {})
            {
                insert_err = Some(error);
            }
        })?;
        drop(buf);
        if let Some(error) = insert_err {
            return Err(error);
        }
        pending.finish()
    }

    pub(crate) fn from_lines<'a>(
        lines: impl IntoIterator<Item = &'a str>,
        behavior: RuleBehavior,
    ) -> Result<Self, MrsError> {
        Self::from_lines_with_warnings(lines, behavior, &mut |_| {})
    }

    fn from_lines_with_warnings<'a>(
        lines: impl IntoIterator<Item = &'a str>,
        behavior: RuleBehavior,
        warn: &mut dyn FnMut(RuleWarning<'_>),
    ) -> Result<Self, MrsError> {
        let mut pending = PendingMrsBuilder::new(behavior)?;
        for rule in lines {
            pending.insert(rule, warn)?;
        }
        pending.finish()
    }

    /// Decodes a Zstandard-compressed MRSv1 ruleset, validating magic and expected behavior.
    pub fn decode_mrs(buf: &[u8], expected_behavior: RuleBehavior) -> Result<Self, MrsError> {
        if expected_behavior == RuleBehavior::Classical {
            return Err(MrsError::InvalidFormat(
                "classical behavior is not supported by MRS".to_owned(),
            ));
        }

        let mut decoder = Decoder::for_mrs(buf);
        let count = read_mrs_header(&mut decoder, expected_behavior)?;

        match expected_behavior {
            RuleBehavior::Domain => {
                let raw = DomainSet::read_bin_raw(&mut decoder)?;
                drop(decoder);
                Ok(Self::Domain {
                    count,
                    set: raw.finalize(),
                })
            }
            RuleBehavior::IpCidr => {
                let set = IpCidrSet::read_bin(&mut decoder)?;
                Ok(Self::IpCidr { count, set })
            }
            RuleBehavior::Classical => Err(MrsError::InvalidFormat("classical".to_owned())),
        }
    }

    fn decode_mrs_owned(buf: Vec<u8>, expected_behavior: RuleBehavior) -> Result<Self, MrsError> {
        if expected_behavior == RuleBehavior::Classical {
            return Err(MrsError::InvalidFormat(
                "classical behavior is not supported by MRS".to_owned(),
            ));
        }

        match expected_behavior {
            RuleBehavior::Domain => {
                let (count, raw) = {
                    let mut decoder = Decoder::for_mrs(buf.as_slice());
                    let count = read_mrs_header(&mut decoder, expected_behavior)?;
                    let raw = DomainSet::read_bin_raw(&mut decoder)?;
                    (count, raw)
                };
                drop(buf);
                Ok(Self::Domain {
                    count,
                    set: raw.finalize(),
                })
            }
            RuleBehavior::IpCidr => Self::decode_mrs(&buf, expected_behavior),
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

enum PendingMrsBuilder {
    Domain {
        count: usize,
        builder: DomainSetBuilder,
    },
    IpCidr {
        count: usize,
        set: IpCidrSet,
    },
}

impl PendingMrsBuilder {
    fn new(behavior: RuleBehavior) -> Result<Self, MrsError> {
        match behavior {
            RuleBehavior::Domain => Ok(Self::Domain {
                count: 0,
                builder: DomainSetBuilder::new(),
            }),
            RuleBehavior::IpCidr => Ok(Self::IpCidr {
                count: 0,
                set: IpCidrSet::new(),
            }),
            RuleBehavior::Classical => Err(MrsError::InvalidFormat("classical".to_owned())),
        }
    }

    fn insert(
        &mut self,
        rule: &str,
        warn: &mut dyn FnMut(RuleWarning<'_>),
    ) -> Result<(), MrsError> {
        match self {
            Self::Domain { count, builder } => {
                if rule.contains('/') {
                    warn(RuleWarning::Domain {
                        rule,
                        reason: "slash is not allowed",
                    });
                    return Ok(());
                }
                match builder.insert(rule) {
                    Ok(()) => *count += 1,
                    Err(DomainError::InvalidDomain { reason, .. }) => {
                        warn(RuleWarning::Domain {
                            rule,
                            reason: &reason,
                        });
                    }
                    Err(error) => return Err(error.into()),
                }
                Ok(())
            }
            Self::IpCidr { count, set } => {
                if set.add_ip_cidr_str(rule).is_ok() {
                    *count += 1;
                } else {
                    warn(RuleWarning::IpCidr(rule));
                }
                Ok(())
            }
        }
    }

    fn finish(self) -> Result<MrsRuleset, MrsError> {
        match self {
            Self::Domain { count, mut builder } => {
                if count == 0 {
                    return Err(MrsError::EmptyRule);
                }
                let set = builder.build().ok_or(MrsError::EmptyRule)?;
                Ok(MrsRuleset::Domain { count, set })
            }
            Self::IpCidr { count, mut set } => {
                if count == 0 {
                    return Err(MrsError::EmptyRule);
                }
                set.merge();
                Ok(MrsRuleset::IpCidr { count, set })
            }
        }
    }
}

fn read_mrs_header<R: Read>(
    decoder: &mut R,
    expected_behavior: RuleBehavior,
) -> Result<usize, MrsError> {
    if read_header_field(decoder)? != MRS_MAGIC {
        return Err(MrsError::InvalidMagic);
    }

    let [actual] = read_header_field(decoder)?;
    if actual != expected_behavior.wire_byte() {
        return Err(MrsError::BehaviorMismatch {
            expected: expected_behavior.wire_byte(),
            actual,
        });
    }

    let count_i64 = i64::from_be_bytes(read_header_field(decoder)?);
    if count_i64 < 0 {
        return Err(MrsError::InvalidLength(count_i64));
    }
    let count = usize::try_from(count_i64).map_err(|_| MrsError::InvalidLength(count_i64))?;
    let extra_len = i64::from_be_bytes(read_header_field(decoder)?);
    if extra_len < 0 {
        return Err(MrsError::InvalidLength(extra_len));
    }
    let extra_len = extra_len as u64;
    if io::copy(&mut decoder.by_ref().take(extra_len), &mut io::sink())? != extra_len {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
    }
    Ok(count)
}

fn read_header_field<const N: usize>(reader: &mut impl Read) -> Result<[u8; N], MrsError> {
    let mut field = [0; N];
    if reader.read(&mut field[..1])? == 0 {
        return Err(MrsError::EndOfFile);
    }
    reader.read_exact(&mut field[1..])?;
    Ok(field)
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

/// A rejected line encountered while compiling a ruleset.
pub enum RuleWarning<'a> {
    Domain { rule: &'a str, reason: &'a str },
    IpCidr(&'a str),
    Classical { rule: &'a str, kind: &'a str },
}

/// Executes `convert-ruleset` for callers that only need its result.
pub fn run_cli(args: &[String]) -> Result<(), MrsError> {
    run_cli_with_warnings(args, |_| {})
}

/// Executes `convert-ruleset`, preserving OS paths and reporting rejected rule lines.
pub fn run_cli_with_warnings(
    args: &[impl AsRef<OsStr>],
    mut warn: impl FnMut(RuleWarning<'_>),
) -> Result<(), MrsError> {
    let [behavior, format, source, target, ..] = args else {
        return Err(MrsError::Usage(
            "Usage: convert-ruleset <behavior> <format> <source file> <target file>",
        ));
    };
    let behavior = RuleBehavior::parse(&behavior.as_ref().to_string_lossy())?;
    let format = RuleFormat::parse(&format.as_ref().to_string_lossy())?;
    let source = Path::new(source.as_ref());
    let target = Path::new(target.as_ref());

    let mut input = File::open(source).map_err(|error| file_error("open", source, error))?;
    let mut bytes = Vec::new();
    input
        .read_to_end(&mut bytes)
        .map_err(|error| file_error("read", source, error))?;
    let mut output = create_target(target).map_err(|error| file_error("open", target, error))?;

    let ruleset = if format == RuleFormat::Mrs {
        MrsRuleset::decode_mrs_owned(bytes, behavior)?
    } else if behavior == RuleBehavior::Classical {
        let lines = parse_rule_lines(&bytes, format)?;
        return reject_classical_conversion(lines, warn);
    } else {
        let mut pending = PendingMrsBuilder::new(behavior)?;
        let mut insert_err = None;
        visit_rule_lines(&bytes, format, |rule| {
            if insert_err.is_none()
                && let Err(error) = pending.insert(rule, &mut warn)
            {
                insert_err = Some(error);
            }
        })?;
        drop(bytes);
        if let Some(error) = insert_err {
            return Err(error);
        }
        pending.finish()?
    };
    if ruleset.count() == 0 {
        return Err(MrsError::EmptyRule);
    }

    if format == RuleFormat::Mrs {
        // The reference stops exporting on the first failed line write and
        // returns success from its conversion callback.
        let _ = ruleset.dump_text(&mut output);
    } else {
        ruleset
            .encode_mrs(&mut output)
            .map_err(|error| match error {
                MrsError::Io(error)
                | MrsError::Domain(DomainError::Io(error))
                | MrsError::Cidr(CidrError::Io(error)) => file_error("write", target, error),
                error => error,
            })?;
    }
    Ok(())
}

fn reject_classical_conversion(
    lines: Vec<String>,
    mut warn: impl FnMut(RuleWarning<'_>),
) -> Result<(), MrsError> {
    // The reference supplies no parser callback for offline conversion.
    // These types are rejected before it reaches the callback.
    for rule in lines {
        let (kind, _, _, _) = crate::rule::parser::parse_rule_payload(&rule, false);
        if !matches!(kind.as_str(), "MATCH" | "RULE-SET" | "SUB-RULE") {
            return Err(MrsError::ClassicalConversion);
        }
        warn(RuleWarning::Classical {
            rule: &rule,
            kind: &kind,
        });
    }
    Err(MrsError::EmptyRule)
}

fn file_error(operation: &'static str, path: &Path, source: io::Error) -> MrsError {
    MrsError::File {
        operation,
        path: path.to_owned(),
        source,
    }
}

fn create_target(path: &Path) -> io::Result<File> {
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

pub(crate) fn visit_rule_lines(
    buf: &[u8],
    format: RuleFormat,
    mut visit: impl FnMut(&str),
) -> Result<(), MrsError> {
    let text = String::from_utf8_lossy(buf);
    match format {
        RuleFormat::Text => {
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                    continue;
                }
                visit(trimmed);
            }
            Ok(())
        }
        RuleFormat::Yaml => visit_yaml_rule_lines(&text, visit),
        RuleFormat::Mrs => Err(MrsError::InvalidFormat("mrs".to_owned())),
    }
}

pub(crate) fn parse_rule_lines(buf: &[u8], format: RuleFormat) -> Result<Vec<String>, MrsError> {
    let mut out = Vec::new();
    visit_rule_lines(buf, format, |line| out.push(line.to_owned()))?;
    Ok(out)
}

#[derive(Clone, Copy)]
enum HeaderField {
    Payload,
    Rules,
}

fn simple_header(line: &str) -> Option<(usize, HeaderField)> {
    let line = line.strip_suffix('\n').unwrap_or(line);
    let line = line.strip_suffix('\r').unwrap_or(line);
    let indent = line.bytes().take_while(|&b| b == b' ').count();
    let rest = &line[indent..];
    let (field, tail) = if let Some(tail) = rest.strip_prefix("payload:") {
        (HeaderField::Payload, tail)
    } else {
        let tail = rest.strip_prefix("rules:")?;
        (HeaderField::Rules, tail)
    };
    let trimmed = tail.trim_start_matches([' ', '\t']);
    if trimmed.is_empty()
        || (tail.len() > trimmed.len()
            && trimmed.starts_with('#')
            && is_printable_ascii_comment(trimmed))
    {
        Some((indent, field))
    } else {
        None
    }
}

fn is_printable_ascii_comment(s: &str) -> bool {
    s.bytes().all(|b| b == b'\t' || (0x20..0x7f).contains(&b))
}

fn is_valid_trailing(after: &str) -> bool {
    let trail = after.trim_start_matches([' ', '\t']);
    trail.is_empty()
        || (after.len() > trail.len()
            && trail.starts_with('#')
            && is_printable_ascii_comment(trail))
}

fn parse_fast_single_quoted(value: &str) -> Option<&str> {
    let bytes = value.as_bytes();
    for (index, &byte) in bytes.iter().enumerate().skip(1) {
        if byte == b'\'' {
            if index == 1 {
                return None;
            }
            let after = &value[index + 1..];
            if after.starts_with('\'') || !is_valid_trailing(after) {
                return None;
            }
            return Some(&value[1..index]);
        }
        if !(0x20..0x7f).contains(&byte) {
            return None;
        }
    }
    None
}

fn parse_fast_double_quoted(value: &str) -> Option<&str> {
    let bytes = value.as_bytes();
    for (index, &byte) in bytes.iter().enumerate().skip(1) {
        if byte == b'"' {
            if index == 1 {
                return None;
            }
            let after = &value[index + 1..];
            if !is_valid_trailing(after) {
                return None;
            }
            return Some(&value[1..index]);
        }
        if byte == b'\\' || !(0x20..0x7f).contains(&byte) {
            return None;
        }
    }
    None
}

fn has_ascii_alpha_tld(scalar: &str) -> bool {
    let Some(dot) = scalar.rfind('.') else {
        return false;
    };
    let tld = &scalar[dot + 1..];
    tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic())
}

fn parse_fast_plain(value: &str) -> Option<&str> {
    let content = match value.as_bytes().iter().position(|&b| b == b'#') {
        Some(pos) => {
            if pos == 0 || !matches!(value.as_bytes()[pos - 1], b' ' | b'\t') {
                return None;
            }
            if !is_printable_ascii_comment(&value[pos..]) {
                return None;
            }
            &value[..pos]
        }
        None => value,
    };
    let scalar = content.trim_end_matches([' ', '\t']);
    let bytes = scalar.as_bytes();
    let &first = bytes.first()?;
    if !matches!(first, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'+') {
        return None;
    }
    if bytes.last() == Some(&b':') {
        return None;
    }
    for (index, &byte) in bytes.iter().enumerate() {
        if !(0x20..0x7f).contains(&byte)
            || matches!(
                byte,
                b'[' | b']'
                    | b'{'
                    | b'}'
                    | b'&'
                    | b'*'
                    | b'!'
                    | b'|'
                    | b'>'
                    | b'\''
                    | b'"'
                    | b'%'
                    | b'@'
                    | b'`'
                    | b'\\'
            )
        {
            return None;
        }
        if byte == b':' && bytes.get(index + 1) == Some(&b' ') {
            return None;
        }
    }
    if scalar == "..."
        || scalar.eq_ignore_ascii_case("null")
        || scalar.eq_ignore_ascii_case("true")
        || scalar.eq_ignore_ascii_case("false")
        || scalar.eq_ignore_ascii_case(".inf")
        || scalar.eq_ignore_ascii_case("+.inf")
        || scalar.eq_ignore_ascii_case(".nan")
        || scalar.eq_ignore_ascii_case("+.nan")
    {
        return None;
    }
    if matches!(first, b'0'..=b'9' | b'.' | b'+')
        && !scalar.contains('/')
        && !has_ascii_alpha_tld(scalar)
    {
        return None;
    }
    Some(scalar)
}

fn fast_yaml_seq_item(line: &str, header_indent: usize) -> Option<&str> {
    let line = line.strip_suffix('\n').unwrap_or(line);
    let line = line.strip_suffix('\r').unwrap_or(line);
    let indent = line.bytes().take_while(|&b| b == b' ').count();
    if indent < header_indent {
        return None;
    }
    let rest = line[indent..].strip_prefix("- ")?;
    let value = rest.trim_start_matches(' ');
    match *value.as_bytes().first()? {
        b'\'' => parse_fast_single_quoted(value),
        b'"' => parse_fast_double_quoted(value),
        _ => parse_fast_plain(value),
    }
}

fn visit_yaml_rule_lines(text: &str, mut visit: impl FnMut(&str)) -> Result<(), MrsError> {
    // The reference scans for a standalone list header, then decodes each
    // physical rule line with that header and skips malformed entries.
    let mut header = None;
    let mut fast_header = None;
    let mut document = String::new();
    let mut schema = RulePayload::default();
    for line in text.split_inclusive('\n') {
        if header.is_none() && !line.ends_with('\n') {
            return Err(MrsError::NoPayload);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(header) = header {
            if let Some((indent, field)) = fast_header {
                let payload_shadows_rules = matches!(field, HeaderField::Rules)
                    && schema
                        .payload
                        .as_deref()
                        .is_some_and(|items| !items.is_empty());
                if !payload_shadows_rules && let Some(rule) = fast_yaml_seq_item(line, indent) {
                    // 快路径覆盖单双引号与常见纯文本列表项，行为与逐行 YAML 解析等价。
                    visit(rule);
                    continue;
                }
            }
            document.clear();
            document.push_str(header);
            document.push_str(line);
            if let Ok(parsed) = mahoro_common::yaml::from_str(&document) {
                schema.update(parsed);
                if let Some(rule) = schema.first_rule().filter(|rule| !rule.is_empty()) {
                    visit(rule);
                }
            }
        } else {
            document.clear();
            document.push_str(line);
            document.push_str("  - ''");
            if let Ok(parsed) = mahoro_common::yaml::from_str(&document) {
                schema.update(parsed);
                if schema.first_rule().is_some() {
                    header = Some(line);
                    fast_header = simple_header(line);
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
fn yaml_rule_lines(text: &str) -> Result<Vec<String>, MrsError> {
    let mut lines = Vec::new();
    visit_yaml_rule_lines(text, |rule| lines.push(rule.to_owned()))?;
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::{
        MrsRuleset, RuleBehavior, RuleFormat, RulePayload, convert_to_mrs, yaml_rule_lines,
    };

    fn reference_yaml_rule_lines(text: &str) -> Result<Vec<String>, super::MrsError> {
        let mut header = None;
        let mut document = String::new();
        let mut schema = RulePayload::default();
        let mut lines = Vec::new();
        for line in text.split_inclusive('\n') {
            if header.is_none() && !line.ends_with('\n') {
                return Err(super::MrsError::NoPayload);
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

    #[test]
    fn yaml_rule_lines_fast_path_matches_reference_parser() {
        let cases = [
            // 标准单引号 / 双引号 / 纯文本 + 行尾注释 + CRLF
            concat!(
                "# leading comment\n",
                "payload:\r\n",
                "  - '+.google.com'\r\n",
                "  - \"+.example.org\" # inline comment\n",
                "  - +.plain.example.net\n",
                "  - .dot.example.net\n",
                "  - 123.example.com\n",
                "  - 192.168.0.0/16\n",
                "  - 2001:db8::/32\n",
                "  - DOMAIN-SUFFIX,google.com\n",
                "  - IP-CIDR6,2001:db8::/32,no-resolve\n",
                "  - PROCESS-NAME,Google Chrome\n",
                "  - 'it''s.example.com'\n",
                "  - \"escaped\\nline\"\n",
                "  - ''\n",
                "  - \"\"\n",
                "  - null\n",
                "  - ~\n",
                "  - true\n",
                "  - false\n",
                "  - yes\n",
                "  - no\n",
                "  - NO\n",
                "  - on\n",
                "  - off\n",
                "  - 0755\n",
                "  - 12345\n",
                "  - .inf\n",
                "  - +.inf\n",
                "  - .nan\n",
                "  - ...\n",
                "  - ---\n",
                "  - '*.wildcard.example.com'\n",
                "  - *.unquoted-invalid.example.com\n",
                "  - key: value\n",
                "  - trailing-colon:\n",
                "  - 'unclosed\n",
                "  - 中文.example.com\n",
                "  - '中文.example.com'\n",
                "  - 'trailing'#bad\n",
                "  - plain#nospace\n",
                "  - plain # with comment\n",
                "  - 'a.com'\n",
                "foo: bar\n",
                "  - 'b.com'",
            ),
            // rules: 头部及被后续 payload: 键覆盖后的行为
            concat!(
                "rules: # header comment\n",
                "  - DOMAIN,first.example.com\n",
                "payload: ['shadow.example.com']\n",
                "  - DOMAIN,second.example.com\n",
            ),
            // 缩进头部与无缩进项
            concat!(
                "  payload:\n",
                "  - 'same-indent.example.com'\n",
                "    - 'deeper-indent.example.com'\n",
                "- 'less-indent.example.com'\n",
            ),
            // 无尾部换行且无 header
            "missing-payload",
            // 仅空白和注释 + header
            "# comment\n\npayload:\n",
        ];

        for case in cases {
            assert_eq!(
                yaml_rule_lines(case).ok(),
                reference_yaml_rule_lines(case).ok(),
                "mismatch on YAML case:\n{case}"
            );
        }
    }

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
        for (input, behavior, expected) in [
            (
                include_bytes!(
                    "../../mahoro-cli/tests/cases/convert-ruleset-domain-text.out/domains.mrs"
                )
                .as_slice(),
                RuleBehavior::Domain,
                "+.google.com\nexample.com\n",
            ),
            (
                include_bytes!(
                    "../../mahoro-cli/tests/cases/convert-ruleset-ipcidr-text.out/ipcidr.mrs"
                )
                .as_slice(),
                RuleBehavior::IpCidr,
                "10.0.0.0/8\n192.168.0.0/16\n2001:db8::/32\n",
            ),
        ] {
            let mut dumped = Vec::new();
            convert_to_mrs(input, behavior, RuleFormat::Mrs, &mut dumped).unwrap();
            assert_eq!(String::from_utf8(dumped).unwrap(), expected);
        }
    }
}
