//! Explicit, read-only `mahoro lint` subcommand.
//!
//! Never opens network listeners, creates starter config files, mutates live configuration,
//! downloads remote resources, or executes profile scripts.

mod options;
mod rules;
mod source;

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::io::{self, Read, Write};
use std::path::Path;

use mahoro_core::config::unmarshal_raw_config;
use mahoro_core::lint::{LintOptions, Severity, lint_bytes};
use serde::Serialize;

use self::source::{Location, Node};
use Severity::{Error, Info, Warning};

use super::{
    configuration_home, configure_age_secret_key, decode_config_string, read_config_file,
    resolve_config_path,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Human,
    Json,
}

struct LintCli {
    home_flag: OsString,
    file_flag: Option<OsString>,
    config_flag: Option<OsString>,
    age_secret_key: OsString,
    geodata_mode: bool,
    format: OutputFormat,
    strict: bool,
}

pub(super) fn run_cli(args: &[&OsStr], compact: bool) -> Result<(), (u8, String)> {
    let (args, compact) = match args {
        [flag, rest @ ..] if !compact && *flag == "--compact" => (rest, true),
        _ => (args, compact),
    };
    let parsed = match parse_args(args, compact) {
        Ok(Some(cli)) => cli,
        Ok(None) => {
            if compact {
                println!("{COMPACT_HELP}");
            } else {
                print_usage();
            }
            return Ok(());
        }
        Err(_) if compact => return Err((2, COMPACT_HELP.to_owned())),
        Err(msg) => {
            eprintln!("{msg}");
            print_usage();
            return Err((2, String::new()));
        }
    };

    if compact {
        return run_compact(&parsed);
    }
    let cwd = std::env::current_dir().map_err(|err| (2, err.to_string()))?;
    let home = configuration_home(&cwd, &parsed.home_flag);

    if !parsed.age_secret_key.is_empty() {
        configure_age_secret_key(&parsed.age_secret_key);
    }

    let (source_label, bytes) = load_input(&parsed, Some((&cwd, &home)))
        .map_err(|msg| (2, format!("lint input error: {msg}")))?;

    let options = LintOptions {
        source: source_label.into_owned(),
        home,
        geodata_mode: parsed.geodata_mode,
        ..LintOptions::default()
    };

    let report = lint_bytes(&bytes, &options);
    match parsed.format {
        OutputFormat::Human => print!("{}", report.format_human()),
        OutputFormat::Json => {
            let json = report
                .to_json_pretty()
                .map_err(|err| (2, format!("failed to serialize lint report: {err}")))?;
            println!("{json}");
        }
    }

    if report.should_fail(parsed.strict) {
        Err((1, String::new()))
    } else {
        Ok(())
    }
}

// Only the full report needs a source label and a home for checking referenced files.
fn load_input(
    cli: &LintCli,
    full_paths: Option<(&Path, &Path)>,
) -> Result<(Cow<'static, str>, Vec<u8>), String> {
    let compact = full_paths.is_none();
    if let Some(config_b64) = &cli.config_flag
        && (compact || !config_b64.is_empty())
    {
        let bytes = decode_config_string(config_b64).map_err(|offset| {
            if compact {
                "Invalid base64 configuration.".to_owned()
            } else {
                format!("illegal base64 data at input byte {offset}")
            }
        })?;
        return Ok((Cow::Borrowed("<config>"), bytes));
    }
    if cli.file_flag.as_deref() == Some(OsStr::new("-")) {
        let mut bytes = Vec::new();
        io::stdin().lock().read_to_end(&mut bytes).map_err(|err| {
            if compact {
                "Cannot read stdin.".to_owned()
            } else {
                format!("failed reading stdin: {err}")
            }
        })?;
        return Ok((Cow::Borrowed("<stdin>"), bytes));
    }
    if let Some((cwd, home)) = full_paths {
        let path = match &cli.file_flag {
            Some(path) => resolve_config_path(cwd, Path::new(path)),
            None => home.join("config.yaml"),
        };
        let bytes = read_config_file(&path).map_err(|err| err.to_string())?;
        return Ok((Cow::Owned(path.to_string_lossy().into_owned()), bytes));
    }
    let default;
    let path = if let Some(path) = &cli.file_flag {
        Path::new(path)
    } else {
        let cwd = std::env::current_dir().map_err(|_| "Cannot determine working directory.")?;
        default = configuration_home(&cwd, &cli.home_flag).join("config.yaml");
        &default
    };
    let bytes = std::fs::read(path)
        .map_err(|_| "Cannot read configuration; check the file path and permissions.")?;
    Ok((Cow::Borrowed(""), bytes))
}

fn parse_args(args: &[&OsStr], compact: bool) -> Result<Option<LintCli>, String> {
    // Private diagnostics must never silently switch to another input from the environment.
    let env = |name: &str| {
        if compact {
            None
        } else {
            std::env::var_os(name).filter(|v| !v.is_empty())
        }
    };
    let mut home_flag = env("CLASH_HOME_DIR").unwrap_or_default();
    let mut file_flag: Option<OsString> = None;
    let mut config_flag = env("CLASH_CONFIG_STRING");
    let mut age_secret_key = env("CLASH_AGE_SECRET_KEY").unwrap_or_default();
    let mut geodata_mode = false;
    let mut format = OutputFormat::Human;
    let mut strict = false;
    let mut after_double_dash = false;

    let mut iter = args.iter().copied();
    while let Some(arg) = iter.next() {
        let text = arg.to_string_lossy();
        if !after_double_dash && text == "--" {
            after_double_dash = true;
            continue;
        }
        if !after_double_dash && text.starts_with('-') && text != "-" {
            let (flag, inline) = match text.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (text.as_ref(), None),
            };
            match flag {
                "-h" | "--help" => return Ok(None),
                "-m" | "--geodata-mode" if !compact => geodata_mode = parse_bool_opt(flag, inline)?,
                "--json" => {
                    if parse_bool_opt(flag, inline)? {
                        format = OutputFormat::Json;
                    }
                }
                "--strict" if !compact => strict = parse_bool_opt(flag, inline)?,
                "--format" => {
                    let value = take_value(flag, inline, &mut iter)?;
                    match value.to_string_lossy().as_ref() {
                        "human" => format = OutputFormat::Human,
                        "json" => format = OutputFormat::Json,
                        other => {
                            return Err(format!(
                                "invalid value {other:?} for --format (expected `human` or `json`)"
                            ));
                        }
                    }
                }
                "-f" | "--file" | "--f" => {
                    let value = take_value(flag, inline, &mut iter)?;
                    if file_flag.is_some() {
                        return Err("multiple configuration files specified".to_owned());
                    }
                    file_flag = Some(value);
                }
                "-d" | "--dir" | "--d" => {
                    home_flag = take_value(flag, inline, &mut iter)?;
                }
                "--config" | "-config" if !compact || config_flag.is_none() => {
                    config_flag = Some(take_value(flag, inline, &mut iter)?);
                }
                "--age-secret-key" | "-age-secret-key" => {
                    age_secret_key = take_value(flag, inline, &mut iter)?;
                }
                other => {
                    return Err(format!("unknown flag for `mahoro lint`: {other}"));
                }
            }
        } else {
            if file_flag.is_some() {
                return Err(format!("unexpected positional argument: {text}"));
            }
            file_flag = Some(arg.to_owned());
        }
    }

    if compact && file_flag.is_some() && config_flag.is_some() {
        return Err("cannot combine --config and a configuration file".into());
    }
    let file_flag = file_flag.or_else(|| env("CLASH_CONFIG_FILE"));
    Ok(Some(LintCli {
        home_flag,
        file_flag,
        config_flag,
        age_secret_key,
        geodata_mode,
        format,
        strict,
    }))
}

fn take_value<'a>(
    flag: &str,
    inline: Option<&str>,
    iter: &mut impl Iterator<Item = &'a OsStr>,
) -> Result<OsString, String> {
    if let Some(value) = inline {
        Ok(OsString::from(value))
    } else {
        iter.next()
            .map(OsStr::to_owned)
            .ok_or_else(|| format!("flag needs an argument: {flag}"))
    }
}

fn parse_bool_opt(flag: &str, inline: Option<&str>) -> Result<bool, String> {
    match inline {
        None | Some("1" | "t" | "T" | "true" | "TRUE" | "True") => Ok(true),
        Some("0" | "f" | "F" | "false" | "FALSE" | "False") => Ok(false),
        Some(value) => Err(format!("invalid boolean value {value:?} for {flag}")),
    }
}

fn print_usage() {
    eprintln!(
        "\
Usage: mahoro lint [OPTIONS] [FILE]
       mahoro lint --compact [OPTIONS] [FILE]  (same as mahoro --lint; see --lint --help)

Analyze a Mahoro/Mihomo YAML configuration without opening listeners,
executing profile scripts, fetching remote data, or modifying files.

Options:
  -f, --file <PATH>           Configuration file path, or \"-\" for stdin
  -d, --dir <DIR>             Configuration home directory
      --config <BASE64>       Base64-encoded configuration string
      --age-secret-key <KEY>  Age secret key for decrypting armored config
  -m, --geodata-mode          Enable geodata-mode override
      --format <human|json>   Output format (default: human)
      --json                  Shorthand for --format json
      --strict                Exit with status 1 on warnings as well as errors
  -h, --help                  Show this help message

Exit status:
  0  No errors (and no warnings when --strict is set); info notes do not fail
  1  One or more errors (or warnings under --strict) were reported
  2  Invalid invocation or unreadable configuration input"
    );
}

const COMPACT_HELP: &str =
    "Usage: mahoro --lint [--json] [-d DIR] [-f FILE | -config BASE64] [-age-secret-key KEY]
       mahoro lint --compact [--json] [FILE]
Read FILE (- for stdin), or config.yaml in the configuration directory. No daemon,
network, provider files, script execution or cache. External data is reported as
info, not treated as a missing declaration. This static check does not replace -t.

Exit: 0 clean, info or warnings; 1 configuration errors; 2 usage/input errors.
JSON v1 on stdout: {version: 1, diagnostics: [{code, severity, path, line, column,
message, rule?, previous_rule?}], truncated: bool}. Severity is error/warning/info.
Paths use zero-based indices (also for named maps in declaration order to avoid
printing private names). Lines, columns and rule numbers are one-based; unknown
coordinates are null. Merged keys point to their definition. Limit: 1024 findings.";

// The compact pass must not inspect referenced files, include scalar values, or
// materialize an unbounded full report just to redact and truncate it afterwards.
#[derive(Serialize)]
struct Diagnostic {
    code: &'static str,
    severity: Severity,
    path: String,
    #[serde(flatten)]
    at: Location,
    message: Cow<'static, str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_rule: Option<usize>,
}

#[derive(Default, Serialize)]
struct Report {
    version: u8,
    diagnostics: Vec<Diagnostic>,
    truncated: bool,
    #[serde(skip)]
    status: u8,
}

impl Report {
    fn add(
        &mut self,
        severity: Severity,
        code: &'static str,
        path: impl Into<String>,
        at: Location,
        message: impl Into<Cow<'static, str>>,
    ) -> Option<&mut Diagnostic> {
        if severity == Error {
            self.status = 1;
        }
        if self.diagnostics.len() == 1024 {
            self.truncated = true;
            return None;
        }
        self.diagnostics.push(Diagnostic {
            code,
            severity,
            path: path.into(),
            at,
            message: message.into(),
            rule: None,
            previous_rule: None,
        });
        self.diagnostics.last_mut()
    }

    fn analyze(&mut self, bytes: &[u8]) {
        let mut raw = match unmarshal_raw_config(bytes) {
            Ok(raw) => raw,
            Err(err) => {
                source::invalid(self, bytes, err);
                return;
            }
        };
        let root = Node::parse(bytes);
        options::schema(self, &root, bytes);
        raw.prepare_static_options(|section, index, cause| {
            let node = root.field(section).item(index);
            let path = format!("{section}[{index}]");
            let (code, reason) = if cause.contains("unsupport") || cause == "missing type" {
                (
                    "unsupported-option",
                    "Missing or unsupported type, behavior or format for this entry.",
                )
            } else if cause.contains("unset fields") {
                (
                    "missing-option",
                    "Required options are missing for this type.",
                )
            } else {
                (
                    "invalid-option",
                    "Invalid option type or value; check required fields and nested options.",
                )
            };
            self.add(Error, code, path, node.at, reason);
        });
        options::check(self, &root, &raw);
        rules::check(self, &root, &raw);
    }

    fn print(&self, format: OutputFormat) -> io::Result<()> {
        let mut out = io::stdout().lock();
        if format == OutputFormat::Json {
            serde_json::to_writer(&mut out, self)?;
            return writeln!(out);
        }
        for d in &self.diagnostics {
            if let (Some(line), Some(column)) = (d.at.line, d.at.column) {
                write!(out, "{line}:{column}: ")?;
            }
            writeln!(
                out,
                "{}[{}] {}: {}",
                d.severity.as_str(),
                d.code,
                d.path,
                d.message
            )?;
        }
        if self.truncated {
            writeln!(
                out,
                "Additional findings omitted; rerun after fixing the above."
            )?;
        } else if self.diagnostics.is_empty() {
            writeln!(out, "No static lint findings.")?;
        }
        Ok(())
    }
}

fn run_compact(cli: &LintCli) -> Result<(), (u8, String)> {
    let mut report = Report {
        version: 1,
        ..Default::default()
    };
    match load_input(cli, None) {
        Ok((_, bytes)) => {
            match mahoro_crypto::age::decrypt_bytes(&bytes, &[cli.age_secret_key.to_string_lossy()])
            {
                Ok(plain) => report.analyze(&plain),
                Err(_) => {
                    report.add(
                        Error,
                        "decrypt",
                        "$",
                        Location::default(),
                        "Cannot decrypt configuration; check the age secret key.",
                    );
                }
            }
        }
        Err(message) => {
            report.add(Error, "input", "$", Location::default(), message);
            report.status = 2;
        }
    }
    report
        .print(cli.format)
        .map_err(|_| (2, "Cannot write lint report.".into()))?;
    if report.status == 0 {
        Ok(())
    } else {
        Err((report.status, String::new()))
    }
}
