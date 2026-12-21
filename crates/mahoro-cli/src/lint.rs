//! Explicit, offline analysis. Never initialize the daemon, configure process globals,
//! construct adapters, read secondary files or dispatch the compatibility backend.

mod options;
mod rules;
mod source;

use std::borrow::Cow;
use std::io::{self, Read};
use std::path::Path;

use mahoro_core::config::unmarshal_raw_config;
use serde::Serialize;

use self::source::{Location, Node};

const HELP: &str =
    "Usage: mahoro --lint [--json] [-d DIR] [-f FILE | -config BASE64] [-age-secret-key KEY]
       mahoro lint [--json] [FILE]
Read FILE (- for stdin), or config.yaml in the configuration directory. No daemon,
network, provider files, script execution or cache. External data is reported as
info, not treated as a missing declaration. This static check does not replace -t.

Exit: 0 clean, info or warnings; 1 configuration errors; 2 usage/input errors.
JSON v1 on stdout: {version: 1, diagnostics: [{code, severity, path, line, column,
message, rule?, previous_rule?}], truncated: bool}. Severity is error/warning/info.
Paths use zero-based indices (also for named maps in declaration order to avoid
printing private names). Lines, columns and rule numbers are one-based; unknown
coordinates are null. Merged keys point to their definition. Limit: 1024 findings.";

#[derive(Serialize, Copy, Clone, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Severity {
    Error,
    Warning,
    Info,
}

use Severity::*;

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

    fn print(&self, json: bool) -> io::Result<()> {
        use std::io::Write;
        let mut out = io::stdout().lock();
        if json {
            serde_json::to_writer(&mut out, self)?;
            return writeln!(out);
        }
        for d in &self.diagnostics {
            if let (Some(line), Some(column)) = (d.at.line, d.at.column) {
                write!(out, "{line}:{column}: ")?;
            }
            let severity = match d.severity {
                Error => "error",
                Warning => "warning",
                Info => "info",
            };
            writeln!(out, "{severity}[{}] {}: {}", d.code, d.path, d.message)?;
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

#[derive(Default)]
struct Input<'a> {
    file: Option<&'a str>,
    base64: Option<&'a str>,
    home: &'a str,
    key: &'a str,
    json: bool,
}

impl<'a> Input<'a> {
    fn parse(args: &'a [String]) -> Result<Self, (u8, String)> {
        let usage = || (2, HELP.to_owned());
        let mut opts = Self::default();
        let mut args = args.iter().map(String::as_str);
        while let Some(arg) = args.next() {
            let (flag, inline) = arg
                .split_once('=')
                .map_or((arg, None), |(k, v)| (k, Some(v)));
            let mut value = || inline.or_else(|| args.next()).ok_or_else(usage);
            match flag {
                "--json" if inline.is_none() => opts.json = true,
                "-d" | "--d" => opts.home = value()?,
                "-age-secret-key" | "--age-secret-key" => opts.key = value()?,
                "-config" | "--config" if opts.base64.is_none() => opts.base64 = Some(value()?),
                "-f" | "--f" if opts.file.is_none() => opts.file = Some(value()?),
                _ if opts.file.is_none() && (arg == "-" || !arg.starts_with('-')) => {
                    opts.file = Some(arg);
                }
                _ => return Err(usage()),
            }
        }
        if opts.file.is_some() && opts.base64.is_some() {
            return Err(usage());
        }
        Ok(opts)
    }

    fn read(&self) -> Result<Vec<u8>, &'static str> {
        if let Some(text) = self.base64 {
            return super::decode_config_string(text.as_ref())
                .map_err(|_| "Invalid base64 configuration.");
        }
        if self.file == Some("-") {
            let mut bytes = Vec::new();
            io::stdin()
                .lock()
                .read_to_end(&mut bytes)
                .map_err(|_| "Cannot read stdin.")?;
            return Ok(bytes);
        }
        let default;
        let path = if let Some(path) = self.file {
            Path::new(path)
        } else {
            let cwd = std::env::current_dir().map_err(|_| "Cannot determine working directory.")?;
            default = super::configuration_home(&cwd, self.home).join("config.yaml");
            &default
        };
        std::fs::read(path)
            .map_err(|_| "Cannot read configuration; check the file path and permissions.")
    }
}

pub(super) fn run(args: &[String]) -> Result<(), (u8, String)> {
    if matches!(args, [flag] if matches!(flag.as_str(), "-h" | "--help")) {
        println!("{HELP}");
        return Ok(());
    }
    let opts = Input::parse(args)?;
    let mut report = Report {
        version: 1,
        ..Default::default()
    };
    match opts.read() {
        Ok(bytes) => match mahoro_crypto::age::decrypt_bytes(&bytes, &[opts.key]) {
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
        },
        Err(message) => {
            report.add(Error, "input", "$", Location::default(), message);
            report.status = 2;
        }
    }
    report
        .print(opts.json)
        .map_err(|_| (2, "Cannot write lint report.".into()))?;
    if report.status == 0 {
        Ok(())
    } else {
        Err((report.status, String::new()))
    }
}
