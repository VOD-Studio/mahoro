//! Explicit, read-only `mahoro lint` subcommand.
//!
//! Never opens network listeners, creates starter config files, mutates live configuration,
//! downloads remote resources, or executes profile scripts.

use std::ffi::{OsStr, OsString};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use mahoro_core::lint::{LintOptions, lint_bytes};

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

pub(super) fn run_cli(args: &[&OsStr]) -> Result<(), (u8, String)> {
    let parsed = match parse_args(args) {
        Ok(Some(cli)) => cli,
        Ok(None) => {
            print_usage();
            return Ok(());
        }
        Err(msg) => {
            eprintln!("{msg}");
            print_usage();
            return Err((2, String::new()));
        }
    };

    let cwd = std::env::current_dir().map_err(|err| (2, err.to_string()))?;
    let home = configuration_home(&cwd, &parsed.home_flag);

    if !parsed.age_secret_key.is_empty() {
        configure_age_secret_key(&parsed.age_secret_key);
    }

    let (source_label, bytes) = load_input(&cwd, &home, &parsed)?;

    let options = LintOptions {
        source: source_label,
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

fn load_input(cwd: &Path, home: &Path, cli: &LintCli) -> Result<(String, Vec<u8>), (u8, String)> {
    if let Some(config_b64) = &cli.config_flag
        && !config_b64.is_empty()
    {
        let bytes = decode_config_string(config_b64).map_err(|offset| {
            (
                2,
                format!("lint input error: illegal base64 data at input byte {offset}"),
            )
        })?;
        return Ok(("<config>".to_owned(), bytes));
    }

    let target = cli
        .file_flag
        .clone()
        .or_else(|| std::env::var_os("CLASH_CONFIG_FILE").filter(|v| !v.is_empty()));

    match target {
        Some(path) if path == "-" => {
            let mut bytes = Vec::new();
            io::stdin()
                .read_to_end(&mut bytes)
                .map_err(|err| (2, format!("lint input error: failed reading stdin: {err}")))?;
            Ok(("<stdin>".to_owned(), bytes))
        }
        Some(path) => {
            let resolved = resolve_config_path(cwd, Path::new(&path));
            let bytes = read_config_file(&resolved)
                .map_err(|err| (2, format!("lint input error: {err}")))?;
            Ok((resolved.to_string_lossy().into_owned(), bytes))
        }
        None => {
            let default_path = PathBuf::from(home).join("config.yaml");
            let bytes = read_config_file(&default_path)
                .map_err(|err| (2, format!("lint input error: {err}")))?;
            Ok((default_path.to_string_lossy().into_owned(), bytes))
        }
    }
}

fn parse_args(args: &[&OsStr]) -> Result<Option<LintCli>, String> {
    let mut home_flag = std::env::var_os("CLASH_HOME_DIR").unwrap_or_default();
    let mut file_flag: Option<OsString> = None;
    let mut config_flag = std::env::var_os("CLASH_CONFIG_STRING").filter(|v| !v.is_empty());
    let mut age_secret_key = std::env::var_os("CLASH_AGE_SECRET_KEY").unwrap_or_default();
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
                "-m" | "--geodata-mode" => geodata_mode = parse_bool_opt(flag, inline)?,
                "--json" => {
                    if parse_bool_opt(flag, inline)? {
                        format = OutputFormat::Json;
                    }
                }
                "--strict" => strict = parse_bool_opt(flag, inline)?,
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
                "-f" | "--file" => {
                    let value = take_value(flag, inline, &mut iter)?;
                    if file_flag.is_some() {
                        return Err("multiple configuration files specified".to_owned());
                    }
                    file_flag = Some(value);
                }
                "-d" | "--dir" => {
                    home_flag = take_value(flag, inline, &mut iter)?;
                }
                "--config" | "-config" => {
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
