//! Front door glue for root CLI `-t` configuration test (`mahoro_core::config`).

use std::ffi::OsString;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use clap::ArgMatches;
use mahoro_common::local_time;
use mahoro_core::config::parse_and_validate;
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;
use mahoro_crypto::age;

const KILL_SWITCH: &str = "RUST_ANYTHING_UNIT_CONFIG";

struct RootFlags {
    home_dir: String,
    config_file: String,
    config_string: String,
    age_secret_key: String,
    geodata_mode: bool,
    test_config: bool,
}

impl RootFlags {
    fn from_env_and_args(args: &[String]) -> Option<Self> {
        let mut flags = Self {
            home_dir: std::env::var("CLASH_HOME_DIR").unwrap_or_default(),
            config_file: std::env::var("CLASH_CONFIG_FILE").unwrap_or_default(),
            config_string: std::env::var("CLASH_CONFIG_STRING").unwrap_or_default(),
            age_secret_key: std::env::var("CLASH_AGE_SECRET_KEY").unwrap_or_default(),
            geodata_mode: false,
            test_config: false,
        };

        let mut i = 0;
        while i < args.len() {
            let arg = args[i].as_str();
            let norm = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-'));
            let Some(flag_raw) = norm else {
                break;
            };
            let (name, inline_val) = match flag_raw.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (flag_raw, None),
            };
            let next_val = |idx: &mut usize| -> Option<String> {
                if let Some(v) = inline_val {
                    Some(v.to_owned())
                } else {
                    *idx += 1;
                    args.get(*idx).cloned()
                }
            };
            match name {
                "t" => flags.test_config = true,
                "m" => flags.geodata_mode = true,
                "v" | "compat-version" => match inline_val {
                    Some("0" | "f" | "F" | "false" | "FALSE" | "False") => {}
                    _ => return None,
                },
                "d" => flags.home_dir = next_val(&mut i)?,
                "f" => flags.config_file = next_val(&mut i)?,
                "config" => flags.config_string = next_val(&mut i)?,
                "age-secret-key" => flags.age_secret_key = next_val(&mut i)?,
                // Known override flags accepted by mihomo (no-ops during `-t` config test)
                "ext-ui"
                | "ext-ctl"
                | "ext-ctl-tls"
                | "ext-ctl-unix"
                | "ext-ctl-pipe"
                | "ext-ctl-routing-mark"
                | "secret"
                | "post-up"
                | "post-down" => {
                    let _ = next_val(&mut i)?;
                }
                _ => return None,
            }
            i += 1;
        }
        Some(flags)
    }
}

pub fn run(matches: &ArgMatches) -> Option<ExitCode> {
    if std::env::var_os(KILL_SWITCH).is_some_and(|v| v == "original") {
        return None;
    }
    let args: Vec<String> = matches
        .get_many::<OsString>("args")
        .map(|vals| {
            vals.map(|v| v.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let flags = RootFlags::from_env_and_args(&args)?;
    if !flags.test_config {
        return None;
    }

    if !flags.age_secret_key.is_empty() {
        if age::verify_secret_keys(&[&flags.age_secret_key]).is_err() {
            return None;
        }
        age::set_global_secret_keys([flags.age_secret_key.clone()]);
    }

    let (config_bytes, display_path) = if !flags.config_string.is_empty() {
        let Ok(bytes) = BASE64_STD.decode(&flags.config_string) else {
            return Some(mahoro_cli::run(&args));
        };
        (bytes, "config.yaml".to_owned())
    } else if flags.config_file == "-" {
        let mut buf = Vec::new();
        if std::io::stdin().read_to_end(&mut buf).is_err() {
            return None;
        }
        (buf, "config.yaml".to_owned())
    } else {
        let cwd = std::env::current_dir().ok()?;
        let home_dir = mahoro_cli::configuration_home(&cwd, &flags.home_dir);
        let cfg_path = if flags.config_file.is_empty() {
            home_dir.join("config.yaml")
        } else {
            resolve_path(&cwd, Path::new(&flags.config_file))
        };
        mahoro_cli::initialize_config_file(&home_dir, &cfg_path).ok()?;
        let bytes = match mahoro_cli::read_config_file(&cfg_path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == ErrorKind::UnexpectedEof => {
                return Some(report_failure(
                    &error.to_string(),
                    Some(&cfg_path.to_string_lossy()),
                ));
            }
            Err(_) => return None,
        };
        (bytes, cfg_path.display().to_string())
    };

    let start = Instant::now();
    let failure_path = (flags.config_string.is_empty() && flags.config_file != "-")
        .then_some(display_path.as_str());
    let mut validated = match parse_and_validate(&config_bytes) {
        Ok(config) => Some(config),
        Err(error) => {
            if let Some(message) = error.compatibility_diagnostic() {
                return Some(report_failure(message, failure_path));
            }
            None
        }
    };
    if let Some(config) = &mut validated {
        config.raw.geodata_mode |= flags.geodata_mode;
    }
    let validate_dns = validated.as_ref().is_some_and(|config| {
        Tunnel::needs_geodata(config)
            || !config.raw.dns.nameserver_policy.is_empty()
            || !config.raw.dns.direct_nameserver.is_empty()
            || !config.raw.dns.proxy_server_nameserver.is_empty()
            || !config.raw.dns.proxy_server_nameserver_policy.is_empty()
            || config.raw.dns.respect_rules
            || config.raw.dns.uses_fake_ip()
    });
    if let Some(config) = &validated {
        let dns_result = if validate_dns {
            let cwd = std::env::current_dir().ok()?;
            let home = mahoro_cli::configuration_home(&cwd, &flags.home_dir);
            mahoro_cli::validate_config_at(config, &home)
        } else {
            config.raw.dns.validate_nameservers()
        };
        if let Err(error) = dns_result {
            return Some(report_failure(&error, failure_path));
        }
    }
    // Proxy constructors validate transport options that raw YAML parsing leaves dynamic.
    if let Some(config) = &validated
        && !validate_dns
        && !(config.raw.rule_providers.is_empty()
            && config.raw.proxy_providers.is_empty()
            && config.raw.proxies.is_empty())
    {
        let cwd = std::env::current_dir().ok()?;
        let home = mahoro_cli::configuration_home(&cwd, &flags.home_dir);
        if let Err(error) =
            Tunnel::from_validated_config_at(config, None, ConnectionManager::new(), &home)
        {
            if is_provider_type_diagnostic(&error) {
                return Some(report_failure(&error, failure_path));
            }
            validated = None;
        }
    }
    let Some(validated) = validated else {
        // Keep mihomo's diagnostic wording for config errors, including configs supplied on stdin.
        if flags.config_file == "-" && flags.config_string.is_empty() {
            let args = args.iter().map(OsString::from).collect::<Vec<_>>();
            return Some(crate::original::run_with_stdin(&args, &config_bytes));
        }
        return None;
    };

    let now = local_time::log_now();
    let elapsed_ms = start.elapsed().as_millis();
    let loader = if validated.raw.geodata_loader.is_empty() {
        "memconservative"
    } else {
        validated.raw.geodata_loader.as_str()
    };
    let matcher = if validated.raw.geosite_matcher.is_empty() {
        "succinct"
    } else {
        validated.raw.geosite_matcher.as_str()
    };
    println!("time=\"{now}\" level=info msg=\"Start initial configuration in progress\"");
    println!("time=\"{now}\" level=info msg=\"Geodata Loader mode: {loader}\"");
    println!("time=\"{now}\" level=info msg=\"Geosite Matcher implementation: {matcher}\"");
    println!(
        "time=\"{now}\" level=info msg=\"Initial configuration complete, total time: {elapsed_ms}ms\""
    );
    println!("configuration file {display_path} test is successful");
    Some(ExitCode::SUCCESS)
}

fn is_provider_type_diagnostic(error: &str) -> bool {
    error.starts_with("unsupported behavior type: ")
        || error.starts_with("unsupported format type: ")
        || error.starts_with("unsupported vehicle type: ")
        || (error.starts_with("parse proxy provider ")
            && error.contains(" error: unsupport vehicle type: "))
}

fn report_failure(error: &str, display_path: Option<&str>) -> ExitCode {
    mahoro_cli::log_config_test_failure(error);
    if let Some(display_path) = display_path {
        println!("configuration file {display_path} test failed");
    } else {
        println!("configuration test failed");
    }
    ExitCode::FAILURE
}
fn resolve_path(cwd: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        let joined = cwd.join(path);
        // Clean trailing `/.` or `./` without resolving symlinks inconsistently
        let mut clean = PathBuf::new();
        for comp in joined.components() {
            match comp {
                std::path::Component::CurDir => {}
                other => clean.push(other),
            }
        }
        clean
    }
}
