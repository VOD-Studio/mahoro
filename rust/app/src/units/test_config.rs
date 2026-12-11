//! Front door glue for root CLI `-t` configuration test (`mahoro_core::config`).

use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use mahoro_cli::Flags;
use mahoro_core::config::parse_and_validate;
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;

const KILL_SWITCH: &str = "RUST_ANYTHING_UNIT_CONFIG";

pub fn run(args: &[OsString], flags: &Flags) -> Option<ExitCode> {
    if std::env::var_os(KILL_SWITCH).is_some_and(|v| v == "original") {
        return None;
    }
    let config_string = flags.value_os("config");
    let config_file = flags.value_os("f");
    let age_secret_key = flags.value_os("age-secret-key");
    let home_dir = flags.value_os("d");
    if !flags.enabled("t") {
        return None;
    }

    let (config_bytes, display_path) = if !config_string.is_empty() {
        let Ok(bytes) = mahoro_cli::decode_config_string(config_string) else {
            return Some(mahoro_cli::run(args));
        };
        if bytes.is_empty() {
            return Some(mahoro_cli::run(args));
        }
        mahoro_cli::configure_age_secret_key(age_secret_key);
        (bytes, PathBuf::from("config.yaml"))
    } else if config_file == "-" {
        let mut buf = Vec::new();
        if std::io::stdin().read_to_end(&mut buf).is_err() {
            return None;
        }
        if buf.is_empty() {
            return Some(mahoro_cli::run(args));
        }
        mahoro_cli::configure_age_secret_key(age_secret_key);
        (buf, PathBuf::from("config.yaml"))
    } else {
        let cwd = std::env::current_dir().ok()?;
        mahoro_cli::configure_age_secret_key(age_secret_key);
        let home_dir = mahoro_cli::configuration_home(&cwd, home_dir);
        let cfg_path = if config_file.is_empty() {
            home_dir.join("config.yaml")
        } else {
            mahoro_cli::resolve_config_path(&cwd, Path::new(config_file))
        };
        if let Err(error) = mahoro_cli::initialize_config_file(&home_dir, &cfg_path) {
            mahoro_cli::report_config_init_error(&error);
            return Some(ExitCode::FAILURE);
        }
        let bytes = match mahoro_cli::read_config_file(&cfg_path) {
            Ok(bytes) => bytes,
            Err(error) => return Some(report_failure(&error.to_string(), Some(&cfg_path))),
        };
        (bytes, cfg_path)
    };

    let start = Instant::now();
    let failure_path =
        (config_string.is_empty() && config_file != "-").then_some(display_path.as_path());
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
        config.raw.geodata_mode |= flags.enabled("m");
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
    let validate_providers = validated.as_ref().is_some_and(|config| {
        !(config.raw.rule_providers.is_empty()
            && config.raw.proxy_providers.is_empty()
            && config.raw.proxies.is_empty())
    });
    if let Some(config) = &validated {
        let result = if validate_dns {
            let cwd = std::env::current_dir().ok()?;
            let home = mahoro_cli::configuration_home(&cwd, home_dir);
            mahoro_cli::validate_config_at(config, &home)
        } else {
            config.raw.dns.validate_nameservers()
        };
        if let Err(error) = result {
            return Some(report_failure(&error, failure_path));
        }
        if !validate_dns
            && !validate_providers
            && let Err(error) = config.raw.validate_hosts(|message| {
                mahoro_cli::log_line("warning", &message);
            })
        {
            return Some(report_failure(&error, failure_path));
        }
    }
    // Proxy constructors validate transport options that raw YAML parsing leaves dynamic.
    if let Some(config) = &validated
        && !validate_dns
        && validate_providers
    {
        let cwd = std::env::current_dir().ok()?;
        let home = mahoro_cli::configuration_home(&cwd, home_dir);
        if let Err(error) =
            Tunnel::from_validated_config_at(config, None, ConnectionManager::new(), &home)
        {
            if is_provider_type_diagnostic(&error) {
                return Some(report_failure(&error, failure_path));
            }
            if let Err(error) = config.raw.validate_hosts(|_| {}) {
                return Some(report_failure(&error, failure_path));
            }
            validated = None;
        }
    }
    let Some(validated) = validated else {
        // Keep mihomo's diagnostic wording for config errors, including configs supplied on stdin.
        if config_file == "-" && config_string.is_empty() {
            return Some(crate::original::run_with_stdin(args, &config_bytes));
        }
        return None;
    };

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
    mahoro_cli::log_line("info", "Start initial configuration in progress");
    mahoro_cli::log_line("info", &format!("Geodata Loader mode: {loader}"));
    mahoro_cli::log_line(
        "info",
        &format!("Geosite Matcher implementation: {matcher}"),
    );
    mahoro_cli::log_line(
        "info",
        &format!("Initial configuration complete, total time: {elapsed_ms}ms"),
    );
    mahoro_cli::print_config_test_result(Some(&display_path), true);
    Some(ExitCode::SUCCESS)
}

fn is_provider_type_diagnostic(error: &str) -> bool {
    error.starts_with("unsupported behavior type: ")
        || error.starts_with("unsupported format type: ")
        || error.starts_with("unsupported vehicle type: ")
        || (error.starts_with("parse proxy provider ")
            && error.contains(" error: unsupport vehicle type: "))
}

fn report_failure(error: &str, display_path: Option<&Path>) -> ExitCode {
    mahoro_cli::log_config_test_failure(error);
    mahoro_cli::print_config_test_result(display_path, false);
    ExitCode::FAILURE
}
