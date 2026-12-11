//! Front door glue for root CLI `-t` configuration test (`mahoro_core::config`).

use std::ffi::OsString;
use std::io::{ErrorKind, Read};
use std::path::Path;
use std::process::ExitCode;
use std::time::Instant;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use mahoro_cli::Flags;
use mahoro_core::config::parse_and_validate;
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;
use mahoro_crypto::age;

const KILL_SWITCH: &str = "RUST_ANYTHING_UNIT_CONFIG";

pub fn run(args: &[String], flags: &Flags) -> Option<ExitCode> {
    if std::env::var_os(KILL_SWITCH).is_some_and(|v| v == "original") {
        return None;
    }
    let config_string = flags.value("config");
    let config_file = flags.value("f");
    let age_secret_key = flags.value("age-secret-key");
    let home_dir = flags.value("d");
    if !flags.enabled("t") {
        return None;
    }

    if !age_secret_key.is_empty() {
        if age::verify_secret_keys(&[age_secret_key]).is_err() {
            return None;
        }
        age::set_global_secret_keys([age_secret_key]);
    }

    let (config_bytes, display_path) = if !config_string.is_empty() {
        let Ok(bytes) = BASE64_STD.decode(config_string) else {
            return Some(mahoro_cli::run(args));
        };
        if bytes.is_empty() {
            return Some(mahoro_cli::run(args));
        }
        (bytes, "config.yaml".to_owned())
    } else if config_file == "-" {
        let mut buf = Vec::new();
        if std::io::stdin().read_to_end(&mut buf).is_err() {
            return None;
        }
        if buf.is_empty() {
            return Some(mahoro_cli::run(args));
        }
        (buf, "config.yaml".to_owned())
    } else {
        let cwd = std::env::current_dir().ok()?;
        let home_dir = mahoro_cli::configuration_home(&cwd, home_dir);
        let cfg_path = if config_file.is_empty() {
            home_dir.join("config.yaml")
        } else {
            mahoro_cli::resolve_config_path(&cwd, Path::new(config_file))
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
    let failure_path =
        (config_string.is_empty() && config_file != "-").then_some(display_path.as_str());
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
    if let Some(config) = &validated {
        let dns_result = if validate_dns {
            let cwd = std::env::current_dir().ok()?;
            let home = mahoro_cli::configuration_home(&cwd, home_dir);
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
        let home = mahoro_cli::configuration_home(&cwd, home_dir);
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
        if config_file == "-" && config_string.is_empty() {
            let args = args.iter().map(OsString::from).collect::<Vec<_>>();
            return Some(crate::original::run_with_stdin(&args, &config_bytes));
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
