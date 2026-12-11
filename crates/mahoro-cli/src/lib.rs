//! Mahoro command-line interface and daemon startup.

mod controller_listeners;
#[cfg(windows)]
mod controller_pipe;
mod controller_tls;
mod executor;
#[cfg(target_os = "linux")]
mod firewall;
mod flags;
mod ntp;
#[cfg(feature = "controller-ech")]
mod tls_ech;
mod tls_files;

use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::DecodeError;
use base64::Engine;
use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, PAD};
use mahoro_api::{ConfigRuntime, Controller};
#[cfg(unix)]
use mahoro_common::constant::LogLevel;
use mahoro_core::cache::{CacheStore, DEFAULT_CACHE_FILENAME};
use mahoro_core::config::{RawConfig, ValidatedConfig, parse_and_validate};
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;
use mahoro_crypto::{age, generator};
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::controller_listeners::ControllerListeners;
use crate::executor::{ConfigSource, Executor, ensure_supported_inbounds};
use crate::flags::Flags;

pub fn run(args: &[String]) -> ExitCode {
    mahoro_common::local_time::initialize();
    if let Some((command, rest)) = args.split_first()
        && command == "convert-ruleset"
    {
        return run_convert_ruleset(rest);
    }
    match run_command(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, error)) => {
            if !error.is_empty() {
                eprintln!("{error}");
            }
            ExitCode::from(code)
        }
    }
}

/// Runs the offline rule converter with the original argument and diagnostic conventions.
pub fn run_convert_ruleset(args: &[impl AsRef<OsStr>]) -> ExitCode {
    mahoro_common::local_time::initialize();
    use mahoro_rules::{
        cidr::CidrError,
        mrs::{MrsError, RuleWarning},
        trie::DomainError,
    };

    let result = mahoro_rules::mrs::run_cli_with_warnings(args, |line| {
        let warning = match line {
            RuleWarning::Domain { rule, reason } => format!(
                "skip invalid domain from rule provider: invalid domain {}: {reason}",
                mahoro_core::config::quote_diagnostic(rule)
            ),
            RuleWarning::IpCidr(rule) => format!("invalid Ipcidr:[{rule}]"),
            RuleWarning::Classical { rule, kind } => format!(
                "parse classical rule [{rule}] error: unsupported rule type on classical rule-set: {kind}"
            ),
        };
        log_line("warning", &warning);
    });
    let Err(error) = result else {
        return ExitCode::SUCCESS;
    };
    // The original prints these diagnostics from a Go panic.
    let diagnostic = match error {
        MrsError::InvalidBehavior(behavior) => format!("unsupported behavior type: {behavior}"),
        MrsError::InvalidFormat(_) if args.get(1).is_some_and(|value| value.as_ref() == "mrs") => {
            "invalid format".to_owned()
        }
        MrsError::InvalidFormat(format) => format!("unsupported format type: {format}"),
        MrsError::BehaviorMismatch { .. } => "invalid behavior".to_owned(),
        MrsError::Domain(DomainError::InvalidVersion(_))
        | MrsError::Cidr(CidrError::InvalidVersion(_)) => "version is invalid".to_owned(),
        MrsError::InvalidLength(_)
        | MrsError::Domain(DomainError::InvalidLength(_))
        | MrsError::Cidr(CidrError::InvalidLength(_)) => "length is invalid".to_owned(),
        error => error.to_string(),
    };
    eprintln!("panic: {diagnostic}");
    ExitCode::from(2)
}

fn run_command(args: &[String]) -> Result<(), (u8, String)> {
    if let Some((command, args)) = args.split_first() {
        match command.as_str() {
            "age" => return age::run_cli(args).map_err(|error| (2, error.to_string())),
            "generate" => {
                return match generator::run_cli(args) {
                    Ok(generator::GenerateDispatch::Handled) => Ok(()),
                    Ok(generator::GenerateDispatch::Deferred) => {
                        Err((2, "generator is unavailable in this build".to_owned()))
                    }
                    Err(err) => Err((2, err.to_string())),
                };
            }
            _ => {}
        }
    }
    let flags = Flags::parse(args).map_err(|error| (2, error))?;
    if flags.enabled("h") || flags.enabled("help") {
        flags::usage();
        return Ok(());
    }
    if let Some(compatible) = version_mode(&flags) {
        print_version(compatible);
        return Ok(());
    }

    let test = flags.enabled("t");
    let settings = Settings::new(flags, true).map_err(|error| (1, error))?;
    if !test {
        let config = settings
            .load()
            .map_err(|error| (1, format!("Parse config error: {error}")))?;
        return start(settings, config).map_err(|error| (daemon_error_code(&error), error));
    }
    let start = Instant::now();
    let display = match &settings.source {
        ConfigSource::File(path) => path.display().to_string(),
        ConfigSource::Bytes(_) => "config.yaml".to_owned(),
    };
    match settings.load().and_then(|config| {
        validate_config_at(&config, &settings.home)?;
        Ok(config)
    }) {
        Ok(config) => {
            info("Start initial configuration in progress");
            info(&format!(
                "Geodata Loader mode: {}",
                config.raw.geodata_loader
            ));
            info(&format!(
                "Geosite Matcher implementation: {}",
                config.raw.geosite_matcher
            ));
            info(&format!(
                "Initial configuration complete, total time: {}ms",
                start.elapsed().as_millis()
            ));
            println!("configuration file {display} test is successful");
            Ok(())
        }
        Err(error) => {
            log_config_test_failure(&error);
            if matches!(settings.source, ConfigSource::Bytes(_)) {
                println!("configuration test failed");
            } else {
                println!("configuration file {display} test failed");
            }
            Err((1, String::new()))
        }
    }
}

/// Validates a parsed configuration and loads its geodata dependencies.
pub fn validate_config_at(config: &ValidatedConfig, home: &Path) -> Result<(), String> {
    let runtime = Tunnel::needs_geodata(config).then(runtime).transpose()?;
    if let Some(runtime) = &runtime {
        runtime.block_on(Tunnel::prepare_geodata(config, home))?;
    }
    let tunnel = Tunnel::from_validated_config_at(config, None, ConnectionManager::new(), home)?;
    if let Some(runtime) = runtime {
        runtime.block_on(tunnel.prepare_rule_provider_payloads());
    }
    Ok(())
}

fn info(message: &str) {
    log_line("info", message);
}

fn log_line(level: &str, message: &str) {
    let now = mahoro_common::local_time::log_now();
    let message = mahoro_core::config::quote_diagnostic(message);
    println!("time=\"{now}\" level={level} msg={message}");
}

/// Prints the error log for a failed configuration test.
pub fn log_config_test_failure(message: &str) {
    log_line("error", &mahoro_core::config::format_diagnostic(message));
}

fn collect_feature_tags() -> Vec<&'static str> {
    let mut tags = mahoro_core::feature_tags();
    tags.extend(mahoro_tls::feature_tags());
    tags.extend(mahoro_outbound::feature_tags());
    tags
}

fn version_mode(flags: &Flags) -> Option<bool> {
    let compatible = flags.enabled("compat-version");
    (flags.enabled("v") || compatible).then_some(compatible)
}

/// Handles a supported version request without loading configuration.
pub fn try_run_version(args: &[String]) -> Option<ExitCode> {
    let flags = Flags::parse(args).ok()?;
    if flags.enabled("h") || flags.enabled("help") {
        return None;
    }
    print_version(version_mode(&flags)?);
    Some(ExitCode::SUCCESS)
}

fn print_version(compatible: bool) {
    let brand = if compatible { "Mihomo Meta" } else { "Mahoro" };
    let build_time = env!("MAHORO_BUILD_EPOCH")
        .parse::<i64>()
        .ok()
        .and_then(|epoch| chrono::DateTime::from_timestamp(epoch, 0))
        .map(|time| time.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_default();
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        "powerpc64" if cfg!(target_endian = "little") => "ppc64le",
        "powerpc64" => "ppc64",
        "loongarch64" => "loong64",
        arch => arch,
    };
    println!(
        "{brand} {} {} {arch} with {} {build_time}",
        mahoro_common::constant::VERSION,
        std::env::consts::OS,
        option_env!("MAHORO_RUSTC").unwrap_or("rustc")
    );
    let tags = collect_feature_tags();
    if !tags.is_empty() {
        println!("Use tags: {}", tags.join(", "));
    }
}

/// Resolves the configuration home used by both the daemon and `-t`.
pub fn configuration_home(cwd: &Path, home_flag: &str) -> PathBuf {
    if !home_flag.is_empty() {
        return cwd.join(home_flag);
    }
    let default_home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| cwd.to_owned())
        .join(".config")
        .join("mihomo");
    match std::env::var_os("XDG_CONFIG_HOME") {
        Some(xdg) if !default_home.exists() => PathBuf::from(xdg).join("mihomo"),
        _ => default_home,
    }
}

/// Reads a configured YAML file, reporting its path when it contains no bytes.
pub fn read_config_file(path: &Path) -> io::Result<Vec<u8>> {
    let bytes = std::fs::read(path)?;
    if bytes.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("configuration file {} is empty", path.display()),
        ));
    }
    Ok(bytes)
}

/// Creates the data directory and the reference starter config if the file is absent.
pub fn initialize_config_file(home: &Path, path: &Path) -> io::Result<()> {
    std::fs::create_dir_all(home)?;
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(mut file) => {
            info("Can't find config, create a initial config file");
            file.write_all(b"mixed-port: 7890")
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

struct Settings {
    flags: Flags,
    home: PathBuf,
    source: ConfigSource,
}

impl Settings {
    fn new(flags: Flags, may_read_stdin: bool) -> Result<Self, String> {
        let cwd = std::env::current_dir().map_err(|error| error.to_string())?;
        let home = configuration_home(&cwd, flags.value("d"));
        let source = if !flags.value("config").is_empty() {
            let bytes = decode_config_string(flags.value("config")).map_err(|offset| {
                log_line(
                    "fatal",
                    &format!(
                        "Initial configuration error: illegal base64 data at input byte {offset}"
                    ),
                );
                String::new()
            })?;
            ConfigSource::Bytes(bytes)
        } else {
            match flags.value("f") {
                "-" if may_read_stdin => {
                    let mut bytes = Vec::new();
                    io::stdin()
                        .read_to_end(&mut bytes)
                        .map_err(|error| error.to_string())?;
                    ConfigSource::Bytes(bytes)
                }
                "-" => return Err("stdin configuration".to_owned()),
                "" => ConfigSource::File(home.join("config.yaml")),
                path => ConfigSource::File(cwd.join(path)),
            }
        };
        if !flags.value("age-secret-key").is_empty() {
            let key = flags.value("age-secret-key");
            if let Err(error) = age::verify_secret_keys(&[key]) {
                eprintln!("Parse age-secret-key error: {error}");
            }
            age::set_global_secret_keys([key]);
        }
        Ok(Self {
            flags,
            home,
            source,
        })
    }

    fn load(&self) -> Result<ValidatedConfig, String> {
        if let ConfigSource::File(path) = &self.source {
            initialize_config_file(&self.home, path).map_err(|error| error.to_string())?;
        }
        let bytes = self.source.read().map_err(|error| error.to_string())?;
        let mut config = parse_and_validate(&bytes).map_err(|error| error.to_string())?;
        self.flags.overrides(&mut config.raw);
        Ok(config)
    }
}

fn decode_config_string(value: &str) -> Result<Vec<u8>, usize> {
    let engine = GeneralPurpose::new(
        &alphabet::STANDARD,
        PAD.with_decode_allow_trailing_bits(true),
    );
    let text = value.replace(['\r', '\n'], "");
    engine.decode(&text).map_err(|error| {
        let offset = match error {
            DecodeError::InvalidByte(offset, _) | DecodeError::InvalidLastSymbol(offset, _) => {
                offset
            }
            DecodeError::InvalidLength(_) => text.len() / 4 * 4,
            DecodeError::InvalidPadding => text.find('=').unwrap_or(text.len() / 4 * 4),
        };
        value
            .bytes()
            .enumerate()
            .filter(|(_, byte)| !matches!(byte, b'\r' | b'\n'))
            .nth(offset)
            .map_or(value.len(), |(original, _)| original)
    })
}

/// Runs supported daemon invocations from the migration front door.
pub fn try_run_daemon(args: &[String]) -> Option<ExitCode> {
    mahoro_common::local_time::initialize();
    let flags = Flags::parse(args).ok()?;
    if ["h", "help", "t", "v", "compat-version"]
        .iter()
        .any(|flag| flags.enabled(flag))
    {
        return None;
    }
    if !flags.value("config").is_empty() {
        decode_config_string(flags.value("config")).ok()?;
    }
    let settings = Settings::new(flags, false).ok()?;
    let config = settings.load().ok()?;
    ensure_supported_inbounds(&config).ok()?;
    check_controller(&config.raw).ok()?;
    let runtime = runtime().ok()?;
    if let Err(error) = runtime.block_on(Tunnel::prepare_geodata(&config, &settings.home)) {
        eprintln!("{error}");
        return Some(ExitCode::FAILURE);
    }
    Tunnel::from_validated_config_at(&config, None, ConnectionManager::new(), &settings.home)
        .ok()?;
    Some(match run_daemon(runtime, settings, config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(daemon_error_code(&error))
        }
    })
}

fn daemon_error_code(error: &str) -> u8 {
    if error.starts_with("[IPTABLES]") {
        2
    } else {
        1
    }
}

fn check_controller(raw: &RawConfig) -> Result<(), String> {
    if !cfg!(unix) && !raw.external_controller_unix.is_empty() {
        Err("Unix sockets are unavailable on this platform".to_owned())
    } else if !cfg!(feature = "controller-ech")
        && !raw.external_controller_tls.is_empty()
        && !raw.tls.ech_key.is_empty()
    {
        Err("External Controller TLS ECH is unavailable".to_owned())
    } else {
        Ok(())
    }
}

fn start(settings: Settings, config: ValidatedConfig) -> Result<(), String> {
    ensure_supported_inbounds(&config)?;
    check_controller(&config.raw)?;
    let runtime = runtime()?;
    runtime.block_on(Tunnel::prepare_geodata(&config, &settings.home))?;
    run_daemon(runtime, settings, config)
}

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())
}

fn run_daemon(
    runtime: tokio::runtime::Runtime,
    settings: Settings,
    config: ValidatedConfig,
) -> Result<(), String> {
    let restart = runtime.block_on(serve(settings, config))?;
    drop(runtime);
    if let Some(executable) = restart {
        let mut command = std::process::Command::new(executable);
        command.args(std::env::args_os().skip(1));
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            if let Some(arg0) = std::env::args_os().next() {
                command.arg0(arg0);
            }
            return Err(format!("restarting: {}", command.exec()));
        }
        #[cfg(not(unix))]
        command
            .spawn()
            .map_err(|error| format!("restarting: {error}"))?;
    }
    Ok(())
}

async fn serve(settings: Settings, config: ValidatedConfig) -> Result<Option<PathBuf>, String> {
    let mut signals = DaemonSignals::new()?;
    std::fs::create_dir_all(&settings.home).map_err(|error| error.to_string())?;
    let cache = Arc::new(
        CacheStore::open(settings.home.join(DEFAULT_CACHE_FILENAME))
            .map_err(|error| error.to_string())?,
    );
    let (outbound_logs, mut outbound_events) = mpsc::channel(1024);
    let executor = Arc::new(
        Executor::start(
            config,
            settings.source,
            settings.home.clone(),
            cache,
            outbound_logs,
        )
        .await?,
    );
    let stats = executor.current().tunnel.stats().clone();
    let (restart, mut restart_requests) = mpsc::channel(1);
    let controller = Controller::new(executor.clone()).with_restart(restart);
    let mut servers = ControllerListeners::default();
    // The reference starts the initial controller before applying global inbound options.
    servers
        .replace(
            &settings.home,
            executor.current().raw,
            &controller,
            Default::default(),
        )
        .await;

    let mut background_tasks = JoinSet::new();
    let log_executor = executor.clone();
    let log_controller = controller.clone();
    background_tasks.spawn(async move {
        while let Some((level, message)) = outbound_events.recv().await {
            if level as u8 >= log_executor.current().raw.log_level as u8 {
                log_line(level.as_str(), &message);
            }
            log_controller.log(level, message);
        }
    });
    let ticker_stats = stats.clone();
    background_tasks.spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            ticker_stats.tick();
        }
    });
    if executor.current().raw.geo_auto_update {
        let executor = executor.clone();
        let controller = controller.clone();
        background_tasks.spawn(async move { executor.run_geo_updater(&controller).await });
    }
    let ntp_executor = executor.clone();
    let ntp_controller = controller.clone();
    background_tasks.spawn(async move { ntp_executor.run_ntp(&ntp_controller).await });
    run_script(settings.flags.value("post-up")).await?;

    let restart = loop {
        tokio::select! {
            Some(executable) = restart_requests.recv() => break Some(executable),
            signal = signals.next() => match signal? {
                DaemonSignal::Shutdown => break None,
                #[cfg(unix)]
                DaemonSignal::Reload => match executor.reload_from_source(&settings.flags).await {
                    Ok(raw) => {
                        let options = raw.tcp_listen_options();
                        servers.replace(&settings.home, raw, &controller, options).await;
                        controller.log(LogLevel::Info, "Configuration reloaded");
                    }
                    Err(error) => {
                        eprintln!("Parse config error: {error}");
                        controller.log(LogLevel::Error, error);
                    }
                },
            },
            () = servers.wait_for_exit(&controller) => {}
        }
    };
    background_tasks.shutdown().await;
    stats.close_all();
    if restart.is_some() {
        // Drain HTTP replies before releasing the listeners and replacing the process.
        servers.drain(Duration::from_secs(2)).await;
    }
    servers.stop().await;
    executor.stop_tun().await;
    #[cfg(target_os = "linux")]
    executor.stop_firewall().await?;
    if restart.is_none() {
        run_script(settings.flags.value("post-down")).await?;
    }
    Ok(restart)
}

async fn run_script(script: &str) -> Result<(), String> {
    if script.is_empty() {
        return Ok(());
    }
    #[cfg(windows)]
    let mut shell = {
        let mut shell = Command::new("cmd");
        shell.arg("/C");
        shell
    };
    #[cfg(not(windows))]
    let mut shell = {
        let mut shell = Command::new("sh");
        shell.arg("-c");
        shell
    };
    let status = shell
        .arg(script)
        .status()
        .await
        .map_err(|error| error.to_string())?;
    if !status.success() {
        return Err(format!("script exited with {status}"));
    }
    Ok(())
}

enum DaemonSignal {
    Shutdown,
    #[cfg(unix)]
    Reload,
}

struct DaemonSignals {
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
    #[cfg(unix)]
    reload: tokio::signal::unix::Signal,
}

impl DaemonSignals {
    fn new() -> Result<Self, String> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let register = |kind| signal(kind).map_err(|error| error.to_string());
            Ok(Self {
                interrupt: register(SignalKind::interrupt())?,
                terminate: register(SignalKind::terminate())?,
                reload: register(SignalKind::hangup())?,
            })
        }
        #[cfg(not(unix))]
        Ok(Self {})
    }

    async fn next(&mut self) -> Result<DaemonSignal, String> {
        #[cfg(unix)]
        {
            tokio::select! {
                _ = self.interrupt.recv() => Ok(DaemonSignal::Shutdown),
                _ = self.terminate.recv() => Ok(DaemonSignal::Shutdown),
                _ = self.reload.recv() => Ok(DaemonSignal::Reload),
            }
        }
        #[cfg(not(unix))]
        tokio::signal::ctrl_c()
            .await
            .map(|()| DaemonSignal::Shutdown)
            .map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "tun-userspace")]
    #[test]
    fn userspace_tun_feature_adds_version_tag() {
        assert!(super::collect_feature_tags().contains(&"with_gvisor"));
    }
}
