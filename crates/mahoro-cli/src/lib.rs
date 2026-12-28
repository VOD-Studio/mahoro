//! Mahoro command-line interface and daemon startup.

#[cfg(all(target_os = "android", feature = "android-cmfa"))]
pub mod android;
mod command;
mod compose;
mod config_test;
mod controller_listeners;
#[cfg(windows)]
mod controller_pipe;
mod controller_tls;
mod executor;
#[cfg(target_os = "linux")]
mod firewall;
mod flags;
mod lint;
#[cfg(feature = "mitm")]
mod mitm;
mod ntp;
mod route;

use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, PAD};
use mahoro_api::{ConfigRuntime, Controller};
#[cfg(unix)]
use mahoro_common::constant::LogLevel;
use mahoro_core::cache::{CacheStore, DEFAULT_CACHE_FILENAME};
use mahoro_core::config::{ConfigError, RawConfig, ValidatedConfig, parse_and_validate_at};
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;
use mahoro_crypto::{age, generator};
use mahoro_inbound::tls_files::config_path_error;
pub use mahoro_inbound::tls_files::read_config_file;
use mahoro_inbound::{tls_ech, tls_files};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::controller_listeners::ControllerListeners;
use crate::executor::{ConfigSource, Executor, ensure_supported_inbounds};
pub use crate::flags::Flags;
pub use mahoro_api::print_log as log_line;

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn tune_allocator() {
    if std::env::var_os("MALLOC_ARENA_MAX").is_none() {
        #[expect(
            unsafe_code,
            reason = "glibc mallopt bounds per-thread malloc arenas before Tokio worker threads start"
        )]
        let _ = unsafe { libc::mallopt(libc::M_ARENA_MAX, 2) };
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn tune_allocator() {}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub(crate) fn trim_allocator() {
    #[expect(
        unsafe_code,
        reason = "glibc malloc_trim returns freed heap pages to the OS after config application"
    )]
    let _ = unsafe { libc::malloc_trim(0) };
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
pub(crate) fn trim_allocator() {}

pub fn run(args: &[impl AsRef<OsStr>]) -> ExitCode {
    let args: Vec<&OsStr> = args.iter().map(AsRef::as_ref).collect();
    run_os(&args)
}

fn run_os(args: &[&OsStr]) -> ExitCode {
    tune_allocator();
    mahoro_common::local_time::initialize();
    if let Some((command, rest)) = args.split_first()
        && *command == "convert-ruleset"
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
    tune_allocator();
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

fn run_command(args: &[&OsStr]) -> Result<(), (u8, String)> {
    if let Some((command, rest)) = args.split_first()
        && let Some(command @ ("lint" | "--lint")) = command.to_str()
    {
        return lint::run_cli(rest, command == "--lint");
    }
    if let Some((command, args)) = args.split_first()
        && let Some(command @ ("age" | "generate" | "module" | "route" | "compose")) =
            command.to_str()
    {
        let args: Vec<_> = args
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        return if command == "compose" {
            compose::run(&args)
        } else if command == "route" {
            route::run(&args)
        } else if command == "age" {
            age::run_cli(&args).map_err(|error| (2, error.to_string()))
        } else if command == "module" {
            #[cfg(feature = "mitm-script")]
            {
                mitm::run_module_cli(&args)
            }
            #[cfg(not(feature = "mitm-script"))]
            {
                Err((2, mahoro_core::config::MODULES_DISABLED_ERROR.to_owned()))
            }
        } else if args.first().map(String::as_str) == Some("mitm-ca") {
            #[cfg(feature = "mitm")]
            {
                mitm::run_generate_cli(&args[1..])
            }
            #[cfg(not(feature = "mitm"))]
            {
                Err((2, mahoro_core::config::MITM_DISABLED_ERROR.to_owned()))
            }
        } else {
            match generator::run_cli(&args) {
                Ok(generator::GenerateDispatch::Handled) => Ok(()),
                Ok(generator::GenerateDispatch::Deferred) => {
                    Err((2, "generator is unavailable in this build".to_owned()))
                }
                Err(err) => Err((2, err.to_string())),
            }
        };
    }
    let flags = match Flags::parse(args) {
        Ok(flags) => flags,
        Err(error) => {
            return match error.report() {
                0 => Ok(()),
                code => Err((code, String::new())),
            };
        }
    };
    if let Some(compatible) = version_mode(&flags) {
        print_version(compatible);
        return Ok(());
    }

    let test = flags.enabled("t");
    let settings = Settings::new(flags, || {
        let mut bytes = Vec::new();
        io::stdin().read_to_end(&mut bytes)?;
        Ok(bytes)
    })
    .map_err(|error| (1, error))?;
    if let Err(error) = settings.initialize() {
        report_config_init_error(&error);
        return Err((1, String::new()));
    }
    if !test {
        let config = settings
            .load()
            .map_err(|error| (1, format!("Parse config error: {error}")))?;
        return start(settings, config).map_err(|error| (daemon_error_code(&error), error));
    }
    if config_test::run(&settings) {
        Ok(())
    } else {
        Err((1, String::new()))
    }
}

/// Prints a configuration test result, retaining the original path bytes on Unix.
pub fn print_config_test_result(path: Option<&Path>, successful: bool) {
    let mut stdout = io::stdout().lock();
    let _ = stdout.write_all(b"configuration");
    if let Some(path) = path {
        let _ = stdout.write_all(b" file ");
        #[cfg(unix)]
        let _ = stdout.write_all(path.as_os_str().as_encoded_bytes());
        #[cfg(not(unix))]
        let _ = stdout.write_all(path.to_string_lossy().as_bytes());
    }
    let status = if successful {
        "is successful"
    } else {
        "failed"
    };
    let _ = writeln!(stdout, " test {status}");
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

fn platform_os() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        os => os,
    }
}

fn platform_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        "mips" if cfg!(target_endian = "little") => "mipsle",
        "mips64" if cfg!(target_endian = "little") => "mips64le",
        "powerpc64" if cfg!(target_endian = "little") => "ppc64le",
        "powerpc64" => "ppc64",
        "loongarch64" => "loong64",
        arch => arch,
    }
}

fn print_version(compatible: bool) {
    let brand = if compatible { "Mihomo Meta" } else { "Mahoro" };
    let build_time = env!("MAHORO_BUILD_EPOCH")
        .parse::<i64>()
        .ok()
        .and_then(|epoch| time::Timestamp::from_seconds(epoch).ok())
        .and_then(|time| {
            time.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_default();
    println!(
        "{brand} {} {} {} with {} {build_time}",
        mahoro_common::constant::VERSION,
        platform_os(),
        platform_arch(),
        option_env!("MAHORO_RUSTC").unwrap_or("rustc")
    );
    let tags = collect_feature_tags();
    if !tags.is_empty() {
        println!("Use tags: {}", tags.join(", "));
    }
}

/// Resolves the configuration home used by both the daemon and `-t`.
pub fn configuration_home(cwd: &Path, home_flag: impl AsRef<Path>) -> PathBuf {
    let home_flag = home_flag.as_ref();
    if !home_flag.as_os_str().is_empty() {
        return resolve_config_path(cwd, home_flag);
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

/// Joins a relative command-line path to the current directory and removes dot components.
pub fn resolve_config_path(cwd: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_owned();
    }
    let path = cwd.join(path);
    mahoro_common::safe_path::clean_absolute(&path).unwrap_or(path)
}

/// Creates the data directory and the reference starter config if the file is absent.
pub fn initialize_config_file(home: &Path, path: &Path) -> io::Result<()> {
    if home
        .metadata()
        .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
    {
        std::fs::create_dir_all(home).map_err(|error| {
            let detail = config_path_error("mkdir", home, &error);
            io::Error::new(
                error.kind(),
                format!("can't create config directory {}: {detail}", home.display()),
            )
        })?;
    }
    if !path
        .metadata()
        .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
    {
        return Ok(());
    }
    info("Can't find config, create a initial config file");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o644);
    }
    let file = match options.open(path) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            // A dangling symlink has a directory entry but its target may still need creating.
            if !path
                .symlink_metadata()
                .is_ok_and(|metadata| metadata.is_symlink())
                || path.exists()
            {
                return Ok(());
            }
            options.create_new(false).create(true).open(path)
        }
        result => result,
    };
    let mut file = file.map_err(|error| {
        let detail = config_path_error("open", path, &error);
        io::Error::new(
            error.kind(),
            format!("can't create file {}: {detail}", path.display()),
        )
    })?;
    file.write_all(b"mixed-port: 7890")
}

/// Emits the startup diagnostic for a config file or directory that could not be initialized.
pub fn report_config_init_error(error: &io::Error) {
    log_line(
        "fatal",
        &format!("Initial configuration directory error: {error}"),
    );
}

struct Settings {
    flags: Flags,
    home: PathBuf,
    source: ConfigSource,
    initialize_file: bool,
}

impl Settings {
    fn new(flags: Flags, read_stdin: impl FnOnce() -> io::Result<Vec<u8>>) -> Result<Self, String> {
        let cwd = std::env::current_dir().map_err(|error| error.to_string())?;
        let home = configuration_home(&cwd, flags.value_os("d"));
        configure_age_secret_key(flags.value_os("age-secret-key"));
        let (source, initialize_file) = if !flags.value_os("config").is_empty() {
            let bytes = decode_config_string(flags.value_os("config")).map_err(|offset| {
                log_line(
                    "fatal",
                    &format!(
                        "Initial configuration error: illegal base64 data at input byte {offset}"
                    ),
                );
                String::new()
            })?;
            (ConfigSource::Bytes(bytes), false)
        } else {
            match flags.value_os("f") {
                path if path == "-" => {
                    let bytes = read_stdin().map_err(|error| {
                        log_line("fatal", &format!("Initial configuration error: {error}"));
                        String::new()
                    })?;
                    (ConfigSource::Bytes(bytes), false)
                }
                path if path.is_empty() => (ConfigSource::File(home.join("config.yaml")), true),
                path => (
                    ConfigSource::File(resolve_config_path(&cwd, Path::new(path))),
                    true,
                ),
            }
        };
        let source = match source {
            ConfigSource::Bytes(bytes) if bytes.is_empty() => {
                ConfigSource::File(PathBuf::from("config.yaml"))
            }
            source => source,
        };
        Ok(Self {
            flags,
            home,
            source,
            initialize_file,
        })
    }

    fn initialize(&self) -> io::Result<()> {
        if self.initialize_file
            && let ConfigSource::File(path) = &self.source
        {
            initialize_config_file(&self.home, path)?;
        }
        Ok(())
    }

    fn load(&self) -> Result<ValidatedConfig, ConfigError> {
        let bytes = self
            .source
            .read()
            .map_err(|error| ConfigError::Validation(error.to_string()))?;
        let mut config = parse_and_validate_at(&bytes, &self.home)?;
        self.flags.overrides(&mut config.raw);
        Ok(config)
    }
}

/// Installs the global CLI age key, reporting invalid input before configuration loading.
pub fn configure_age_secret_key(key: &OsStr) {
    if key.is_empty() {
        return;
    }
    let key = key.to_string_lossy();
    if let Err(detail) = age::verify_secret_keys(&[&key]) {
        log_line("error", &format!("Parse age-secret-key error: {detail}"));
    }
    age::set_global_secret_keys([key]);
}

/// Decodes the root configuration flag and reports the reference's byte offset on failure.
pub fn decode_config_string(value: &OsStr) -> Result<Vec<u8>, usize> {
    let engine = GeneralPurpose::new(
        &alphabet::STANDARD,
        PAD.with_decode_allow_trailing_bits(true),
    );
    let input = value.as_encoded_bytes();
    let mut text = std::borrow::Cow::Borrowed(input);
    if input.iter().any(|byte| matches!(byte, b'\r' | b'\n')) {
        text = std::borrow::Cow::Owned(
            input
                .iter()
                .copied()
                .filter(|byte| !matches!(byte, b'\r' | b'\n'))
                .collect(),
        );
    }
    engine
        .decode(text)
        .map_err(|_| invalid_base64_offset(input))
}

fn invalid_base64_offset(input: &[u8]) -> usize {
    let mut digits = 0;
    let mut bytes = input
        .iter()
        .copied()
        .enumerate()
        .filter(|&(_, byte)| !matches!(byte, b'\r' | b'\n'));
    while let Some((offset, byte)) = bytes.next() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' => digits = (digits + 1) % 4,
            b'=' if digits >= 2 => {
                if digits == 2 {
                    match bytes.next() {
                        Some((_, b'=')) => {}
                        Some((offset, _)) => return offset - 1,
                        None => return input.len(),
                    }
                }
                return bytes.next().map_or(input.len(), |(offset, _)| offset);
            }
            _ => return offset,
        }
    }
    // A short final group counts backwards from the original input, including newlines.
    input.len() - digits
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
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    // Avoid one set of relay pools per SMT sibling. Leave headroom for
    // network processing and the applications sharing the proxy host.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if std::env::var_os("TOKIO_WORKER_THREADS").is_none()
        && let Ok(cpus) = std::thread::available_parallelism()
        && cpus.get() > 8
        && std::fs::read("/sys/devices/system/cpu/smt/active").is_ok_and(|s| s == b"1\n")
    {
        let cores = cpus.get().div_ceil(2);
        builder.worker_threads((cores - 2).max(6));
    }
    builder.enable_all().build().map_err(|e| e.to_string())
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
    serve_controlled(settings, config, DaemonSignals::new()?).await
}

trait DaemonControl {
    async fn ready(&mut self, _: &Executor, _: &ControllerListeners) -> Result<(), String> {
        Ok(())
    }

    async fn next(&mut self) -> Result<DaemonSignal, String>;
}

async fn serve_controlled(
    settings: Settings,
    config: ValidatedConfig,
    mut signals: impl DaemonControl,
) -> Result<Option<PathBuf>, String> {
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
    // The parser, source rule lines and validation temporaries are gone.
    trim_allocator();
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

    stats.set_controller_active(servers.active());
    let mut background_tasks = JoinSet::new();
    // Once the controller is reachable, even startup and signal errors must
    // pass through the same terminal barrier as a normal shutdown.
    let outcome = async {
        signals.ready(&executor, &servers).await?;
        let log_controller = controller.clone();
        background_tasks.spawn(async move {
            while let Some((level, message)) = outbound_events.recv().await {
                log_controller.forward_log(level, message);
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
        let geo_executor = executor.clone();
        let geo_controller = controller.clone();
        background_tasks.spawn(async move { geo_executor.run_geo_updater(&geo_controller).await });
        let ntp_executor = executor.clone();
        let ntp_controller = controller.clone();
        background_tasks.spawn(async move { ntp_executor.run_ntp(&ntp_controller).await });
        if let Err(error) = run_script(settings.flags.value("post-up")).await {
            log_line("fatal", &format!("post-up script error: {error}"));
            return Err(String::new());
        }

        loop {
            tokio::select! {
                Some(result) = background_tasks.join_next() => {
                    let message = match result {
                        Err(error) => format!("daemon background task failed: {error}"),
                        Ok(()) => "daemon background task exited unexpectedly".to_owned(),
                    };
                    controller.log(LogLevel::Error, message);
                }
                Some(executable) = restart_requests.recv() => break Ok(Some(executable)),
                signal = signals.next() => match signal? {
                    DaemonSignal::Shutdown => break Ok(None),
                    #[cfg(unix)]
                    DaemonSignal::Reload => match executor.reload_from_source(&settings.flags).await {
                        Ok(raw) => {
                            let options = raw.tcp_listen_options();
                            stats.set_controller_active(true);
                            servers.replace(&settings.home, raw, &controller, options).await;
                            stats.set_controller_active(servers.active());
                            controller.log(LogLevel::Info, "Configuration reloaded");
                        }
                        Err(error) => {
                            if let Some(book) = stats.logbook() {
                                book.record(mahoro_core::cache::logbook::Kind::ReloadFailed);
                            }
                            controller.log(LogLevel::Error, format!("Parse config error: {error}"));
                        }
                    },
                },
                () = servers.wait_for_exit(&controller) => stats.set_controller_active(servers.active()),
            }
        }
    }
    .await;
    background_tasks.shutdown().await;
    if matches!(outcome, Ok(Some(_))) {
        // Drain HTTP replies before releasing the listeners and replacing the process.
        servers.drain(Duration::from_secs(2)).await;
    }
    servers.stop().await;
    let shutdown = executor.shutdown().await;
    if let Some(watchdog) = executor.current().tunnel.watchdog() {
        watchdog.stop();
    }
    stats.close_all();
    if let Some(ledger) = stats.ledger()
        && ledger.shutdown().await.is_err()
    {
        log_line("warning", "Traffic ledger final flush failed");
    }
    if let Some(book) = stats.logbook() {
        book.stop();
    }
    let restart = outcome?;
    shutdown?;
    if restart.is_none()
        && let Err(error) = run_script(settings.flags.value("post-down")).await
    {
        log_line("error", &format!("post-down script error: {error}"));
    }
    Ok(restart)
}

async fn run_script(script: &str) -> Result<(), String> {
    if script.is_empty() {
        return Ok(());
    }
    let script = script.to_owned();
    tokio::task::spawn_blocking(move || command::exec_shell(&script).map(|_| ()))
        .await
        .map_err(|error| error.to_string())?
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
}

impl DaemonControl for DaemonSignals {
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
    #[cfg(feature = "low-memory")]
    #[test]
    fn low_memory_feature_uses_the_reference_tag() {
        assert!(super::collect_feature_tags().contains(&"with_low_memory"));
    }

    #[cfg(feature = "tun-userspace")]
    #[test]
    fn userspace_tun_feature_adds_version_tag() {
        assert!(super::collect_feature_tags().contains(&"with_gvisor"));
    }
}
