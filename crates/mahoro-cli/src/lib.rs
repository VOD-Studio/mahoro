//! Mahoro command-line interface and daemon startup.

mod executor;
mod flags;

use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum_server::tls_rustls::{RustlsAcceptor, RustlsConfig};
use axum_server::{Control, Handle, Server};
use base64::DecodeError;
use base64::Engine;
use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, PAD};
use mahoro_api::{ConfigChange, ConfigRuntime, Controller};
use mahoro_common::constant::LogLevel;
use mahoro_core::cache::{CacheStore, DEFAULT_CACHE_FILENAME};
use mahoro_core::config::{RawConfig, ValidatedConfig, parse_and_validate};
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;
use mahoro_crypto::{age, generator};
use mahoro_tls::ca::{ClientAuthMode, build_server_config_with_auth};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::executor::{ConfigSource, Executor, ensure_supported_inbounds};
use crate::flags::Flags;

pub fn run(args: &[String]) -> ExitCode {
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
            "convert-ruleset" => {
                return mahoro_rules::mrs::run_cli(args).map_err(|error| (2, error.to_string()));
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
        return start(settings, config).map_err(|error| (1, error));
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
            log_line("error", &error);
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
    let now = chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false);
    println!("time=\"{now}\" level={level} msg={message:?}");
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
        env!("CARGO_PKG_VERSION"),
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
    ensure_supported_inbounds(&config.raw).ok()?;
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
            ExitCode::FAILURE
        }
    })
}

fn check_controller(raw: &RawConfig) -> Result<(), String> {
    if !raw.external_controller_pipe.is_empty() {
        Err("External Controller named pipes are unavailable".to_owned())
    } else if !cfg!(unix) && !raw.external_controller_unix.is_empty() {
        Err("Unix sockets are unavailable on this platform".to_owned())
    } else if !raw.external_controller_tls.is_empty() && !raw.tls.ech_key.is_empty() {
        Err("External Controller TLS ECH is unavailable".to_owned())
    } else {
        Ok(())
    }
}

fn start(settings: Settings, config: ValidatedConfig) -> Result<(), String> {
    ensure_supported_inbounds(&config.raw)?;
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

async fn serve(settings: Settings, mut config: ValidatedConfig) -> Result<Option<PathBuf>, String> {
    std::fs::create_dir_all(&settings.home).map_err(|error| error.to_string())?;
    let cache = Arc::new(
        CacheStore::open(settings.home.join(DEFAULT_CACHE_FILENAME))
            .map_err(|error| error.to_string())?,
    );
    let raw = &mut config.raw;
    let addr = &raw.external_controller;
    let tcp = if addr.is_empty() {
        None
    } else {
        Some(
            controller_tcp(addr, raw.external_controller_routing_mark)
                .await
                .map_err(|error| format!("external-controller {addr}: {error}"))?,
        )
    };
    let tls = if raw.external_controller_tls.is_empty() {
        None
    } else {
        match controller_tls(&settings.home, raw).await {
            Ok(listener) => Some(listener),
            Err(error) => {
                eprintln!("External controller tls listen error: {error}");
                None
            }
        }
    };
    #[cfg(unix)]
    let unix = if raw.external_controller_unix.is_empty() {
        None
    } else {
        Some(bind_unix(
            settings.home.join(&raw.external_controller_unix),
        )?)
    };
    if !raw.external_ui.is_empty() {
        let path = settings.home.join(&raw.external_ui);
        raw.external_ui = path.display().to_string();
    }
    let executor = Arc::new(Executor::start(config, settings.source, settings.home, cache).await?);
    let stats = executor.current().tunnel.stats().clone();
    let (restart, mut restart_requests) = mpsc::channel(1);
    let controller = Controller::new(executor.clone()).with_restart(restart);
    let server_control = Control::new();
    let mut tasks = JoinSet::new();
    if let Some(listener) = tcp {
        let address = listener.local_addr().map_err(|error| error.to_string())?;
        let server = Server::<SocketAddr>::from_listener(listener)
            .handle(Handle::with_control(server_control.clone()));
        let router = controller.clone().router().into_make_service();
        if executor.current().raw.log_level != LogLevel::Silent {
            info(&format!("RESTful API listening at: {address}"));
        }
        tasks.spawn(server.serve(router));
    }
    if let Some(server) = tls {
        let router = controller.clone().router();
        let server = server.handle(Handle::with_control(server_control.clone()));
        tasks.spawn(server.serve(router.into_make_service()));
    }
    #[cfg(unix)]
    if let Some((listener, cleanup)) = unix {
        let server = Server::<std::os::unix::net::SocketAddr>::from_listener(listener)
            .handle(Handle::with_control(server_control.clone()));
        let router = controller.clone().unix_router();
        tasks.spawn(async move {
            let _cleanup = cleanup;
            server.serve(router.into_make_service()).await
        });
    }
    let ticker_stats = stats.clone();
    let ticker = tasks.spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            ticker_stats.tick();
        }
    });
    let mut background_tasks = JoinSet::new();
    if executor.current().raw.geo_auto_update {
        let executor = executor.clone();
        let controller = controller.clone();
        background_tasks.spawn(async move { executor.run_geo_updater(&controller).await });
    }
    run_script(settings.flags.value("post-up")).await?;

    let restart = tokio::select! {
        Some(executable) = restart_requests.recv() => Some(executable),
        result = shutdown_signals(&executor, &controller) => {
            result?;
            None
        },
        result = tasks.join_next() => {
            if let Some(result) = result {
                result.map_err(|error| error.to_string())?.map_err(|error| error.to_string())?;
            }
            None
        }
    };
    background_tasks.shutdown().await;
    stats.close_all();
    if restart.is_some() {
        // Drain HTTP replies before releasing the listeners and replacing the process.
        let deadline = Duration::from_secs(2);
        ticker.abort();
        server_control.graceful_shutdown(Some(deadline));
        let _ = tokio::time::timeout(deadline, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
    }
    tasks.shutdown().await;
    if restart.is_none() {
        run_script(settings.flags.value("post-down")).await?;
    }
    Ok(restart)
}

async fn controller_tls(
    home: &Path,
    raw: &RawConfig,
) -> Result<Server<SocketAddr, RustlsAcceptor>, String> {
    let cert = read_pem(home, &raw.tls.certificate, "certificate")?;
    let key = read_pem(home, &raw.tls.private_key, "private key")?;
    let mode = ClientAuthMode::from_config(
        &raw.tls.client_auth_type,
        !raw.tls.client_auth_cert.is_empty(),
    );
    let client_ca = if mode.verifies_chain() {
        read_pem(home, &raw.tls.client_auth_cert, "client CA certificates")?
    } else {
        Vec::new()
    };
    let config = build_server_config_with_auth(
        &cert,
        &key,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        mode,
        &client_ca,
    )
    .map_err(|error| format!("external-controller-tls: {error}"))?;
    let address = &raw.external_controller_tls;
    let listener = controller_tcp(address, raw.external_controller_routing_mark)
        .await
        .and_then(TcpListener::into_std)
        .map_err(|error| format!("external-controller-tls {address}: {error}"))?;
    axum_server::from_tcp_rustls(listener, RustlsConfig::from_config(config))
        .map_err(|error| format!("external-controller-tls {address}: {error}"))
}

fn read_pem(home: &Path, value: &str, label: &str) -> Result<Vec<u8>, String> {
    if value
        .lines()
        .any(|line| line.trim_start().starts_with("-----BEGIN "))
    {
        return Ok(value.as_bytes().to_vec());
    }
    if value.is_empty() {
        return Err(format!("external-controller-tls: missing {label}"));
    }
    std::fs::read(home.join(value))
        .map_err(|error| format!("external-controller-tls {label}: {error}"))
}

async fn controller_tcp(address: &str, mark: i32) -> io::Result<TcpListener> {
    let wildcard = address.starts_with(':');
    let address = if wildcard {
        format!("[::]{address}")
    } else {
        address.to_owned()
    };
    let mut error = io::Error::new(io::ErrorKind::AddrNotAvailable, "no controller addresses");
    for address in tokio::net::lookup_host(address).await? {
        let result = (|| {
            let socket = Socket::new(
                Domain::for_address(address),
                Type::STREAM,
                Some(Protocol::TCP),
            )?;
            #[cfg(not(windows))]
            socket.set_reuse_address(true)?;
            if wildcard {
                socket.set_only_v6(false)?;
            }
            #[cfg(target_os = "linux")]
            if mark != 0 {
                socket.set_mark(mark as u32)?;
            }
            #[cfg(not(target_os = "linux"))]
            let _ = mark;
            socket.bind(&address.into())?;
            socket.listen(1024)?;
            socket.set_nonblocking(true)?;
            TcpListener::from_std(socket.into())
        })();
        match result {
            Ok(listener) => return Ok(listener),
            Err(err) => error = err,
        }
    }
    Err(error)
}

#[cfg(unix)]
struct UnixSocket(PathBuf);

#[cfg(unix)]
impl Drop for UnixSocket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(unix)]
fn bind_unix(path: PathBuf) -> Result<(tokio::net::UnixListener, UnixSocket), String> {
    use std::os::unix::fs::PermissionsExt;
    let listener = tokio::net::UnixListener::bind(&path)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    let cleanup = UnixSocket(path);
    std::fs::set_permissions(&cleanup.0, std::fs::Permissions::from_mode(0o600))
        .map_err(|error| error.to_string())?;
    Ok((listener, cleanup))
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

#[cfg(unix)]
async fn shutdown_signals(executor: &Executor, controller: &Controller) -> Result<(), String> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|error| error.to_string())?;
    let mut terminate = signal(SignalKind::terminate()).map_err(|error| error.to_string())?;
    let mut reload = signal(SignalKind::hangup()).map_err(|error| error.to_string())?;
    loop {
        tokio::select! {
            _ = interrupt.recv() => return Ok(()),
            _ = terminate.recv() => return Ok(()),
            _ = reload.recv() => {
                match executor.apply(ConfigChange::Reload { path: String::new(), payload: String::new(), force: true }).await {
                    Ok(()) => controller.log(LogLevel::Info, "Configuration reloaded"),
                    Err(error) => {
                        eprintln!("Parse config error: {error}");
                        controller.log(LogLevel::Error, error);
                    }
                }
            }
        }
    }
}

#[cfg(not(unix))]
async fn shutdown_signals(_executor: &Executor, _controller: &Controller) -> Result<(), String> {
    tokio::signal::ctrl_c()
        .await
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "tun-userspace")]
    #[test]
    fn userspace_tun_feature_adds_version_tag() {
        assert!(super::collect_feature_tags().contains(&"with_gvisor"));
    }
}
